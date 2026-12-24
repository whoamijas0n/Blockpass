use std::collections::HashSet;
use std::os::unix::fs::symlink;
use tempfile::TempDir;

use blockpass::crypto::format::{DocumentHeader, FileKind, KdfParams, HEADER_LEN};
use blockpass::crypto::generator::{
    evaluate_strength, generate_password, PasswordGenMode, PasswordGenOptions, StrengthLevel,
    WORDLIST,
};
use blockpass::crypto::totp::{generate_hotp_raw, generate_totp, parse_totp_input, TotpAlgorithm};
use blockpass::crypto::{open_document, random_vault_id, seal_new_document, CryptoError};
use blockpass::domain::sanitize::{sanitize_multiline, sanitize_single_line, truncate_graphemes};
use blockpass::domain::{EntryDraft, ImportStrategy, VaultEntry, VaultPayload};
use blockpass::storage::attempts::{
    init_attempts, read_attempts, record_failed_attempt, FailureOutcome,
};
use blockpass::storage::backups::{create_encrypted_backup, list_backups};
use blockpass::storage::{atomic_write_0600, read_regular_file, StorageError};

#[test]
fn roundtrip_and_strict_aead_authentication() {
    let vault_id = random_vault_id();
    let payload = b"{\"entries\":[{\"title\":\"GitHub\",\"password\":\"S3cur3!Pass\"}]}";

    let (header, _key, doc) = seal_new_document(
        FileKind::Vault,
        vault_id,
        5,
        KdfParams::FAST_TEST,
        "alice",
        "SuperSecretMaster#2026",
        payload,
    )
    .expect("seal succeeds");

    // Exact credentials succeed
    let (parsed, _k2, plain) = open_document(
        FileKind::Vault,
        &doc,
        "alice",
        "SuperSecretMaster#2026",
    )
    .expect("open succeeds");
    assert_eq!(parsed, header);
    assert_eq!(&*plain, payload);

    // Trimmed username matches, wrong username fails identically
    assert!(open_document(FileKind::Vault, &doc, "  alice  ", "SuperSecretMaster#2026").is_ok());
    assert!(matches!(
        open_document(FileKind::Vault, &doc, "bob", "SuperSecretMaster#2026"),
        Err(CryptoError::AuthenticationFailed)
    ));
    assert!(matches!(
        open_document(FileKind::Vault, &doc, "alice", "WrongPassword"),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Domain separation: Vault cannot be opened as Export
    assert!(matches!(
        open_document(FileKind::Export, &doc, "alice", "SuperSecretMaster#2026"),
        Err(CryptoError::WrongFileKind)
    ));

    // 1-bit tamper in header AAD (max_failed_attempts byte at offset 23) MUST fail!
    let mut tampered_header = doc.clone();
    tampered_header[23] ^= 0x01;
    assert!(open_document(
        FileKind::Vault,
        &tampered_header,
        "alice",
        "SuperSecretMaster#2026"
    )
    .is_err());

    // 1-bit tamper in ciphertext MUST fail!
    let mut tampered_ct = doc.clone();
    tampered_ct[HEADER_LEN + 2] ^= 0x80;
    assert!(matches!(
        open_document(
            FileKind::Vault,
            &tampered_ct,
            "alice",
            "SuperSecretMaster#2026"
        ),
        Err(CryptoError::AuthenticationFailed)
    ));

    // 1-bit tamper in Poly1305 tag (last byte) MUST fail!
    let mut tampered_tag = doc.clone();
    let last = tampered_tag.len() - 1;
    tampered_tag[last] ^= 0x01;
    assert!(matches!(
        open_document(
            FileKind::Vault,
            &tampered_tag,
            "alice",
            "SuperSecretMaster#2026"
        ),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[test]
fn header_validation_rejects_dos_kdf_and_invalid_max_attempts() {
    let mut header = DocumentHeader {
        version: 1,
        kind: FileKind::Vault,
        vault_id: [7u8; 16],
        max_failed_attempts: 2, // invalid (<3 and !=0)
        kdf: KdfParams::FAST_TEST,
        salt: [1u8; 32],
        nonce: [2u8; 24],
    };
    assert!(header.validate().is_err());

    header.max_failed_attempts = 5;
    header.kdf.m_cost_kib = u32::MAX; // DoS memory request
    assert!(header.validate().is_err());

    header.kdf = KdfParams::FAST_TEST;
    assert!(header.validate().is_ok());
}

#[test]
fn rfc_6238_official_totp_test_vectors() {
    // Official RFC 6238 Appendix B test secrets:
    let seed_sha1 = b"12345678901234567890";
    let seed_sha256 = b"12345678901234567890123456789012";
    let seed_sha512 =
        b"1234567890123456789012345678901234567890123456789012345678901234";

    let vectors = [
        (59u64, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (1234567890, "89005924", "91819424", "93441116"),
        (2000000000, "69279037", "90698825", "38618901"),
    ];

    for (ts, exp1, exp256, exp512) in vectors {
        let step = ts / 30;
        assert_eq!(
            generate_hotp_raw(seed_sha1, step, 8, TotpAlgorithm::Sha1).unwrap(),
            exp1
        );
        assert_eq!(
            generate_hotp_raw(seed_sha256, step, 8, TotpAlgorithm::Sha256).unwrap(),
            exp256
        );
        assert_eq!(
            generate_hotp_raw(seed_sha512, step, 8, TotpAlgorithm::Sha512).unwrap(),
            exp512
        );
    }

    // Parse otpauth URI and raw base32
    let uri = "otpauth://totp/GitHub:alice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30&algorithm=SHA1";
    let cfg = parse_totp_input(uri).expect("valid otpauth uri");
    assert_eq!(cfg.digits, 6);
    assert_eq!(cfg.period, 30);
    assert_eq!(cfg.issuer.as_deref(), Some("GitHub"));
    let code = generate_totp(&cfg, 1_700_000_000).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!((1..=30).contains(&code.remaining_secs));

    let raw_cfg = parse_totp_input("jbsw-y3dp ehpk-3pxp").expect("valid raw base32");
    assert_eq!(raw_cfg.secret_base32, "JBSWY3DPEHPK3PXP");
}

#[test]
fn password_generator_and_strength_meter() {
    // Verify wordlist has >= 512 unique entries and zero duplicates
    let uniq: HashSet<&str> = WORDLIST.iter().copied().collect();
    assert_eq!(uniq.len(), WORDLIST.len());
    assert!(WORDLIST.len() >= 512);

    let opts = PasswordGenOptions {
        mode: PasswordGenMode::Random,
        length: 24,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        exclude_ambiguous: true,
        ..Default::default()
    };
    let p = generate_password(&opts);
    assert_eq!(p.len(), 24);
    assert!(p.chars().any(|c| c.is_ascii_lowercase()));
    assert!(p.chars().any(|c| c.is_ascii_uppercase()));
    assert!(p.chars().any(|c| c.is_ascii_digit()));
    assert!(p.chars().any(|c| !c.is_ascii_alphanumeric()));
    assert!(!p.chars().any(|c| matches!(c, '0' | 'O' | 'o' | '1' | 'l' | 'I')));

    let pp_opts = PasswordGenOptions {
        mode: PasswordGenMode::Passphrase,
        words: 6,
        separator: '-',
        capitalize: true,
        include_number: true,
        ..Default::default()
    };
    let pp = generate_password(&pp_opts);
    assert_eq!(pp.split('-').count(), 6);

    assert_eq!(evaluate_strength("123456").score, StrengthLevel::MuyDebil);
    assert!(matches!(
        evaluate_strength(&p).score,
        StrengthLevel::Fuerte | StrengthLevel::MuyFuerte
    ));
}

#[test]
fn self_destruct_wipes_vault_all_backups_and_attempts() {
    let dir = TempDir::new().unwrap();
    let vault_path = dir.path().join("vault.bpv");
    let vault_id = random_vault_id();

    let (_, _, doc) = seal_new_document(
        FileKind::Vault,
        vault_id,
        3,
        KdfParams::FAST_TEST,
        "owner",
        "MasterPass#2026",
        b"{}",
    )
    .unwrap();
    atomic_write_0600(&vault_path, &doc).unwrap();
    init_attempts(&vault_path, &vault_id).unwrap();

    // Create 3 rotated backups
    for _ in 0..3 {
        create_encrypted_backup(&vault_path, &vault_id).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(list_backups(&vault_path, &vault_id).unwrap().len(), 3);

    // Failures 1 & 2 persist without deleting vault
    let r1 = record_failed_attempt(&vault_path, &vault_id, 3).unwrap();
    assert!(matches!(r1, FailureOutcome::Remaining { failed: 1, .. }));
    let r2 = record_failed_attempt(&vault_path, &vault_id, 3).unwrap();
    assert!(matches!(r2, FailureOutcome::Remaining { failed: 2, .. }));
    assert!(vault_path.exists());
    assert_eq!(
        read_attempts(&vault_path, &vault_id).unwrap().failed_attempts,
        2
    );

    // Failure 3 triggers total wipe of vault + all 3 backups + attempts tracker!
    let r3 = record_failed_attempt(&vault_path, &vault_id, 3).unwrap();
    match r3 {
        FailureOutcome::SelfDestructed { wiped_files } => {
            assert!(wiped_files >= 5); // 3 backups + vault + attempts
        }
        other => panic!("expected self destruct, got {other:?}"),
    }

    assert!(!vault_path.exists(), "vault must be deleted");
    assert!(
        list_backups(&vault_path, &vault_id).unwrap().is_empty(),
        "all backups must be deleted to prevent bypass"
    );
    assert!(read_attempts(&vault_path, &vault_id).is_none());
}

#[test]
fn symlink_refused_and_ansi_sanitized() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real.bpv");
    let link = dir.path().join("link.bpv");
    atomic_write_0600(&real, b"hello").unwrap();
    symlink(&real, &link).unwrap();

    assert!(matches!(
        read_regular_file(&link),
        Err(StorageError::SymlinkRefused)
    ));
    assert!(matches!(
        atomic_write_0600(&link, b"evil"),
        Err(StorageError::SymlinkRefused)
    ));

    // Malicious ANSI CSI + OSC 52 + BiDi override stripped cleanly
    let evil = "GitHub\x1b[31m\x1b]52;c;ZXZpbA==\x07\u{202E}ok\nline2";
    assert_eq!(sanitize_single_line(evil), "GitHubok line2");
    assert_eq!(sanitize_multiline(evil), "GitHubok\nline2");

    // Grapheme-safe truncation with wide emoji
    let truncated = truncate_graphemes("Hola 🚀🎉 mundo", 9, false);
    assert!(unicode_width::UnicodeWidthStr::width(truncated.as_str()) <= 9);
}

#[test]
fn import_merge_strategies_and_password_history() {
    let mut base = VaultPayload::default();
    let mut e1 = VaultEntry::from_draft(
        EntryDraft {
            title: "GitHub".into(),
            username: "alice".into(),
            password: "OldPassword1!".into(),
            website: "https://github.com".into(),
            notes: "".into(),
            tags_csv: "dev, code".into(),
            favorite: true,
            totp: None,
        },
        1000,
    );
    // Editing password appends old password to history
    e1.apply_draft(
        EntryDraft {
            title: "GitHub".into(),
            username: "alice".into(),
            password: "NewPassword2!".into(),
            website: "https://github.com".into(),
            notes: "Updated".into(),
            tags_csv: "dev".into(),
            favorite: true,
            totp: None,
        },
        2000,
    );
    assert_eq!(e1.password_history.len(), 1);
    assert_eq!(e1.password_history[0].password, "OldPassword1!");
    base.entries.push(e1.clone());

    let incoming = vec![
        e1.clone(), // duplicate
        VaultEntry::from_draft(
            EntryDraft {
                title: "Proton".into(),
                username: "".into(),
                password: "ProtonPass#99".into(),
                website: "".into(),
                notes: "".into(),
                tags_csv: "".into(),
                favorite: false,
                totp: None,
            },
            3000,
        ),
    ];

    let preview = base.preview_import(&incoming);
    assert_eq!(preview.total_in_file, 2);
    assert_eq!(preview.new_entries, 1);
    assert_eq!(preview.duplicate_entries, 1);

    let report = base.merge_import(incoming, ImportStrategy::SkipDuplicates, 4000);
    assert_eq!(report.added, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(base.entries.len(), 2);
}
