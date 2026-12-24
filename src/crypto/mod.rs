pub mod format;
pub mod generator;
pub mod totp;

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::format::{
    validate_document_envelope, DocumentHeader, FileKind, FormatError, KdfParams, FORMAT_VERSION,
    NONCE_LEN, SALT_LEN, VAULT_ID_LEN,
};

const SALT_BIND_CONTEXT: &str = "blockpass-v1-salt-bind";
const VAULT_AEAD_CONTEXT: &str = "blockpass-v1-vault-aead";
const EXPORT_AEAD_CONTEXT: &str = "blockpass-v1-export-aead";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("el usuario y la contraseña no pueden estar vacíos")]
    EmptyCredentials,
    #[error("formato de archivo inválido: {0}")]
    Format(#[from] FormatError),
    #[error("tipo de archivo inesperado")]
    WrongFileKind,
    #[error("credenciales inválidas o archivo dañado")]
    AuthenticationFailed,
    #[error("error interno de derivación de clave")]
    KdfFailed,
    #[error("error en cifrado autenticado")]
    EncryptionFailed,
    #[error("configuración TOTP inválida: {0}")]
    InvalidTotp(String),
}

/// 256-bit derived master key held in memory, locked when permitted by OS and zeroized on Drop.
#[derive(Zeroize)]
pub struct MasterKey {
    bytes: Box<[u8; 32]>,
    #[zeroize(skip)]
    mlocked: bool,
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

impl MasterKey {
    pub fn from_bytes(raw: [u8; 32]) -> Self {
        let mut boxed = Box::new(raw);
        let mlocked = crate::storage::hardening::mlock_slice(&mut *boxed);
        Self {
            bytes: boxed,
            mlocked,
        }
    }

    pub fn clone_key(&self) -> Self {
        Self::from_bytes(*self.bytes)
    }

    pub fn is_mlocked(&self) -> bool {
        self.mlocked
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&*other.bytes))
    }

    fn derive_subkey(&self, kind: FileKind) -> Zeroizing<[u8; 32]> {
        let context = match kind {
            FileKind::Vault => VAULT_AEAD_CONTEXT,
            FileKind::Export => EXPORT_AEAD_CONTEXT,
        };
        Zeroizing::new(blake3::derive_key(context, &*self.bytes))
    }
}

pub(crate) fn derive_vault_subkey_for_restore(master_key: &MasterKey) -> Zeroizing<[u8; 32]> {
    master_key.derive_subkey(FileKind::Vault)
}

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        if self.mlocked {
            crate::storage::hardening::munlock_slice(&mut *self.bytes);
            self.mlocked = false;
        }
    }
}

pub fn normalize_username(raw: &str) -> Result<Zeroizing<String>, CryptoError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::EmptyCredentials);
    }
    Ok(Zeroizing::new(trimmed.to_string()))
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn random_nonce() -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn random_vault_id() -> [u8; VAULT_ID_LEN] {
    let mut id = [0u8; VAULT_ID_LEN];
    OsRng.fill_bytes(&mut id);
    id
}

fn derive_effective_salt(salt: &[u8; SALT_LEN], normalized_user: &str) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_derive_key(SALT_BIND_CONTEXT);
    hasher.update(salt);
    hasher.update(&(normalized_user.len() as u32).to_le_bytes());
    hasher.update(normalized_user.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(hasher.finalize().as_bytes());
    out
}

/// Derives a 256-bit MasterKey binding both normalized username and password via BLAKE3 + Argon2id.
pub fn derive_master_key(
    username: &str,
    password: &str,
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<MasterKey, CryptoError> {
    kdf.validate()?;
    let norm_user = normalize_username(username)?;
    if password.is_empty() {
        return Err(CryptoError::EmptyCredentials);
    }

    let effective_salt = derive_effective_salt(salt, &norm_user);
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|_| CryptoError::KdfFailed)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut raw_key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), &*effective_salt, &mut *raw_key)
        .map_err(|_| CryptoError::KdfFailed)?;

    Ok(MasterKey::from_bytes(*raw_key))
}

/// Encrypts `plaintext` with an already-derived `MasterKey`, generating a fresh 192-bit nonce.
pub fn seal_with_key(
    kind: FileKind,
    vault_id: [u8; VAULT_ID_LEN],
    max_failed_attempts: u16,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    master_key: &MasterKey,
    plaintext: &[u8],
) -> Result<(DocumentHeader, Vec<u8>), CryptoError> {
    let nonce = random_nonce();
    let header = DocumentHeader {
        version: FORMAT_VERSION,
        kind,
        vault_id,
        max_failed_attempts,
        kdf,
        salt,
        nonce,
    };
    header.validate()?;

    let header_bytes = header.to_bytes();
    let subkey = master_key.derive_subkey(kind);
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let xnonce = XNonce::from_slice(&header.nonce);

    let ciphertext = cipher
        .encrypt(
            xnonce,
            Payload {
                msg: plaintext,
                aad: &header_bytes,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut doc = Vec::with_capacity(header_bytes.len() + ciphertext.len());
    doc.extend_from_slice(&header_bytes);
    doc.extend_from_slice(&ciphertext);
    Ok((header, doc))
}

/// Derives a fresh salt + key from `(username, password)` and seals a new Vault or Export document.
pub fn seal_new_document(
    kind: FileKind,
    vault_id: [u8; VAULT_ID_LEN],
    max_failed_attempts: u16,
    kdf: KdfParams,
    username: &str,
    password: &str,
    plaintext: &[u8],
) -> Result<(DocumentHeader, MasterKey, Vec<u8>), CryptoError> {
    let salt = random_salt();
    let master_key = derive_master_key(username, password, &salt, kdf)?;
    let (header, doc) = seal_with_key(
        kind,
        vault_id,
        max_failed_attempts,
        kdf,
        salt,
        &master_key,
        plaintext,
    )?;
    Ok((header, master_key, doc))
}

/// Inspects the unencrypted (but AAD-authenticated upon open) header of a document.
pub fn peek_header(document: &[u8]) -> Result<DocumentHeader, CryptoError> {
    let (header, _, _) = validate_document_envelope(document)?;
    Ok(header)
}

/// Opens and authenticates a Vault or Export document, returning header, derived key, and zeroizing plaintext.
pub fn open_document(
    expected_kind: FileKind,
    document: &[u8],
    username: &str,
    password: &str,
) -> Result<(DocumentHeader, MasterKey, Zeroizing<Vec<u8>>), CryptoError> {
    let (header, aad, ciphertext) = validate_document_envelope(document)?;
    if header.kind != expected_kind {
        return Err(CryptoError::WrongFileKind);
    }

    let master_key = derive_master_key(username, password, &header.salt, header.kdf)?;
    let subkey = master_key.derive_subkey(expected_kind);
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let xnonce = XNonce::from_slice(&header.nonce);

    let plaintext = cipher
        .decrypt(
            xnonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    Ok((header, master_key, Zeroizing::new(plaintext)))
}
