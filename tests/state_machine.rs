use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyEventState, KeyModifiers};
use tempfile::TempDir;

use blockpass::app::worker::{handle_request, WorkerResponse};
use blockpass::app::{AppState, AuthField, AuthMode, EntryFormField, ModalState, Screen};
use blockpass::crypto::format::KdfParams;
use blockpass::storage::backups::create_encrypted_backup;
use blockpass::storage::hardening::HardeningReport;
use blockpass::ui::theme::ThemeMode;

fn press(code: KeyCode) -> KeyEvent {
    KeyEvent {
        code,
        modifiers: KeyModifiers::NONE,
        kind: KeyEventKind::Press,
        state: KeyEventState::NONE,
    }
}

fn ctrl(c: char) -> KeyEvent {
    KeyEvent {
        code: KeyCode::Char(c),
        modifiers: KeyModifiers::CONTROL,
        kind: KeyEventKind::Press,
        state: KeyEventState::NONE,
    }
}

fn type_str(app: &mut AppState, s: &str) {
    for c in s.chars() {
        let req = app.handle_key(press(KeyCode::Char(c)));
        assert!(req.is_none());
    }
}

fn make_app(dir: &TempDir) -> AppState {
    let mut app = AppState::new(
        dir.path().join("vault.bpv"),
        ThemeMode::Auto,
        false,
        HardeningReport {
            dumpable_disabled: true,
            core_limit_zero: true,
            mlock_supported: true,
        },
    );
    app.kdf_params = KdfParams::FAST_TEST;
    app
}

fn create_and_unlock(app: &mut AppState, user: &str, pass: &str, max_attempts: &str) {
    type_str(app, user);
    app.handle_key(press(KeyCode::Tab));
    type_str(app, pass);
    app.handle_key(press(KeyCode::Tab));
    type_str(app, pass);
    app.handle_key(press(KeyCode::Tab));
    // Replace default "5"
    app.handle_key(press(KeyCode::Backspace));
    app.handle_key(press(KeyCode::Backspace));
    type_str(app, max_attempts);
    app.handle_key(press(KeyCode::Tab)); // Submit
    let req = app.handle_key(press(KeyCode::Enter)).expect("create req");
    let resp = handle_request(req);
    app.handle_worker_response(resp);
    assert!(matches!(app.screen, Screen::Workspace(_)));
}

#[test]
fn text_input_isolation_and_bracketed_paste_never_trigger_shortcuts() {
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);

    // Typing 'q' in Auth username must NOT quit
    type_str(&mut app, "qwert");
    assert!(!app.should_quit);

    // Bracketed paste with 'q' and newline and wide emoji must NOT submit or quit
    app.handle_paste("q\n🚀");
    assert!(!app.should_quit);
    assert!(app.pending_op.is_none());

    // Empty Enter on password must NOT dispatch Unlock/Create
    app.handle_key(press(KeyCode::Tab));
    assert!(app.handle_key(press(KeyCode::Enter)).is_none());
    assert!(app.pending_op.is_none());
}

#[test]
fn entry_crud_generator_focus_restoration_and_stable_selection_after_delete() {
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);
    create_and_unlock(&mut app, "nokia", "MasterPass#2026", "5");

    // Open New Entry modal ('n')
    app.handle_key(press(KeyCode::Char('n')));
    type_str(&mut app, "GitHub"); // Title
    app.handle_key(press(KeyCode::Tab));
    type_str(&mut app, "nokia@dev.io"); // Username
    app.handle_key(press(KeyCode::Tab));
    // Open embedded CSPRNG generator with Ctrl+G
    app.handle_key(ctrl('g'));
    assert!(matches!(
        &app.screen,
        Screen::Workspace(ws) if matches!(ws.modal, Some(ModalState::Generator(_)))
    ));
    // Press Enter to apply generated password and return to EntryForm preserving Title & Username
    app.handle_key(press(KeyCode::Enter));
    match &app.screen {
        Screen::Workspace(ws) => match &ws.modal {
            Some(ModalState::EntryForm(f)) => {
                assert_eq!(f.title.as_str(), "GitHub");
                assert_eq!(f.username.as_str(), "nokia@dev.io");
                assert!(!f.password.is_empty());
            }
            other => panic!("expected EntryForm restored, got {other:?}"),
        },
        _ => panic!("expected workspace"),
    }

    // Paste multiline text into Notes field
    while !matches!(
        &app.screen,
        Screen::Workspace(ws) if matches!(&ws.modal, Some(ModalState::EntryForm(f)) if f.focus == EntryFormField::Notes)
    ) {
        app.handle_key(press(KeyCode::Tab));
    }
    app.handle_paste("q line1\n🚀 line2");
    assert!(!app.should_quit);

    // Save entry (Ctrl+S)
    let req = app.handle_key(ctrl('s')).expect("save req");
    app.handle_worker_response(handle_request(req));

    // Add second entry with ONLY password (optional username & website omitted!)
    app.handle_key(press(KeyCode::Char('n')));
    app.handle_key(press(KeyCode::Tab)); // skip title
    app.handle_key(press(KeyCode::Tab)); // skip username -> password
    type_str(&mut app, "OnlyPassword#999");
    let req = app.handle_key(ctrl('s')).expect("save req 2");
    app.handle_worker_response(handle_request(req));

    if let Screen::Workspace(ws) = &app.screen {
        assert_eq!(ws.payload.entries.len(), 2);
        assert!(ws.selected_id.is_some());
    }

    // Delete selected entry -> selection must gracefully move to remaining entry
    app.handle_key(press(KeyCode::Char('d')));
    let req = app.handle_key(press(KeyCode::Enter)).expect("delete save req");
    app.handle_worker_response(handle_request(req));

    if let Screen::Workspace(ws) = &app.screen {
        assert_eq!(ws.payload.entries.len(), 1);
        assert_eq!(ws.selected_id, Some(ws.payload.entries[0].id));
    }
}

#[test]
fn stale_worker_response_discarded_after_lock() {
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);
    create_and_unlock(&mut app, "alice", "MasterPass#2026", "0");

    // Lock vault -> goes back to Auth
    app.handle_key(press(KeyCode::Char('L')));
    assert!(matches!(app.screen, Screen::Auth(_)));

    // Submit unlock request #N, then simulate user cancelling/resetting pending_op before response arrives
    type_str(&mut app, "alice");
    app.handle_key(press(KeyCode::Tab));
    type_str(&mut app, "MasterPass#2026");
    let req = app.handle_key(press(KeyCode::Enter)).expect("unlock req");
    let resp = handle_request(req);
    assert!(matches!(resp, WorkerResponse::VaultOpened { .. }));

    // Clear pending op (simulating cancellation/lock)
    app.pending_op = None;
    app.handle_worker_response(resp);

    // Late response MUST NOT resurrect Workspace!
    assert!(matches!(app.screen, Screen::Auth(_)));
}

#[test]
fn export_and_import_with_exported_credentials_end_to_end() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let export_file = dir_a.path().join("portable.bpe");

    // Account A creates vault, adds entry, exports encrypted .bpe
    let mut app_a = make_app(&dir_a);
    create_and_unlock(&mut app_a, "alice", "AliceSecret#123", "5");

    app_a.handle_key(press(KeyCode::Char('n')));
    type_str(&mut app_a, "Servidor Producción");
    app_a.handle_key(press(KeyCode::Tab));
    type_str(&mut app_a, "root");
    app_a.handle_key(press(KeyCode::Tab));
    type_str(&mut app_a, "ProdRoot!987");
    let req = app_a.handle_key(ctrl('s')).unwrap();
    app_a.handle_worker_response(handle_request(req));

    // Export ('x')
    app_a.handle_key(press(KeyCode::Char('x')));
    if let Screen::Workspace(ws) = &mut app_a.screen {
        if let Some(ModalState::Export(ex)) = &mut ws.modal {
            ex.path.set_value(export_file.display().to_string());
        }
    }
    app_a.handle_key(press(KeyCode::Tab));
    type_str(&mut app_a, "AliceSecret#123");
    let req = app_a.handle_key(press(KeyCode::Enter)).expect("export req");
    app_a.handle_worker_response(handle_request(req));
    assert!(export_file.exists());

    // Account B (different credentials!) imports Account A's .bpe
    let mut app_b = make_app(&dir_b);
    create_and_unlock(&mut app_b, "bob", "BobDifferent#456", "5");

    // Attempt import with wrong credentials first -> rejected
    app_b.handle_key(press(KeyCode::Char('i')));
    type_str(&mut app_b, &export_file.display().to_string());
    app_b.handle_key(press(KeyCode::Tab));
    type_str(&mut app_b, "bob");
    app_b.handle_key(press(KeyCode::Tab));
    type_str(&mut app_b, "BobDifferent#456");
    let req = app_b.handle_key(press(KeyCode::Enter)).expect("bad import req");
    app_b.handle_worker_response(handle_request(req));
    assert!(matches!(
        &app_b.screen,
        Screen::Workspace(ws) if matches!(&ws.modal, Some(ModalState::Import(im)) if im.error.is_some())
    ));

    // Now supply Account A's credentials -> decrypts & merges into Bob's vault!
    if let Screen::Workspace(ws) = &mut app_b.screen {
        if let Some(ModalState::Import(im)) = &mut ws.modal {
            if let blockpass::app::ImportStep::Credentials {
                username, password, ..
            } = &mut im.step
            {
                username.set_value("alice");
                password.set_value("AliceSecret#123");
            }
        }
    }
    let req = app_b.handle_key(press(KeyCode::Enter)).expect("good import req");
    app_b.handle_worker_response(handle_request(req));
    // Preview step -> confirm merge
    let req = app_b.handle_key(press(KeyCode::Enter)).expect("merge save req");
    app_b.handle_worker_response(handle_request(req));

    if let Screen::Workspace(ws) = &app_b.screen {
        assert_eq!(ws.payload.entries.len(), 1);
        assert_eq!(ws.payload.entries[0].title, "Servidor Producción");
        assert_eq!(ws.payload.entries[0].password, "ProdRoot!987");
    } else {
        panic!("expected workspace");
    }
}

#[test]
fn end_to_end_self_destruct_via_auth_screen() {
    let dir = TempDir::new().unwrap();
    let mut app = make_app(&dir);
    create_and_unlock(&mut app, "nokia", "CorrectMaster#1", "3");

    // Force creation of a local encrypted backup to verify it's wiped too
    if let Screen::Workspace(ws) = &app.screen {
        create_encrypted_backup(&app.vault_path, &ws.header.vault_id).unwrap();
    }

    // Lock vault
    app.handle_key(press(KeyCode::Char('L')));
    assert!(matches!(
        &app.screen,
        Screen::Auth(a) if a.mode == AuthMode::Unlock
    ));

    // Perform 3 wrong login attempts
    for attempt in 1..=3 {
        if let Screen::Auth(a) = &mut app.screen {
            a.backoff_until = None; // bypass timer wait in deterministic test
            a.username.set_value("nokia");
            a.password.set_value("WrongPass#999");
            a.focus = AuthField::Submit;
        }
        let req = app
            .handle_key(press(KeyCode::Enter))
            .unwrap_or_else(|| panic!("attempt {attempt} should produce req"));
        let resp = handle_request(req);
        app.handle_worker_response(resp);
    }

    // Vault destroyed -> app switches back to CreateVault with clear confirmation message
    assert!(!app.vault_path.exists());
    match &app.screen {
        Screen::Auth(a) => {
            assert_eq!(a.mode, AuthMode::CreateVault);
            assert!(a.error.as_deref().unwrap_or("").contains("eliminaron"));
        }
        _ => panic!("expected Auth(CreateVault) after self-destruct"),
    }
}
