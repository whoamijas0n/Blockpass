use ratatui::backend::TestBackend;
use ratatui::Terminal;
use tempfile::TempDir;

use blockpass::app::worker::handle_request;
use blockpass::app::{AppState, EntryFormModal, ExportModal, GeneratorModal, ImportModal, ModalState, Screen, SettingsModal};
use blockpass::crypto::format::KdfParams;
use blockpass::crypto::totp::parse_totp_input;
use blockpass::domain::{EntryDraft, VaultEntry};
use blockpass::storage::hardening::HardeningReport;
use blockpass::ui::theme::ThemeMode;
use blockpass::ui::{render, render_with_color_override};

fn render_text(app: &AppState, w: u16, h: u16, no_color: bool) -> String {
    let backend = TestBackend::new(w, h);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal
        .draw(|f| render_with_color_override(f, app, no_color))
        .unwrap();
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..h {
        for x in 0..w {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn unlocked_sample_app(dir: &TempDir) -> AppState {
    let mut app = AppState::new(
        dir.path().join("vault.bpv"),
        ThemeMode::Dark,
        false,
        HardeningReport {
            dumpable_disabled: true,
            core_limit_zero: true,
            mlock_supported: true,
        },
    );
    app.kdf_params = KdfParams::FAST_TEST;

    let req_id = app.alloc_req_id("init");
    let resp = handle_request(blockpass::app::worker::WorkerRequest::CreateVault {
        req_id,
        vault_path: app.vault_path.clone(),
        username: "nokia".to_string().into(),
        password: "StrongMaster#2026".to_string().into(),
        max_failed_attempts: 5,
        kdf: KdfParams::FAST_TEST,
    });
    app.handle_worker_response(resp);

    if let Screen::Workspace(ws) = &mut app.screen {
        let totp = parse_totp_input("JBSWY3DPEHPK3PXP").ok();
        let entry = VaultEntry::from_draft(
            EntryDraft {
                title: "GitHub España".into(),
                username: "nokia@example.com".into(),
                password: "SuperLongRandom!Password#99".into(),
                website: "https://github.com".into(),
                notes: "Cuenta principal\nCon 2FA activo".into(),
                tags_csv: "dev, trabajo".into(),
                favorite: true,
                totp,
            },
            1_700_000_000,
        );
        ws.selected_id = Some(entry.id);
        ws.payload.entries.push(entry);
    }
    app
}

#[test]
fn zero_and_tiny_viewports_never_panic() {
    let dir = TempDir::new().unwrap();
    let app = unlocked_sample_app(&dir);

    // 0x0 transient resize area must not panic
    let backend = TestBackend::new(0, 0);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|f| render(f, &app)).unwrap();

    // Very small terminal shows graceful recovery message
    let tiny = render_text(&app, 26, 8, false);
    assert!(tiny.contains("Blockpass"));
}

#[test]
fn responsive_narrow_standard_wide_and_monochrome_ascii() {
    let dir = TempDir::new().unwrap();
    let mut app = unlocked_sample_app(&dir);

    // Narrow (< 80 cols): drill-down List view
    app.on_resize(50, 20);
    let narrow_list = render_text(&app, 50, 20, false);
    assert!(narrow_list.contains("GitHub"));
    assert!(narrow_list.contains("Credenciales"));

    // Standard (80x24): split List + Detail with masked password & live TOTP
    app.on_resize(80, 24);
    let std_view = render_text(&app, 80, 24, false);
    assert!(std_view.contains("Credenciales"));
    assert!(std_view.contains("Detalle"));
    assert!(std_view.contains("2FA (TOTP)"));
    assert!(!std_view.contains("SuperLongRandom!Password#99"), "password must stay masked by default");

    // Wide (140x40) with NO_COLOR + ASCII mode
    app.ascii_mode = true;
    app.on_resize(140, 40);
    let ascii_mono = render_text(&app, 140, 40, true);
    assert!(ascii_mono.contains("BLOCKPASS"));
    assert!(ascii_mono.contains("nokia@example.com"));
    assert!(ascii_mono.contains("#dev"));
}

#[test]
fn all_modals_render_cleanly_at_standard_and_wide_sizes() {
    let dir = TempDir::new().unwrap();
    let mut app = unlocked_sample_app(&dir);

    let modals = vec![
        ModalState::EntryForm(EntryFormModal::new_empty()),
        ModalState::Generator(GeneratorModal::new(None)),
        ModalState::Export(ExportModal::new_default()),
        ModalState::Import(ImportModal::new()),
        ModalState::Help { scroll: 0 },
    ];

    for modal in modals {
        if let Screen::Workspace(ws) = &mut app.screen {
            ws.modal = Some(modal);
        }
        for (w, h) in [(80, 24), (120, 36)] {
            app.on_resize(w, h);
            let out = render_text(&app, w, h, false);
            assert!(!out.trim().is_empty());
        }
    }

    // Settings modal too
    if let Screen::Workspace(ws) = &mut app.screen {
        let st = SettingsModal::from_workspace(ws);
        ws.modal = Some(ModalState::Settings(st));
    }
    app.on_resize(90, 28);
    let out = render_text(&app, 90, 28, false);
    assert!(out.contains("Autodestrucción"));

    // Verify warm amber/orange/yellow theme labels and NO_COLOR override
    assert!(ThemeMode::Auto.label().contains("Ámbar"));
    assert!(ThemeMode::Dark.label().contains("Ámbar"));
    assert!(ThemeMode::Light.label().contains("Ámbar"));
    let mono = blockpass::ui::theme::Palette::resolve(ThemeMode::Dark, true);
    assert!(mono.monochrome);
    assert_eq!(mono.accent, ratatui::style::Color::Reset);
}
