use clap::Parser;
use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::flag as signal_flag;
use std::io::{self, IsTerminal, Stdout};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use blockpass::app::worker::CryptoWorker;
use blockpass::app::AppState;
use blockpass::storage::default_vault_path;
use blockpass::storage::hardening::apply_process_hardening;
use blockpass::ui;
use blockpass::ui::theme::ThemeMode;

#[derive(Debug, Parser)]
#[command(
    name = "blockpass",
    version,
    about = "Administrador de contraseñas TUI local, cifrado y portable para Linux"
)]
struct Cli {
    /// Ruta personalizada del archivo de bóveda (.bpv)
    #[arg(long, value_name = "RUTA")]
    vault: Option<PathBuf>,

    /// Tema visual de la interfaz (NO_COLOR siempre tiene prioridad)
    #[arg(long, value_enum, default_value_t = ThemeMode::Auto)]
    theme: ThemeMode,

    /// Usar únicamente caracteres ASCII (compatible con TTY mínimos sin fuentes Unicode)
    #[arg(long)]
    ascii: bool,
}

/// Scoped owner that restores every terminal mode enabled by Blockpass on normal exit or panic.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(e) = execute!(stdout, EnterAlternateScreen, EnableBracketedPaste) {
            let _ = disable_raw_mode();
            return Err(e);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(mut terminal) => {
                terminal.clear()?;
                Ok(Self { terminal })
            }
            Err(e) => {
                let mut s = io::stdout();
                let _ = execute!(s, DisableBracketedPaste, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                Err(e)
            }
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(
            self.terminal.backend_mut(),
            DisableBracketedPaste,
            LeaveAlternateScreen
        );
        let _ = self.terminal.show_cursor();
    }
}

fn restore_terminal_best_effort() {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(
        stdout,
        DisableBracketedPaste,
        LeaveAlternateScreen,
        crossterm::cursor::Show
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Apply Linux process hardening BEFORE reading any input or vault files.
    let hardening = apply_process_hardening();

    let cli = Cli::parse();

    // 2. Verify interactive TTYs explicitly per tui-design capability policy.
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        eprintln!(
            "Error: Blockpass requiere una terminal interactiva (TTY) para proteger la entrada de contraseñas."
        );
        std::process::exit(1);
    }

    // 3. Install panic hook that restores terminal state before reporting any panic.
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal_best_effort();
        prev_hook(info);
    }));

    // 4. Register graceful OS termination signal flags.
    let terminated = Arc::new(AtomicBool::new(false));
    let _ = signal_flag::register(SIGTERM, Arc::clone(&terminated));
    let _ = signal_flag::register(SIGINT, Arc::clone(&terminated));
    let _ = signal_flag::register(SIGHUP, Arc::clone(&terminated));

    let vault_path = cli.vault.unwrap_or_else(default_vault_path);
    let mut app = AppState::new(vault_path, cli.theme, cli.ascii, hardening);
    let worker = CryptoWorker::spawn();

    let mut guard = TerminalGuard::enter()?;
    if let Ok((w, h)) = crossterm::terminal::size() {
        app.on_resize(w, h);
    }

    let mut dirty = true;
    let mut last_tick = Instant::now();

    while !app.should_quit && !terminated.load(Ordering::Relaxed) {
        // Drain all completed background crypto/IO responses first.
        while let Some(resp) = worker.try_recv() {
            app.handle_worker_response(resp);
            dirty = true;
        }

        // Periodic tick (~250ms) for live TOTP countdowns, backoff, auto-lock, and clipboard clear.
        let now = Instant::now();
        if now.duration_since(last_tick) >= Duration::from_millis(250) {
            let now_unix = time::OffsetDateTime::now_utc().unix_timestamp();
            app.on_tick(now, now_unix);
            last_tick = now;
            dirty = true;
        }

        if dirty {
            guard.terminal.draw(|f| ui::render(f, &app))?;
            dirty = false;
        }

        // Single owner for input polling/reading.
        if event::poll(Duration::from_millis(100))? {
            match event::read()? {
                Event::Key(key) => {
                    if let Some(req) = app.handle_key(key) {
                        if let Err(e) = worker.send(req) {
                            app.pending_op = None;
                            app.set_banner(blockpass::app::BannerKind::Error, e);
                        }
                    }
                    dirty = true;
                }
                Event::Paste(text) => {
                    app.handle_paste(&text);
                    dirty = true;
                }
                Event::Resize(w, h) => {
                    app.on_resize(w, h);
                    dirty = true;
                }
                _ => {}
            }
        }
    }

    // Zeroize active secrets and clear clipboard before dropping terminal guard.
    app.cleanup_on_exit();
    drop(guard);
    Ok(())
}
