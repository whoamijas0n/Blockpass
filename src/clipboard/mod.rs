use data_encoding::BASE64;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardBackend {
    WaylandWlCopy,
    X11Xclip,
    X11Xsel,
    Osc52,
    Unavailable,
}

impl ClipboardBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::WaylandWlCopy => "Wayland (wl-copy)",
            Self::X11Xclip => "X11 (xclip)",
            Self::X11Xsel => "X11 (xsel)",
            Self::Osc52 => "Terminal (OSC 52)",
            Self::Unavailable => "No disponible",
        }
    }
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn detect_backend() -> ClipboardBackend {
    if std::env::var_os("WAYLAND_DISPLAY").is_some() && find_in_path("wl-copy").is_some() {
        return ClipboardBackend::WaylandWlCopy;
    }
    if std::env::var_os("DISPLAY").is_some() {
        if find_in_path("xclip").is_some() {
            return ClipboardBackend::X11Xclip;
        }
        if find_in_path("xsel").is_some() {
            return ClipboardBackend::X11Xsel;
        }
    }
    // OSC 52 works across SSH, tmux, kitty, alacritty, foot, wezterm, ghostty.
    if std::env::var_os("TERM").is_some() {
        return ClipboardBackend::Osc52;
    }
    ClipboardBackend::Unavailable
}

pub fn hash_clipboard_secret(secret: &str) -> [u8; 32] {
    *blake3::hash(secret.as_bytes()).as_bytes()
}

pub fn copy_to_clipboard(secret: &str) -> Result<ClipboardBackend, String> {
    let backend = detect_backend();
    match backend {
        ClipboardBackend::WaylandWlCopy => {
            pipe_to_command("wl-copy", &[], secret)?;
            Ok(backend)
        }
        ClipboardBackend::X11Xclip => {
            pipe_to_command("xclip", &["-selection", "clipboard"], secret)?;
            Ok(backend)
        }
        ClipboardBackend::X11Xsel => {
            pipe_to_command("xsel", &["--clipboard", "--input"], secret)?;
            Ok(backend)
        }
        ClipboardBackend::Osc52 => {
            write_osc52(secret).map_err(|e| format!("error OSC 52: {e}"))?;
            Ok(backend)
        }
        ClipboardBackend::Unavailable => {
            Err("No se detectó portapapeles (instale wl-copy/xclip/xsel o use 'v' para ver).".into())
        }
    }
}

/// Clears the clipboard ONLY if its current contents still match `expected_hash`.
pub fn clear_clipboard_if_matches(expected_hash: &[u8; 32], backend: ClipboardBackend) -> bool {
    match backend {
        ClipboardBackend::WaylandWlCopy => {
            if let Ok(current) = read_from_command("wl-paste", &["--no-newline"]) {
                if hash_clipboard_secret(&current) == *expected_hash {
                    return Command::new("wl-copy")
                        .arg("--clear")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok();
                }
            }
            false
        }
        ClipboardBackend::X11Xclip => {
            if let Ok(current) = read_from_command("xclip", &["-o", "-selection", "clipboard"]) {
                if hash_clipboard_secret(&current) == *expected_hash {
                    return pipe_to_command("xclip", &["-selection", "clipboard"], "").is_ok();
                }
            }
            false
        }
        ClipboardBackend::X11Xsel => {
            if let Ok(current) = read_from_command("xsel", &["-o", "--clipboard"]) {
                if hash_clipboard_secret(&current) == *expected_hash {
                    return Command::new("xsel")
                        .args(["--clear", "--clipboard"])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .is_ok();
                }
            }
            false
        }
        ClipboardBackend::Osc52 => write_osc52("").is_ok(),
        ClipboardBackend::Unavailable => false,
    }
}

fn pipe_to_command(bin: &str, args: &[&str], input: &str) -> Result<(), String> {
    // Redirect stdout/stderr to null so forked X11/Wayland clipboard owners don't hang wait().
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("no se pudo iniciar {bin}: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("error escribiendo en {bin}: {e}"))?;
    }

    let status = child
        .wait()
        .map_err(|e| format!("error esperando a {bin}: {e}"))?;
    if !status.success() {
        return Err(format!("{bin} terminó con código {status}"));
    }
    Ok(())
}

fn read_from_command(bin: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("{bin} failed"));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn write_osc52(text: &str) -> io::Result<()> {
    let encoded = BASE64.encode(text.as_bytes());
    let mut stdout = io::stdout().lock();
    if std::env::var_os("TMUX").is_some() {
        write!(stdout, "\x1bPtmux;\x1b\x1b]52;c;{encoded}\x07\x1b\\")?;
    } else {
        write!(stdout, "\x1b]52;c;{encoded}\x07")?;
    }
    stdout.flush()
}
