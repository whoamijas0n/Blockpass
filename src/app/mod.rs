pub mod text_input;
pub mod worker;

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::app::text_input::TextInput;
use crate::app::worker::{WorkerRequest, WorkerResponse};
use crate::clipboard::{
    clear_clipboard_if_matches, copy_to_clipboard, detect_backend, hash_clipboard_secret,
    ClipboardBackend,
};
use crate::crypto::format::{DocumentHeader, KdfParams};
use crate::crypto::generator::{generate_password, PasswordGenMode, PasswordGenOptions};
use crate::crypto::totp::{generate_totp, parse_totp_input};
use crate::crypto::{peek_header, MasterKey};
use crate::domain::{
    EntryDraft, ImportPreview, ImportStrategy, VaultEntry, VaultPayload,
};
use crate::storage::attempts::{read_attempts, FailureOutcome};
use crate::storage::backups::{create_encrypted_backup, list_backups, BackupInfo};
use crate::storage::hardening::HardeningReport;
use crate::storage::read_regular_file;
use crate::ui::theme::ThemeMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerKind {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone)]
pub struct StatusBanner {
    pub kind: BannerKind,
    pub message: String,
    pub set_at: Instant,
}

#[derive(Debug, Clone)]
pub struct ClipboardTimer {
    pub secret_hash: [u8; 32],
    pub backend: ClipboardBackend,
    pub clear_at: Option<Instant>,
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Unlock,
    CreateVault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthField {
    Username,
    Password,
    ConfirmPassword,
    MaxAttempts,
    Submit,
}

#[derive(Debug, Clone)]
pub struct AuthState {
    pub mode: AuthMode,
    pub username: TextInput,
    pub password: TextInput,
    pub confirm_password: TextInput,
    pub max_attempts_input: TextInput,
    pub reveal_password: bool,
    pub focus: AuthField,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub vault_max_attempts: u16,
    pub failed_attempts: u32,
    pub backoff_until: Option<Instant>,
}

impl AuthState {
    pub fn for_vault(vault_path: &std::path::Path) -> Self {
        let mut vault_max_attempts = 0u16;
        let mut failed_attempts = 0u32;
        let mut notice = None;

        let mode = if vault_path.exists() {
            if let Ok(raw) = read_regular_file(vault_path) {
                if let Ok(h) = peek_header(&raw) {
                    vault_max_attempts = h.max_failed_attempts;
                    if let Some(rec) = read_attempts(vault_path, &h.vault_id) {
                        failed_attempts = rec.failed_attempts;
                    }
                    if vault_max_attempts > 0 && failed_attempts > 0 {
                        let left = u32::from(vault_max_attempts).saturating_sub(failed_attempts);
                        notice = Some(format!(
                            "Autodestrucción activa: {failed_attempts} fallo(s) registrado(s), quedan {left} intento(s)."
                        ));
                    }
                }
            }
            AuthMode::Unlock
        } else {
            AuthMode::CreateVault
        };

        Self {
            mode,
            username: TextInput::plain(""),
            password: TextInput::secret(""),
            confirm_password: TextInput::secret(""),
            max_attempts_input: TextInput::plain("5"),
            reveal_password: false,
            focus: AuthField::Username,
            error: None,
            notice,
            vault_max_attempts,
            failed_attempts,
            backoff_until: None,
        }
    }

    pub fn fields(&self) -> &'static [AuthField] {
        match self.mode {
            AuthMode::Unlock => &[AuthField::Username, AuthField::Password, AuthField::Submit],
            AuthMode::CreateVault => &[
                AuthField::Username,
                AuthField::Password,
                AuthField::ConfirmPassword,
                AuthField::MaxAttempts,
                AuthField::Submit,
            ],
        }
    }

    pub fn next_field(&mut self) {
        let list = self.fields();
        let pos = list.iter().position(|f| *f == self.focus).unwrap_or(0);
        self.focus = list[(pos + 1) % list.len()];
    }

    pub fn prev_field(&mut self) {
        let list = self.fields();
        let pos = list.iter().position(|f| *f == self.focus).unwrap_or(0);
        self.focus = list[(pos + list.len() - 1) % list.len()];
    }

    pub fn focused_input_mut(&mut self) -> Option<&mut TextInput> {
        match self.focus {
            AuthField::Username => Some(&mut self.username),
            AuthField::Password => Some(&mut self.password),
            AuthField::ConfirmPassword => Some(&mut self.confirm_password),
            AuthField::MaxAttempts => Some(&mut self.max_attempts_input),
            AuthField::Submit => None,
        }
    }

    pub fn clear_secrets(&mut self) {
        self.password.clear();
        self.confirm_password.clear();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspacePane {
    List,
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NarrowPane {
    List,
    Detail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryFormField {
    Title,
    Username,
    Password,
    Website,
    Tags,
    TotpSecret,
    Favorite,
    Notes,
}

impl EntryFormField {
    pub const ALL: &'static [EntryFormField] = &[
        Self::Title,
        Self::Username,
        Self::Password,
        Self::Website,
        Self::Tags,
        Self::TotpSecret,
        Self::Favorite,
        Self::Notes,
    ];
}

#[derive(Debug, Clone)]
pub struct EntryFormModal {
    pub editing_id: Option<Uuid>,
    pub title: TextInput,
    pub username: TextInput,
    pub password: TextInput,
    pub website: TextInput,
    pub tags: TextInput,
    pub totp_secret: TextInput,
    pub favorite: bool,
    pub notes: TextInput,
    pub reveal_password: bool,
    pub focus: EntryFormField,
    pub error: Option<String>,
}

impl EntryFormModal {
    pub fn new_empty() -> Self {
        Self {
            editing_id: None,
            title: TextInput::plain(""),
            username: TextInput::plain(""),
            password: TextInput::secret(""),
            website: TextInput::plain(""),
            tags: TextInput::plain(""),
            totp_secret: TextInput::plain(""),
            favorite: false,
            notes: TextInput::multiline(""),
            reveal_password: false,
            focus: EntryFormField::Title,
            error: None,
        }
    }

    pub fn from_entry(entry: &VaultEntry) -> Self {
        Self {
            editing_id: Some(entry.id),
            title: TextInput::plain(entry.title.clone()),
            username: TextInput::plain(entry.username.clone().unwrap_or_default()),
            password: TextInput::secret(entry.password.clone()),
            website: TextInput::plain(entry.website.clone().unwrap_or_default()),
            tags: TextInput::plain(entry.tags.join(", ")),
            totp_secret: TextInput::plain(
                entry
                    .totp
                    .as_ref()
                    .map(|t| t.secret_base32.clone())
                    .unwrap_or_default(),
            ),
            favorite: entry.favorite,
            notes: TextInput::multiline(entry.notes.clone().unwrap_or_default()),
            reveal_password: false,
            focus: EntryFormField::Title,
            error: None,
        }
    }

    pub fn next_field(&mut self) {
        let pos = EntryFormField::ALL
            .iter()
            .position(|f| *f == self.focus)
            .unwrap_or(0);
        self.focus = EntryFormField::ALL[(pos + 1) % EntryFormField::ALL.len()];
    }

    pub fn prev_field(&mut self) {
        let pos = EntryFormField::ALL
            .iter()
            .position(|f| *f == self.focus)
            .unwrap_or(0);
        self.focus =
            EntryFormField::ALL[(pos + EntryFormField::ALL.len() - 1) % EntryFormField::ALL.len()];
    }

    pub fn focused_input_mut(&mut self) -> Option<&mut TextInput> {
        match self.focus {
            EntryFormField::Title => Some(&mut self.title),
            EntryFormField::Username => Some(&mut self.username),
            EntryFormField::Password => Some(&mut self.password),
            EntryFormField::Website => Some(&mut self.website),
            EntryFormField::Tags => Some(&mut self.tags),
            EntryFormField::TotpSecret => Some(&mut self.totp_secret),
            EntryFormField::Favorite => None,
            EntryFormField::Notes => Some(&mut self.notes),
        }
    }
}

#[derive(Debug, Clone)]
pub struct GeneratorModal {
    pub options: PasswordGenOptions,
    pub preview: Zeroizing<String>,
    pub selected_row: usize,
    pub return_to_entry_form: Option<Box<EntryFormModal>>,
}

impl GeneratorModal {
    pub fn new(return_to_entry_form: Option<Box<EntryFormModal>>) -> Self {
        let options = PasswordGenOptions::default();
        let preview = generate_password(&options);
        Self {
            options,
            preview,
            selected_row: 0,
            return_to_entry_form,
        }
    }

    pub fn regenerate(&mut self) {
        self.preview = generate_password(&self.options);
    }

    pub fn row_count(&self) -> usize {
        match self.options.mode {
            PasswordGenMode::Random => 7,
            PasswordGenMode::Passphrase => 4,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HistoryModal {
    pub entry_id: Uuid,
    pub entry_title: String,
    pub selected_idx: usize,
    pub reveal: bool,
    pub confirm_purge: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportField {
    Path,
    ConfirmPassword,
}

#[derive(Debug, Clone)]
pub struct ExportModal {
    pub path: TextInput,
    pub confirm_password: TextInput,
    pub focus: ExportField,
    pub error: Option<String>,
}

impl ExportModal {
    pub fn new_default() -> Self {
        let now = time::OffsetDateTime::now_utc();
        let default_name = format!(
            "blockpass-export-{:04}{:02}{:02}.bpe",
            now.year(),
            now.month() as u8,
            now.day()
        );
        Self {
            path: TextInput::plain(default_name),
            confirm_password: TextInput::secret(""),
            focus: ExportField::Path,
            error: None,
        }
    }

    pub fn focused_input_mut(&mut self) -> &mut TextInput {
        match self.focus {
            ExportField::Path => &mut self.path,
            ExportField::ConfirmPassword => &mut self.confirm_password,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportField {
    Path,
    Username,
    Password,
}

#[derive(Debug, Clone)]
pub enum ImportStep {
    Credentials {
        path: TextInput,
        username: TextInput,
        password: TextInput,
        focus: ImportField,
    },
    Preview {
        incoming: VaultPayload,
        preview: ImportPreview,
        strategy: ImportStrategy,
    },
}

#[derive(Debug, Clone)]
pub struct ImportModal {
    pub step: ImportStep,
    pub error: Option<String>,
}

impl ImportModal {
    pub fn new() -> Self {
        Self {
            step: ImportStep::Credentials {
                path: TextInput::plain(""),
                username: TextInput::plain(""),
                password: TextInput::secret(""),
                focus: ImportField::Path,
            },
            error: None,
        }
    }
}

impl Default for ImportModal {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    Security,
    Credentials,
    Backups,
}

#[derive(Debug, Clone)]
pub struct SettingsModal {
    pub tab: SettingsTab,
    // Tab 0: Security
    pub security_focus: usize,
    pub max_attempts_input: TextInput,
    pub auto_lock_input: TextInput,
    pub clip_clear_input: TextInput,
    // Tab 1: Credentials rotation
    pub cred_focus: usize,
    pub current_password: TextInput,
    pub new_username: TextInput,
    pub new_password: TextInput,
    pub confirm_new_password: TextInput,
    // Tab 2: Backups
    pub backup_selected: usize,
    pub confirm_restore: bool,
    pub error: Option<String>,
}

impl SettingsModal {
    pub fn from_workspace(ws: &WorkspaceState) -> Self {
        Self {
            tab: SettingsTab::Security,
            security_focus: 0,
            max_attempts_input: TextInput::plain(ws.header.max_failed_attempts.to_string()),
            auto_lock_input: TextInput::plain(ws.payload.settings.auto_lock_minutes.to_string()),
            clip_clear_input: TextInput::plain(ws.payload.settings.clipboard_clear_secs.to_string()),
            cred_focus: 0,
            current_password: TextInput::secret(""),
            new_username: TextInput::plain(ws.active_username.as_str()),
            new_password: TextInput::secret(""),
            confirm_new_password: TextInput::secret(""),
            backup_selected: 0,
            confirm_restore: false,
            error: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum ModalState {
    EntryForm(EntryFormModal),
    Generator(GeneratorModal),
    DeleteConfirm { entry_id: Uuid, title: String },
    History(HistoryModal),
    Export(ExportModal),
    Import(ImportModal),
    Settings(SettingsModal),
    Help { scroll: usize },
}

pub struct WorkspaceState {
    pub header: DocumentHeader,
    pub master_key: MasterKey,
    pub active_username: Zeroizing<String>,
    pub payload: VaultPayload,
    pub backups: Vec<BackupInfo>,
    pub selected_id: Option<Uuid>,
    pub list_scroll: usize,
    pub detail_scroll: usize,
    pub search: TextInput,
    pub search_focused: bool,
    pub favorites_only: bool,
    pub active_pane: WorkspacePane,
    pub narrow_pane: NarrowPane,
    pub reveal_password: bool,
    pub modal: Option<ModalState>,
    pub last_activity: Instant,
}

impl WorkspaceState {
    pub fn filtered_ids(&self) -> Vec<Uuid> {
        self.payload
            .filtered_sorted_ids(self.search.as_str(), self.favorites_only)
    }

    pub fn selected_entry(&self) -> Option<&VaultEntry> {
        let id = self.selected_id?;
        self.payload.find_by_id(id)
    }

    pub fn reconcile_selection(&mut self, previous_index: Option<usize>) {
        let ids = self.filtered_ids();
        if ids.is_empty() {
            self.selected_id = None;
            self.list_scroll = 0;
            self.reveal_password = false;
            return;
        }
        if let Some(sel) = self.selected_id {
            if ids.contains(&sel) {
                return;
            }
        }
        let target_idx = previous_index.unwrap_or(0).min(ids.len() - 1);
        self.selected_id = Some(ids[target_idx]);
        self.reveal_password = false;
        self.detail_scroll = 0;
    }

    pub fn move_selection(&mut self, delta: isize) {
        let ids = self.filtered_ids();
        if ids.is_empty() {
            self.selected_id = None;
            return;
        }
        let cur_idx = self
            .selected_id
            .and_then(|id| ids.iter().position(|x| *x == id))
            .unwrap_or(0) as isize;
        let next_idx = (cur_idx + delta).clamp(0, (ids.len() - 1) as isize) as usize;
        if self.selected_id != Some(ids[next_idx]) {
            self.selected_id = Some(ids[next_idx]);
            self.reveal_password = false;
            self.detail_scroll = 0;
        }
    }

    pub fn zeroize_sensitive(&mut self) {
        self.payload.zeroize();
        self.active_username.zeroize();
        self.search.clear();
        self.modal = None;
        self.reveal_password = false;
    }
}

pub enum Screen {
    Auth(Box<AuthState>),
    Workspace(Box<WorkspaceState>),
}

#[derive(Debug, Clone)]
pub struct PendingOp {
    pub req_id: u64,
    pub label: String,
    pub started_at: Instant,
}

pub struct AppState {
    pub vault_path: PathBuf,
    pub kdf_params: KdfParams,
    pub screen: Screen,
    pub theme_mode: ThemeMode,
    pub ascii_mode: bool,
    pub hardening: HardeningReport,
    pub clipboard_backend: ClipboardBackend,
    pub clipboard_timer: Option<ClipboardTimer>,
    pub pending_op: Option<PendingOp>,
    pub next_req_id: u64,
    pub banner: Option<StatusBanner>,
    pub error_log: Vec<String>,
    pub viewport_width: u16,
    pub viewport_height: u16,
    pub should_quit: bool,
    pub now_unix: i64,
}

impl AppState {
    pub fn new(
        vault_path: PathBuf,
        theme_mode: ThemeMode,
        ascii_mode: bool,
        hardening: HardeningReport,
    ) -> Self {
        let auth = AuthState::for_vault(&vault_path);
        Self {
            vault_path,
            kdf_params: KdfParams::PRODUCTION,
            screen: Screen::Auth(Box::new(auth)),
            theme_mode,
            ascii_mode,
            hardening,
            clipboard_backend: detect_backend(),
            clipboard_timer: None,
            pending_op: None,
            next_req_id: 1,
            banner: None,
            error_log: Vec::new(),
            viewport_width: 100,
            viewport_height: 30,
            should_quit: false,
            now_unix: time::OffsetDateTime::now_utc().unix_timestamp(),
        }
    }

    pub fn is_narrow(&self) -> bool {
        self.viewport_width < 80
    }

    pub fn alloc_req_id(&mut self, label: impl Into<String>) -> u64 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        self.pending_op = Some(PendingOp {
            req_id: id,
            label: label.into(),
            started_at: Instant::now(),
        });
        id
    }

    pub fn set_banner(&mut self, kind: BannerKind, message: impl Into<String>) {
        let msg = message.into();
        if matches!(kind, BannerKind::Warning | BannerKind::Error) {
            self.push_log(format!(
                "[{}] {}",
                crate::domain::format_timestamp_utc(self.now_unix),
                msg
            ));
        }
        self.banner = Some(StatusBanner {
            kind,
            message: msg,
            set_at: Instant::now(),
        });
    }

    pub fn push_log(&mut self, entry: String) {
        self.error_log.insert(0, entry);
        if self.error_log.len() > 50 {
            self.error_log.truncate(50);
        }
    }

    pub fn lock_vault(&mut self, notice: Option<String>) {
        // Clear clipboard immediately if holding our secret on lock.
        if let Some(ct) = self.clipboard_timer.take() {
            let _ = clear_clipboard_if_matches(&ct.secret_hash, ct.backend);
        }
        // Invalidate any in-flight worker result so late responses cannot resurrect the view.
        self.pending_op = None;
        if let Screen::Workspace(ws) = &mut self.screen {
            ws.zeroize_sensitive();
        }
        let mut auth = AuthState::for_vault(&self.vault_path);
        if notice.is_some() {
            auth.notice = notice;
        }
        self.screen = Screen::Auth(Box::new(auth));
        self.banner = None;
    }

    pub fn cleanup_on_exit(&mut self) {
        if let Some(ct) = self.clipboard_timer.take() {
            let _ = clear_clipboard_if_matches(&ct.secret_hash, ct.backend);
        }
        match &mut self.screen {
            Screen::Auth(a) => a.clear_secrets(),
            Screen::Workspace(ws) => ws.zeroize_sensitive(),
        }
    }

    pub fn on_resize(&mut self, width: u16, height: u16) {
        self.viewport_width = width;
        self.viewport_height = height;
    }

    /// Periodic tick (called ~4x/sec) for TOTP updates, auto-lock, and clipboard expiry.
    pub fn on_tick(&mut self, now: Instant, now_unix: i64) {
        self.now_unix = now_unix;

        // Check clipboard auto-clear.
        if let Some(ct) = &self.clipboard_timer {
            if let Some(clear_at) = ct.clear_at {
                if now >= clear_at {
                    let ct = self.clipboard_timer.take().unwrap();
                    let cleared = clear_clipboard_if_matches(&ct.secret_hash, ct.backend);
                    if cleared {
                        self.set_banner(BannerKind::Info, "Portapapeles limpiado automáticamente.");
                    }
                }
            }
        }

        // Check auto-lock timer while in workspace.
        let should_lock = if let Screen::Workspace(ws) = &self.screen {
            let mins = ws.payload.settings.auto_lock_minutes;
            mins > 0
                && self.pending_op.is_none()
                && now.duration_since(ws.last_activity) >= Duration::from_secs(u64::from(mins) * 60)
        } else {
            false
        };

        if should_lock {
            self.lock_vault(Some("Bóveda bloqueada automáticamente por inactividad.".into()));
        }
    }

    pub fn handle_paste(&mut self, pasted: &str) {
        if self.pending_op.is_some() {
            return;
        }
        match &mut self.screen {
            Screen::Auth(auth) => {
                if let Some(input) = auth.focused_input_mut() {
                    input.insert_paste(pasted);
                    auth.error = None;
                }
            }
            Screen::Workspace(ws) => {
                ws.last_activity = Instant::now();
                if let Some(modal) = &mut ws.modal {
                    match modal {
                        ModalState::EntryForm(f) => {
                            if let Some(inp) = f.focused_input_mut() {
                                inp.insert_paste(pasted);
                                f.error = None;
                            }
                        }
                        ModalState::Export(ex) => {
                            ex.focused_input_mut().insert_paste(pasted);
                            ex.error = None;
                        }
                        ModalState::Import(im) => {
                            if let ImportStep::Credentials {
                                path,
                                username,
                                password,
                                focus,
                            } = &mut im.step
                            {
                                match focus {
                                    ImportField::Path => path.insert_paste(pasted),
                                    ImportField::Username => username.insert_paste(pasted),
                                    ImportField::Password => password.insert_paste(pasted),
                                }
                                im.error = None;
                            }
                        }
                        ModalState::Settings(st) => {
                            match st.tab {
                                SettingsTab::Security => match st.security_focus {
                                    0 => st.max_attempts_input.insert_paste(pasted),
                                    1 => st.auto_lock_input.insert_paste(pasted),
                                    2 => st.clip_clear_input.insert_paste(pasted),
                                    _ => {}
                                },
                                SettingsTab::Credentials => match st.cred_focus {
                                    0 => st.current_password.insert_paste(pasted),
                                    1 => st.new_username.insert_paste(pasted),
                                    2 => st.new_password.insert_paste(pasted),
                                    3 => st.confirm_new_password.insert_paste(pasted),
                                    _ => {}
                                },
                                SettingsTab::Backups => {}
                            }
                            st.error = None;
                        }
                        _ => {}
                    }
                } else if ws.search_focused {
                    ws.search.insert_paste(pasted);
                    ws.reconcile_selection(None);
                }
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Option<WorkerRequest> {
        // Ignore key release completely; avoid double-submit on held keys.
        if key.kind == KeyEventKind::Release {
            return None;
        }
        let is_repeat = key.kind == KeyEventKind::Repeat;

        // Global deliberate Ctrl+C handling.
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'C')) {
            if !is_repeat {
                self.should_quit = true;
            }
            return None;
        }

        // While a background crypto/IO operation is running, ignore mutating input (allow Ctrl+C above).
        if self.pending_op.is_some() {
            return None;
        }

        match self.screen {
            Screen::Auth(_) => self.handle_auth_key(key, is_repeat),
            Screen::Workspace(_) => self.handle_workspace_key(key, is_repeat),
        }
    }

    fn handle_auth_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        let Screen::Auth(auth) = &mut self.screen else {
            return None;
        };

        // Check backoff timer.
        let in_backoff = auth
            .backoff_until
            .is_some_and(|until| Instant::now() < until);

        match key.code {
            KeyCode::Esc if !is_repeat => {
                self.should_quit = true;
                return None;
            }
            KeyCode::Tab | KeyCode::Down => {
                auth.next_field();
                return None;
            }
            KeyCode::BackTab | KeyCode::Up => {
                auth.prev_field();
                return None;
            }
            KeyCode::Char('r' | 'R')
                if key.modifiers.contains(KeyModifiers::CONTROL) && !is_repeat =>
            {
                auth.reveal_password = !auth.reveal_password;
                return None;
            }
            KeyCode::Enter if !is_repeat => {
                if in_backoff {
                    auth.error = Some("Espera unos segundos antes del siguiente intento.".into());
                    return None;
                }
                if auth.focus != AuthField::Submit {
                    // Advance if earlier field is empty, otherwise submit directly from Password/Confirm/Submit.
                    if auth.focus == AuthField::Username && auth.password.is_empty() {
                        auth.next_field();
                        return None;
                    }
                    if auth.mode == AuthMode::CreateVault
                        && auth.focus == AuthField::Password
                        && auth.confirm_password.is_empty()
                    {
                        auth.next_field();
                        return None;
                    }
                }
                return self.submit_auth();
            }
            _ => {
                let is_numeric_only = auth.focus == AuthField::MaxAttempts;
                if let Some(input) = auth.focused_input_mut() {
                    if apply_key_to_input(input, key, is_numeric_only) {
                        auth.error = None;
                    }
                }
            }
        }
        None
    }

    fn submit_auth(&mut self) -> Option<WorkerRequest> {
        let (mode, username, password, confirm, max_str) = {
            let Screen::Auth(auth) = &mut self.screen else {
                return None;
            };
            let u = auth.username.as_str().trim().to_string();
            let p = auth.password.as_str().to_string();
            let c = auth.confirm_password.as_str().to_string();
            let m = auth.max_attempts_input.as_str().trim().to_string();
            if u.is_empty() || p.is_empty() {
                // Never burn an attempt on empty fields!
                auth.error = Some("Ingresa tanto el usuario como la contraseña.".into());
                return None;
            }
            (auth.mode, Zeroizing::new(u), Zeroizing::new(p), Zeroizing::new(c), m)
        };

        match mode {
            AuthMode::CreateVault => {
                if password.as_str() != confirm.as_str() {
                    if let Screen::Auth(auth) = &mut self.screen {
                        auth.error = Some("Las contraseñas no coinciden.".into());
                    }
                    return None;
                }
                if password.chars().count() < 8 {
                    if let Screen::Auth(auth) = &mut self.screen {
                        auth.error = Some(
                            "Usa una contraseña maestra de al menos 8 caracteres.".into(),
                        );
                    }
                    return None;
                }
                let max_attempts = match parse_max_attempts(&max_str) {
                    Ok(v) => v,
                    Err(msg) => {
                        if let Screen::Auth(auth) = &mut self.screen {
                            auth.error = Some(msg);
                        }
                        return None;
                    }
                };

                let req_id = self.alloc_req_id("Creando bóveda cifrada con Argon2id…");
                Some(WorkerRequest::CreateVault {
                    req_id,
                    vault_path: self.vault_path.clone(),
                    username,
                    password,
                    max_failed_attempts: max_attempts,
                    kdf: self.kdf_params,
                })
            }
            AuthMode::Unlock => {
                let req_id = self.alloc_req_id("Derivando clave segura con Argon2id…");
                Some(WorkerRequest::UnlockVault {
                    req_id,
                    vault_path: self.vault_path.clone(),
                    username,
                    password,
                })
            }
        }
    }

    fn handle_workspace_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        if let Screen::Workspace(ws) = &mut self.screen {
            ws.last_activity = Instant::now();
        }

        // 1. Modal captures 100% of input when open.
        let has_modal = matches!(&self.screen, Screen::Workspace(ws) if ws.modal.is_some());
        if has_modal {
            return self.handle_modal_key(key, is_repeat);
        }

        // 2. Search bar captures printable input when focused.
        let search_focused = matches!(&self.screen, Screen::Workspace(ws) if ws.search_focused);
        if search_focused {
            let Screen::Workspace(ws) = &mut self.screen else {
                return None;
            };
            match key.code {
                KeyCode::Esc if !is_repeat => {
                    if !ws.search.is_empty() {
                        ws.search.clear();
                        ws.reconcile_selection(None);
                    }
                    ws.search_focused = false;
                }
                KeyCode::Enter if !is_repeat => {
                    ws.search_focused = false;
                }
                KeyCode::Down => {
                    ws.search_focused = false;
                    ws.move_selection(1);
                }
                KeyCode::Up => {
                    ws.search_focused = false;
                    ws.move_selection(-1);
                }
                _ => {
                    if apply_key_to_input(&mut ws.search, key, false) {
                        ws.reconcile_selection(None);
                    }
                }
            }
            return None;
        }

        // 3. Normal Workspace navigation & commands.
        let is_narrow = self.is_narrow();
        match key.code {
            KeyCode::Char('q') if !is_repeat => {
                self.should_quit = true;
            }
            KeyCode::Char('L') if !is_repeat => {
                self.lock_vault(Some("Sesión bloqueada manualmente. Claves borradas de RAM.".into()));
            }
            KeyCode::Char('/') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.search_focused = true;
                    if is_narrow {
                        ws.narrow_pane = NarrowPane::List;
                    }
                }
            }
            KeyCode::Esc if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if is_narrow && ws.narrow_pane == NarrowPane::Detail {
                        ws.narrow_pane = NarrowPane::List;
                    } else if !ws.search.is_empty() || ws.favorites_only {
                        ws.search.clear();
                        ws.favorites_only = false;
                        ws.reconcile_selection(None);
                    }
                }
            }
            KeyCode::Tab if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if is_narrow {
                        ws.narrow_pane = match ws.narrow_pane {
                            NarrowPane::List if ws.selected_id.is_some() => NarrowPane::Detail,
                            _ => NarrowPane::List,
                        };
                    } else {
                        ws.active_pane = match ws.active_pane {
                            WorkspacePane::List => WorkspacePane::Detail,
                            WorkspacePane::Detail => WorkspacePane::List,
                        };
                    }
                }
            }
            KeyCode::Enter if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if is_narrow && ws.narrow_pane == NarrowPane::List && ws.selected_id.is_some() {
                        ws.narrow_pane = NarrowPane::Detail;
                    }
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    let in_detail = (is_narrow && ws.narrow_pane == NarrowPane::Detail)
                        || (!is_narrow && ws.active_pane == WorkspacePane::Detail);
                    if in_detail {
                        ws.detail_scroll = ws.detail_scroll.saturating_add(1);
                    } else {
                        ws.move_selection(1);
                    }
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    let in_detail = (is_narrow && ws.narrow_pane == NarrowPane::Detail)
                        || (!is_narrow && ws.active_pane == WorkspacePane::Detail);
                    if in_detail {
                        ws.detail_scroll = ws.detail_scroll.saturating_sub(1);
                    } else {
                        ws.move_selection(-1);
                    }
                }
            }
            KeyCode::PageDown => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.move_selection(8);
                }
            }
            KeyCode::PageUp => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.move_selection(-8);
                }
            }
            KeyCode::Home => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.move_selection(isize::MIN / 2);
                }
            }
            KeyCode::End => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.move_selection(isize::MAX / 2);
                }
            }
            KeyCode::Char('v') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if ws.selected_id.is_some() {
                        ws.reveal_password = !ws.reveal_password;
                    }
                }
            }
            KeyCode::Char('f') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.favorites_only = !ws.favorites_only;
                    ws.reconcile_selection(None);
                }
            }
            KeyCode::Char('*') if !is_repeat => {
                return self.toggle_selected_favorite();
            }
            KeyCode::Char('c') if !is_repeat => {
                self.copy_selected_field(CopyTarget::Password);
            }
            KeyCode::Char('u') if !is_repeat => {
                self.copy_selected_field(CopyTarget::Username);
            }
            KeyCode::Char('w') if !is_repeat => {
                self.copy_selected_field(CopyTarget::Website);
            }
            KeyCode::Char('t') if !is_repeat => {
                self.copy_selected_field(CopyTarget::Totp);
            }
            KeyCode::Char('n') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = Some(ModalState::EntryForm(EntryFormModal::new_empty()));
                }
            }
            KeyCode::Char('e') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(entry) = ws.selected_entry().cloned() {
                        ws.modal = Some(ModalState::EntryForm(EntryFormModal::from_entry(&entry)));
                    }
                }
            }
            KeyCode::Char('d') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(entry) = ws.selected_entry() {
                        ws.modal = Some(ModalState::DeleteConfirm {
                            entry_id: entry.id,
                            title: entry.title.clone(),
                        });
                    }
                }
            }
            KeyCode::Char('h') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(entry) = ws.selected_entry() {
                        ws.modal = Some(ModalState::History(HistoryModal {
                            entry_id: entry.id,
                            entry_title: entry.title.clone(),
                            selected_idx: 0,
                            reveal: false,
                            confirm_purge: false,
                        }));
                    }
                }
            }
            KeyCode::Char('g') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = Some(ModalState::Generator(GeneratorModal::new(None)));
                }
            }
            KeyCode::Char('x') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = Some(ModalState::Export(ExportModal::new_default()));
                }
            }
            KeyCode::Char('i') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = Some(ModalState::Import(ImportModal::new()));
                }
            }
            KeyCode::Char('s') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    let st = SettingsModal::from_workspace(ws);
                    ws.modal = Some(ModalState::Settings(st));
                }
            }
            KeyCode::Char('?') if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = Some(ModalState::Help { scroll: 0 });
                }
            }
            _ => {}
        }
        None
    }

    fn handle_modal_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        let modal_tag = {
            let Screen::Workspace(ws) = &self.screen else {
                return None;
            };
            match &ws.modal {
                Some(ModalState::EntryForm(_)) => 1,
                Some(ModalState::Generator(_)) => 2,
                Some(ModalState::DeleteConfirm { .. }) => 3,
                Some(ModalState::History(_)) => 4,
                Some(ModalState::Export(_)) => 5,
                Some(ModalState::Import(_)) => 6,
                Some(ModalState::Settings(_)) => 7,
                Some(ModalState::Help { .. }) => 8,
                None => return None,
            }
        };

        match modal_tag {
            1 => self.handle_entry_form_key(key, is_repeat),
            2 => self.handle_generator_key(key, is_repeat),
            3 => self.handle_delete_confirm_key(key, is_repeat),
            4 => self.handle_history_key(key, is_repeat),
            5 => self.handle_export_key(key, is_repeat),
            6 => self.handle_import_key(key, is_repeat),
            7 => self.handle_settings_key(key, is_repeat),
            8 => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Help { scroll }) = &mut ws.modal {
                        match key.code {
                            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') if !is_repeat => {
                                ws.modal = None;
                            }
                            KeyCode::Down | KeyCode::Char('j') => {
                                *scroll = scroll.saturating_add(1);
                            }
                            KeyCode::Up | KeyCode::Char('k') => {
                                *scroll = scroll.saturating_sub(1);
                            }
                            _ => {}
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn handle_entry_form_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Esc if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = None;
                }
                return None;
            }
            KeyCode::Tab => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                        f.next_field();
                    }
                }
                return None;
            }
            KeyCode::BackTab => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                        f.prev_field();
                    }
                }
                return None;
            }
            KeyCode::Up => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                        f.prev_field();
                    }
                }
                return None;
            }
            KeyCode::Down => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                        f.next_field();
                    }
                }
                return None;
            }
            KeyCode::Char('r' | 'R') if ctrl && !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                        f.reveal_password = !f.reveal_password;
                    }
                }
                return None;
            }
            KeyCode::Char('g' | 'G') if ctrl && !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::EntryForm(form)) = ws.modal.take() {
                        ws.modal = Some(ModalState::Generator(GeneratorModal::new(Some(Box::new(
                            form,
                        )))));
                    }
                }
                return None;
            }
            KeyCode::Char('s' | 'S') if ctrl && !is_repeat => {
                return self.save_entry_form();
            }
            KeyCode::Enter if !is_repeat => {
                let in_notes = matches!(
                    &self.screen,
                    Screen::Workspace(ws) if matches!(
                        &ws.modal,
                        Some(ModalState::EntryForm(f)) if f.focus == EntryFormField::Notes
                    )
                );
                if in_notes {
                    if let Screen::Workspace(ws) = &mut self.screen {
                        if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                            f.notes.insert_char('\n');
                        }
                    }
                    return None;
                }
                return self.save_entry_form();
            }
            KeyCode::Char(' ') if !is_repeat => {
                let on_fav = matches!(
                    &self.screen,
                    Screen::Workspace(ws) if matches!(
                        &ws.modal,
                        Some(ModalState::EntryForm(f)) if f.focus == EntryFormField::Favorite
                    )
                );
                if on_fav {
                    if let Screen::Workspace(ws) = &mut self.screen {
                        if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                            f.favorite = !f.favorite;
                        }
                    }
                    return None;
                }
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                        if let Some(inp) = f.focused_input_mut() {
                            inp.insert_char(' ');
                            f.error = None;
                        }
                    }
                }
                return None;
            }
            _ => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::EntryForm(f)) = &mut ws.modal {
                        if let Some(inp) = f.focused_input_mut() {
                            if apply_key_to_input(inp, key, false) {
                                f.error = None;
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn save_entry_form(&mut self) -> Option<WorkerRequest> {
        let now = self.now_unix;
        let Screen::Workspace(ws) = &mut self.screen else {
            return None;
        };
        let Some(ModalState::EntryForm(f)) = &mut ws.modal else {
            return None;
        };

        if f.password.is_empty() {
            f.error = Some("La contraseña es obligatoria.".into());
            f.focus = EntryFormField::Password;
            return None;
        }

        let totp = if f.totp_secret.as_str().trim().is_empty() {
            None
        } else {
            match parse_totp_input(f.totp_secret.as_str()) {
                Ok(cfg) => Some(cfg),
                Err(e) => {
                    f.error = Some(e.to_string());
                    f.focus = EntryFormField::TotpSecret;
                    return None;
                }
            }
        };

        let draft = EntryDraft {
            title: f.title.as_str().to_string(),
            username: f.username.as_str().to_string(),
            password: f.password.as_str().to_string(),
            website: f.website.as_str().to_string(),
            notes: f.notes.as_str().to_string(),
            tags_csv: f.tags.as_str().to_string(),
            favorite: f.favorite,
            totp,
        };
        let editing_id = f.editing_id;

        let target_id = if let Some(id) = editing_id {
            if let Some(entry) = ws.payload.find_by_id_mut(id) {
                entry.apply_draft(draft, now);
            }
            id
        } else {
            let entry = VaultEntry::from_draft(draft, now);
            let id = entry.id;
            ws.payload.entries.push(entry);
            id
        };

        ws.selected_id = Some(target_id);
        ws.reveal_password = false;
        ws.modal = None;

        let note = if editing_id.is_some() {
            "Credencial actualizada y cifrada.".to_string()
        } else {
            "Nueva credencial guardada y cifrada.".to_string()
        };
        self.build_save_request(false, note)
    }

    fn handle_generator_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        let mut copy_standalone: Option<Zeroizing<String>> = None;
        {
            let Screen::Workspace(ws) = &mut self.screen else {
                return None;
            };
            match key.code {
                KeyCode::Esc if !is_repeat => {
                    if let Some(ModalState::Generator(mut g)) = ws.modal.take() {
                        if let Some(form) = g.return_to_entry_form.take() {
                            ws.modal = Some(ModalState::EntryForm(*form));
                        }
                    }
                    return None;
                }
                KeyCode::Enter if !is_repeat => {
                    if let Some(ModalState::Generator(mut g)) = ws.modal.take() {
                        if let Some(mut form) = g.return_to_entry_form.take() {
                            form.password.set_value(g.preview.as_str());
                            form.reveal_password = true;
                            ws.modal = Some(ModalState::EntryForm(*form));
                        } else {
                            copy_standalone = Some(g.preview.clone());
                        }
                    }
                }
                KeyCode::Char('r') if !is_repeat => {
                    if let Some(ModalState::Generator(g)) = &mut ws.modal {
                        g.regenerate();
                    }
                }
                KeyCode::Down | KeyCode::Char('j') | KeyCode::Tab => {
                    if let Some(ModalState::Generator(g)) = &mut ws.modal {
                        g.selected_row = (g.selected_row + 1) % g.row_count();
                    }
                }
                KeyCode::Up | KeyCode::Char('k') | KeyCode::BackTab => {
                    if let Some(ModalState::Generator(g)) = &mut ws.modal {
                        let n = g.row_count();
                        g.selected_row = (g.selected_row + n - 1) % n;
                    }
                }
                KeyCode::Left | KeyCode::Char('h') => {
                    if let Some(ModalState::Generator(g)) = &mut ws.modal {
                        adjust_generator_option(g, -1);
                    }
                }
                KeyCode::Right | KeyCode::Char('l') | KeyCode::Char(' ') => {
                    if let Some(ModalState::Generator(g)) = &mut ws.modal {
                        adjust_generator_option(g, 1);
                    }
                }
                _ => {}
            }
        }

        if let Some(secret) = copy_standalone {
            self.copy_secret_with_timer(secret.as_str(), "Contraseña generada");
        }
        None
    }

    fn handle_delete_confirm_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        if is_repeat {
            return None;
        }
        match key.code {
            KeyCode::Esc | KeyCode::Char('n' | 'N') => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = None;
                }
                None
            }
            KeyCode::Enter | KeyCode::Char('y' | 'Y' | 's' | 'S') => {
                let removed_title = {
                    let Screen::Workspace(ws) = &mut self.screen else {
                        return None;
                    };
                    let Some(ModalState::DeleteConfirm { entry_id, title }) = ws.modal.take()
                    else {
                        return None;
                    };
                    let ids = ws.filtered_ids();
                    let prev_idx = ids.iter().position(|x| *x == entry_id);
                    ws.payload.remove_by_id(entry_id);
                    ws.reconcile_selection(prev_idx);
                    title
                };
                self.build_save_request(
                    true,
                    format!("Eliminada '{removed_title}' (respaldo cifrado creado)."),
                )
            }
            _ => None,
        }
    }

    fn handle_history_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        let mut copy_pwd: Option<Zeroizing<String>> = None;
        let mut trigger_save = false;

        {
            let Screen::Workspace(ws) = &mut self.screen else {
                return None;
            };
            let Some(ModalState::History(h)) = &mut ws.modal else {
                return None;
            };
            let hist_len = ws
                .payload
                .find_by_id(h.entry_id)
                .map(|e| e.password_history.len())
                .unwrap_or(0);

            if h.confirm_purge {
                if !is_repeat {
                    match key.code {
                        KeyCode::Enter | KeyCode::Char('y' | 'Y' | 's' | 'S') => {
                            if let Some(entry) = ws.payload.find_by_id_mut(h.entry_id) {
                                entry.password_history.clear();
                                trigger_save = true;
                            }
                            h.confirm_purge = false;
                            h.selected_idx = 0;
                        }
                        KeyCode::Esc | KeyCode::Char('n' | 'N') => {
                            h.confirm_purge = false;
                        }
                        _ => {}
                    }
                }
            } else {
                match key.code {
                    KeyCode::Esc | KeyCode::Char('q') if !is_repeat => {
                        ws.modal = None;
                    }
                    KeyCode::Down | KeyCode::Char('j') if hist_len > 0 => {
                        h.selected_idx = (h.selected_idx + 1).min(hist_len - 1);
                    }
                    KeyCode::Up | KeyCode::Char('k') if hist_len > 0 => {
                        h.selected_idx = h.selected_idx.saturating_sub(1);
                    }
                    KeyCode::Char('v') if !is_repeat => {
                        h.reveal = !h.reveal;
                    }
                    KeyCode::Char('c') | KeyCode::Enter if !is_repeat && hist_len > 0 => {
                        if let Some(entry) = ws.payload.find_by_id(h.entry_id) {
                            if let Some(item) = entry.password_history.get(h.selected_idx) {
                                copy_pwd = Some(Zeroizing::new(item.password.clone()));
                            }
                        }
                    }
                    KeyCode::Char('D') if !is_repeat && hist_len > 0 => {
                        h.confirm_purge = true;
                    }
                    _ => {}
                }
            }
        }

        if let Some(pwd) = copy_pwd {
            self.copy_secret_with_timer(&pwd, "Contraseña anterior");
        }
        if trigger_save {
            return self.build_save_request(false, "Historial de contraseñas purgado.".into());
        }
        None
    }

    fn handle_export_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        match key.code {
            KeyCode::Esc if !is_repeat => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = None;
                }
                None
            }
            KeyCode::Tab | KeyCode::BackTab | KeyCode::Down | KeyCode::Up => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Export(ex)) = &mut ws.modal {
                        ex.focus = match ex.focus {
                            ExportField::Path => ExportField::ConfirmPassword,
                            ExportField::ConfirmPassword => ExportField::Path,
                        };
                    }
                }
                None
            }
            KeyCode::Enter if !is_repeat => {
                let data = {
                    let Screen::Workspace(ws) = &mut self.screen else {
                        return None;
                    };
                    let Some(ModalState::Export(ex)) = &mut ws.modal else {
                        return None;
                    };
                    let path_str = ex.path.as_str().trim().to_string();
                    if path_str.is_empty() {
                        ex.error = Some("Indica la ruta del archivo .bpe a crear.".into());
                        return None;
                    }
                    if ex.confirm_password.is_empty() {
                        if ex.focus == ExportField::Path {
                            ex.focus = ExportField::ConfirmPassword;
                        } else {
                            ex.error = Some(
                                "Confirma tu contraseña maestra actual para cifrar la exportación."
                                    .into(),
                            );
                        }
                        return None;
                    }
                    (
                        expand_tilde(&path_str),
                        ws.active_username.clone(),
                        Zeroizing::new(ex.confirm_password.as_str().to_string()),
                        ws.header.salt,
                        ws.header.kdf,
                        ws.master_key.clone_key(),
                        ws.header.vault_id,
                        ws.payload.clone(),
                    )
                };
                let req_id = self.alloc_req_id("Cifrando exportación portable (.bpe)…");
                Some(WorkerRequest::ExportVault {
                    req_id,
                    export_path: data.0,
                    active_username: data.1,
                    confirm_password: data.2,
                    expected_salt: data.3,
                    expected_kdf: data.4,
                    expected_key: data.5,
                    vault_id: data.6,
                    kdf: self.kdf_params,
                    payload: data.7,
                })
            }
            _ => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Export(ex)) = &mut ws.modal {
                        if apply_key_to_input(ex.focused_input_mut(), key, false) {
                            ex.error = None;
                        }
                    }
                }
                None
            }
        }
    }

    fn handle_import_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        if key.code == KeyCode::Esc && !is_repeat {
            if let Screen::Workspace(ws) = &mut self.screen {
                ws.modal = None;
            }
            return None;
        }

        let is_preview = matches!(
            &self.screen,
            Screen::Workspace(ws) if matches!(
                &ws.modal,
                Some(ModalState::Import(im)) if matches!(im.step, ImportStep::Preview { .. })
            )
        );

        if is_preview {
            match key.code {
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') | KeyCode::Tab
                    if !is_repeat =>
                {
                    if let Screen::Workspace(ws) = &mut self.screen {
                        if let Some(ModalState::Import(im)) = &mut ws.modal {
                            if let ImportStep::Preview { strategy, .. } = &mut im.step {
                                *strategy = strategy.next();
                            }
                        }
                    }
                }
                KeyCode::Enter if !is_repeat => {
                    let now = self.now_unix;
                    let note = {
                        let Screen::Workspace(ws) = &mut self.screen else {
                            return None;
                        };
                        let Some(ModalState::Import(im)) = ws.modal.take() else {
                            return None;
                        };
                        let ImportStep::Preview {
                            mut incoming,
                            strategy,
                            ..
                        } = im.step
                        else {
                            return None;
                        };
                        let entries = std::mem::take(&mut incoming.entries);
                        let report = ws.payload.merge_import(entries, strategy, now);
                        ws.reconcile_selection(None);
                        format!(
                            "Importación completada: +{} nuevas, {} actualizadas, {} omitidas.",
                            report.added, report.updated, report.skipped
                        )
                    };
                    return self.build_save_request(true, note);
                }
                _ => {}
            }
            return None;
        }

        // Step 1: Credentials for the exported file.
        match key.code {
            KeyCode::Tab | KeyCode::Down => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Import(im)) = &mut ws.modal {
                        if let ImportStep::Credentials { focus, .. } = &mut im.step {
                            *focus = match *focus {
                                ImportField::Path => ImportField::Username,
                                ImportField::Username => ImportField::Password,
                                ImportField::Password => ImportField::Path,
                            };
                        }
                    }
                }
                None
            }
            KeyCode::BackTab | KeyCode::Up => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Import(im)) = &mut ws.modal {
                        if let ImportStep::Credentials { focus, .. } = &mut im.step {
                            *focus = match *focus {
                                ImportField::Path => ImportField::Password,
                                ImportField::Username => ImportField::Path,
                                ImportField::Password => ImportField::Username,
                            };
                        }
                    }
                }
                None
            }
            KeyCode::Enter if !is_repeat => {
                let creds = {
                    let Screen::Workspace(ws) = &mut self.screen else {
                        return None;
                    };
                    let Some(ModalState::Import(im)) = &mut ws.modal else {
                        return None;
                    };
                    let ImportStep::Credentials {
                        path,
                        username,
                        password,
                        focus,
                    } = &mut im.step
                    else {
                        return None;
                    };
                    if path.as_str().trim().is_empty() {
                        im.error = Some("Indica la ruta del archivo .bpe.".into());
                        return None;
                    }
                    if username.as_str().trim().is_empty() {
                        if *focus == ImportField::Path {
                            *focus = ImportField::Username;
                        } else {
                            im.error = Some("Ingresa el usuario de los datos exportados.".into());
                        }
                        return None;
                    }
                    if password.is_empty() {
                        if *focus != ImportField::Password {
                            *focus = ImportField::Password;
                        } else {
                            im.error =
                                Some("Ingresa la contraseña de los datos exportados.".into());
                        }
                        return None;
                    }
                    (
                        expand_tilde(path.as_str().trim()),
                        Zeroizing::new(username.as_str().trim().to_string()),
                        Zeroizing::new(password.as_str().to_string()),
                    )
                };

                let req_id = self.alloc_req_id("Verificando y descifrando archivo .bpe…");
                Some(WorkerRequest::InspectImport {
                    req_id,
                    import_path: creds.0,
                    username: creds.1,
                    password: creds.2,
                })
            }
            _ => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Import(im)) = &mut ws.modal {
                        if let ImportStep::Credentials {
                            path,
                            username,
                            password,
                            focus,
                        } = &mut im.step
                        {
                            let target = match focus {
                                ImportField::Path => path,
                                ImportField::Username => username,
                                ImportField::Password => password,
                            };
                            if apply_key_to_input(target, key, false) {
                                im.error = None;
                            }
                        }
                    }
                }
                None
            }
        }
    }

    fn handle_settings_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if key.code == KeyCode::Esc && !is_repeat {
            let mut close = true;
            if let Screen::Workspace(ws) = &mut self.screen {
                if let Some(ModalState::Settings(st)) = &mut ws.modal {
                    if st.confirm_restore {
                        st.confirm_restore = false;
                        close = false;
                    }
                }
                if close {
                    ws.modal = None;
                }
            }
            return None;
        }

        // Switch settings tabs with Ctrl+1/2/3 or F1/F2/F3 or Left/Right on Backups tab.
        if !is_repeat && ctrl {
            if let Screen::Workspace(ws) = &mut self.screen {
                if let Some(ModalState::Settings(st)) = &mut ws.modal {
                    match key.code {
                        KeyCode::Char('1') => {
                            st.tab = SettingsTab::Security;
                            st.error = None;
                            return None;
                        }
                        KeyCode::Char('2') => {
                            st.tab = SettingsTab::Credentials;
                            st.error = None;
                            return None;
                        }
                        KeyCode::Char('3') => {
                            st.tab = SettingsTab::Backups;
                            st.error = None;
                            return None;
                        }
                        _ => {}
                    }
                }
            }
        }

        let current_tab = match &self.screen {
            Screen::Workspace(ws) => match &ws.modal {
                Some(ModalState::Settings(st)) => st.tab,
                _ => return None,
            },
            _ => return None,
        };

        match current_tab {
            SettingsTab::Security => self.handle_settings_security_key(key, is_repeat),
            SettingsTab::Credentials => self.handle_settings_creds_key(key, is_repeat),
            SettingsTab::Backups => self.handle_settings_backups_key(key, is_repeat),
        }
    }

    fn handle_settings_security_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        match key.code {
            KeyCode::F(1) => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.tab = SettingsTab::Security;
                    }
                }
                None
            }
            KeyCode::F(2) => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.tab = SettingsTab::Credentials;
                    }
                }
                None
            }
            KeyCode::F(3) => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.tab = SettingsTab::Backups;
                    }
                }
                None
            }
            KeyCode::Tab | KeyCode::Down => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.security_focus = (st.security_focus + 1) % 4;
                    }
                }
                None
            }
            KeyCode::BackTab | KeyCode::Up => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.security_focus = (st.security_focus + 3) % 4;
                    }
                }
                None
            }
            KeyCode::Left | KeyCode::Right | KeyCode::Char(' ')
                if !is_repeat
                    && matches!(
                        &self.screen,
                        Screen::Workspace(ws) if matches!(&ws.modal, Some(ModalState::Settings(st)) if st.security_focus == 3)
                    ) =>
            {
                self.theme_mode = self.theme_mode.next();
                None
            }
            KeyCode::Enter if !is_repeat => {
                let parsed = {
                    let Screen::Workspace(ws) = &mut self.screen else {
                        return None;
                    };
                    let Some(ModalState::Settings(st)) = &mut ws.modal else {
                        return None;
                    };
                    let max_att = match parse_max_attempts(st.max_attempts_input.as_str().trim()) {
                        Ok(v) => v,
                        Err(e) => {
                            st.error = Some(e);
                            return None;
                        }
                    };
                    let auto_lock = match st.auto_lock_input.as_str().trim().parse::<u16>() {
                        Ok(v) if v <= 1440 => v,
                        _ => {
                            st.error = Some("Auto-bloqueo debe ser 0 (desactivado) o 1..1440 min.".into());
                            return None;
                        }
                    };
                    let clip_secs = match st.clip_clear_input.as_str().trim().parse::<u16>() {
                        Ok(v) if v <= 300 => v,
                        _ => {
                            st.error = Some("Limpieza de portapapeles debe ser 0 o 1..300 s.".into());
                            return None;
                        }
                    };
                    ws.header.max_failed_attempts = max_att;
                    ws.payload.settings.auto_lock_minutes = auto_lock;
                    ws.payload.settings.clipboard_clear_secs = clip_secs;
                    ws.modal = None;
                    max_att
                };
                let note = if parsed == 0 {
                    "Ajustes guardados (autodestrucción desactivada).".to_string()
                } else {
                    format!("Ajustes guardados (autodestrucción tras {parsed} intentos fallidos).")
                };
                self.build_save_request(false, note)
            }
            _ => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        let target = match st.security_focus {
                            0 => Some(&mut st.max_attempts_input),
                            1 => Some(&mut st.auto_lock_input),
                            2 => Some(&mut st.clip_clear_input),
                            _ => None,
                        };
                        if let Some(inp) = target {
                            if apply_key_to_input(inp, key, true) {
                                st.error = None;
                            }
                        }
                    }
                }
                None
            }
        }
    }

    fn handle_settings_creds_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        match key.code {
            KeyCode::F(1) => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.tab = SettingsTab::Security;
                    }
                }
                None
            }
            KeyCode::F(3) => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.tab = SettingsTab::Backups;
                    }
                }
                None
            }
            KeyCode::Tab | KeyCode::Down => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.cred_focus = (st.cred_focus + 1) % 4;
                    }
                }
                None
            }
            KeyCode::BackTab | KeyCode::Up => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.cred_focus = (st.cred_focus + 3) % 4;
                    }
                }
                None
            }
            KeyCode::Enter if !is_repeat => {
                let data = {
                    let Screen::Workspace(ws) = &mut self.screen else {
                        return None;
                    };
                    let Some(ModalState::Settings(st)) = &mut ws.modal else {
                        return None;
                    };
                    if st.current_password.is_empty() {
                        st.error = Some("Ingresa tu contraseña maestra actual.".into());
                        return None;
                    }
                    if st.new_username.as_str().trim().is_empty() {
                        st.error = Some("El nuevo usuario no puede estar vacío.".into());
                        return None;
                    }
                    if st.new_password.as_str().chars().count() < 8 {
                        st.error = Some("La nueva contraseña debe tener al menos 8 caracteres.".into());
                        return None;
                    }
                    if st.new_password.as_str() != st.confirm_new_password.as_str() {
                        st.error = Some("La confirmación de la nueva contraseña no coincide.".into());
                        return None;
                    }
                    (
                        ws.header.clone(),
                        ws.active_username.clone(),
                        Zeroizing::new(st.current_password.as_str().to_string()),
                        ws.master_key.clone_key(),
                        Zeroizing::new(st.new_username.as_str().trim().to_string()),
                        Zeroizing::new(st.new_password.as_str().to_string()),
                        ws.payload.clone(),
                    )
                };

                let req_id = self.alloc_req_id("Rotando credenciales maestras con Argon2id…");
                Some(WorkerRequest::RotateCredentials {
                    req_id,
                    vault_path: self.vault_path.clone(),
                    old_header: data.0.clone(),
                    current_username: data.1,
                    current_password: data.2,
                    expected_key: data.3,
                    new_username: data.4,
                    new_password: data.5,
                    max_failed_attempts: data.0.max_failed_attempts,
                    kdf: self.kdf_params,
                    payload: data.6,
                })
            }
            _ => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        let target = match st.cred_focus {
                            0 => &mut st.current_password,
                            1 => &mut st.new_username,
                            2 => &mut st.new_password,
                            _ => &mut st.confirm_new_password,
                        };
                        if apply_key_to_input(target, key, false) {
                            st.error = None;
                        }
                    }
                }
                None
            }
        }
    }

    fn handle_settings_backups_key(&mut self, key: KeyEvent, is_repeat: bool) -> Option<WorkerRequest> {
        match key.code {
            KeyCode::F(1) => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.tab = SettingsTab::Security;
                    }
                }
                None
            }
            KeyCode::F(2) => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.tab = SettingsTab::Credentials;
                    }
                }
                None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    let n = ws.backups.len();
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        if n > 0 {
                            st.backup_selected = (st.backup_selected + 1).min(n - 1);
                            st.confirm_restore = false;
                        }
                    }
                }
                None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    if let Some(ModalState::Settings(st)) = &mut ws.modal {
                        st.backup_selected = st.backup_selected.saturating_sub(1);
                        st.confirm_restore = false;
                    }
                }
                None
            }
            KeyCode::Char('b') if !is_repeat => {
                let res = if let Screen::Workspace(ws) = &mut self.screen {
                    let r = create_encrypted_backup(&self.vault_path, &ws.header.vault_id);
                    ws.backups = list_backups(&self.vault_path, &ws.header.vault_id).unwrap_or_default();
                    r
                } else {
                    return None;
                };
                match res {
                    Ok(_) => self.set_banner(BannerKind::Success, "Respaldo cifrado local creado."),
                    Err(e) => self.set_banner(BannerKind::Error, format!("Error creando respaldo: {e}")),
                }
                None
            }
            KeyCode::Enter if !is_repeat => {
                let req_data = {
                    let Screen::Workspace(ws) = &mut self.screen else {
                        return None;
                    };
                    let Some(ModalState::Settings(st)) = &mut ws.modal else {
                        return None;
                    };
                    let info = ws.backups.get(st.backup_selected).cloned()?;
                    if !st.confirm_restore {
                        st.confirm_restore = true;
                        return None;
                    }
                    (
                        info.path,
                        ws.header.vault_id,
                        ws.active_username.clone(),
                        ws.master_key.clone_key(),
                    )
                };
                let req_id = self.alloc_req_id("Restaurando respaldo cifrado…");
                Some(WorkerRequest::RestoreBackup {
                    req_id,
                    vault_path: self.vault_path.clone(),
                    backup_path: req_data.0,
                    expected_vault_id: req_data.1,
                    active_username: req_data.2,
                    current_key: req_data.3,
                })
            }
            _ => None,
        }
    }

    fn toggle_selected_favorite(&mut self) -> Option<WorkerRequest> {
        let changed = {
            let Screen::Workspace(ws) = &mut self.screen else {
                return None;
            };
            let id = ws.selected_id?;
            if let Some(entry) = ws.payload.find_by_id_mut(id) {
                entry.favorite = !entry.favorite;
                entry.updated_at = self.now_unix;
                Some(entry.favorite)
            } else {
                None
            }
        }?;
        let note = if changed {
            "Marcado como favorito."
        } else {
            "Quitado de favoritos."
        };
        self.build_save_request(false, note.into())
    }

    fn copy_selected_field(&mut self, target: CopyTarget) {
        let now_unix = self.now_unix.max(0) as u64;
        let extracted: Option<(Zeroizing<String>, &'static str)> = {
            let Screen::Workspace(ws) = &self.screen else {
                return;
            };
            let Some(entry) = ws.selected_entry() else {
                return;
            };
            match target {
                CopyTarget::Password => Some((Zeroizing::new(entry.password.clone()), "Contraseña")),
                CopyTarget::Username => entry
                    .username
                    .as_ref()
                    .map(|u| (Zeroizing::new(u.clone()), "Usuario")),
                CopyTarget::Website => entry
                    .website
                    .as_ref()
                    .map(|w| (Zeroizing::new(w.clone()), "Sitio web")),
                CopyTarget::Totp => entry.totp.as_ref().and_then(|cfg| {
                    generate_totp(cfg, now_unix)
                        .ok()
                        .map(|c| (Zeroizing::new(c.code), "Código 2FA"))
                }),
            }
        };

        match extracted {
            Some((secret, label)) => self.copy_secret_with_timer(&secret, label),
            None => self.set_banner(BannerKind::Info, "Esta entrada no tiene ese campo configurado."),
        }
    }

    fn copy_secret_with_timer(&mut self, secret: &str, label: &str) {
        let clear_secs = match &self.screen {
            Screen::Workspace(ws) => ws.payload.settings.clipboard_clear_secs,
            _ => 0,
        };
        match copy_to_clipboard(secret) {
            Ok(backend) => {
                self.clipboard_backend = backend;
                let clear_at = if clear_secs > 0 {
                    Some(Instant::now() + Duration::from_secs(u64::from(clear_secs)))
                } else {
                    None
                };
                self.clipboard_timer = Some(ClipboardTimer {
                    secret_hash: hash_clipboard_secret(secret),
                    backend,
                    clear_at,
                    label: label.to_string(),
                });
                let suffix = if clear_secs > 0 {
                    format!(" · se limpia en {clear_secs}s")
                } else {
                    String::new()
                };
                self.set_banner(
                    BannerKind::Success,
                    format!("{label} copiada vía {}{suffix}.", backend.label()),
                );
            }
            Err(err) => {
                self.set_banner(BannerKind::Warning, err);
            }
        }
    }

    fn build_save_request(
        &mut self,
        create_backup_first: bool,
        success_note: String,
    ) -> Option<WorkerRequest> {
        let (header, master_key, payload) = match &self.screen {
            Screen::Workspace(ws) => (
                ws.header.clone(),
                ws.master_key.clone_key(),
                ws.payload.clone(),
            ),
            _ => return None,
        };
        let req_id = self.alloc_req_id("Guardando bóveda cifrada…");
        Some(WorkerRequest::SaveVault {
            req_id,
            vault_path: self.vault_path.clone(),
            header,
            master_key,
            payload,
            create_backup_first,
            success_note,
        })
    }

    /// Processes a background worker result, discarding stale responses cleanly.
    pub fn handle_worker_response(&mut self, resp: WorkerResponse) {
        let resp_id = match &resp {
            WorkerResponse::VaultOpened { req_id, .. }
            | WorkerResponse::AuthFailed { req_id, .. }
            | WorkerResponse::VaultSaved { req_id, .. }
            | WorkerResponse::ExportDone { req_id, .. }
            | WorkerResponse::ImportDecrypted { req_id, .. }
            | WorkerResponse::CredentialsRotated { req_id, .. }
            | WorkerResponse::BackupRestored { req_id, .. }
            | WorkerResponse::OpError { req_id, .. } => *req_id,
        };

        // Correlate request identity: discard stale results from cancelled/old views.
        if self.pending_op.as_ref().map(|p| p.req_id) != Some(resp_id) {
            return;
        }
        self.pending_op = None;

        match resp {
            WorkerResponse::VaultOpened {
                header,
                master_key,
                username,
                payload,
                warnings,
                backups,
                created,
                ..
            } => {
                let first_id = payload.filtered_sorted_ids("", false).into_iter().next();
                let ws = WorkspaceState {
                    header,
                    master_key,
                    active_username: username,
                    payload,
                    backups,
                    selected_id: first_id,
                    list_scroll: 0,
                    detail_scroll: 0,
                    search: TextInput::plain(""),
                    search_focused: false,
                    favorites_only: false,
                    active_pane: WorkspacePane::List,
                    narrow_pane: NarrowPane::List,
                    reveal_password: false,
                    modal: None,
                    last_activity: Instant::now(),
                };
                self.screen = Screen::Workspace(Box::new(ws));

                for w in &warnings {
                    self.push_log(w.clone());
                }
                if let Some(first_warn) = warnings.first() {
                    self.set_banner(BannerKind::Warning, first_warn.clone());
                } else if created {
                    self.set_banner(
                        BannerKind::Success,
                        "Bóveda cifrada creada correctamente. Pulsa 'n' para añadir tu primera contraseña.",
                    );
                } else {
                    self.set_banner(BannerKind::Success, "Bóveda desbloqueada.");
                }
            }

            WorkerResponse::AuthFailed {
                message, outcome, ..
            } => {
                if let Screen::Auth(auth) = &mut self.screen {
                    auth.password.clear();
                    auth.confirm_password.clear();
                    auth.error = Some(message.clone());

                    match outcome {
                        Some(FailureOutcome::SelfDestructed { .. }) => {
                            // Vault was permanently wiped -> switch auth screen to CreateVault cleanly!
                            let mut fresh = AuthState::for_vault(&self.vault_path);
                            fresh.error = Some(message.clone());
                            **auth = fresh;
                        }
                        Some(FailureOutcome::Remaining {
                            failed,
                            max_attempts,
                            backoff_ms,
                        }) => {
                            auth.failed_attempts = failed;
                            auth.vault_max_attempts = max_attempts;
                            if backoff_ms > 0 {
                                auth.backoff_until =
                                    Some(Instant::now() + Duration::from_millis(backoff_ms));
                            }
                        }
                        None => {}
                    }
                }
                self.push_log(message);
            }

            WorkerResponse::VaultSaved {
                header,
                backups,
                note,
                ..
            } => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.header = header;
                    ws.backups = backups;
                }
                self.set_banner(BannerKind::Success, note);
            }

            WorkerResponse::ExportDone {
                path, entry_count, ..
            } => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.modal = None;
                }
                self.set_banner(
                    BannerKind::Success,
                    format!(
                        "Exportadas {entry_count} entrada(s) cifradas en {}.",
                        path.display()
                    ),
                );
            }

            WorkerResponse::ImportDecrypted { payload, .. } => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    let preview = ws.payload.preview_import(&payload.entries);
                    ws.modal = Some(ModalState::Import(ImportModal {
                        step: ImportStep::Preview {
                            incoming: payload,
                            preview,
                            strategy: ImportStrategy::SkipDuplicates,
                        },
                        error: None,
                    }));
                }
            }

            WorkerResponse::CredentialsRotated {
                header,
                master_key,
                new_username,
                backups,
                ..
            } => {
                if let Screen::Workspace(ws) = &mut self.screen {
                    ws.header = header;
                    ws.master_key = master_key;
                    ws.active_username = new_username;
                    ws.backups = backups;
                    ws.modal = None;
                }
                self.set_banner(
                    BannerKind::Success,
                    "Credenciales maestras rotadas y bóveda re-cifrada.",
                );
            }

            WorkerResponse::BackupRestored {
                header,
                payload,
                backups,
                requires_relogin,
                ..
            } => {
                if requires_relogin {
                    self.lock_vault(Some(
                        "Respaldo restaurado. Inicia sesión con las credenciales de ese respaldo."
                            .into(),
                    ));
                } else if let (Screen::Workspace(ws), Some(new_payload)) = (&mut self.screen, payload)
                {
                    ws.header = header;
                    ws.payload = new_payload;
                    ws.backups = backups;
                    ws.modal = None;
                    ws.reconcile_selection(None);
                    self.set_banner(BannerKind::Success, "Respaldo cifrado restaurado correctamente.");
                }
            }

            WorkerResponse::OpError { message, .. } => {
                // Surface error right inside open modal if applicable, plus durable log.
                if let Screen::Workspace(ws) = &mut self.screen {
                    match &mut ws.modal {
                        Some(ModalState::Export(ex)) => ex.error = Some(message.clone()),
                        Some(ModalState::Import(im)) => im.error = Some(message.clone()),
                        Some(ModalState::Settings(st)) => st.error = Some(message.clone()),
                        _ => {}
                    }
                }
                self.set_banner(BannerKind::Error, message);
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum CopyTarget {
    Password,
    Username,
    Website,
    Totp,
}

fn apply_key_to_input(input: &mut TextInput, key: KeyEvent, numeric_only: bool) -> bool {
    if key.modifiers.contains(KeyModifiers::CONTROL) || key.modifiers.contains(KeyModifiers::ALT) {
        return false;
    }
    match key.code {
        KeyCode::Char(c) => {
            if numeric_only && !c.is_ascii_digit() {
                return false;
            }
            input.insert_char(c);
            true
        }
        KeyCode::Backspace => {
            input.backspace();
            true
        }
        KeyCode::Delete => {
            input.delete();
            true
        }
        KeyCode::Left => {
            input.move_left();
            false
        }
        KeyCode::Right => {
            input.move_right();
            false
        }
        KeyCode::Home => {
            input.move_home();
            false
        }
        KeyCode::End => {
            input.move_end();
            false
        }
        _ => false,
    }
}

fn adjust_generator_option(g: &mut GeneratorModal, dir: isize) {
    match g.options.mode {
        PasswordGenMode::Random => match g.selected_row {
            0 => {
                g.options.mode = PasswordGenMode::Passphrase;
                g.selected_row = 0;
            }
            1 => {
                let next = (g.options.length as isize + dir).clamp(8, 128) as usize;
                g.options.length = next;
            }
            2 => g.options.lowercase = !g.options.lowercase,
            3 => g.options.uppercase = !g.options.uppercase,
            4 => g.options.digits = !g.options.digits,
            5 => g.options.symbols = !g.options.symbols,
            6 => g.options.exclude_ambiguous = !g.options.exclude_ambiguous,
            _ => {}
        },
        PasswordGenMode::Passphrase => match g.selected_row {
            0 => {
                g.options.mode = PasswordGenMode::Random;
                g.selected_row = 0;
            }
            1 => {
                let next = (g.options.words as isize + dir).clamp(4, 10) as usize;
                g.options.words = next;
            }
            2 => g.options.capitalize = !g.options.capitalize,
            3 => g.options.include_number = !g.options.include_number,
            _ => {}
        },
    }
    g.regenerate();
}

pub fn parse_max_attempts(raw: &str) -> Result<u16, String> {
    if raw.is_empty() || raw == "0" {
        return Ok(0);
    }
    let val = raw
        .parse::<u16>()
        .map_err(|_| "El límite de intentos debe ser un número (0 = desactivado, o >= 3).".to_string())?;
    if !(3..=100).contains(&val) {
        return Err("Elige 0 (desactivado) o un límite entre 3 y 100 intentos.".to_string());
    }
    Ok(val)
}

fn expand_tilde(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}
