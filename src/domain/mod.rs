pub mod sanitize;

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::totp::TotpConfig;
use crate::domain::sanitize::{sanitize_multiline, sanitize_single_line};

pub const CURRENT_SCHEMA_VERSION: u32 = 1;
pub const MAX_PASSWORD_HISTORY: usize = 20;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PasswordHistoryItem {
    pub password: String,
    #[zeroize(skip)]
    pub changed_at: i64,
}

impl fmt::Debug for PasswordHistoryItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryItem")
            .field("password", &"[REDACTED]")
            .field("changed_at", &self.changed_at)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultEntry {
    #[zeroize(skip)]
    pub id: Uuid,
    pub title: String,
    pub username: Option<String>,
    pub password: String,
    pub website: Option<String>,
    pub notes: Option<String>,
    pub tags: Vec<String>,
    #[zeroize(skip)]
    pub favorite: bool,
    pub totp: Option<TotpConfig>,
    pub password_history: Vec<PasswordHistoryItem>,
    #[zeroize(skip)]
    pub created_at: i64,
    #[zeroize(skip)]
    pub updated_at: i64,
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultEntry")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("website", &self.website)
            .field("tags", &self.tags)
            .field("favorite", &self.favorite)
            .field("has_totp", &self.totp.is_some())
            .field("history_len", &self.password_history.len())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct EntryDraft {
    pub title: String,
    pub username: String,
    pub password: String,
    pub website: String,
    pub notes: String,
    pub tags_csv: String,
    pub favorite: bool,
    pub totp: Option<TotpConfig>,
}

impl VaultEntry {
    pub fn from_draft(draft: EntryDraft, now: i64) -> Self {
        let username = clean_opt(&draft.username);
        let website = clean_opt(&draft.website);
        let notes = clean_multiline_opt(&draft.notes);
        let tags = parse_tags_csv(&draft.tags_csv);
        let title = resolve_title(&draft.title, username.as_deref(), website.as_deref());

        Self {
            id: Uuid::new_v4(),
            title,
            username,
            password: draft.password,
            website,
            notes,
            tags,
            favorite: draft.favorite,
            totp: draft.totp,
            password_history: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }

    pub fn apply_draft(&mut self, draft: EntryDraft, now: i64) {
        let username = clean_opt(&draft.username);
        let website = clean_opt(&draft.website);
        let notes = clean_multiline_opt(&draft.notes);
        let tags = parse_tags_csv(&draft.tags_csv);
        let title = resolve_title(&draft.title, username.as_deref(), website.as_deref());

        if self.password != draft.password && !self.password.is_empty() {
            let old = std::mem::replace(&mut self.password, draft.password);
            self.password_history.insert(
                0,
                PasswordHistoryItem {
                    password: old,
                    changed_at: now,
                },
            );
            if self.password_history.len() > MAX_PASSWORD_HISTORY {
                self.password_history.truncate(MAX_PASSWORD_HISTORY);
            }
        } else {
            self.password = draft.password;
        }

        self.title = title;
        self.username = username;
        self.website = website;
        self.notes = notes;
        self.tags = tags;
        self.favorite = draft.favorite;
        self.totp = draft.totp;
        self.updated_at = now;
    }

    pub fn sanitize_untrusted(&mut self) {
        self.title = sanitize_single_line(&self.title).trim().to_string();
        if self.title.is_empty() {
            self.title = "Sin título".into();
        }
        self.username = self
            .username
            .as_deref()
            .and_then(clean_opt);
        self.website = self
            .website
            .as_deref()
            .and_then(clean_opt);
        self.notes = self
            .notes
            .as_deref()
            .and_then(clean_multiline_opt);
        self.tags = self
            .tags
            .iter()
            .map(|t| sanitize_single_line(t).trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        if self.password_history.len() > MAX_PASSWORD_HISTORY {
            self.password_history.truncate(MAX_PASSWORD_HISTORY);
        }
    }

    /// Matches search query against non-secret fields (title, username, website, tags, notes).
    pub fn matches_query(&self, query: &str) -> bool {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return true;
        }
        if let Some(tag_q) = q.strip_prefix('#') {
            if tag_q.is_empty() {
                return !self.tags.is_empty();
            }
            return self.tags.iter().any(|t| t.to_lowercase().contains(tag_q));
        }

        if self.title.to_lowercase().contains(&q) {
            return true;
        }
        if self
            .username
            .as_deref()
            .is_some_and(|u| u.to_lowercase().contains(&q))
        {
            return true;
        }
        if self
            .website
            .as_deref()
            .is_some_and(|w| w.to_lowercase().contains(&q))
        {
            return true;
        }
        if self.tags.iter().any(|t| t.to_lowercase().contains(&q)) {
            return true;
        }
        if self
            .notes
            .as_deref()
            .is_some_and(|n| n.to_lowercase().contains(&q))
        {
            return true;
        }
        false
    }

    pub fn subtitle(&self) -> String {
        if let Some(site) = &self.website {
            return sanitize_single_line(site);
        }
        if let Some(user) = &self.username {
            return sanitize_single_line(user);
        }
        if !self.tags.is_empty() {
            return self
                .tags
                .iter()
                .map(|t| format!("#{t}"))
                .collect::<Vec<_>>()
                .join(" ");
        }
        "Solo contraseña".to_string()
    }

    fn identity_tuple(&self) -> (String, String, String) {
        (
            self.title.trim().to_lowercase(),
            self.username
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_lowercase(),
            self.website
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_lowercase(),
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSettings {
    /// 0 disables auto-lock; otherwise locks vault after N idle minutes.
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: u16,
    /// 0 disables clipboard auto-clear; otherwise clears clipboard after N seconds.
    #[serde(default = "default_clipboard_clear_secs")]
    pub clipboard_clear_secs: u16,
}

fn default_auto_lock_minutes() -> u16 {
    5
}

fn default_clipboard_clear_secs() -> u16 {
    20
}

impl Default for VaultSettings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: default_auto_lock_minutes(),
            clipboard_clear_secs: default_clipboard_clear_secs(),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultPayload {
    #[zeroize(skip)]
    pub schema_version: u32,
    pub entries: Vec<VaultEntry>,
    #[zeroize(skip)]
    #[serde(default)]
    pub settings: VaultSettings,
}

impl Default for VaultPayload {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            entries: Vec::new(),
            settings: VaultSettings::default(),
        }
    }
}

impl fmt::Debug for VaultPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultPayload")
            .field("schema_version", &self.schema_version)
            .field("entries_len", &self.entries.len())
            .field("settings", &self.settings)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportStrategy {
    SkipDuplicates,
    KeepBoth,
    OverwriteExisting,
}

impl ImportStrategy {
    pub fn label(self) -> &'static str {
        match self {
            Self::SkipDuplicates => "Omitir duplicados",
            Self::KeepBoth => "Conservar ambos",
            Self::OverwriteExisting => "Sobrescribir existentes",
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::SkipDuplicates => Self::KeepBoth,
            Self::KeepBoth => Self::OverwriteExisting,
            Self::OverwriteExisting => Self::SkipDuplicates,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportPreview {
    pub total_in_file: usize,
    pub new_entries: usize,
    pub duplicate_entries: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeReport {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
}

impl VaultPayload {
    pub fn sanitize_untrusted(&mut self) {
        for e in &mut self.entries {
            e.sanitize_untrusted();
        }
    }

    pub fn filtered_sorted_ids(&self, query: &str, favorites_only: bool) -> Vec<Uuid> {
        let mut refs: Vec<&VaultEntry> = self
            .entries
            .iter()
            .filter(|e| (!favorites_only || e.favorite) && e.matches_query(query))
            .collect();
        refs.sort_by(|a, b| {
            b.favorite
                .cmp(&a.favorite)
                .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
                .then_with(|| a.id.cmp(&b.id))
        });
        refs.into_iter().map(|e| e.id).collect()
    }

    pub fn find_by_id(&self, id: Uuid) -> Option<&VaultEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    pub fn find_by_id_mut(&mut self, id: Uuid) -> Option<&mut VaultEntry> {
        self.entries.iter_mut().find(|e| e.id == id)
    }

    pub fn remove_by_id(&mut self, id: Uuid) -> Option<VaultEntry> {
        let idx = self.entries.iter().position(|e| e.id == id)?;
        Some(self.entries.remove(idx))
    }

    pub fn preview_import(&self, incoming: &[VaultEntry]) -> ImportPreview {
        let mut duplicates = 0usize;
        for item in incoming {
            if self.find_duplicate_index(item).is_some() {
                duplicates += 1;
            }
        }
        ImportPreview {
            total_in_file: incoming.len(),
            new_entries: incoming.len().saturating_sub(duplicates),
            duplicate_entries: duplicates,
        }
    }

    pub fn merge_import(
        &mut self,
        incoming: Vec<VaultEntry>,
        strategy: ImportStrategy,
        now: i64,
    ) -> MergeReport {
        let mut report = MergeReport {
            added: 0,
            updated: 0,
            skipped: 0,
        };

        for mut item in incoming {
            item.sanitize_untrusted();
            if let Some(existing_idx) = self.find_duplicate_index(&item) {
                match strategy {
                    ImportStrategy::SkipDuplicates => {
                        report.skipped += 1;
                    }
                    ImportStrategy::KeepBoth => {
                        item.id = Uuid::new_v4();
                        item.updated_at = now;
                        self.entries.push(item);
                        report.added += 1;
                    }
                    ImportStrategy::OverwriteExisting => {
                        let existing_id = self.entries[existing_idx].id;
                        item.id = existing_id;
                        item.updated_at = now;
                        self.entries[existing_idx] = item;
                        report.updated += 1;
                    }
                }
            } else {
                if self.entries.iter().any(|e| e.id == item.id) {
                    item.id = Uuid::new_v4();
                }
                self.entries.push(item);
                report.added += 1;
            }
        }

        report
    }

    fn find_duplicate_index(&self, candidate: &VaultEntry) -> Option<usize> {
        let cand_tuple = candidate.identity_tuple();
        self.entries
            .iter()
            .position(|e| e.id == candidate.id || e.identity_tuple() == cand_tuple)
    }
}

pub fn parse_tags_csv(raw: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut tags = Vec::new();
    for part in raw.split(',') {
        let clean = sanitize_single_line(part)
            .trim()
            .trim_start_matches('#')
            .to_string();
        if !clean.is_empty() && seen.insert(clean.to_lowercase()) {
            tags.push(clean);
        }
    }
    tags
}

fn clean_opt(raw: &str) -> Option<String> {
    let s = sanitize_single_line(raw).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn clean_multiline_opt(raw: &str) -> Option<String> {
    let s = sanitize_multiline(raw).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn resolve_title(raw_title: &str, username: Option<&str>, website: Option<&str>) -> String {
    let clean = sanitize_single_line(raw_title).trim().to_string();
    if !clean.is_empty() {
        return clean;
    }
    if let Some(site) = website {
        let host = site
            .strip_prefix("https://")
            .or_else(|| site.strip_prefix("http://"))
            .unwrap_or(site)
            .split('/')
            .next()
            .unwrap_or(site)
            .trim();
        if !host.is_empty() {
            return host.to_string();
        }
    }
    if let Some(user) = username {
        return user.to_string();
    }
    "Sin título".to_string()
}

pub fn format_timestamp_utc(unix: i64) -> String {
    let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(unix) else {
        return "—".into();
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute()
    )
}
