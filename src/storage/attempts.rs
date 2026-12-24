use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

use crate::crypto::format::{encode_hex, DocumentHeader};
use crate::storage::{
    atomic_write_0600, attempts_path_for, backups::wipe_all_backups_for_vault,
    hardening::secure_wipe_file, read_regular_file, StorageError,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttemptRecord {
    pub vault_id: String,
    pub failed_attempts: u32,
    pub last_failure_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureOutcome {
    Remaining {
        failed: u32,
        max_attempts: u16,
        backoff_ms: u64,
    },
    SelfDestructed {
        wiped_files: usize,
    },
}

pub fn init_attempts(vault_path: &Path, vault_id: &[u8; 16]) -> Result<(), StorageError> {
    let path = attempts_path_for(vault_path);
    let rec = AttemptRecord {
        vault_id: encode_hex(vault_id),
        failed_attempts: 0,
        last_failure_unix: 0,
    };
    let bytes = serde_json::to_vec(&rec).map_err(|e| StorageError::CorruptState(e.to_string()))?;
    atomic_write_0600(&path, &bytes)
}

pub fn read_attempts(vault_path: &Path, vault_id: &[u8; 16]) -> Option<AttemptRecord> {
    let path = attempts_path_for(vault_path);
    let raw = read_regular_file(&path).ok()?;
    let rec: AttemptRecord = serde_json::from_slice(&raw).ok()?;
    if rec.vault_id == encode_hex(vault_id) {
        Some(rec)
    } else {
        None
    }
}

/// Checks whether a self-destruct-enabled vault is missing its persisted attempts state file.
pub fn check_attempts_integrity(vault_path: &Path, header: &DocumentHeader) -> Option<String> {
    if header.max_failed_attempts == 0 {
        return None;
    }
    let path = attempts_path_for(vault_path);
    if !path.exists() {
        return Some(
            "Aviso: el archivo de contador de intentos fue eliminado externamente.".into(),
        );
    }
    if read_attempts(vault_path, &header.vault_id).is_none() {
        return Some(
            "Aviso: el archivo de contador de intentos fue alterado externamente.".into(),
        );
    }
    None
}

pub fn reset_attempts(vault_path: &Path, vault_id: &[u8; 16]) -> Result<(), StorageError> {
    init_attempts(vault_path, vault_id)
}

/// Persists a failed login attempt atomically with fsync. Triggers irreversible wipe if limit reached.
pub fn record_failed_attempt(
    vault_path: &Path,
    vault_id: &[u8; 16],
    max_attempts: u16,
) -> Result<FailureOutcome, StorageError> {
    let prev = read_attempts(vault_path, vault_id)
        .map(|r| r.failed_attempts)
        .unwrap_or(0);
    let failed = prev.saturating_add(1);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    let rec = AttemptRecord {
        vault_id: encode_hex(vault_id),
        failed_attempts: failed,
        last_failure_unix: now,
    };
    let bytes = serde_json::to_vec(&rec).map_err(|e| StorageError::CorruptState(e.to_string()))?;
    let att_path = attempts_path_for(vault_path);
    atomic_write_0600(&att_path, &bytes)?;

    if max_attempts > 0 && failed >= u32::from(max_attempts) {
        let wiped_files = execute_self_destruct(vault_path, vault_id)?;
        return Ok(FailureOutcome::SelfDestructed { wiped_files });
    }

    // Progressive backoff: 0ms, 1000ms, 2000ms, 4000ms, capped at 8000ms.
    let backoff_ms = match failed {
        0 | 1 => 0,
        2 => 1000,
        3 => 2000,
        4 => 4000,
        _ => 8000,
    };

    Ok(FailureOutcome::Remaining {
        failed,
        max_attempts,
        backoff_ms,
    })
}

/// Permanently wipes the vault, all its encrypted backups, temp files, and the attempt tracker.
pub fn execute_self_destruct(
    vault_path: &Path,
    vault_id: &[u8; 16],
) -> Result<usize, StorageError> {
    let mut wiped = 0usize;

    // 1. Wipe all backups associated with this vault_id first (closes backup bypass).
    wiped += wipe_all_backups_for_vault(vault_path, vault_id)?;

    // 2. Wipe main vault file.
    if vault_path.exists() && secure_wipe_file(vault_path).is_ok() {
        wiped += 1;
    }

    // 3. Wipe attempt counter file.
    let att_path = attempts_path_for(vault_path);
    if att_path.exists() && secure_wipe_file(&att_path).is_ok() {
        wiped += 1;
    }

    // 4. Clean any leftover temp files in vault directory.
    if let Some(parent) = vault_path.parent() {
        if let Ok(entries) = fs::read_dir(parent) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with(".blockpass.tmp.") && secure_wipe_file(&p).is_ok() {
                        wiped += 1;
                    }
                }
            }
        }
    }

    Ok(wiped)
}
