use std::fs;
use std::path::{Path, PathBuf};

use crate::crypto::format::encode_hex;
use crate::crypto::peek_header;
use crate::storage::{
    atomic_write_0600, backups_dir_for, ensure_secure_dir, hardening::secure_wipe_file,
    read_regular_file, StorageError,
};

pub const MAX_BACKUPS_PER_VAULT: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    pub path: PathBuf,
    pub timestamp_unix: i64,
    pub size_bytes: u64,
}

/// Creates a rotated encrypted backup snapshot of the current vault bytes on disk.
pub fn create_encrypted_backup(
    vault_path: &Path,
    vault_id: &[u8; 16],
) -> Result<Option<PathBuf>, StorageError> {
    if !vault_path.exists() {
        return Ok(None);
    }
    let raw = read_regular_file(vault_path)?;
    let dir = backups_dir_for(vault_path);
    ensure_secure_dir(&dir)?;

    let prefix = encode_hex(vault_id);
    let now_ms = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
    let filename = format!("{prefix}.{now_ms}.bak");
    let dest = dir.join(filename);

    atomic_write_0600(&dest, &raw)?;
    prune_old_backups(vault_path, vault_id)?;
    Ok(Some(dest))
}

/// Lists encrypted backups belonging to `vault_id`, sorted newest first.
pub fn list_backups(vault_path: &Path, vault_id: &[u8; 16]) -> Result<Vec<BackupInfo>, StorageError> {
    let dir = backups_dir_for(vault_path);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let prefix = format!("{}.", encode_hex(vault_id));
    let mut items = Vec::new();

    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(&prefix) || !name.ends_with(".bak") {
            continue;
        }
        let middle = &name[prefix.len()..name.len() - 4];
        let ts_ms = middle.parse::<i128>().unwrap_or(0);
        let size_bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        items.push(BackupInfo {
            path,
            timestamp_unix: (ts_ms / 1000) as i64,
            size_bytes,
        });
    }

    // Sort newest first by filename timestamp descending.
    items.sort_by(|a, b| b.path.cmp(&a.path));
    Ok(items)
}

fn prune_old_backups(vault_path: &Path, vault_id: &[u8; 16]) -> Result<(), StorageError> {
    let items = list_backups(vault_path, vault_id)?;
    if items.len() > MAX_BACKUPS_PER_VAULT {
        for old in &items[MAX_BACKUPS_PER_VAULT..] {
            let _ = secure_wipe_file(&old.path);
        }
    }
    Ok(())
}

/// Restores an encrypted backup after validating its BLKP header and matching `vault_id`.
pub fn restore_encrypted_backup(
    backup_path: &Path,
    vault_path: &Path,
    expected_vault_id: &[u8; 16],
) -> Result<(), StorageError> {
    let bytes = read_regular_file(backup_path)?;
    let header = peek_header(&bytes).map_err(|e| StorageError::InvalidBackup(e.to_string()))?;
    if &header.vault_id != expected_vault_id {
        return Err(StorageError::InvalidBackup(
            "el respaldo pertenece a una bóveda distinta".into(),
        ));
    }
    atomic_write_0600(vault_path, &bytes)?;
    Ok(())
}

/// Securely destroys ALL encrypted backups associated with `vault_id` (used on self-destruct).
pub fn wipe_all_backups_for_vault(
    vault_path: &Path,
    vault_id: &[u8; 16],
) -> Result<usize, StorageError> {
    let items = list_backups(vault_path, vault_id)?;
    let mut wiped = 0usize;
    for item in items {
        if secure_wipe_file(&item.path).is_ok() {
            wiped += 1;
        }
    }
    Ok(wiped)
}
