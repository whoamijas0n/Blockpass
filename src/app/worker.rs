use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use zeroize::Zeroizing;

use crate::crypto::format::{DocumentHeader, FileKind, KdfParams, SALT_LEN, VAULT_ID_LEN};
use crate::crypto::{
    derive_master_key, open_document, peek_header, random_vault_id, seal_new_document,
    seal_with_key, CryptoError, MasterKey,
};
use crate::domain::VaultPayload;
use crate::storage::attempts::{
    check_attempts_integrity, init_attempts, record_failed_attempt, reset_attempts, FailureOutcome,
};
use crate::storage::backups::{create_encrypted_backup, list_backups, restore_encrypted_backup, BackupInfo};
use crate::storage::{atomic_write_0600, check_and_tighten_permissions, read_regular_file};

pub enum WorkerRequest {
    CreateVault {
        req_id: u64,
        vault_path: PathBuf,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
        max_failed_attempts: u16,
        kdf: KdfParams,
    },
    UnlockVault {
        req_id: u64,
        vault_path: PathBuf,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    },
    SaveVault {
        req_id: u64,
        vault_path: PathBuf,
        header: DocumentHeader,
        master_key: MasterKey,
        payload: VaultPayload,
        create_backup_first: bool,
        success_note: String,
    },
    ExportVault {
        req_id: u64,
        export_path: PathBuf,
        active_username: Zeroizing<String>,
        confirm_password: Zeroizing<String>,
        expected_salt: [u8; SALT_LEN],
        expected_kdf: KdfParams,
        expected_key: MasterKey,
        vault_id: [u8; VAULT_ID_LEN],
        kdf: KdfParams,
        payload: VaultPayload,
    },
    InspectImport {
        req_id: u64,
        import_path: PathBuf,
        username: Zeroizing<String>,
        password: Zeroizing<String>,
    },
    RotateCredentials {
        req_id: u64,
        vault_path: PathBuf,
        old_header: DocumentHeader,
        current_username: Zeroizing<String>,
        current_password: Zeroizing<String>,
        expected_key: MasterKey,
        new_username: Zeroizing<String>,
        new_password: Zeroizing<String>,
        max_failed_attempts: u16,
        kdf: KdfParams,
        payload: VaultPayload,
    },
    RestoreBackup {
        req_id: u64,
        vault_path: PathBuf,
        backup_path: PathBuf,
        expected_vault_id: [u8; VAULT_ID_LEN],
        active_username: Zeroizing<String>,
        current_key: MasterKey,
    },
    Shutdown,
}

pub enum WorkerResponse {
    VaultOpened {
        req_id: u64,
        header: DocumentHeader,
        master_key: MasterKey,
        username: Zeroizing<String>,
        payload: VaultPayload,
        warnings: Vec<String>,
        backups: Vec<BackupInfo>,
        created: bool,
    },
    AuthFailed {
        req_id: u64,
        message: String,
        outcome: Option<FailureOutcome>,
    },
    VaultSaved {
        req_id: u64,
        header: DocumentHeader,
        backups: Vec<BackupInfo>,
        note: String,
    },
    ExportDone {
        req_id: u64,
        path: PathBuf,
        entry_count: usize,
    },
    ImportDecrypted {
        req_id: u64,
        payload: VaultPayload,
    },
    CredentialsRotated {
        req_id: u64,
        header: DocumentHeader,
        master_key: MasterKey,
        new_username: Zeroizing<String>,
        backups: Vec<BackupInfo>,
    },
    BackupRestored {
        req_id: u64,
        header: DocumentHeader,
        payload: Option<VaultPayload>,
        backups: Vec<BackupInfo>,
        requires_relogin: bool,
    },
    OpError {
        req_id: u64,
        message: String,
    },
}

pub struct CryptoWorker {
    tx: Sender<WorkerRequest>,
    rx: Receiver<WorkerResponse>,
    handle: Option<thread::JoinHandle<()>>,
}

impl CryptoWorker {
    pub fn spawn() -> Self {
        let (req_tx, req_rx) = mpsc::channel::<WorkerRequest>();
        let (resp_tx, resp_rx) = mpsc::channel::<WorkerResponse>();

        let handle = thread::Builder::new()
            .name("blockpass-crypto-worker".into())
            .spawn(move || {
                while let Ok(req) = req_rx.recv() {
                    if matches!(req, WorkerRequest::Shutdown) {
                        break;
                    }
                    let resp = handle_request(req);
                    if resp_tx.send(resp).is_err() {
                        break;
                    }
                }
            })
            .expect("failed to spawn crypto worker thread");

        Self {
            tx: req_tx,
            rx: resp_rx,
            handle: Some(handle),
        }
    }

    pub fn send(&self, req: WorkerRequest) -> Result<(), String> {
        self.tx
            .send(req)
            .map_err(|_| "el worker criptográfico no está disponible".into())
    }

    pub fn try_recv(&self) -> Option<WorkerResponse> {
        self.rx.try_recv().ok()
    }
}

impl Drop for CryptoWorker {
    fn drop(&mut self) {
        let _ = self.tx.send(WorkerRequest::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn handle_request(req: WorkerRequest) -> WorkerResponse {
    match req {
        WorkerRequest::CreateVault {
            req_id,
            vault_path,
            username,
            password,
            max_failed_attempts,
            kdf,
        } => {
            let payload = VaultPayload::default();
            let serialized = match serde_json::to_vec(&payload) {
                Ok(b) => Zeroizing::new(b),
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format!("error serializando bóveda: {e}"),
                    }
                }
            };

            let vault_id = random_vault_id();
            let (header, master_key, doc) = match seal_new_document(
                FileKind::Vault,
                vault_id,
                max_failed_attempts,
                kdf,
                &username,
                &password,
                &serialized,
            ) {
                Ok(v) => v,
                Err(e) => {
                    return WorkerResponse::AuthFailed {
                        req_id,
                        message: e.to_string(),
                        outcome: None,
                    }
                }
            };

            if let Err(e) = atomic_write_0600(&vault_path, &doc) {
                return WorkerResponse::AuthFailed {
                    req_id,
                    message: format!("no se pudo crear la bóveda: {e}"),
                    outcome: None,
                };
            }
            let _ = init_attempts(&vault_path, &header.vault_id);
            let backups = list_backups(&vault_path, &header.vault_id).unwrap_or_default();

            WorkerResponse::VaultOpened {
                req_id,
                header,
                master_key,
                username: Zeroizing::new(username.trim().to_string()),
                payload,
                warnings: Vec::new(),
                backups,
                created: true,
            }
        }

        WorkerRequest::UnlockVault {
            req_id,
            vault_path,
            username,
            password,
        } => {
            let mut warnings = Vec::new();
            match check_and_tighten_permissions(&vault_path) {
                Ok(Some(w)) => warnings.push(w),
                Ok(None) => {}
                Err(e) => {
                    return WorkerResponse::AuthFailed {
                        req_id,
                        message: format!("no se pudo abrir la bóveda: {e}"),
                        outcome: None,
                    }
                }
            }

            let raw = match read_regular_file(&vault_path) {
                Ok(b) => b,
                Err(e) => {
                    return WorkerResponse::AuthFailed {
                        req_id,
                        message: format!("no se pudo leer la bóveda: {e}"),
                        outcome: None,
                    }
                }
            };

            let peeked = match peek_header(&raw) {
                Ok(h) => h,
                Err(e) => {
                    return WorkerResponse::AuthFailed {
                        req_id,
                        message: e.to_string(),
                        outcome: None,
                    }
                }
            };

            if let Some(w) = check_attempts_integrity(&vault_path, &peeked) {
                warnings.push(w);
            }

            match open_document(FileKind::Vault, &raw, &username, &password) {
                Ok((header, master_key, plaintext)) => {
                    let mut payload: VaultPayload = match serde_json::from_slice(&plaintext) {
                        Ok(p) => p,
                        Err(_) => {
                            return WorkerResponse::AuthFailed {
                                req_id,
                                message: "bóveda descifrada pero con estructura interna dañada".into(),
                                outcome: None,
                            }
                        }
                    };
                    payload.sanitize_untrusted();
                    let _ = reset_attempts(&vault_path, &header.vault_id);
                    let backups = list_backups(&vault_path, &header.vault_id).unwrap_or_default();

                    WorkerResponse::VaultOpened {
                        req_id,
                        header,
                        master_key,
                        username: Zeroizing::new(username.trim().to_string()),
                        payload,
                        warnings,
                        backups,
                        created: false,
                    }
                }
                Err(CryptoError::AuthenticationFailed) => {
                    let outcome = record_failed_attempt(
                        &vault_path,
                        &peeked.vault_id,
                        peeked.max_failed_attempts,
                    )
                    .ok();
                    let msg = match &outcome {
                        Some(FailureOutcome::SelfDestructed { wiped_files }) => format!(
                            "Límite de intentos alcanzado. Se eliminaron permanentemente la bóveda y todos sus respaldos locales ({wiped_files} archivos)."
                        ),
                        Some(FailureOutcome::Remaining {
                            failed,
                            max_attempts,
                            ..
                        }) if *max_attempts > 0 => {
                            let left = u32::from(*max_attempts).saturating_sub(*failed);
                            format!(
                                "Credenciales inválidas o archivo dañado. Quedan {left} intento(s) antes de borrar la bóveda."
                            )
                        }
                        _ => "Credenciales inválidas o archivo dañado.".into(),
                    };
                    WorkerResponse::AuthFailed {
                        req_id,
                        message: msg,
                        outcome,
                    }
                }
                Err(e) => WorkerResponse::AuthFailed {
                    req_id,
                    message: e.to_string(),
                    outcome: None,
                },
            }
        }

        WorkerRequest::SaveVault {
            req_id,
            vault_path,
            header,
            master_key,
            payload,
            create_backup_first,
            success_note,
        } => {
            if create_backup_first {
                let _ = create_encrypted_backup(&vault_path, &header.vault_id);
            }

            let serialized = match serde_json::to_vec(&payload) {
                Ok(b) => Zeroizing::new(b),
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format!("error serializando bóveda: {e}"),
                    }
                }
            };

            let (new_header, doc) = match seal_with_key(
                FileKind::Vault,
                header.vault_id,
                header.max_failed_attempts,
                header.kdf,
                header.salt,
                &master_key,
                &serialized,
            ) {
                Ok(v) => v,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format!("error cifrando bóveda: {e}"),
                    }
                }
            };

            if let Err(e) = atomic_write_0600(&vault_path, &doc) {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("error guardando bóveda: {e}"),
                };
            }

            // Ensure attempt file exists if self-destruct is enabled.
            if new_header.max_failed_attempts > 0 {
                let _ = reset_attempts(&vault_path, &new_header.vault_id);
            }

            let backups = list_backups(&vault_path, &new_header.vault_id).unwrap_or_default();
            WorkerResponse::VaultSaved {
                req_id,
                header: new_header,
                backups,
                note: success_note,
            }
        }

        WorkerRequest::ExportVault {
            req_id,
            export_path,
            active_username,
            confirm_password,
            expected_salt,
            expected_kdf,
            expected_key,
            vault_id,
            kdf,
            payload,
        } => {
            // Re-authenticate against active vault key before exporting.
            let check_key = match derive_master_key(
                &active_username,
                &confirm_password,
                &expected_salt,
                expected_kdf,
            ) {
                Ok(k) => k,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: e.to_string(),
                    }
                }
            };
            if !check_key.ct_eq(&expected_key) {
                return WorkerResponse::OpError {
                    req_id,
                    message: "La contraseña maestra de confirmación no coincide.".into(),
                };
            }

            let entry_count = payload.entries.len();
            let serialized = match serde_json::to_vec(&payload) {
                Ok(b) => Zeroizing::new(b),
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format!("error serializando exportación: {e}"),
                    }
                }
            };

            let (_, _, doc) = match seal_new_document(
                FileKind::Export,
                vault_id,
                0,
                kdf,
                &active_username,
                &confirm_password,
                &serialized,
            ) {
                Ok(v) => v,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format!("error cifrando exportación: {e}"),
                    }
                }
            };

            if let Err(e) = atomic_write_0600(&export_path, &doc) {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("no se pudo escribir el archivo exportado: {e}"),
                };
            }

            WorkerResponse::ExportDone {
                req_id,
                path: export_path,
                entry_count,
            }
        }

        WorkerRequest::InspectImport {
            req_id,
            import_path,
            username,
            password,
        } => {
            let raw = match read_regular_file(&import_path) {
                Ok(b) => b,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format!("no se pudo leer el archivo a importar: {e}"),
                    }
                }
            };

            // Accept Export files (.bpe) and also allow importing a Blockpass Vault (.bpv) explicitly if needed?
            // Strictly enforce FileKind::Export so .bpv cannot be confused with .bpe unless valid export!
            match open_document(FileKind::Export, &raw, &username, &password) {
                Ok((_, _, plaintext)) => {
                    let mut payload: VaultPayload = match serde_json::from_slice(&plaintext) {
                        Ok(p) => p,
                        Err(_) => {
                            return WorkerResponse::OpError {
                                req_id,
                                message: "archivo exportado con contenido interno inválido".into(),
                            }
                        }
                    };
                    payload.sanitize_untrusted();
                    WorkerResponse::ImportDecrypted { req_id, payload }
                }
                Err(CryptoError::WrongFileKind) => WorkerResponse::OpError {
                    req_id,
                    message: "El archivo no es una exportación cifrada de Blockpass (.bpe).".into(),
                },
                Err(CryptoError::AuthenticationFailed) => WorkerResponse::OpError {
                    req_id,
                    message: "Credenciales del archivo exportado inválidas o archivo alterado.".into(),
                },
                Err(e) => WorkerResponse::OpError {
                    req_id,
                    message: e.to_string(),
                },
            }
        }

        WorkerRequest::RotateCredentials {
            req_id,
            vault_path,
            old_header,
            current_username,
            current_password,
            expected_key,
            new_username,
            new_password,
            max_failed_attempts,
            kdf,
            payload,
        } => {
            let verify_key = match derive_master_key(
                &current_username,
                &current_password,
                &old_header.salt,
                old_header.kdf,
            ) {
                Ok(k) => k,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: e.to_string(),
                    }
                }
            };
            if !verify_key.ct_eq(&expected_key) {
                return WorkerResponse::OpError {
                    req_id,
                    message: "La contraseña actual no es correcta.".into(),
                };
            }

            let _ = create_encrypted_backup(&vault_path, &old_header.vault_id);

            let serialized = match serde_json::to_vec(&payload) {
                Ok(b) => Zeroizing::new(b),
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format!("error serializando bóveda: {e}"),
                    }
                }
            };

            let (new_header, new_key, doc) = match seal_new_document(
                FileKind::Vault,
                old_header.vault_id,
                max_failed_attempts,
                kdf,
                &new_username,
                &new_password,
                &serialized,
            ) {
                Ok(v) => v,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: e.to_string(),
                    }
                }
            };

            if let Err(e) = atomic_write_0600(&vault_path, &doc) {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("no se pudo guardar la bóveda re-cifrada: {e}"),
                };
            }
            let _ = reset_attempts(&vault_path, &new_header.vault_id);
            let backups = list_backups(&vault_path, &new_header.vault_id).unwrap_or_default();

            WorkerResponse::CredentialsRotated {
                req_id,
                header: new_header,
                master_key: new_key,
                new_username: Zeroizing::new(new_username.trim().to_string()),
                backups,
            }
        }

        WorkerRequest::RestoreBackup {
            req_id,
            vault_path,
            backup_path,
            expected_vault_id,
            active_username: _,
            current_key,
        } => {
            if let Err(e) = restore_encrypted_backup(&backup_path, &vault_path, &expected_vault_id) {
                return WorkerResponse::OpError {
                    req_id,
                    message: format!("no se pudo restaurar el respaldo: {e}"),
                };
            }
            let raw = match read_regular_file(&vault_path) {
                Ok(b) => b,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: format!("error leyendo bóveda restaurada: {e}"),
                    }
                }
            };
            let header = match peek_header(&raw) {
                Ok(h) => h,
                Err(e) => {
                    return WorkerResponse::OpError {
                        req_id,
                        message: e.to_string(),
                    }
                }
            };

            // Try decrypting with the active MasterKey directly via seal/open check:
            // If backup was encrypted with same salt & key, we can decrypt immediately without relogin.
            let backups = list_backups(&vault_path, &header.vault_id).unwrap_or_default();
            if let Ok(mut payload) = try_decrypt_vault_with_key(&raw, &current_key) {
                payload.sanitize_untrusted();
                WorkerResponse::BackupRestored {
                    req_id,
                    header,
                    payload: Some(payload),
                    backups,
                    requires_relogin: false,
                }
            } else {
                // Backup was from before a credential rotation; require login with that backup's credentials.
                WorkerResponse::BackupRestored {
                    req_id,
                    header,
                    payload: None,
                    backups,
                    requires_relogin: true,
                }
            }
        }

        WorkerRequest::Shutdown => unreachable!(),
    }
}

fn try_decrypt_vault_with_key(raw: &[u8], master_key: &MasterKey) -> Result<VaultPayload, ()> {
    use chacha20poly1305::{
        aead::{Aead, KeyInit, Payload},
        XChaCha20Poly1305, XNonce,
    };
    let (header, aad, ciphertext) =
        crate::crypto::format::validate_document_envelope(raw).map_err(|_| ())?;
    if header.kind != FileKind::Vault {
        return Err(());
    }
    // Derive subkey using open_with_key helper.
    let subkey = crate::crypto::derive_vault_subkey_for_restore(master_key);
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let xnonce = XNonce::from_slice(&header.nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                xnonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| ())?,
    );
    serde_json::from_slice(&plaintext).map_err(|_| ())
}
