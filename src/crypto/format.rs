use thiserror::Error;

pub const MAGIC: [u8; 4] = *b"BLKP";
pub const FORMAT_VERSION: u16 = 1;
pub const HEADER_LEN: usize = 93;
pub const POLY1305_TAG_LEN: usize = 16;
pub const MIN_DOCUMENT_LEN: usize = HEADER_LEN + POLY1305_TAG_LEN;
/// Upper bound on document size (64 MiB) to protect against OOM DoS on untrusted imports.
pub const MAX_DOCUMENT_LEN: usize = 64 * 1024 * 1024;

pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const VAULT_ID_LEN: usize = 16;

/// Safe KDF bounds to prevent DoS from forged headers while allowing strong parameters.
pub const MIN_M_COST_KIB: u32 = 8 * 1024; // 8 MiB floor (for low-RAM/tests)
pub const MAX_M_COST_KIB: u32 = 1024 * 1024; // 1 GiB ceiling
pub const MIN_T_COST: u32 = 1;
pub const MAX_T_COST: u32 = 32;
pub const MIN_P_COST: u32 = 1;
pub const MAX_P_COST: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FileKind {
    Vault = 1,
    Export = 2,
}

impl FileKind {
    pub fn from_byte(b: u8) -> Result<Self, FormatError> {
        match b {
            1 => Ok(Self::Vault),
            2 => Ok(Self::Export),
            _ => Err(FormatError::InvalidFileKind(b)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// Production OWASP/RFC 9106 recommended Argon2id parameters (64 MiB, 3 iterations, 4 lanes).
    pub const PRODUCTION: Self = Self {
        m_cost_kib: 64 * 1024,
        t_cost: 3,
        p_cost: 4,
    };

    /// Lightweight valid Argon2id parameters strictly for automated tests.
    pub const FAST_TEST: Self = Self {
        m_cost_kib: MIN_M_COST_KIB,
        t_cost: 1,
        p_cost: 1,
    };

    pub fn validate(self) -> Result<(), FormatError> {
        if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib)
            || !(MIN_T_COST..=MAX_T_COST).contains(&self.t_cost)
            || !(MIN_P_COST..=MAX_P_COST).contains(&self.p_cost)
            || self.m_cost_kib < 8 * self.p_cost
        {
            return Err(FormatError::InvalidKdfParams);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentHeader {
    pub version: u16,
    pub kind: FileKind,
    pub vault_id: [u8; VAULT_ID_LEN],
    /// 0 means disabled; >= 3 means self-destruct after this many consecutive failures.
    pub max_failed_attempts: u16,
    pub kdf: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("archivo inválido o truncado")]
    Truncated,
    #[error("archivo demasiado grande para procesarse con seguridad")]
    TooLarge,
    #[error("firma de archivo Blockpass no reconocida")]
    InvalidMagic,
    #[error("versión de formato no soportada ({0})")]
    UnsupportedVersion(u16),
    #[error("tipo de archivo desconocido ({0})")]
    InvalidFileKind(u8),
    #[error("parámetros de KDF fuera de rango seguro")]
    InvalidKdfParams,
    #[error("límite de intentos inválido (use 0 para desactivar o >= 3)")]
    InvalidMaxAttempts,
}

impl DocumentHeader {
    pub fn validate(&self) -> Result<(), FormatError> {
        if self.version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(self.version));
        }
        if self.max_failed_attempts != 0 && self.max_failed_attempts < 3 {
            return Err(FormatError::InvalidMaxAttempts);
        }
        self.kdf.validate()?;
        Ok(())
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_le_bytes());
        buf[6] = self.kind as u8;
        buf[7..23].copy_from_slice(&self.vault_id);
        buf[23..25].copy_from_slice(&self.max_failed_attempts.to_le_bytes());
        buf[25..29].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        buf[29..33].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        buf[33..37].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        buf[37..69].copy_from_slice(&self.salt);
        buf[69..93].copy_from_slice(&self.nonce);
        buf
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        if bytes.len() < HEADER_LEN {
            return Err(FormatError::Truncated);
        }
        if bytes[0..4] != MAGIC {
            return Err(FormatError::InvalidMagic);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != FORMAT_VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let kind = FileKind::from_byte(bytes[6])?;
        let mut vault_id = [0u8; VAULT_ID_LEN];
        vault_id.copy_from_slice(&bytes[7..23]);
        let max_failed_attempts = u16::from_le_bytes([bytes[23], bytes[24]]);
        let m_cost_kib = u32::from_le_bytes([bytes[25], bytes[26], bytes[27], bytes[28]]);
        let t_cost = u32::from_le_bytes([bytes[29], bytes[30], bytes[31], bytes[32]]);
        let p_cost = u32::from_le_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[37..69]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[69..93]);

        let header = Self {
            version,
            kind,
            vault_id,
            max_failed_attempts,
            kdf: KdfParams {
                m_cost_kib,
                t_cost,
                p_cost,
            },
            salt,
            nonce,
        };
        header.validate()?;
        Ok(header)
    }

    pub fn vault_id_hex(&self) -> String {
        encode_hex(&self.vault_id)
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn validate_document_envelope(bytes: &[u8]) -> Result<(DocumentHeader, &[u8], &[u8]), FormatError> {
    if bytes.len() < MIN_DOCUMENT_LEN {
        return Err(FormatError::Truncated);
    }
    if bytes.len() > MAX_DOCUMENT_LEN {
        return Err(FormatError::TooLarge);
    }
    let header = DocumentHeader::parse(&bytes[..HEADER_LEN])?;
    Ok((header, &bytes[..HEADER_LEN], &bytes[HEADER_LEN..]))
}
