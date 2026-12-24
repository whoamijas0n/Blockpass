use data_encoding::BASE32;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::CryptoError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    pub secret_base32: String,
    #[zeroize(skip)]
    pub digits: u32,
    #[zeroize(skip)]
    pub period: u64,
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

impl std::fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret_base32", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .field("issuer", &self.issuer)
            .field("account", &self.account)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub remaining_secs: u64,
    pub period: u64,
}

impl TotpCode {
    pub fn formatted(&self) -> String {
        if self.code.len() == 6 {
            format!("{} {}", &self.code[..3], &self.code[3..])
        } else if self.code.len() == 8 {
            format!("{} {}", &self.code[..4], &self.code[4..])
        } else {
            self.code.clone()
        }
    }
}

/// Parses either a full `otpauth://totp/...` URI or a raw Base32 secret string.
pub fn parse_totp_input(input: &str) -> Result<TotpConfig, CryptoError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(CryptoError::InvalidTotp("secreto vacío".into()));
    }

    if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        parse_otpauth_uri(trimmed)
    } else {
        let normalized = normalize_base32(trimmed)?;
        // Validate it actually decodes cleanly.
        let _ = decode_base32_secret(&normalized)?;
        Ok(TotpConfig {
            secret_base32: normalized,
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
            issuer: None,
            account: None,
        })
    }
}

fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig, CryptoError> {
    let rest = uri
        .strip_prefix("otpauth://")
        .or_else(|| uri.strip_prefix("OTPAUTH://"))
        .ok_or_else(|| CryptoError::InvalidTotp("esquema otpauth inválido".into()))?;

    let (kind, after_kind) = rest
        .split_once('/')
        .ok_or_else(|| CryptoError::InvalidTotp("falta tipo TOTP en URI".into()))?;

    if !kind.eq_ignore_ascii_case("totp") {
        return Err(CryptoError::InvalidTotp(format!(
            "solo se soporta TOTP (recibido: {kind})"
        )));
    }

    let (label_raw, query) = after_kind
        .split_once('?')
        .ok_or_else(|| CryptoError::InvalidTotp("falta sección de parámetros (?secret=...)".into()))?;

    let label = percent_decode(label_raw);
    let (mut issuer, account) = if let Some((iss, acc)) = label.split_once(':') {
        (Some(iss.trim().to_string()), Some(acc.trim().to_string()))
    } else if !label.trim().is_empty() {
        (None, Some(label.trim().to_string()))
    } else {
        (None, None)
    };

    let mut secret_opt: Option<String> = None;
    let mut digits: u32 = 6;
    let mut period: u64 = 30;
    let mut algorithm = TotpAlgorithm::Sha1;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let val = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret_opt = Some(val),
            "digits" => {
                digits = val
                    .parse::<u32>()
                    .map_err(|_| CryptoError::InvalidTotp("parámetro digits inválido".into()))?;
            }
            "period" => {
                period = val
                    .parse::<u64>()
                    .map_err(|_| CryptoError::InvalidTotp("parámetro period inválido".into()))?;
            }
            "algorithm" => {
                algorithm = match val.to_ascii_uppercase().as_str() {
                    "SHA1" | "SHA-1" => TotpAlgorithm::Sha1,
                    "SHA256" | "SHA-256" => TotpAlgorithm::Sha256,
                    "SHA512" | "SHA-512" => TotpAlgorithm::Sha512,
                    other => {
                        return Err(CryptoError::InvalidTotp(format!(
                            "algoritmo no soportado: {other}"
                        )))
                    }
                };
            }
            "issuer" if !val.trim().is_empty() => issuer = Some(val.trim().to_string()),
            _ => {}
        }
    }

    if digits != 6 && digits != 8 {
        return Err(CryptoError::InvalidTotp("digits debe ser 6 u 8".into()));
    }
    if !(15..=120).contains(&period) {
        return Err(CryptoError::InvalidTotp(
            "period debe estar entre 15 y 120 segundos".into(),
        ));
    }

    let raw_secret = secret_opt
        .ok_or_else(|| CryptoError::InvalidTotp("falta el parámetro secret".into()))?;
    let normalized = normalize_base32(&raw_secret)?;
    let _ = decode_base32_secret(&normalized)?;

    Ok(TotpConfig {
        secret_base32: normalized,
        digits,
        period,
        algorithm,
        issuer,
        account,
    })
}

fn normalize_base32(raw: &str) -> Result<String, CryptoError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let stripped = cleaned.trim_end_matches('=');
    if stripped.len() < 8 {
        return Err(CryptoError::InvalidTotp(
            "el secreto Base32 es demasiado corto".into(),
        ));
    }
    if !stripped
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
    {
        return Err(CryptoError::InvalidTotp(
            "el secreto contiene caracteres Base32 inválidos".into(),
        ));
    }
    Ok(stripped.to_string())
}

fn decode_base32_secret(secret_base32: &str) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let rem = secret_base32.len() % 8;
    let padded = if rem == 0 {
        Zeroizing::new(secret_base32.to_string())
    } else {
        let mut s = secret_base32.to_string();
        for _ in 0..(8 - rem) {
            s.push('=');
        }
        Zeroizing::new(s)
    };
    let bytes = BASE32
        .decode(padded.as_bytes())
        .map_err(|_| CryptoError::InvalidTotp("no se pudo decodificar Base32".into()))?;
    if bytes.is_empty() {
        return Err(CryptoError::InvalidTotp("secreto vacío".into()));
    }
    Ok(Zeroizing::new(bytes))
}

/// Generates an RFC 6238 TOTP code for the given Unix timestamp in seconds.
pub fn generate_totp(config: &TotpConfig, unix_secs: u64) -> Result<TotpCode, CryptoError> {
    if config.period == 0 || (config.digits != 6 && config.digits != 8) {
        return Err(CryptoError::InvalidTotp("parámetros TOTP inválidos".into()));
    }
    let key = decode_base32_secret(&config.secret_base32)?;
    let counter = unix_secs / config.period;
    let remaining_secs = config.period - (unix_secs % config.period);
    let code = generate_hotp_raw(&key, counter, config.digits, config.algorithm)?;
    Ok(TotpCode {
        code,
        remaining_secs,
        period: config.period,
    })
}

/// Lower-level RFC 6238 generator operating on raw key bytes (useful for official RFC test vectors).
pub fn generate_hotp_raw(
    key: &[u8],
    counter: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> Result<String, CryptoError> {
    let msg = counter.to_be_bytes();
    let digest: Zeroizing<Vec<u8>> = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidTotp("clave HMAC inválida".into()))?;
            mac.update(&msg);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidTotp("clave HMAC inválida".into()))?;
            mac.update(&msg);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key)
                .map_err(|_| CryptoError::InvalidTotp("clave HMAC inválida".into()))?;
            mac.update(&msg);
            Zeroizing::new(mac.finalize().into_bytes().to_vec())
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    let modulo = 10u32.pow(digits);
    let otp = binary % modulo;
    Ok(format!("{otp:0width$}", width = digits as usize))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
