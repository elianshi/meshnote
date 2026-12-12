use anyhow::{anyhow, Result};
use base64::Engine as _;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use hmac::{Hmac, Mac};
use sha1::Sha1;

// ---------------------------------------------------------------------------
// Base32 decode (RFC 4648)
// ---------------------------------------------------------------------------

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_decode(input: &str) -> Result<Vec<u8>> {
    let cleaned: Vec<u8> = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase() as u8)
        .collect();

    for &b in &cleaned {
        if !BASE32_ALPHABET.contains(&b) {
            return Err(anyhow!("invalid base32 character"));
        }
    }
    if cleaned.is_empty() {
        return Ok(vec![]);
    }

    let mut output = Vec::with_capacity(cleaned.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for &ch in &cleaned {
        let val: u32 = BASE32_ALPHABET
            .iter()
            .position(|&x| x == ch)
            .ok_or_else(|| anyhow!("invalid base32 character"))? as u32;
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            output.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// TOTP (RFC 6238)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            _ => Err(anyhow!("unsupported algorithm: {}", s)),
        }
    }
}

/// Compute a TOTP code for the given secret bytes, timestamp, and parameters.
pub fn totp_generate(
    secret: &[u8],
    timestamp: u64,
    period: u32,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> Result<String> {
    if period == 0 {
        return Err(anyhow!("period must be > 0"));
    }
    if !(6..=8).contains(&digits) {
        return Err(anyhow!("digits must be 6-8"));
    }
    if secret.is_empty() {
        return Err(anyhow!("secret must not be empty"));
    }

    let counter = timestamp / period as u64;
    let counter_bytes = counter.to_be_bytes();

    let hmac_result = match algorithm {
        TotpAlgorithm::Sha1 => {
            type H = Hmac<Sha1>;
            let mut mac = <H as Mac>::new_from_slice(secret)
                .map_err(|_| anyhow!("HMAC-SHA1 init failed"))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            type H = Hmac<sha2::Sha256>;
            let mut mac = <H as Mac>::new_from_slice(secret)
                .map_err(|_| anyhow!("HMAC-SHA256 init failed"))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            type H = Hmac<sha2::Sha512>;
            let mut mac = <H as Mac>::new_from_slice(secret)
                .map_err(|_| anyhow!("HMAC-SHA512 init failed"))?;
            mac.update(&counter_bytes);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (hmac_result[hmac_result.len() - 1] & 0x0F) as usize;
    let truncated = ((hmac_result[offset] as u32 & 0x7F) << 24)
        | ((hmac_result[offset + 1] as u32) << 16)
        | ((hmac_result[offset + 2] as u32) << 8)
        | (hmac_result[offset + 3] as u32);

    let modulus = 10u32.pow(digits);
    let otp = truncated % modulus;

    Ok(format!("{:0>width$}", otp, width = digits as usize))
}

/// Get the remaining seconds in the current TOTP period.
pub fn totp_period_remaining(timestamp: u64, period: u32) -> u32 {
    period - (timestamp % period as u64) as u32
}

// ---------------------------------------------------------------------------
// otpauth:// URI parser
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct OtpauthParams {
    pub label: String,
    pub issuer: Option<String>,
    pub secret: String,
    pub digits: Option<u32>,
    pub period: Option<u32>,
    pub algorithm: Option<TotpAlgorithm>,
}

pub fn parse_otpauth_uri(uri: &str) -> Result<OtpauthParams> {
    let uri = uri.trim();
    let rest = uri
        .strip_prefix("otpauth://totp/")
        .or_else(|| uri.strip_prefix("otpauth://TOTP/"))
        .ok_or_else(|| anyhow!("URI must start with otpauth://totp/"))?;

    let (path_part, query_part) = rest.split_once('?').unwrap_or((rest, ""));

    let label_raw = urldecode(path_part)?;
    let (issuer_from_label, account) = match label_raw.split_once(':') {
        Some((iss, acct)) => (Some(iss.to_string()), acct.to_string()),
        None => (None, label_raw.clone()),
    };

    let mut issuer_param: Option<String> = None;
    let mut secret: Option<String> = None;
    let mut digits: Option<u32> = None;
    let mut period: Option<u32> = None;
    let mut algorithm: Option<TotpAlgorithm> = None;

    if !query_part.is_empty() {
        for pair in query_part.split('&') {
            let (key, val) = pair.split_once('=').unwrap_or((pair, ""));
            let key = urldecode(key)?.to_lowercase();
            let val = urldecode(val)?;
            match key.as_str() {
                "secret" if !val.is_empty() => secret = Some(val),
                "issuer" if !val.is_empty() => issuer_param = Some(val),
                "digits" if !val.is_empty() => {
                    digits = Some(val.parse::<u32>().map_err(|_| anyhow!("invalid digits"))?);
                }
                "period" if !val.is_empty() => {
                    period = Some(val.parse::<u32>().map_err(|_| anyhow!("invalid period"))?);
                }
                "algorithm" if !val.is_empty() => {
                    algorithm = Some(TotpAlgorithm::from_str(&val)?);
                }
                _ => {}
            }
        }
    }

    let secret = secret.ok_or_else(|| anyhow!("URI must contain secret parameter"))?;
    let issuer = issuer_param.or(issuer_from_label);

    Ok(OtpauthParams {
        label: account,
        issuer,
        secret,
        digits,
        period,
        algorithm,
    })
}

fn urldecode(s: &str) -> Result<String> {
    let mut result = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '%' => {
                let mut hex = String::new();
                for _ in 0..2 {
                    match chars.next() {
                        Some(h) => hex.push(h),
                        None => return Err(anyhow!("truncated percent encoding")),
                    }
                }
                let byte = u8::from_str_radix(&hex, 16)
                    .map_err(|_| anyhow!("invalid percent encoding: %{}", hex))?;
                result.push(byte as char);
            }
            '+' => result.push(' '),
            _ => result.push(c),
        }
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// Vault encryption (ChaCha20Poly1305 + HKDF)
// ---------------------------------------------------------------------------

/// Derive a 32-byte encryption key from the vault passphrase and salt using
/// Argon2id. Returns raw bytes ready for ChaCha20Poly1305.
pub fn derive_vault_key(passphrase: &str, salt: &[u8]) -> Result<[u8; 32]> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(
        19_456,  // m_cost in KiB (~19 MiB)
        2,       // t_cost (iterations)
        1,       // p_cost (parallelism)
        Some(32),
    )
    .map_err(|_| anyhow!("argon2 params error"))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut output = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut output)
        .map_err(|_| anyhow!("argon2 derivation failed"))?;
    Ok(output)
}

/// Encrypt plaintext bytes with a ChaCha20Poly1305 key.
/// Returns nonce(12) || ciphertext || tag as a single Vec.
pub fn vault_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    use rand::RngCore;
    let cipher =
        <ChaCha20Poly1305 as KeyInit>::new_from_slice(key).map_err(|_| anyhow!("invalid key"))?;
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| anyhow!("encryption failed"))?;
    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt nonce(12) || ciphertext || tag.
pub fn vault_decrypt(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 12 {
        return Err(anyhow!("ciphertext too short"));
    }
    let cipher =
        <ChaCha20Poly1305 as KeyInit>::new_from_slice(key).map_err(|_| anyhow!("invalid key"))?;
    let nonce = Nonce::from_slice(&data[..12]);
    cipher
        .decrypt(nonce, &data[12..])
        .map_err(|_| anyhow!("decryption failed (wrong key or tampered data)"))
}

/// Base64 encode (standard, with padding)
pub fn b64_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// Base64 decode (standard, with or without padding)
pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| anyhow!("base64 decode error: {}", e))
}

/// Encrypt a UTF-8 string, returning base64 of nonce+ciphertext.
pub fn encrypt_string(key: &[u8; 32], plaintext: &str) -> Result<String> {
    let ct = vault_encrypt(key, plaintext.as_bytes())?;
    Ok(b64_encode(&ct))
}

/// Decrypt base64 of nonce+ciphertext back to UTF-8 string.
pub fn decrypt_string(key: &[u8; 32], encoded: &str) -> Result<String> {
    let data = b64_decode(encoded)?;
    let pt = vault_decrypt(key, &data)?;
    String::from_utf8(pt).map_err(|_| anyhow!("plaintext is not valid UTF-8"))
}


// ---------------------------------------------------------------------------
// TOTP sync payload (carried inside memo channel)
// ---------------------------------------------------------------------------

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpSyncPayload {
    pub id: String,
    pub issuer: Option<String>,
    pub account: Option<String>,
    pub password_enc: Option<String>,
    pub secret_enc: String,
    pub digits: u32,
    pub period: u32,
    pub algorithm: String,
    pub updated_at_ms: i64,
    pub deleted: bool,
    pub tombstone_ts_ms: Option<i64>,
}

pub const TOTP_MEMO_PREFIX: &str = "__totp__:";

pub fn totp_memo_id(entry_id: &str) -> String {
    format!("{}{}", TOTP_MEMO_PREFIX, entry_id)
}

pub fn is_totp_memo(id: &str) -> bool {
    id.starts_with(TOTP_MEMO_PREFIX)
}

pub fn is_totp_item_key(item_key: &str) -> bool {
    item_key.starts_with("memo:__totp__:")
}

/// Encrypt a sync payload, embedding the salt used to derive the key.
/// Format: "salt_b64:encrypted_b64" — the salt is not secret (it only
/// becomes secret when combined with the passphrase).
pub fn encrypt_sync_payload_with_salt(
    key: &[u8; 32],
    salt_b64: &str,
    payload: &TotpSyncPayload,
) -> Result<String> {
    let json = serde_json::to_string(payload)?;
    let encrypted = encrypt_string(key, &json)?;
    Ok(format!("{}:{}", salt_b64, encrypted))
}

/// Result of decrypting a sync payload: the payload and the salt it was
/// encrypted with (so the caller can re-derive a matching key if needed).
pub struct DecryptSyncResult {
    pub payload: TotpSyncPayload,
    pub salt_b64: String,
}

/// Decrypt a sync payload. Returns the payload and the salt from the header.
/// If the key doesn't match the salt that was used at encryption time, the
/// AEAD tag check fails and an error is returned.
pub fn decrypt_sync_payload(key: &[u8; 32], data: &str) -> Result<DecryptSyncResult> {
    let (salt_b64, encrypted_b64) = data.split_once(':')
        .ok_or_else(|| anyhow!("sync payload missing salt header"))?;
    let json = decrypt_string(key, encrypted_b64)?;
    let payload: TotpSyncPayload = serde_json::from_str(&json)
        .map_err(|_| anyhow!("invalid sync payload JSON"))?;
    Ok(DecryptSyncResult { payload, salt_b64: salt_b64.to_string() })
}

/// Convenience: decrypt a sync payload trying multiple candidate keys
/// (derived from the same passphrase with different salts). Returns the
/// first successful decryption along with the salt that worked.
pub fn decrypt_sync_payload_multi(
    passphrase: &str,
    candidate_salts_b64: &[String],
    data: &str,
) -> Result<DecryptSyncResult> {
    let (salt_b64, encrypted_b64) = data.split_once(':')
        .ok_or_else(|| anyhow!("sync payload missing salt header"))?;

    let mut tried = std::collections::HashSet::new();
    for salt_b64_candidate in std::iter::once(salt_b64).chain(candidate_salts_b64.iter().map(|s| s.as_str())) {
        if !tried.insert(salt_b64_candidate) { continue; }
        let salt_bytes = match b64_decode(salt_b64_candidate) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let key = match derive_vault_key(passphrase, &salt_bytes) {
            Ok(k) => k,
            Err(_) => continue,
        };
        let json = match decrypt_string(&key, encrypted_b64) {
            Ok(j) => j,
            Err(_) => continue,
        };
        let payload: TotpSyncPayload = match serde_json::from_str(&json) {
            Ok(p) => p,
            Err(_) => continue,
        };
        return Ok(DecryptSyncResult { payload, salt_b64: salt_b64_candidate.to_string() });
    }

    Err(anyhow!("decryption failed with all candidate salts"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 test vectors (SHA1, 6 digits, 30s period)
    // secret = "12345678901234567890" (ASCII bytes)
    #[test]
    fn test_rfc6238_vectors_8digit() {
        let secret = b"12345678901234567890";
        let vectors = [
            (59u64, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
        ];
        for (ts, expected) in &vectors {
            let code = totp_generate(secret, *ts, 30, 8, TotpAlgorithm::Sha1).unwrap();
            assert_eq!(&code, expected, "8-digit T={}", ts);
        }
    }

    #[test]
    fn test_rfc6238_vectors_6digit() {
        let secret = b"12345678901234567890";
        let vectors = [
            (59u64, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
        ];
        for (ts, expected) in &vectors {
            let code = totp_generate(secret, *ts, 30, 6, TotpAlgorithm::Sha1).unwrap();
            assert_eq!(&code, expected, "6-digit T={}", ts);
        }
    }

    #[test]
    fn test_base32_decode_basic() {
        // RFC 4648 test vector: "JBSWY3DPEE======" decodes to "Hello!"
        // (16 chars without padding = 10 bytes)
        let result = base32_decode("JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(result, b"Hello!\xde\xad\xbe\xef");
    }

    #[test]
    fn test_base32_decode_lowercase_spaces() {
        let result = base32_decode("jbsW Y3Dp ehpk3pxp").unwrap();
        assert_eq!(result, b"Hello!\xde\xad\xbe\xef");
    }

    #[test]
    fn test_base32_decode_empty() {
        let result = base32_decode("").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_base32_decode_invalid() {
        assert!(base32_decode("0189!!!!").is_err());
    }

    #[test]
    fn test_parse_otpauth_uri() {
        let uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30";
        let params = parse_otpauth_uri(uri).unwrap();
        assert_eq!(params.label, "alice");
        assert_eq!(params.issuer.as_deref(), Some("GitHub"));
        assert_eq!(params.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(params.digits, Some(6));
        assert_eq!(params.period, Some(30));
    }

    #[test]
    fn test_parse_otpauth_uri_encoded_label() {
        let uri = "otpauth://totp/My%20Issuer:my%20account?secret=JBSWY3DPEHPK3PXP";
        let params = parse_otpauth_uri(uri).unwrap();
        assert_eq!(params.label, "my account");
        assert_eq!(params.issuer.as_deref(), Some("My Issuer"));
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = [42u8; 32];
        let plaintext = "super-secret-totp-key";
        let encoded = encrypt_string(&key, plaintext).unwrap();
        assert_ne!(encoded, base64::engine::general_purpose::STANDARD.encode(plaintext));
        let decoded = decrypt_string(&key, &encoded).unwrap();
        assert_eq!(decoded, plaintext);
    }

    #[test]
    fn test_decrypt_wrong_key_fails() {
        let key1 = [1u8; 32];
        let key2 = [2u8; 32];
        let encoded = encrypt_string(&key1, "test").unwrap();
        assert!(decrypt_string(&key2, &encoded).is_err());
    }

    #[test]
    fn test_decrypt_tampered_fails() {
        let key = [1u8; 32];
        let encoded = encrypt_string(&key, "test").unwrap();
        let mut bytes = b64_decode(&encoded).unwrap();
        // Tamper with a byte in the ciphertext
        let last = bytes.len() - 1;
        bytes[last] ^= 0xFF;
        let tampered = b64_encode(&bytes);
        assert!(decrypt_string(&key, &tampered).is_err());
    }
}
