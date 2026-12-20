//! rattle-security: password hashing and signed tokens.
//!
//! **Not audited; built on rattle-crypto, which is not audited either.** Randomness (salts, keys) and the current time
//! are always supplied by the caller: this crate never reads a clock or a random source, which keeps it deterministic
//! and testable, and puts the responsibility for good randomness and a trusted clock where it belongs.
//!
//! * [`hash_password`] / [`verify_password`]: PBKDF2-HMAC-SHA-256 in a self-describing string
//!   `pbkdf2-sha256$ITERATIONS$SALT$HASH` (URL-safe base64 without padding).
//! * [`sign_token`] / [`verify_token`]: `PAYLOAD.TAG` where the tag is HMAC-SHA-256 over the payload and an expiry.

use rattle_crypto::{equal_in_constant_structure, hmac_sha256};

pub const MIN_ITERATIONS: u32 = 10_000;
pub const MIN_SALT_BYTES: usize = 16;
pub const MAX_PASSWORD_BYTES: usize = 1024;

#[derive(Debug, PartialEq)]
pub struct SecurityError(pub &'static str);

/// PBKDF2 with HMAC-SHA-256 (RFC 8018). `dk_len` is the number of output bytes.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut block: u32 = 1;
    while out.len() < dk_len {
        let mut s = salt.to_vec();
        s.extend_from_slice(&block.to_be_bytes());
        let mut u = hmac_sha256(password, &s);
        let mut t = u;
        let mut i = 1;
        while i < iterations {
            u = hmac_sha256(password, &u);
            let mut k = 0;
            while k < 32 { t[k] ^= u[k]; k += 1; }
            i += 1;
        }
        out.extend_from_slice(&t);
        block += 1;
    }
    out.truncate(dk_len);
    out
}

/// Hashes a password with a caller-supplied salt (at least 16 random bytes) and iteration count (at least 10 000).
pub fn hash_password(password: &str, salt: &[u8], iterations: u32) -> Result<String, SecurityError> {
    if password.len() > MAX_PASSWORD_BYTES { return Err(SecurityError("password too long")); }
    if salt.len() < MIN_SALT_BYTES { return Err(SecurityError("salt must be at least 16 bytes")); }
    if iterations < MIN_ITERATIONS { return Err(SecurityError("iteration count below the minimum")); }
    let dk = pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations, 32);
    Ok(format!("pbkdf2-sha256${}${}${}", iterations, rattle_base64::encode_url(salt, false), rattle_base64::encode_url(&dk, false)))
}

/// Checks a password against a stored string. A malformed or weak stored string is an error, never "true".
pub fn verify_password(password: &str, stored: &str) -> Result<bool, SecurityError> {
    if password.len() > MAX_PASSWORD_BYTES { return Ok(false); }
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 || parts[0] != "pbkdf2-sha256" { return Err(SecurityError("unrecognized stored password format")); }
    let iterations: u32 = match parts[1].parse() { Ok(n) => n, Err(_) => return Err(SecurityError("bad iteration count")) };
    if iterations < MIN_ITERATIONS { return Err(SecurityError("stored iteration count is below the minimum")); }
    if iterations > 100_000_000 { return Err(SecurityError("stored iteration count is unreasonably large")); }
    let salt = match rattle_base64::decode_url(parts[2]) { Ok(s) => s, Err(_) => return Err(SecurityError("bad salt")) };
    let want = match rattle_base64::decode_url(parts[3]) { Ok(h) => h, Err(_) => return Err(SecurityError("bad hash")) };
    if salt.len() < MIN_SALT_BYTES || want.len() != 32 { return Err(SecurityError("stored salt or hash has the wrong size")); }
    let got = pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations, 32);
    Ok(equal_in_constant_structure(&got, &want))
}

/// Does the stored hash use fewer iterations than `wanted`? (Then rehash after a successful login.)
pub fn needs_rehash(stored: &str, wanted: u32) -> bool {
    match stored.split('$').nth(1).and_then(|n| n.parse::<u32>().ok()) { Some(n) => n < wanted, None => true }
}

fn token_mac(key: &[u8], purpose: &str, expires_at: u64, payload: &[u8]) -> [u8; 32] {
    // the purpose and the expiry are part of what is authenticated; the length prefix prevents ambiguity
    let mut data: Vec<u8> = Vec::new();
    data.extend_from_slice(&(purpose.len() as u32).to_be_bytes());
    data.extend_from_slice(purpose.as_bytes());
    data.extend_from_slice(&expires_at.to_be_bytes());
    data.extend_from_slice(payload);
    hmac_sha256(key, &data)
}

/// A token for `payload` (any bytes) that is valid until `expires_at` (caller's Unix seconds) for one `purpose`
/// (for example `"session"`, `"password-reset"`). Layout: `base64url(expires_at as 8 bytes || payload) "." base64url(tag)`.
pub fn sign_token(key: &[u8], purpose: &str, expires_at: u64, payload: &[u8]) -> Result<String, SecurityError> {
    if key.len() < 32 { return Err(SecurityError("key must be at least 32 bytes")); }
    if purpose.is_empty() { return Err(SecurityError("purpose must not be empty")); }
    let tag = token_mac(key, purpose, expires_at, payload);
    let mut body = expires_at.to_be_bytes().to_vec();
    body.extend_from_slice(payload);
    Ok(format!("{}.{}", rattle_base64::encode_url(&body, false), rattle_base64::encode_url(&tag, false)))
}

#[derive(Debug, PartialEq)]
pub enum TokenError { Malformed, BadSignature, Expired }

/// Verifies the tag first (constant structure), then the expiry against `now`. Returns the payload.
pub fn verify_token(key: &[u8], purpose: &str, now: u64, token: &str) -> Result<Vec<u8>, TokenError> {
    if key.len() < 32 || purpose.is_empty() || token.len() > 8192 { return Err(TokenError::Malformed); }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 2 { return Err(TokenError::Malformed); }
    let body = rattle_base64::decode_url(parts[0]).map_err(|_| TokenError::Malformed)?;
    let tag = rattle_base64::decode_url(parts[1]).map_err(|_| TokenError::Malformed)?;
    if body.len() < 8 || tag.len() != 32 { return Err(TokenError::Malformed); }
    let mut e = [0u8; 8];
    let mut i = 0;
    while i < 8 { e[i] = body[i]; i += 1; }
    let expires_at = u64::from_be_bytes(e);
    let payload = &body[8..];
    let want = token_mac(key, purpose, expires_at, payload);
    if !equal_in_constant_structure(&want, &tag) { return Err(TokenError::BadSignature); }
    if now >= expires_at { return Err(TokenError::Expired); }
    Ok(payload.to_vec())
}
