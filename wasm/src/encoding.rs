//! URL-safe wire encoding and the salt-prefixed display passphrase.
use crate::crypto::{NONCE_SIZE, SALT_SIZE, Secret};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;

// URL_SAFE (padded) base64 of SALT_SIZE bytes = ceil(16/3)*4 = 24 chars.
// The display passphrase is b64(salt) || random_chars, split at this boundary.
pub(crate) const SALT_B64_LEN: usize = 24;

pub(crate) fn b64e(data: &[u8]) -> String {
    URL_SAFE.encode(data)
}

pub(crate) fn b64d(data: &str) -> Result<Vec<u8>, String> {
    URL_SAFE
        .decode(data)
        .map_err(|e| format!("base64 decode: {e}"))
}

pub(crate) fn display_passphrase(salt: &[u8], passphrase: &str) -> String {
    let encoded = b64e(salt);
    debug_assert_eq!(encoded.len(), SALT_B64_LEN);
    format!("{encoded}{passphrase}")
}

pub(crate) fn decode_secret(
    passphrase: String,
    nonce: &str,
    salt: &str,
    header: &str,
) -> Result<Secret, &'static str> {
    let nonce = b64d(nonce).map_err(|_| "Invalid nonce")?;
    if nonce.len() != NONCE_SIZE {
        return Err("Invalid nonce length");
    }
    let salt = b64d(salt).map_err(|_| "Invalid salt")?;
    if salt.len() != SALT_SIZE {
        return Err("Invalid salt length");
    }
    let header = b64d(header).map_err(|_| "Invalid header")?;
    Ok(Secret {
        passphrase,
        nonce,
        salt,
        header,
    })
}
