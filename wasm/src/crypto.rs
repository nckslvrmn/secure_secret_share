//! Randomness, key derivation and authenticated encryption.
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;

pub(crate) const NONCE_SIZE: usize = 24;
pub(crate) const SALT_SIZE: usize = 16;
pub(crate) const HEADER_SIZE: usize = 16;
pub(crate) const PASSPHRASE_LENGTH: usize = 32;
pub(crate) const KEY_SIZE: usize = 32;
pub(crate) const ARGON2_M_COST: u32 = 65536;
pub(crate) const ARGON2_T_COST: u32 = 2;
pub(crate) const ARGON2_P_COST: u32 = 1;

pub(crate) fn rand_bytes(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).expect("getrandom failed");
    bytes
}

pub(crate) fn rand_string(length: usize) -> String {
    const CHARS: &[u8] =
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&*+-=?@_~";
    const CHAR_LEN: usize = CHARS.len(); // 75
    const ACCEPT_BELOW: usize = (256 / CHAR_LEN) * CHAR_LEN; // 225

    let mut result = Vec::with_capacity(length);
    while result.len() < length {
        let mut buf = vec![0u8; (length - result.len()) * 2];
        getrandom::fill(&mut buf).expect("getrandom failed");
        for b in buf {
            if (b as usize) < ACCEPT_BELOW {
                result.push(CHARS[b as usize % CHAR_LEN] as char);
                if result.len() == length {
                    break;
                }
            }
        }
    }
    result.into_iter().collect()
}

pub(crate) fn derive_keys(passphrase: &str, salt: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, Some(KEY_SIZE))
        .expect("invalid argon2 params");
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut root = vec![0u8; KEY_SIZE];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut root)
        .expect("argon2 failed");

    let hk = Hkdf::<Sha256>::new(Some(salt), &root);
    let mut enc_key = vec![0u8; KEY_SIZE];
    let mut auth_key = vec![0u8; KEY_SIZE];
    hk.expand(b"whisper-encryption-v1", &mut enc_key)
        .expect("hkdf expand failed");
    hk.expand(b"whisper-auth-v1", &mut auth_key)
        .expect("hkdf expand failed");

    (enc_key, auth_key)
}

pub(crate) fn xchacha_encrypt(
    passphrase: &str,
    nonce: &[u8],
    salt: &[u8],
    header: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, String> {
    let (enc_key, _) = derive_keys(passphrase, salt);
    let cipher = XChaCha20Poly1305::new_from_slice(&enc_key).expect("key is 32 bytes");
    let nonce = XNonce::try_from(nonce).map_err(|_| "invalid nonce length".to_string())?;
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: data,
                aad: header,
            },
        )
        .map_err(|e| e.to_string())
}

pub(crate) fn xchacha_decrypt(
    passphrase: &str,
    nonce: &[u8],
    salt: &[u8],
    header: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, String> {
    let (enc_key, _) = derive_keys(passphrase, salt);
    let cipher = XChaCha20Poly1305::new_from_slice(&enc_key).expect("key is 32 bytes");
    let nonce = XNonce::try_from(nonce).map_err(|_| "invalid nonce length".to_string())?;
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: data,
                aad: header,
            },
        )
        .map_err(|e| e.to_string())
}

pub(crate) fn hash_password_internal(password: &str, salt: &[u8]) -> String {
    let (_, auth_key) = derive_keys(password, salt);
    hex::encode(auth_key)
}

/// Values shared by a secret's content and its optional file metadata.
pub(crate) struct Secret {
    pub passphrase: String,
    pub nonce: Vec<u8>,
    pub salt: Vec<u8>,
    pub header: Vec<u8>,
}

impl Secret {
    /// Generate a fresh passphrase and nonce for each payload.
    pub fn encrypt(data: &[u8]) -> Result<(Self, Vec<u8>), String> {
        let secret = Self {
            passphrase: rand_string(PASSPHRASE_LENGTH),
            nonce: rand_bytes(NONCE_SIZE),
            salt: rand_bytes(SALT_SIZE),
            header: rand_bytes(HEADER_SIZE),
        };
        let ciphertext = xchacha_encrypt(
            &secret.passphrase,
            &secret.nonce,
            &secret.salt,
            &secret.header,
            data,
        )?;
        Ok((secret, ciphertext))
    }

    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>, String> {
        xchacha_decrypt(
            &self.passphrase,
            &self.nonce,
            &self.salt,
            &self.header,
            data,
        )
    }

    pub fn encrypt_metadata(&self, name: &str, content_type: &str) -> Result<Vec<u8>, String> {
        let metadata = serde_json::json!({"file_name":name, "file_type":content_type}).to_string();
        // Metadata gets an independent nonce, prepended to its ciphertext.
        let mut blob = rand_bytes(NONCE_SIZE);
        let encrypted = xchacha_encrypt(
            &self.passphrase,
            &blob,
            &self.salt,
            &self.header,
            metadata.as_bytes(),
        )?;
        blob.extend_from_slice(&encrypted);
        Ok(blob)
    }

    pub fn decrypt_metadata(&self, blob: &[u8]) -> Result<(String, String), String> {
        if blob.len() <= NONCE_SIZE {
            return Err("Encrypted metadata too short".into());
        }
        let (nonce, ciphertext) = blob.split_at(NONCE_SIZE);
        let bytes = xchacha_decrypt(
            &self.passphrase,
            nonce,
            &self.salt,
            &self.header,
            ciphertext,
        )
        .map_err(|e| format!("Metadata decryption failed: {e}"))?;
        let metadata: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| "Invalid metadata")?;
        Ok((
            metadata["file_name"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            metadata["file_type"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
        ))
    }
}
