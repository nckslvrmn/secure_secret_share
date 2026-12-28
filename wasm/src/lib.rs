//! Whisper browser cryptography. Only the bindings depend on JavaScript.
mod bindings;
mod crypto;
mod encoding;

pub use bindings::{decrypt_file, decrypt_text, encrypt_file, encrypt_text, hash_password};

#[cfg(test)]
mod tests;
