//! Browser exports and conversion between JavaScript and Rust values.
use crate::crypto::{SALT_SIZE, Secret, hash_password_internal};
use crate::encoding::{b64d, b64e, decode_secret, display_passphrase};
use wasm_bindgen::prelude::*;

pub(crate) fn sanitize_view_count(vc_str: &str) -> i32 {
    let vc: i32 = vc_str.parse().unwrap_or(1);
    if vc <= 0 || vc > 10 { 1 } else { vc }
}

fn sanitize_ttl_days(days_str: &str) -> f64 {
    let ttl: i32 = days_str.parse().unwrap_or(7);
    let ttl = if [1i32, 3, 7, 14, 30].contains(&ttl) {
        ttl
    } else {
        7
    };

    let now_secs = js_sys::Date::now() as i64 / 1000;
    (now_secs + (ttl as i64 * 86400)) as f64
}

fn err_js(msg: &str) -> JsValue {
    let obj = js_sys::Object::new();
    js_sys::Reflect::set(&obj, &JsValue::from_str("error"), &JsValue::from_str(msg)).unwrap();
    obj.into()
}

#[wasm_bindgen(start, private)]
pub fn main() {
    console_error_panic_hook::set_once();
    wasm_bindgen::handler::set_on_abort(wasm_bindgen::handler::schedule_reinit);
}

fn encrypted_fields(
    secret: &Secret,
    view_count: Option<String>,
    ttl_days: Option<String>,
    ttl_timestamp: Option<String>,
) -> js_sys::Object {
    // None for both = "disable TTL" (no expiry). Otherwise resolve to a Unix timestamp.
    let ttl: Option<f64> = if let Some(ref ts) = ttl_timestamp {
        Some(ts.parse().unwrap_or_else(|_| sanitize_ttl_days("7")))
    } else {
        ttl_days.as_ref().map(|days| sanitize_ttl_days(days))
    };

    let password_hash = hash_password_internal(&secret.passphrase, &secret.salt);

    let display_passphrase = display_passphrase(&secret.salt, &secret.passphrase);

    let obj = js_sys::Object::new();
    let s = |k: &str, v: &str| {
        js_sys::Reflect::set(&obj, &JsValue::from_str(k), &JsValue::from_str(v)).unwrap();
    };
    s("passphrase", &display_passphrase);
    s("nonce", &b64e(&secret.nonce));
    s("header", &b64e(&secret.header));
    s("passwordHash", &password_hash);
    if let Some(t) = ttl {
        js_sys::Reflect::set(&obj, &JsValue::from_str("ttl"), &JsValue::from_f64(t)).unwrap();
    }
    if let Some(ref vc) = view_count {
        js_sys::Reflect::set(
            &obj,
            &JsValue::from_str("viewCount"),
            &JsValue::from_f64(sanitize_view_count(vc) as f64),
        )
        .unwrap();
    }
    obj
}

#[wasm_bindgen(js_name = "encryptText")]
pub fn encrypt_text(
    text: String,
    view_count: Option<String>,
    ttl_days: Option<String>,
    ttl_timestamp: Option<String>,
) -> JsValue {
    let (secret, encrypted) = match Secret::encrypt(text.as_bytes()) {
        Ok(d) => d,
        Err(e) => return err_js(&e),
    };
    let obj = encrypted_fields(&secret, view_count, ttl_days, ttl_timestamp);
    js_sys::Reflect::set(&obj, &"encryptedData".into(), &b64e(&encrypted).into()).unwrap();
    obj.into()
}

#[wasm_bindgen(js_name = "encryptFile")]
pub fn encrypt_file(
    file_data: &[u8],
    file_name: String,
    file_type: String,
    view_count: Option<String>,
    ttl_days: Option<String>,
    ttl_timestamp: Option<String>,
) -> JsValue {
    let (secret, encrypted_file) = match Secret::encrypt(file_data) {
        Ok(d) => d,
        Err(e) => return err_js(&e),
    };
    let metadata = match secret.encrypt_metadata(&file_name, &file_type) {
        Ok(d) => d,
        Err(e) => return err_js(&e),
    };
    let obj = encrypted_fields(&secret, view_count, ttl_days, ttl_timestamp);
    js_sys::Reflect::set(&obj, &"encryptedMetadata".into(), &b64e(&metadata).into()).unwrap();
    // Bytes, not base64: this goes straight into a Blob for upload, and a
    // string would add two full-file copies.
    js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("encryptedFile"),
        &js_sys::Uint8Array::from(encrypted_file.as_slice()),
    )
    .unwrap();
    obj.into()
}

#[wasm_bindgen(js_name = "decryptText")]
pub fn decrypt_text(
    encrypted_data_b64: String,
    passphrase: String,
    nonce_b64: String,
    salt_b64: String,
    header_b64: String,
) -> JsValue {
    let encrypted = match b64d(&encrypted_data_b64) {
        Ok(d) => d,
        Err(_) => return err_js("Invalid encrypted data"),
    };
    let secret = match decode_secret(passphrase, &nonce_b64, &salt_b64, &header_b64) {
        Ok(s) => s,
        Err(e) => return err_js(e),
    };

    let decrypted = match secret.decrypt(&encrypted) {
        Ok(d) => d,
        Err(e) => return err_js(&format!("Decryption failed: {e}")),
    };

    let text = match String::from_utf8(decrypted) {
        Ok(s) => s,
        Err(_) => return err_js("Decrypted data is not valid UTF-8"),
    };

    let obj = js_sys::Object::new();
    js_sys::Reflect::set(&obj, &JsValue::from_str("data"), &JsValue::from_str(&text)).unwrap();
    obj.into()
}

#[wasm_bindgen(js_name = "decryptFile")]
pub fn decrypt_file(
    enc_file: &[u8],
    encrypted_metadata_b64: String,
    passphrase: String,
    nonce_b64: String,
    salt_b64: String,
    header_b64: String,
) -> JsValue {
    let enc_meta_blob = match b64d(&encrypted_metadata_b64) {
        Ok(d) => d,
        Err(_) => return err_js("Invalid encrypted metadata"),
    };
    let secret = match decode_secret(passphrase, &nonce_b64, &salt_b64, &header_b64) {
        Ok(s) => s,
        Err(e) => return err_js(e),
    };

    let (file_name, file_type) = match secret.decrypt_metadata(&enc_meta_blob) {
        Ok(m) => m,
        Err(e) => return err_js(&e),
    };
    let file_data = match secret.decrypt(enc_file) {
        Ok(d) => d,
        Err(e) => return err_js(&format!("File decryption failed: {e}")),
    };

    let obj = js_sys::Object::new();
    let s = |k: &str, v: &str| {
        js_sys::Reflect::set(&obj, &JsValue::from_str(k), &JsValue::from_str(v)).unwrap();
    };
    s("fileName", &file_name);
    s("fileType", &file_type);
    js_sys::Reflect::set(
        &obj,
        &JsValue::from_str("fileData"),
        &js_sys::Uint8Array::from(file_data.as_slice()),
    )
    .unwrap();
    obj.into()
}

#[wasm_bindgen(js_name = "hashPassword")]
pub fn hash_password(password: String, salt_b64: String) -> Result<String, JsValue> {
    let salt = b64d(&salt_b64).map_err(|e| JsValue::from_str(&e))?;
    if salt.len() != SALT_SIZE {
        return Err(JsValue::from_str("Invalid salt length"));
    }
    Ok(hash_password_internal(&password, &salt))
}
