# Whisper protocol specification

Version: **1**, implicit. See [format versioning](#12-format-versioning).
Status: describes the current implementation.

This document specifies the Whisper secret-sharing format precisely enough to build an interoperable implementation without reading the Rust or Go source. Two implementations exist, and [`crypto_vectors.json`](crypto_vectors.json) pins them to each other:

| Implementation | Location | Role |
|----------------|----------|------|
| Rust → WASM | `wasm/src/lib.rs` | Browser client, called from `web/static/worker.js` |
| Go | `pkg/client/` | Server-side and CLI SDK |

The key words **MUST**, **MUST NOT**, **SHOULD**, and **MAY** are to be interpreted as in RFC 2119.

---

## 1. Overview

Whisper shares client-encrypted text and files. The sender generates a display passphrase locally. The server receives ciphertext, public framing, a **sensitive bearer credential** called `passwordHash`, and any access limits. It returns a secret ID. The sender shares the ID and display passphrase with the recipient.

The recipient derives the credential locally and sends the ID and credential to the server. The server checks access and, for a limited secret, consumes a view **before** returning ciphertext. Only the recipient client decrypts the response. See [the threat model](THREAT_MODEL.md) for the assumptions about clients, transport, code delivery and storage.

```
sender                              server                          recipient
──────                              ──────                          ─────────
passphrase = sample 32 characters (§5)
salt       = random(16)
keys       = KDF(passphrase, salt)
ct         = AEAD(enc_key, ...)
             ── POST /encrypt {auth, ct, nonce, header} ──►
             ◄── secretId ──
display = b64(salt) || passphrase
share ID and display separately
             ─────────── out of band ───────────────────────────────►
                                    ◄── POST /decrypt {id, auth} ──
                                    ── ct, nonce, header ──►
                                                        plaintext = AEAD⁻¹(...)
```

---

## 2. Notation and primitives

| Symbol | Meaning |
|--------|---------|
| `‖` | byte-string concatenation |
| `b64(x)` | URL-safe base64 with padding: RFC 4648 §5, `-`/`_` alphabet, `=` padding. Padding is **not** optional. |
| `hex(x)` | lowercase hexadecimal |
| `random(n)` | `n` bytes from a cryptographically secure RNG |

Primitives, all fixed for version 1:

| Purpose | Algorithm |
|---------|-----------|
| Password hashing | [Argon2id](https://www.rfc-editor.org/rfc/rfc9106.html), version `0x13` (19) |
| Key separation | HKDF-SHA256, [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) extract-then-expand |
| AEAD | XChaCha20-Poly1305, 24-byte nonce, 16-byte tag |

---

## 3. Constants

Senders use the following parameters for version 1. See §5.1 for the distinction between generation and decoding.

| Constant | Value | Notes |
|----------|-------|-------|
| `NONCE_SIZE` | 24 bytes | XChaCha20 nonce |
| `SALT_SIZE` | 16 bytes | Argon2id salt and HKDF salt |
| `HEADER_SIZE` | 16 bytes | AEAD associated data |
| `KEY_SIZE` | 32 bytes | Argon2 output, and each HKDF output |
| `PASSPHRASE_LENGTH` | 32 chars | random passphrase |
| `SALT_B64_LEN` | 24 chars | `len(b64(16 bytes))`, the display-passphrase split point |
| `ARGON2_M_COST` | 65536 KiB | 64 MiB |
| `ARGON2_T_COST` | 2 | iterations |
| `ARGON2_P_COST` | 1 | lanes |
| `SECRET_ID_LEN` | 16 chars | `[a-zA-Z0-9]` |
| Auth label | `whisper-auth-v1` | HKDF `info` |
| Encryption label | `whisper-encryption-v1` | HKDF `info` |

`SALT_B64_LEN` **MUST** equal the encoded length of `SALT_SIZE` bytes. The Rust tests assert this, and the display-passphrase vectors pin the split for both implementations. The constant is duplicated in `wasm/src/encoding.rs`, `pkg/client/crypto.go`, and `web/static/main.js`, and all three must change together.

---

## 4. Key derivation

Given the passphrase `P` as UTF-8 bytes and the 16-byte salt `S`:

```
root      = Argon2id(password = P, salt = S,
                     m = 65536 KiB, t = 2, p = 1, outlen = 32)

prk       = HKDF-Extract(salt = S, ikm = root)
enc_key   = HKDF-Expand(prk, info = "whisper-encryption-v1", L = 32)
auth_key  = HKDF-Expand(prk, info = "whisper-auth-v1",       L = 32)

passwordHash = hex(auth_key)          # 64 lowercase hex characters
```

Notes:

- The salt is used twice, as the Argon2 salt and as the HKDF extract salt. Both uses are required for vector compatibility.
- HKDF `info` labels are ASCII, with no trailing NUL.
- `enc_key` is the only key that touches the AEAD. `auth_key` is a bearer credential presented to the server and **MUST NOT** be used for encryption.
- An implementation **MUST NOT** derive `passwordHash` by any route other than the HKDF split. The server receives the authentication output only. Sending the root or encryption key would disclose decryption capability.

### 4.1 Handling the two inputs

Generate the passphrase and salt independently for each secret. Keep both local during API calls. The server stores neither input in the protocol record. Both travel together in one display string, so possession of that string supplies both inputs. This is not multi-factor authentication. See [threat model §4](THREAT_MODEL.md#4-display-passphrase-handling).

---

## 5. Passphrase generation

The passphrase alphabet contains these 75 characters.

```
abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&*+-=?@_~
```

Characters **MUST** be sampled uniformly. Both implementations use rejection sampling over random bytes:

```
ACCEPT_BELOW = (256 / 75) * 75 = 225        # integer division
for each random byte b:
    if b < ACCEPT_BELOW:
        emit ALPHABET[b mod 75]
```

Bytes ≥ 225 are discarded. Any uniform sampler conforms. The output distribution doesn't depend on this particular rule.

A 32-character passphrase carries `32 × log₂(75) ≈ 199` bits of entropy.

### 5.1 Display passphrase

The display passphrase carries the salt outside the protocol record.

```
display_passphrase = b64(salt) ‖ passphrase
                     └ 24 chars ┘└ 32 chars ┘
                     total: 56 characters
```

To decompose it, split at exactly `SALT_B64_LEN`, 24 characters. A decoder **MUST**:

1. reject inputs shorter than 25 characters;
2. base64-decode the first 24 characters with the URL-safe padded alphabet;
3. reject the result if it is not exactly 16 bytes;
4. treat the entire remainder as the passphrase, without trimming or normalization.

New senders **MUST** generate the 32-character suffix in §5. The Go SDK and browser splitters accept any nonempty suffix. The CLI explicitly checks for 56 bytes. A well-formed but incorrect credential normally fails at the server (§8.6) before local decryption. An offline decryption with an incorrect key fails authentication.

The salt **MUST NOT** be sent to the server in any request, header, or query parameter.

---

## 6. Text secret format

Encode plaintext `M` as UTF-8. In both §6 and §7, `Seal` returns ciphertext followed by the 16-byte authentication tag. The nonce is carried separately.

```
passphrase = random passphrase (§5)
nonce      = random(24)
salt       = random(16)
header     = random(16)

enc_key, auth_key = derive(passphrase, salt)          # §4
ciphertext        = XChaCha20-Poly1305-Seal(
                        key   = enc_key,
                        nonce = nonce,
                        aad   = header,
                        msg   = M)
```

The resulting wire fields:

| Field | Encoding |
|-------|----------|
| `passwordHash` | `hex(auth_key)`, 64 chars |
| `encryptedData` | `b64(ciphertext)` |
| `nonce` | `b64(nonce)`, always 32 chars |
| `header` | `b64(header)`, always 24 chars |

`header` is random associated data with no internal structure. It is authenticated but not secret. The server stores it next to the ciphertext, so it adds no binding beyond the per-record key: a ciphertext moved into another record fails because that record's key differs, and a whole record copied to a new ID still decrypts under the original passphrase.

Plaintext is UTF-8. A decoder that yields invalid UTF-8 for a text secret **MUST** report an error rather than returning replacement characters.

---

## 7. File secret format

A file secret encrypts content and metadata under the same `enc_key`. Use a fresh independent 24-byte nonce for each. The metadata carries its own nonce inline.

```
passphrase = random passphrase (§5)
salt       = random(16)
header     = random(16)
file_nonce = random(24)
meta_nonce = random(24)

enc_key, auth_key = derive(passphrase, salt)

encryptedFile = Seal(enc_key, file_nonce, aad = header, msg = file_bytes)

metadata_json = {"file_name":"<name>","file_type":"<mime>"}      # §7.1
meta_ct       = Seal(enc_key, meta_nonce, aad = header, msg = metadata_json)
encryptedMetadata_blob = meta_nonce ‖ meta_ct                    # 24-byte prefix
```

| Field | Encoding |
|-------|----------|
| `passwordHash` | `hex(auth_key)`, 64 chars |
| `nonce` | `b64(file_nonce)`, the file nonce |
| `header` | `b64(header)` |
| `encryptedMetadata` | `b64(meta_nonce ‖ meta_ct)` |
| `encryptedFile` | raw bytes, never base64, see §8.2 |

A decoder **MUST** reject an `encryptedMetadata` blob of 24 bytes or fewer before splitting it.

### 7.1 Metadata plaintext

The metadata plaintext is a compact JSON object with exactly two string keys, in this order, with no insignificant whitespace:

```json
{"file_name":"notes.bin","file_type":"application/octet-stream"}
```

Decoders **MUST** parse JSON and accept equivalent string escapes. For example, Go's default encoder emits `\u003c`, `\u003e` and `\u0026` for `<`, `>` and `&`, while Rust's encoder can emit those characters literally. Equivalent objects can have different serialized bytes. The published file vector specifies the exact UTF-8 serialization for its inputs.

Treat a missing or non-string `file_name` or `file_type` as an empty string.

Recipients must treat filenames as untrusted sender input. A client that writes the decrypted file to disk **MUST** sanitize the name, because the format places no constraint on it and permits path separators.

---

## 8. Wire protocol

Use HTTPS for remote deployments. There are no account sessions. Uploads register a credential. Retrieval requires that credential and the ID. Neither operation authenticates a person.

### 8.1 `POST /encrypt`: store a text secret

Request, `application/json`:

```json
{
  "passwordHash":  "<64 lowercase hex>",
  "encryptedData": "<url-safe base64>",
  "nonce":         "<url-safe base64, 24 bytes>",
  "header":        "<url-safe base64, 16 bytes>",
  "viewCount":     1,
  "ttl":           1735689600
}
```

The example timestamp is illustrative. Use a future Unix timestamp in **seconds** for `ttl`. The integer `viewCount` counts reads. See §8.5 for when these fields are required. The response is HTTP 200.

```json
{"status": "success", "secretId": "<16 alphanumeric chars>"}
```

### 8.2 `POST /encrypt_file`: store a file secret

`multipart/form-data` with exactly two parts, in this order:

1. part name `payload`: a JSON object with `passwordHash`, `encryptedMetadata`, `nonce`, `header`, and optional `viewCount` and `ttl`. Send at most 64 KiB. The reference handler reads at most that many bytes of JSON and does not separately reject every oversized part.
2. part name `file`: the raw ciphertext bytes.

Order matters. The server streams the request and reads the payload part before the file part, so it can reject an invalid request without buffering the upload. A third part, a missing part, an out-of-order part, or an empty file part **MUST** be rejected. The response is identical to §8.1.

The file part contains raw ciphertext. The server also applies `MAX_FILE_SIZE_MB` to the **whole request body**, including the authentication tag, metadata, multipart headers and boundaries. The maximum plaintext size is therefore smaller than that setting.

### 8.3 `POST /decrypt`: retrieve and consume

Request, `application/json`:

```json
{"secret_id": "<16 alphanumeric>", "passwordHash": "<64 lowercase hex>"}
```

Response for a text secret, `200 application/json`:

```json
{
  "encryptedData": "<url-safe base64>",
  "nonce":         "<url-safe base64>",
  "header":        "<url-safe base64>",
  "isFile":        false
}
```

Response for a file secret, `200 application/octet-stream`. The body is the raw ciphertext, and the framing is in response headers:

| Header | Value |
|--------|-------|
| `X-Whisper-Nonce` | `b64(file_nonce)` |
| `X-Whisper-Header` | `b64(header)` |
| `X-Whisper-Encrypted-Metadata` | `b64(meta_nonce ‖ meta_ct)` |
| `X-Whisper-Is-File` | `true` |

The server opens a file reader before consuming a view. On the last limited view, the record is deleted as part of view consumption. After streaming, the server attempts a separate file deletion even on a stream error. A view can be spent without the recipient receiving or decrypting the response. See §9 for retention.

### 8.4 `GET /secret/:secret_id` and `GET /healthz`

`/secret/:secret_id` returns the decrypt page. The server does not check whether the ID exists, so this endpoint is not an existence oracle. `/healthz` returns `{"status":"ok"}`.

### 8.5 Server validation

A conforming server **MUST** enforce the following rules for the applicable endpoints. The status codes describe handler validation. An earlier request-body limit can return `413`. Size settings use MiB (1,048,576 bytes).

| Rule | Failure |
|------|---------|
| `secret_id` matches `^[a-zA-Z0-9]{16}$` | `400` |
| `passwordHash` matches `^[a-f0-9]{64}$` | `400` |
| `encryptedData` or `encryptedMetadata` present and non-empty | `400` |
| `nonce` and `header` present and non-empty | `400` |
| Base64-encoded `encryptedData` fits in `MAX_TEXT_SIZE_MB` MiB | `400` |
| Ciphertext file part fits in `MAX_FILE_SIZE_MB` MiB | `400` |
| `viewCount` in `0..=10`, where 0 is unlimited | `400` |
| `ttl` strictly in the future and at most 30 days out | `400` |
| when advanced features are disabled, both `viewCount` and `ttl` present | `400` |

With advanced features enabled, omitting `viewCount` means unlimited views and omitting `ttl` means no deadline. An explicit zero view count requests unlimited reads in either mode.

The server checks for the presence of the nonce and header, not their decoded lengths. The Go SDK checks both lengths. Rust checks the nonce length and decodes the header as associated data without checking its length. Senders must use the lengths in §3.

### 8.6 Uniform failure

For a syntactically valid request, a missing, expired or exhausted record and an incorrect credential normally produce HTTP 404 with the message `Secret not found or already viewed`. Malformed requests and backend errors are separate cases.

The server **MUST** compare equal-length credentials in constant time. This applies to the comparison only. Storage operations, expiry handling and the complete request can take different amounts of time. A 404 does not identify the reason for failure.

---

## 9. Server-side storage model

The stored secret record is compact JSON:

```json
{
  "passwordHash":      "<64 hex>",
  "encryptedData":     "<b64>",
  "encryptedMetadata": "<b64>",
  "nonce":             "<b64>",
  "header":            "<b64>",
  "isFile":            false
}
```

`encryptedData` is present only for text secrets and `encryptedMetadata` only for file secrets.

`viewCount` and `ttl` **MUST NOT** live inside this JSON. They are native columns, attributes, or fields named `view_count` and `ttl` in the backing store, which keeps the payload immutable after creation and lets view consumption be a single atomic operation. A `view_count` of 0 or absent means unlimited.

View consumption **MUST** be atomic: a conditional decrement that returns the remaining count and deletes the record at zero, in one transaction or one conditional write. All three reference providers, SQLite, DynamoDB, and Firestore, do this. A read-modify-write would let concurrent readers exceed the view limit.

The reference handler rejects a record with a positive `ttl` when `now.Unix() > ttl`. Equality passes this check. This is an admission check, not a deadline for completing a download. An expired read triggers a best-effort purge.

Physical cleanup depends on the backend.

- SQLite runs a periodic cleanup and attempts to remove associated files.
- [DynamoDB TTL](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/TTL.html) requires explicit configuration on the numeric `ttl` attribute. Removal is asynchronous.
- [Firestore TTL](https://docs.cloud.google.com/firestore/native/docs/ttl) requires a timestamp value. The current provider stores integer seconds. A TTL policy on that field alone will not expire these documents.

Encrypted files are separate objects in S3, GCS or the local filesystem. Deleting a database record does not itself remove a cloud object. Operators must account for orphaned objects, versions and backups separately.

### 9.1 Legacy records

Older versions wrote records as URL-safe base64 instead of raw bytes. Readers tell them apart by sniffing, since records carry no version marker:

- Payloads: a leading `{` means raw JSON, and anything else is base64. The base64 alphabet cannot produce `{`.
- Files use a heuristic. For a nonempty file, the reader checks up to the first 512 bytes, or the entire file if shorter. If all inspected bytes are URL-safe base64 characters or `=`, it attempts legacy decoding. Otherwise it passes through raw bytes. A match is not proof of the format.

New implementations **MUST** write the raw form. Reading the legacy form is only needed to migrate existing data.

---

## 10. Optional link modes

The display passphrase **MAY** be appended to the share URL as a fragment:

```
https://whisper.example.com/secret/aB3dE5fG7hJ9kL2m#p=<url-encoded passphrase>
```

Browsers [process fragments locally](https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Fragment). The fragment is excluded from the HTTP request but can be read by scripts on the page or recorded by tools handling the full URL. A client that consumes such a link **SHOULD** strip the fragment from the address bar with `history.replaceState` after reading it.

This mode collapses the two-channel design into one: the link alone is enough to read the secret. It **MUST** be opt-in per secret, never the default.

---

## 11. Conformance

A compatible implementation **MUST** reproduce the published cases in [`crypto_vectors.json`](crypto_vectors.json). That file fixes:

- the Argon2 parameters, as an explicit object;
- three text vectors, for ASCII, empty, and non-BMP Unicode plaintext, each pinning `ciphertext` and `passwordHash` for a fixed passphrase, salt, nonce, and header;
- one file vector, pinning `encryptedFile`, `encryptedMetadata` with its `metaNonce` prefix, and `passwordHash` over a 512-byte binary payload;
- two display-passphrase vectors covering the 24-character split, one built from the punctuation end of the alphabet.

These public fixtures check selected outputs, not the entire protocol. Some fixed KDF inputs intentionally differ from the production passphrase alphabet and length. The file vector encodes binary fields in padded URL-safe base64 for JSON storage. Decode `fileData` and `encryptedFile` to compare raw bytes. Never use fixture values as live secrets.

Run these commands from the repository root to verify the existing file without replacing it.

```sh
go test -count=1 ./pkg/client -run TestCryptoVectors
cargo test --manifest-path wasm/Cargo.toml --locked --release --lib test_vector
```

The Go SDK generates the reference outputs. Rust checks them separately. Only regenerate with `go test ./pkg/client -run TestCryptoVectors -update` for an intentional change, then review the diff and recheck both implementations.

A conforming implementation **MUST** also:

- treat all base64 as URL-safe **with** padding, on both encode and decode;
- reject a nonce that is not 24 bytes and a salt that is not 16 bytes;
- fail closed on an AEAD tag mismatch, with an error indistinguishable from a wrong passphrase;
- never transmit the salt or passphrase to the server;
- never log the display passphrase.

---

## 12. Format versioning

Version 1 carries no version marker. There is no version byte, no suite identifier, and no algorithm agility. This document alone implies the KDF parameters and cipher, and a parser has no way to tell from a record that it is a format it doesn't understand.

A migration must account for existing ciphertext, clients on older versions and deployments outside the maintainers’ control.

Any future format change **SHOULD** start by adding an explicit version discriminant with these properties:

- a leading version byte on the record, parsed before anything else;
- strict rejection of unrecognized versions, with no best-effort tolerance;
- a suite identifier covering the KDF parameters and the AEAD together, so raising the Argon2 cost shows up in the record;
- an unambiguous encoding with explicit rules for unknown fields.

Until then, only deployment context answers "which format is this?", and the sniffing in §9.1 exists for migration, not versioning.

---

## 13. Non-goals

The format does not provide:

- Sender authentication. A secret carries no identity, and anyone holding the link and passphrase looks the same as the intended recipient.
- Recipient targeting. There is no public key, no enrollment, and no directory. Encrypting to a specific person needs a different construction.
- Forward secrecy or key rotation. The display passphrase can still decrypt retained ciphertext after the server stops serving it.
- Metadata privacy at the storage layer. The server operator sees record existence, ciphertext length, creation time, and access time.
- Deniability or anonymity.

See [THREAT_MODEL.md](THREAT_MODEL.md) for the consequences.
