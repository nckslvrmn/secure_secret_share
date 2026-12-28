# Whisper

> Share encrypted text and files through the browser, Go CLI or SDK. Clients encrypt locally and the server enforces view limits and expiry.

[![Go Version](https://img.shields.io/badge/go-%3E%3D1.27.5-00ADD8?logo=go)](https://go.dev/)
[![License](https://img.shields.io/github/license/nckslvrmn/whisper)](LICENSE)
[![Security](https://img.shields.io/badge/encryption-XChaCha20--Poly1305-green?logo=shield)](https://en.wikipedia.org/wiki/ChaCha20-Poly1305)
[![KDF](https://img.shields.io/badge/KDF-Argon2id-blue)](https://en.wikipedia.org/wiki/Argon2)
[![WASM](https://img.shields.io/badge/WASM-Rust-orange?logo=webassembly)](https://webassembly.org/)

## Features

- **Client-side encryption.** The browser uses Rust compiled to WebAssembly. The CLI uses the Go SDK.
- **XChaCha20-Poly1305.** Each payload uses a fresh random 192-bit nonce.
- **Argon2id + HKDF key splitting.** A memory-hard KDF with separate encryption and authentication keys derived via HKDF-SHA256.
- **Salt-in-passphrase architecture.** The client embeds a fresh salt in the display passphrase and omits it from API payloads.
- **Access limits.** Senders can specify how many times a secret can be retrieved and when access expires.
- **Text and file support.** The server streams encrypted file bytes. The default 256 MiB request limit includes encryption and multipart overhead.
- **Multi-storage backend.** AWS (DynamoDB + S3), Google Cloud (Firestore + GCS), or local SQLite + filesystem.
- **Separate keys.** The server receives a retrieval credential. The encryption key stays with the client. Browser users trust the server to deliver the intended client code.
- **Off-thread crypto.** Argon2id and XChaCha20 run in a module Web Worker, so the UI stays responsive during key derivation.
- **Browser controls.** The content security policy restricts script sources. Bootstrap and Font Awesome references include integrity hashes.

## Security & Independent Verification

- The [protocol specification](docs/SPEC.md) defines key derivation, encryption and the wire format for text and files.
- The [threat model](docs/THREAT_MODEL.md) describes which attacks Whisper addresses and where its guarantees end.
- The [cryptographic vectors](docs/crypto_vectors.json) provide fixed inputs and expected outputs so you can check an independent implementation against the published format.

To check the Go SDK and Rust module against the same vectors, run these commands from the repository root. Neither requires a running server.

```sh
go test -count=1 ./pkg/client -run TestCryptoVectors
cargo test --manifest-path wasm/Cargo.toml --locked --release --lib test_vector
```

Passing these checks demonstrates agreement on the published cases. It does not establish the security of the entire system.

**Browser limitation.** The forms currently rely on JavaScript to prevent native submission. Before initialization completes or if scripts fail to run, text or a passphrase can enter a request URL. See [browser code delivery and initialization](docs/THREAT_MODEL.md#t5-malicious-or-compromised-server-code-delivery). A separately verified CLI or SDK avoids this browser dependency.

## Quick Start

### Docker Compose

`compose.yml` in the repo root is the canonical deployment config. It defaults to the AWS backend, and the comments inside show how to switch to Google Cloud or local storage.

```bash
docker compose up -d
```

### Build from Source

The CLI needs Go 1.27.5 or later. The server also needs a C compiler for SQLite. To build the browser module, install Rust with the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` 0.2.131. `wasm-opt` (binaryen) and `brotli` are optional and used to shrink and precompress the WASM artifact if they're present.

```bash
git clone https://github.com/nckslvrmn/whisper.git
cd whisper

# Build the standalone CLI
make client

# Build the Rust WASM crypto module
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.131 --locked
make wasm

# Build the Go server
make server

# Or build the Docker image (handles both steps)
docker build -t whisper .
```

`make wasm` builds the crate with `cargo build --locked --release --target wasm32-unknown-unknown`, runs `wasm-bindgen --target web --force-enable-abort-handler` to generate `crypto.js` and `crypto_bg.wasm` into `web/static/`, then optionally optimizes with `wasm-opt --enable-exception-handling` and precompresses with `gzip` and `brotli`. The Dockerfile pins `wasm-bindgen-cli` at 0.2.131 for reproducibility.

## Configuration

### Environment Variables

#### General

| Variable | Required | Description |
|----------|:--------:|-------------|
| `PROJECT_NAME` | No | Display name in the UI (default: `Whisper`) |
| `PORT` | No | HTTP listen port (default: `8081`) |
| `ADVANCED_FEATURES` | No | Enable user-configurable view count and TTL in the UI (default: `false`). When disabled, `viewCount` and `ttl` are required on every upload |
| `MAX_FILE_SIZE_MB` | No | Max encrypted file size and HTTP body limit, in MB (default: `256`) |
| `MAX_TEXT_SIZE_MB` | No | Max encrypted text payload, in MB (default: `1`) |

#### AWS

| Variable | Required | Description |
|----------|:--------:|-------------|
| `DYNAMO_TABLE` | Yes | DynamoDB table name |
| `S3_BUCKET` | Yes | S3 bucket name for encrypted files |
| `AWS_REGION` | No | AWS region (default: `us-east-1`) |

#### Google Cloud

| Variable | Required | Description |
|----------|:--------:|-------------|
| `GCP_PROJECT_ID` | Yes | Google Cloud project ID |
| `FIRESTORE_DATABASE` | Yes | Firestore database name |
| `GCS_BUCKET` | Yes | Cloud Storage bucket name |

#### Local Storage (default fallback)

| Variable | Required | Description |
|----------|:--------:|-------------|
| `DATA_DIR` | No | Directory for the SQLite database and encrypted files (default: `/data`) |

Mount a volume at `DATA_DIR` to persist the SQLite database and encrypted files. Storage priority is AWS, then Google Cloud, then Local.

## Authentication

### AWS

Use IAM roles (recommended), environment variables (`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`), or the default credential chain.

Required IAM permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:DeleteItem", "dynamodb:UpdateItem"],
      "Resource": "arn:aws:dynamodb:*:*:table/YOUR_TABLE_NAME"
    },
    {
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      "Resource": "arn:aws:s3:::YOUR_BUCKET_NAME/*"
    }
  ]
}
```

Files are uploaded as a stream, so anything over the 5 MB part size goes up as a multipart upload. `s3:PutObject` covers the upload parts themselves, and `s3:AbortMultipartUpload` lets a failed upload clean up after itself instead of leaving parts to be billed.

### Google Cloud

Set `GOOGLE_APPLICATION_CREDENTIALS` to a service account key file, or rely on Application Default Credentials in GCP environments.

Required roles: `roles/datastore.user`, `roles/storage.objectAdmin`.

## Cryptographic Design

### WASM Module (Rust)

The Rust crate separates [cryptography](wasm/src/crypto.rs), [wire encoding](wasm/src/encoding.rs) and [browser bindings](wasm/src/bindings.rs). The web worker in `web/static/worker.js` calls five exported functions.

| Export | Purpose |
|--------|---------|
| `encryptText(text, viewCount?, ttlDays?, ttlTimestamp?)` | Encrypt a text secret |
| `encryptFile(fileData, fileName, fileType, viewCount?, ttlDays?, ttlTimestamp?)` | Encrypt a file plus metadata. `fileData` is a `Uint8Array` and `encryptedFile` comes back as one |
| `decryptText(encryptedDataB64, passphrase, nonceB64, saltB64, headerB64)` | Decrypt a text secret |
| `decryptFile(encryptedFile, encryptedMetadataB64, passphrase, nonceB64, saltB64, headerB64)` | Decrypt a file plus metadata. `encryptedFile` and the returned `fileData` are `Uint8Array` |
| `hashPassword(password, saltB64)` | Derive the auth key for a given passphrase and salt |

### Key Derivation

```
passphrase (32 random chars)
    │
    ▼
Argon2id(passphrase, salt, m=64MiB, t=2, p=1) ──► root_key (32 bytes)
    │
    ▼
HKDF-SHA256(root_key, salt)
    ├──► enc_key  (label "whisper-encryption-v1")   used for XChaCha20-Poly1305
    └──► auth_key (label "whisper-auth-v1")          hex-encoded and stored as passwordHash
```

The client derives separate keys for encryption and retrieval. The server stores `passwordHash`, the hex-encoded authentication key. Anyone who holds that credential and the ID can request ciphertext and spend a view.

### Encryption

- **Algorithm**: XChaCha20-Poly1305 (192-bit nonce, 128-bit Poly1305 tag)
- **Nonce**: 24 random bytes per secret, stored alongside the ciphertext
- **Header.** The 16 random bytes are authenticated as associated data. They do not bind the secret ID, expiry or view count.
- **File metadata.** The encrypted name and MIME type use a separate random nonce, prepended to the metadata ciphertext.

### Salt-in-Passphrase Architecture

The client encodes the 16-byte salt in the display passphrase.

```
display_passphrase = URL_SAFE_BASE64(salt) [24 chars] + random_chars [32 chars]
                     └─────────────────────────────────────────────────────────┘
                                         56 chars total
```

When decrypting, the browser splits the display passphrase at character 24 to recover the salt and the actual Argon2 passphrase. No pre-flight request to the server is needed, so decryption is a single round-trip.

Protect the entire display passphrase. Both derivation inputs travel together. Share the link and passphrase separately and keep both out of logs.

### What the Server Stores

The secret record is raw JSON, stored as-is:

```
{
  "passwordHash":      "<64-char lowercase hex, the HKDF auth_key>",
  "encryptedData":     "<URL-safe base64 ciphertext, text secrets only>",
  "nonce":             "<URL-safe base64, 24 bytes>",
  "header":            "<URL-safe base64, 16 bytes>",
  "encryptedMetadata": "<URL-safe base64, file secrets only>",
  "isFile":            true | false
}
```

`viewCount` and `ttl` live only as native columns, attributes, or fields (`view_count` and `ttl`), never inside the JSON. An absent or zero `view_count` means unlimited views. The payload is immutable after creation: view consumption only touches the native counter, atomically, and the record is deleted when the counter hits zero.

Encrypted files are stored as raw ciphertext bytes in S3, GCS, or the local filesystem. Records and files written by older versions are base64 and are still read transparently.

The protocol record omits the salt, passphrase and encryption key. Treat the stored retrieval credential as sensitive.

## API Reference

Text endpoints use JSON with base64-encoded ciphertext. File uploads use multipart form data and downloads use raw bytes. The request-body limit includes all multipart overhead. See [server validation](docs/SPEC.md#85-server-validation).

### POST /encrypt

Store an encrypted text secret.

**Request**

```json
{
  "passwordHash":  "<64-char hex>",
  "encryptedData": "<url-safe base64 ciphertext>",
  "nonce":         "<url-safe base64, 24 bytes>",
  "header":        "<url-safe base64, 16 bytes>",
  "viewCount":     1,
  "ttl":           1735689600
}
```

`viewCount` (0 to 10, where `0` means unlimited views) and `ttl` (Unix timestamp, max 30 days out) are optional when `ADVANCED_FEATURES` is enabled. When advanced features are disabled they're required.

**Response**

```json
{ "status": "success", "secretId": "<16-char alphanumeric ID>" }
```

### POST /encrypt_file

Store an encrypted file secret. `Content-Type: multipart/form-data` with exactly two parts, in this order:

| Part | Content |
|------|---------|
| `payload` | JSON: `passwordHash`, `encryptedMetadata` (URL-safe base64, `meta_nonce \|\| encrypted JSON metadata`), `nonce`, `header`, and optionally `viewCount` and `ttl` |
| `file` | Raw encrypted file bytes, streamed straight to storage |

Malformed uploads generally return HTTP 400. The request-body limit can also return HTTP 413. Successful uploads return the same fields as `/encrypt`.

### POST /decrypt

Retrieve and consume an encrypted secret.

**Request**

```json
{
  "secret_id":    "<16-char alphanumeric ID>",
  "passwordHash": "<64-char hex>"
}
```

**Response** (text secret)

```json
{
  "encryptedData": "<url-safe base64 ciphertext>",
  "nonce":         "<url-safe base64>",
  "header":        "<url-safe base64>",
  "isFile":        false
}
```

**Response** (file secret)

`Content-Type: application/octet-stream`. The body is the raw encrypted file, streamed from storage. The small fields travel in headers:

| Header | Content |
|--------|---------|
| `X-Whisper-Is-File` | `true` |
| `X-Whisper-Nonce` | URL-safe base64, 24 bytes |
| `X-Whisper-Header` | URL-safe base64, 16 bytes |
| `X-Whisper-Encrypted-Metadata` | URL-safe base64, `meta_nonce \|\| encrypted metadata` |

The server compares credentials in constant time. It checks expiry and consumes a limited view before sending ciphertext. An HTTP 404 can mean an incorrect credential or a missing, expired or exhausted secret.

A failure to open a file reader precedes view consumption. A later failure may spend the view. The server attempts file deletion separately after the final view. [Storage cleanup](docs/SPEC.md#9-server-side-storage-model) depends on the backend.

### GET /healthz

Liveness probe. Returns `200 {"status":"ok"}` without touching storage. The container `HEALTHCHECK` runs `/whisper -healthcheck`, which probes this endpoint on `$PORT` and exits non-zero when it fails.

## Command-line client

Build the standalone Go CLI with `make client`. It uses the [Go SDK](pkg/client/README.md) and works with secrets created in the browser.

```bash
export WHISPER_URL=https://whisper.example.com

# Enter a single line at a hidden prompt, or pipe UTF-8 text in
./whisper-client send
./whisper-client send --views 2 --ttl 30m < message.txt

# Send a file with its name and content type encrypted
./whisper-client send --file report.pdf

# Enter the passphrase at the prompt, or supply it on stdin
./whisper-client get https://whisper.example.com/secret/aB3dE5fG7hJ9kL2m
./whisper-client get --output report.pdf aB3dE5fG7hJ9kL2m

# Paste a combined link at a hidden prompt
./whisper-client get -
```

- **Server** — Sends and bare IDs use `--url`, then `WHISPER_URL`, then `http://localhost:8081`. A share URL selects its own server. Check the hostname before entering a passphrase.
- **Limits** — The CLI defaults to one view and seven days. Use `--views 1` through `10` and durations from `1s` to `720h`. The server accepts `--views 0` for unlimited views in either mode. Only advanced mode permits `--ttl 0` for no expiry.
- **Sharing** — Send the printed URL and passphrase through separate channels. `send --json` returns `url`, `secretId` and `passphrase`. Keep this output out of logs. `send --include-passphrase` prints a single link that grants access to anyone who has it. Use `get -` to keep that link out of shell history and process arguments.
- **Output** — `get` writes the exact decrypted bytes to stdout. For binary files use `--output PATH` before the ID or URL. It creates a private file and refuses to overwrite existing paths. A successful fetch consumes a view even if writing the output later fails.

## Go SDK

The [Go SDK guide](pkg/client/README.md) covers installation, a runnable text and file example, limits, error handling and offline encryption. Import `github.com/nckslvrmn/whisper/pkg/client` to use it in your application.

## Security Architecture

### Content Security Policy

The server sets a strict CSP. Scripts disallow `unsafe-inline` (WASM is permitted via `wasm-unsafe-eval` only), while `style-src` still allows `unsafe-inline` for inline styles:

```
default-src 'self';
script-src  'self' 'wasm-unsafe-eval' https://cdnjs.cloudflare.com;
style-src   'self' 'unsafe-inline' https://fonts.googleapis.com https://cdnjs.cloudflare.com;
font-src    'self' data: https://fonts.gstatic.com https://cdnjs.cloudflare.com;
img-src     'self' data: blob:;
connect-src 'self' https://cdnjs.cloudflare.com;
worker-src  'self';
frame-ancestors 'none';
base-uri    'self';
object-src  'none';
```

`wasm-unsafe-eval` is required for `WebAssembly.instantiateStreaming()`. It permits WASM bytecode compilation only and does not enable `eval()` for JavaScript. `blob:` in `img-src` is for previews of decrypted image files, which render only through `<img>` and only for PNG, JPEG, GIF, WebP and AVIF.

### Other Security Controls

- **HSTS**: `max-age=31536000`
- **X-Frame-Options**: `DENY`
- **X-Content-Type-Options**: `nosniff`
- **Referrer-Policy**: `strict-origin-when-cross-origin`
- **Rate limiting.** Each instance allows 100 requests per second per resolved client IP with a burst of 100.
- **Body limit**: `MAX_FILE_SIZE_MB` per request (default 256 MB)
- **Request timeout.** The server sets a 30-second request context. Final file cleanup uses its own timeout.
- **Constant-time comparison**: `passwordHash` comparison uses `crypto/subtle`
- **SRI hashes.** Bootstrap and Font Awesome tags in the layout have integrity attributes. Google Fonts stylesheets are external and unpinned.

### Known Limitations

- The whole file is held in browser memory during encryption, so a very large file under the 256 MB default needs a couple of multiples of that in browser memory. Chunked client-side encryption would fix it and is not implemented.
- An interrupted download can spend the final view. Expiry limits access and does not guarantee immediate deletion from storage or backups.
- Rate limiting is in-memory per instance, so it does not coordinate across replicas.

## Contributing

Run `make check` before opening a pull request. Install the Rust components with `rustup component add rustfmt clippy` and the browser target with `rustup target add wasm32-unknown-unknown`.

| Command | What it does |
| --- | --- |
| `make fmt` | Formats Go and Rust sources in place. |
| `make lint` | Runs Go vet and Clippy, including Rust test code. CI also runs golangci-lint. |
| `make test` | Runs the Go suite with the race detector and Rust library tests in release mode. |
| `make check` | Checks formatting without rewriting files, runs lint and tests, then compiles the WASM target. |
| `make wasm` | Builds the browser module and generates JavaScript bindings in `web/static/`. |

The server selects its storage provider in [cmd/server/storage.go](cmd/server/storage.go) and passes the stores and application settings to the handlers. Provider implementations share the [storage interfaces](internal/storage/interfaces.go). The CLI in `cmd/client` uses the same [Go SDK](pkg/client/README.md) available to external applications.

[Shared test vectors](docs/crypto_vectors.json) check compatibility between the Go SDK and the Rust module. Regenerate them with `go test ./pkg/client -run TestCryptoVectors -update` only for intentional protocol changes.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes
4. Open a Pull Request

## License

MIT License. See [LICENSE](LICENSE) for details.

## Acknowledgments

- Go backend: [Echo Framework](https://echo.labstack.com/)
- Rust crypto: [RustCrypto](https://github.com/RustCrypto) crates (chacha20poly1305, argon2, hkdf, sha2)
- WASM toolchain: [wasm-bindgen](https://github.com/rustwasm/wasm-bindgen)
- Cloud storage: [AWS SDK Go v2](https://github.com/aws/aws-sdk-go-v2), [Google Cloud Go SDK](https://github.com/googleapis/google-cloud-go)
- UI: [Bootstrap 5.3.8](https://getbootstrap.com/), [Font Awesome 7](https://fontawesome.com/)
