# Whisper threat model

Companion to [SPEC.md](SPEC.md), which defines the format. This document defines who Whisper defends against, what it guarantees, and what it does not.

Status: describes the current implementation. No independent audit is documented here.

---

## 1. System model

```
┌─ sender's browser / process ──────────┐
│  plaintext, passphrase, salt,         │   trust boundary
│  enc_key, auth_key                    │        │
└───────────────┬───────────────────────┘        │
                │ ciphertext, framing, auth, limits ▼
┌───────────────▼───────────────────────────────────────┐
│ whisper server                                        │
│  · secret record: passwordHash, ciphertext, nonce,    │
│    header, isFile, view_count, ttl                    │
│  · encrypted file bytes (S3 / GCS / local fs)         │
│  · serves the HTML, JS, and WASM that do the crypto ◄─┼── the trust
└───────────────┬───────────────────────────────────────┘   assumption
                │ ID and auth up, ciphertext and framing down
┌───────────────▼───────────────────────┐
│ recipient's browser / process         │
└───────────────────────────────────────┘

        display passphrase (b64(salt) ‖ passphrase)
        travels sender → recipient out of band,
        over a channel Whisper does not control
```

This model assumes the intended client code is running, the endpoints are trustworthy, and transport uses authenticated TLS. The server controls access limits, availability and retention. Browser users also rely on the origin and script suppliers to deliver trustworthy code.

By default, clients show both a link and a passphrase. The browser offers a single copy action for both. The user must separate them to use independent channels. With a combined link, the full display passphrase travels in one URL fragment (§3, T6).

---

## 2. Assets

| Asset | Where it lives | Consequence of disclosure |
|-------|----------------|---------------------------|
| Plaintext secret | Sender and recipient endpoints only | Total |
| Display passphrase, b64(salt) ‖ passphrase | Endpoints and the out-of-band channel | Total, if paired with the link |
| Salt, 128 bits | Inside the display passphrase | Reveals one derivation input |
| `enc_key` | Derived in client memory | Total for that secret |
| `auth_key` / `passwordHash` | Server database, upload requests and retrieval requests | With the ID, authorizes retrieval and can spend a view |
| Secret ID | Server, share link | Identifies a record and can link requests |
| Filename and MIME type | Encrypted metadata blob | Often sensitive, and encrypted |
| Ciphertext length | Server, network | Approximate plaintext size |
| Record existence, create and access time | Server | Traffic analysis |

---

## 3. Adversaries

### T1: passive network observer

With correctly configured [TLS on every page and API route](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html#use-tls-for-all-pages), a passive observer can still see traffic sizes and timing. Plain HTTP exposes IDs, credentials and ciphertext. Use HTTPS for remote deployments.

### T2: network intermediary or TLS terminator

A proxy that terminates TLS sees both upload and retrieval credentials. With the ID it can request ciphertext, consume limited views or interrupt delivery. Trusted clients authenticate ciphertext with the supplied header before returning plaintext. This does not authenticate the sender, secret ID, expiry or view count.

An intermediary that can also change browser code has the capabilities in T5.

### T3: honest-but-curious server operator

**Capability:** reads the database, object store, and logs, but does not modify served code.

The protocol record omits plaintext, filename, MIME type, display passphrase and encryption key. It includes the separate authentication credential. The operator can observe IDs, limits, request times, client addresses and encoded sizes. Content has no length padding. The decoded ciphertext is the plaintext length plus a 16-byte tag.

### T4: stored data disclosure or server compromise

A record dump contains ciphertext or encrypted metadata and the credential. A bucket dump alone exposes file ciphertext and object metadata. Neither is equivalent to control of a live server. The protocol stores neither derivation input, but a dump remains sensitive. Protect it as incident data.

A live attacker can ignore limits, retain records and files indefinitely, or change served code (T5). Later disclosure of the display passphrase allows decryption of retained ciphertext with its framing.

### T5: malicious or compromised server code delivery

**Capability:** modifies the HTML, JS, or WASM the browser runs.

**Not blocked. This caps every guarantee in this document.** A server that serves altered client code can exfiltrate the passphrase and plaintext straight from the sender's or recipient's browser, and no client-side cryptography detects it. CSP, SRI, and `wasm-unsafe-eval` scoping raise the cost of third-party injection, and do nothing against the origin itself.

The practical mitigations are outside the format:

- review the build and control deployment access, including third-party scripts
- use a separately obtained and verified Go CLI or SDK to avoid running server-delivered browser code
- self-host when that improves control over code delivery and storage

**Browser initialization matters.** The [text form](../web/templates/index.html) and [passphrase form](../web/templates/secret.html) use named inputs. [Submission handlers](../web/static/main.js) are attached after the initial WASM load attempt. Before then, or if JavaScript never runs, [native form submission defaults to GET](https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/form#method). Sensitive fields can reach the URL, server and request logs. The protocol's normal request format does not protect this fallback. Disable submission until handlers are ready and block native submissions with [`form-action 'none'`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/form-action) where the UI uses only fetch.

### T6: attacker holding only the share link

**Capability:** has `https://…/secret/<id>` but not the passphrase.

The plain link identifies the record. The page route renders without checking storage. A valid retrieval also requires the credential. The API uses the same 404 for several failures, without promising equal response times.

**Combined links** include the display passphrase in `#p=`. A holder can read the secret while available. [Fragments](https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Fragment) are excluded from HTTP requests but visible to the receiving app, page scripts and anyone with a copy of the full URL.

### T7: disclosure through a sharing channel

Someone with both the link and passphrase can retrieve an available secret. With one view, the first accepted retrieval spends it. A 404 can mean expiry, exhaustion, a missing record or a wrong credential. It does not prove someone else read the secret. Verify unexpected failures with the sender through a trusted channel. Rotate sensitive credentials if exposure is plausible.

### T8: attacker at the recipient's endpoint

**Capability:** browser extensions, clipboard monitors, shoulder-surfing, malware, a shared machine, browser history.

The browser renders decrypted text, initiates file downloads and can copy credentials to the clipboard. It attempts to clear combined-link fragments with `history.replaceState` after initialization. This cannot erase copies elsewhere. The CLI prints share credentials to stdout. Keep those out of logs and use `get -` for combined links to avoid command history and process arguments.

For PNG, JPEG, GIF, WebP, and AVIF files the reference client also offers an inline preview through a `blob:` URL in an `<img>`. That runs sender-supplied bytes through the browser's image decoder. The allowlist uses the `file_type` from the encrypted metadata, which the sender controls, and leaves out SVG because it can carry script.

### T9: partial display passphrase disclosure

The 24-character salt prefix alone is insufficient to decrypt a record. The remaining 32 characters are independently sampled by the reference clients. These assumptions do not cover hand-picked passwords, compromised random generators or a leak of the entire display string.

### T10: denial of service

The server configures an in-memory rate limiter per Echo client IP (100 requests per second, burst 100), a request-body limit and a 30-second request context. Context cancellation depends on downstream operations observing it. Check IP attribution behind proxies and enforce limits at the edge. Replicas do not share limiter state.

These controls do not bound total storage, traffic or concurrent work. A view count of zero permits unlimited reads even in standard mode. Advanced mode also permits omission of the expiry. See [server validation](SPEC.md#85-server-validation).

---

## 4. Display passphrase handling

Whisper derives encryption and authentication keys from a generated passphrase and a fresh salt. Reference clients concatenate the encoded salt and passphrase. Treat the entire 56-character string as sensitive, including the prefix. Keep it out of request logs, telemetry and support tickets.

The two inputs travel together. They provide no independent second factor. The ID locates the record and the derived credential authorizes retrieval. Neither establishes the recipient's identity. See [key derivation](SPEC.md#4-key-derivation).

---

## 5. Security properties and limits

| Property | Scope |
| --- | --- |
| Client-side encryption | With trusted clients using the intended API, plaintext and the display passphrase stay outside the server record. See T5 for browser delivery and initialization. |
| Key separation | HKDF uses distinct labels. The server receives the authentication output, which must be protected as a bearer credential. |
| Content integrity | Each payload uses authenticated encryption with a random 16-byte header. File content and metadata use independently sampled 24-byte nonces. The header does not bind server-side access policy. |
| Retrieval errors | The server uses a constant-time credential comparison and a common 404 for ordinary lookup and credential failures. The entire request is not constant-time. |
| Limited views | Backends use transactions or conditional writes for view consumption. A view counts an authorized server retrieval, not a successful decryption or human read. |
| Expiry | The server checks positive TTLs at read time using `now.Unix() > ttl`. This does not end a transfer in progress or guarantee deletion at the deadline. |
| File delivery | Failure to open a reader precedes view consumption. Later failures may spend the view. Object deletion after the final view is a separate, best-effort operation. |

---

## 6. Explicit non-guarantees

- No protection against a server that changes the code the browser executes (T5).
- No sender or recipient authentication. Holding the link and passphrase is the authorization. There are no accounts and no identities.
- No verifiable deletion. Only an honest server enforces view counts and TTL. A dishonest one keeps everything.
- No protection of the out-of-band channel, per T7.
- No endpoint security, per T8.
- No metadata privacy at the storage layer. The operator sees existence, size, and timing.
- No forward secrecy. Retained ciphertext and framing plus a later passphrase leak yield plaintext.
- No anonymity or deniability. The server sees requesting IPs.
- No plaintext length hiding. Ciphertext is plaintext length plus a 16-byte tag, with no padding.
- No independent audit is documented. The [vectors](crypto_vectors.json) check selected interoperability cases.

---

## 7. Known weaknesses and residual risk

These qualitative priorities assume a typical deployment. They are not measured incident rates.

| # | Issue | Priority | Notes |
|---|-------|----------|-------|
| 1 | Native form submission before browser initialization | High | Sensitive fields can be included in a GET request. See T5. |
| 2 | Replayable retrieval credential | Medium | A party with the ID and credential can fetch ciphertext and exhaust limited views. |
| 3 | Combined links and clipboard copies | Medium | A full link or a copied link and passphrase together authorize decryption. |
| 4 | Per-instance rate limiting | Deployment-dependent | Configure trusted proxies and shared limits where needed. |
| 5 | Interrupted downloads | Medium | A recipient can lose the final view. |
| 6 | Whole-file buffering in clients | Deployment-dependent | Large files can exhaust client memory. |
| 7 | External browser resources | Deployment-dependent | Integrity attributes cover selected Bootstrap and Font Awesome assets. They do not pin all resources or protect against a modified origin. |
| 8 | Cloud retention | High for deletion-sensitive data | Native database expiry and object deletion require separate controls. See [storage](SPEC.md#9-server-side-storage-model). |
| 9 | Build provenance | Deployment-dependent | Pinning tool versions does not establish which source produced a deployed binary. |
| 10 | No explicit format version | Medium | The legacy file reader uses a heuristic. See [format versioning](SPEC.md#12-format-versioning). |
| 11 | No documented security disclosure policy | Process | Publish a private reporting contact and a response process. |

---

## 8. Deployer responsibilities

- Use authenticated HTTPS for remote access. Verify HSTS on the public endpoint, including deployments that terminate TLS upstream.
- Control access to application builds, deployment credentials, storage, backups and logs. Review the browser initialization caveat in T5 before relying on browser confidentiality.
- Keep request bodies, sensitive query strings and combined links out of logs and telemetry. The API sends the bearer credential on both upload and retrieval.
- Enforce request and storage limits at the edge. Verify which address the server sees behind proxies.
- Set explicit retention policies for database records, file objects, versions and backups. Verify actual deletion. [Backend cleanup](SPEC.md#9-server-side-storage-model) differs across providers.
- Keep `ADVANCED_FEATURES` off if every upload needs a deadline. This does not require a finite view count.
- Tell users how to share credentials separately and handle unexpected failures as described in T7.
