# Whisper Go SDK

Use the SDK to send and retrieve text and files from a Go application. It encrypts and decrypts locally and interoperates with the [CLI and browser](../../README.md#command-line-client).

```sh
go get github.com/nckslvrmn/whisper/pkg/client
go doc -all github.com/nckslvrmn/whisper/pkg/client
```

## Try a round trip

Save this as `main.go` in your Go module and run `go run .` with a local Whisper server on port 8081. The example consumes both secrets itself. In a real sender, give the recipient `stored.URL` and `stored.DisplayPassphrase` through separate channels. The recipient calls `Retrieve` with the ID from the URL and the full passphrase.

```go
package main

import (
    "context"
    "errors"
    "fmt"
    "log"
    "net/http"
    "time"

    "github.com/nckslvrmn/whisper/pkg/client"
)

func main() {
    c, err := client.New("http://localhost:8081")
    if err != nil {
        log.Fatal(err)
    }
    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()
    opts := &client.StoreOptions{
        ViewCount: client.Views(1),
        Expiry:    client.ExpireIn(10 * time.Minute),
    }

    stored, err := c.StoreText(ctx, "the eagle has landed", opts)
    if err != nil {
        log.Fatal(err)
    }
    got, err := c.Retrieve(ctx, stored.SecretID, stored.DisplayPassphrase)
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println(got.Text)

    // A second read should fail because the first consumed the only view.
    _, err = c.Retrieve(ctx, stored.SecretID, stored.DisplayPassphrase)
    var apiErr *client.APIError
    if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
        log.Fatalf("expected HTTP 404, got %v", err)
    }

    stored, err = c.StoreFile(ctx, "note.txt", "text/plain", []byte("hello"), opts)
    if err != nil {
        log.Fatal(err)
    }
    got, err = c.Retrieve(ctx, stored.SecretID, stored.DisplayPassphrase)
    if err != nil {
        log.Fatal(err)
    }
    if !got.IsFile {
        log.Fatal("expected a file")
    }
    fmt.Printf("%q (%s), %d bytes\n", got.File.Name, got.File.ContentType, len(got.File.Data))
}
```

## Configure a client

`client.New` accepts an HTTP or HTTPS base URL with an optional path prefix. Use HTTPS for remote servers. Reuse the client across requests. Its default HTTP timeout is 30 seconds. Set `c.HTTPClient.Timeout` or supply your own `*http.Client` before sharing the client across goroutines.

| StoreOptions field | How to set it |
| --- | --- |
| `ViewCount` | `client.Views(1)` through `client.Views(10)`. Zero requests unlimited reads. |
| `Expiry` | `client.ExpireIn(30*time.Minute)` or `client.ExpireAt(deadline)`. The deadline must be in the future and within 30 days. |
| `IncludePassphrase` | Defaults to false. Set to true to embed the full passphrase in the URL fragment. Anyone with that link can read the secret. |

Set both limits explicitly for a standard server. With advanced features enabled, omitting the expiry allows a secret to persist without a deadline. `ExpireIn` computes an absolute time when called, so create fresh options for each send if you need a rolling lifetime.

## Handle retrieval safely

- Use `errors.As` as shown above to inspect `*client.APIError`. HTTP 404 can mean a wrong passphrase, expiry, an exhausted view count or an unknown ID.
- A successful server read spends a view before local decryption finishes. A timeout or interrupted download can also cost a view. Avoid automatic retries.
- Check `Retrieved.IsFile` before using `Retrieved.File`. Treat its name and content type as sender input. Choose a local destination yourself. File contents are buffered in memory.
- Keep passphrases, combined links and decrypted content out of application logs.

## Work offline

`EncryptText` and `EncryptFile` return a payload, a separate display passphrase and an error. Their optional limits are a view count and a Unix timestamp in seconds. Offline encryption alone does not enforce either limit.

For text, copy the payload's `EncryptedData`, `Nonce` and `Header` into a `client.DecryptResponse` and call `client.DecryptText(response, passphrase)`. For files, set `IsFile: true` and copy `EncryptedMetadata`, `EncryptedFile`, `Nonce` and `Header` before calling `client.DecryptFile`. **JSON omits the raw file bytes.** Carry `EncryptedFile` separately, as the SDK does with multipart uploads and binary downloads.

The first 24 characters of the display passphrase encode the salt. The SDK derives separate encryption and authentication keys using Argon2id and HKDF-SHA256. XChaCha20-Poly1305 protects the content and uses a separate nonce for file metadata. See the [protocol specification](../../docs/SPEC.md) for wire formats and key derivation.
