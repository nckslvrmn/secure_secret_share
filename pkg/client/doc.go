// Package client lets Go applications share encrypted text and files through
// a Whisper server. Secrets interoperate with the browser and CLI.
//
// Use [New] to create a client, then [Client.StoreText] or [Client.StoreFile]
// with explicit [StoreOptions]. Share the returned URL and display passphrase
// separately. [Client.Retrieve] takes the secret ID and full display passphrase
// and consumes a view on the server.
//
// [EncryptText], [EncryptFile], [DecryptText] and [DecryptFile] work offline.
// See the [SDK guide] for a complete example and error handling.
//
// [SDK guide]: https://github.com/nckslvrmn/whisper/tree/main/pkg/client
package client
