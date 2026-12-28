package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/nckslvrmn/whisper/pkg/client"
)

func runSend(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	fs, base := commandFlags("send", stderr)

	file := fs.String("file", "", "send a file instead of UTF-8 text from stdin")
	views := fs.Int("views", 1, "allowed views (1-10, or 0 for unlimited)")
	ttl := fs.Duration("ttl", 7*24*time.Hour, "expiry duration (1s to 720h, or 0 for no expiry)")
	include := fs.Bool("include-passphrase", false, "embed the passphrase in the share URL")
	asJSON := fs.Bool("json", false, "print JSON containing the URL, ID and passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("send reads text from stdin or a file via --file")
	}
	if *views < 0 || *views > 10 {
		return errors.New("--views must be between 0 and 10")
	}
	if *ttl != 0 && (*ttl < time.Second || *ttl > 720*time.Hour) {
		return errors.New("--ttl must be 1s to 720h or 0")
	}
	c, err := newClient(*base)
	if err != nil {
		return err
	}
	opts := &client.StoreOptions{ViewCount: client.Views(*views), IncludePassphrase: *include}
	stored, err := send(ctx, c, *file, in, stderr, opts, *ttl)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(map[string]string{"url": stored.URL, "secretId": stored.SecretID, "passphrase": stored.DisplayPassphrase})
	}
	if *include {
		_, err = fmt.Fprintln(out, stored.URL)
	} else {
		_, err = fmt.Fprintf(out, "URL: %s\nPassphrase: %s\n", stored.URL, stored.DisplayPassphrase)
	}
	return err
}

func send(ctx context.Context, c *client.Client, file string, in io.Reader, stderr io.Writer, opts *client.StoreOptions, ttl time.Duration) (*client.StoredSecret, error) {
	var data []byte
	var err error
	if file != "" {
		data, err = os.ReadFile(file)
	} else {
		data, err = readSecret(in, stderr, "Secret")
	}
	if err != nil {
		return nil, err
	}
	if ttl != 0 {
		opts.Expiry = client.ExpireIn(ttl)
	}
	if file != "" {
		typ := mime.TypeByExtension(filepath.Ext(file))
		if typ == "" {
			typ = http.DetectContentType(data)
		}
		return c.StoreFile(ctx, filepath.Base(file), typ, data, opts)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("text must be UTF-8, use --file for binary data")
	}
	return c.StoreText(ctx, string(data), opts)
}
