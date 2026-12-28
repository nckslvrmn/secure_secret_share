package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/nckslvrmn/whisper/pkg/client"
)

func runGet(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	fs, base := commandFlags("get", stderr)

	output := fs.String("output", "", "write to a new file instead of stdout")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: whisper-client get [options] <ID|URL|->\nRead the passphrase from stdin or a hidden prompt. Use - to read a combined link from stdin.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("get requires one secret ID, share URL or - after the options")
	}
	return get(ctx, *base, fs.Arg(0), *output, in, out, stderr)
}

var secretID = regexp.MustCompile(`^[A-Za-z0-9]{16}$`)

func parseTarget(base, target string) (server, id, pass string, err error) {
	if secretID.MatchString(target) {
		return base, target, "", nil
	}
	if base != "" {
		return "", "", "", errors.New("use --url with a bare ID only")
	}
	u, e := url.Parse(target)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || (u.Scheme != "http" && u.Scheme != "https") {
		return "", "", "", errors.New("invalid secret ID or share URL")
	}
	prefix, id, _ := strings.Cut(u.Path, "/secret/")
	if !secretID.MatchString(id) {
		return "", "", "", errors.New("expected /secret/ followed by a 16-character ID")
	}
	if u.Fragment != "" {
		var ok bool
		pass, ok = strings.CutPrefix(u.Fragment, "p=")
		if !ok || pass == "" {
			return "", "", "", errors.New("invalid share URL fragment")
		}
	}
	u.Path, u.RawPath, u.Fragment, u.RawFragment = prefix, "", "", ""
	return u.String(), id, pass, nil
}

func get(ctx context.Context, base, target, output string, in io.Reader, out, stderr io.Writer) error {
	fromInput := target == "-"
	if fromInput {
		b, err := readSecret(in, stderr, "Combined share URL")
		if err != nil {
			return err
		}
		target = strings.TrimSpace(string(b))
	}
	server, id, pass, err := parseTarget(base, target)
	if err != nil {
		return err
	}
	c, err := newClient(server)
	if err != nil {
		return err
	}
	if pass == "" {
		if fromInput {
			return errors.New("expected a link containing a #p= passphrase")
		}
		b, err := readSecret(in, stderr, "Passphrase")
		if err != nil {
			return err
		}
		pass = strings.TrimSpace(string(b))
	}
	if len(pass) != client.SaltB64Len+client.PassphraseLen {
		return errors.New("invalid passphrase length")
	}

	// Reserve the destination before consuming a potentially single-use view.
	var dest *os.File
	if output != "" {
		dest, err = os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		out = dest
	}
	result, err := c.Retrieve(ctx, id, pass)
	if err == nil {
		if result.IsFile {
			_, err = out.Write(result.File.Data)
		} else {
			_, err = io.WriteString(out, result.Text)
		}
	}
	if dest != nil {
		err = errors.Join(err, dest.Close())
		if err != nil {
			err = errors.Join(err, os.Remove(output))
		}
	}
	var api *client.APIError
	if errors.As(err, &api) && api.StatusCode == http.StatusNotFound {
		return errors.New("secret unavailable or incorrect passphrase (HTTP 404)")
	}
	return err
}
