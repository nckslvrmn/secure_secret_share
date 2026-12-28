// Command whisper-client sends and retrieves Whisper secrets.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/nckslvrmn/whisper/pkg/client"
	"golang.org/x/term"
)

const usage = `Usage:
  whisper-client send [options]               Send stdin or a file
  whisper-client get [options] <ID|URL|->    Retrieve text or file bytes

Run whisper-client <command> --help for options. Set WHISPER_URL or use
--url for sends and bare IDs (default http://localhost:8081).
`

func main() {
	err := run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "whisper-client:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return errors.New("missing command")
	}
	if args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := io.WriteString(out, usage)
		return err
	}
	switch args[0] {
	case "send":
		return runSend(ctx, args[1:], in, out, stderr)
	case "get":
		return runGet(ctx, args[1:], in, out, stderr)
	default:
		_, _ = io.WriteString(stderr, usage)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func commandFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet("whisper-client "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	base := fs.String("url", "", "server base URL (defaults to WHISPER_URL or http://localhost:8081)")
	return fs, base
}

func newClient(base string) (*client.Client, error) {
	if base == "" {
		base = os.Getenv("WHISPER_URL")
	}
	if base == "" {
		base = "http://localhost:8081"
	}
	c, err := client.New(base)
	if err != nil || c.BaseURL.User != nil {
		return nil, errors.New("invalid server URL, expected http(s)://host[/prefix]")
	}
	// Never replay a retrieval POST to a redirect destination.
	c.HTTPClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

func readSecret(in io.Reader, stderr io.Writer, prompt string) ([]byte, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		_, _ = fmt.Fprint(stderr, prompt, ": ")
		b, err := term.ReadPassword(int(f.Fd()))
		_, _ = fmt.Fprintln(stderr)
		return b, err
	}
	return io.ReadAll(in)
}
