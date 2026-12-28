package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nckslvrmn/whisper/pkg/client"
)

const testID = "aB3dE5fG7hJ9kL2m"

func TestSendAndGet(t *testing.T) {
	const text = "one\ntwo\n"
	var payload client.TextPayload
	mux := http.NewServeMux()
	mux.HandleFunc("POST /prefix/encrypt", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if payload.ViewCount == nil || *payload.ViewCount != 2 || payload.TTL == nil || time.Until(time.Unix(*payload.TTL, 0)) < 9*time.Minute {
			t.Error("missing or incorrect limits")
		}
		io.WriteString(w, `{"secretId":"`+testID+`"}`)
	})
	mux.HandleFunc("POST /prefix/decrypt", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if len(req) != 2 || req["secret_id"] != testID || req["passwordHash"] != payload.PasswordHash {
			t.Error("unexpected decrypt request")
		}
		json.NewEncoder(w).Encode(payload)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("WHISPER_URL", srv.URL+"/prefix")
	var out bytes.Buffer
	if err := run(t.Context(), []string{"send", "--json", "--views", "2", "--ttl", "10m"}, strings.NewReader(text), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var stored map[string]string
	if err := json.Unmarshal(out.Bytes(), &stored); err != nil {
		t.Fatal(err)
	}
	if stored["url"] != srv.URL+"/prefix/secret/"+testID || stored["secretId"] != testID {
		t.Fatal("unexpected share URL or ID")
	}
	out.Reset()
	if err := run(t.Context(), []string{"get", stored["url"]}, strings.NewReader(stored["passphrase"]+"\n"), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if out.String() != text {
		t.Error("text changed")
	}
}

func TestCombinedURL(t *testing.T) {
	server, id, pass, err := parseTarget("", "https://example.org/app/secret/"+testID+"#p=ab%3D%3D%23%25%26%2B+")
	if err != nil || server != "https://example.org/app" || id != testID || pass != "ab==#%&++" {
		t.Error("incorrect URL or fragment decoding")
	}
}

func TestOutputReservation(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "out")
	if err := os.WriteFile(path, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	getFile := func(path string) error {
		return run(t.Context(), []string{"get", "--output", path, "-"}, strings.NewReader(srv.URL+"/secret/"+testID+"#p="+strings.Repeat("a", 22)+"=="+strings.Repeat("b", 32)), io.Discard, io.Discard)
	}
	if err := getFile(path); !errors.Is(err, os.ErrExist) || requests != 0 {
		t.Fatal("existing output should prevent retrieval")
	}
	if err := getFile(path + ".new"); err == nil || requests != 1 {
		t.Fatal("expected a failed request")
	}
	if _, err := os.Stat(path + ".new"); !errors.Is(err, os.ErrNotExist) {
		t.Error("failed retrieval left a file")
	}
}

func TestInvalidInput(t *testing.T) {
	for _, args := range [][]string{{"send", "--views", "11"}, {"send", "--ttl", "721h"}, {"get", "bad-id"}, {"get", "https://example.org/secret/" + testID + "?invalid"}, {"send", "plaintext"}} {
		if err := run(t.Context(), args, strings.NewReader(""), io.Discard, io.Discard); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}
