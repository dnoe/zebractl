package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunWrapsExitCodeAndSendsHeartbeat(t *testing.T) {
	var gotPath, gotExit, gotDur string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotExit = r.URL.Query().Get("exit")
		gotDur = r.URL.Query().Get("dur_ms")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"run", "--slug", "pg-backup", "--endpoint", srv.URL, "--", "sh", "-c", "echo ok; exit 7"},
		strings.NewReader(""), &stdout, &stderr)
	if code != 7 {
		t.Fatalf("got exit code %d, want 7 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "ok") {
		t.Fatalf("expected wrapped stdout, got %q", stdout.String())
	}
	if gotPath != "/beat/pg-backup" || gotExit != "7" || gotDur == "" {
		t.Fatalf("unexpected beat request path=%q exit=%q dur_ms=%q", gotPath, gotExit, gotDur)
	}
}

func TestCheckFormatsDiagnostics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/check" {
			t.Fatalf("unexpected check path %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"ok":true,"wan_ip":"203.0.113.10","asn":"AS64500","cgnat_port":51821}`))
	}))
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"check", "--endpoint", srv.URL}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("check exited %d: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"203.0.113.10", "AS64500", "51821"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output:\n%s", want, out)
		}
	}
}

func TestInitWriteKeysAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"init", "--write", "--dir", dir, "--tunnel-v6", "fd7a:eb7a:42::2/128"},
		strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("init failed %d: %s", code, stderr.String())
	}
	for _, priv := range []string{"wg.key", "id_ed25519_zebractl"} {
		info, err := os.Stat(filepath.Join(dir, priv))
		if err != nil {
			t.Fatalf("missing %s: %v", priv, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", priv, info.Mode().Perm())
		}
	}
	if !strings.Contains(stdout.String(), "fd7a:eb7a:42::2/128") {
		t.Fatalf("expected tunnel IPv6 in init output:\n%s", stdout.String())
	}

	// Verify second init without --force refuses to clobber keys.
	code2 := runCLI([]string{"init", "--write", "--dir", dir}, strings.NewReader(""), &stdout, &stderr)
	if code2 == 0 {
		t.Fatal("expected init without --force to refuse overwriting existing keys")
	}
}
