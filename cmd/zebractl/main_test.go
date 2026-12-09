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

	// Verify --write --force overwrites keys cleanly and init without --write prints private key.
	stdout.Reset()
	code3 := runCLI([]string{"init", "--write", "--force", "--dir", dir, "--comment", "nas2"}, strings.NewReader(""), &stdout, &stderr)
	if code3 != 0 {
		t.Fatalf("init --force failed %d: %s", code3, stderr.String())
	}
	stdout.Reset()
	code4 := runCLI([]string{"init", "--tunnel-v6", "fd7a:eb7a:77::2/128"}, strings.NewReader(""), &stdout, &stderr)
	if code4 != 0 || !strings.Contains(stdout.String(), "WireGuard PrivateKey") {
		t.Fatalf("expected stdout private key prompt without --write, code=%d out=%s", code4, stdout.String())
	}
}

func TestRunCLIEdgeCasesAndErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer

	if code := runCLI(nil, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("empty args: got %d, want 2", code)
	}
	stdout.Reset()
	if code := runCLI([]string{"help"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "Usage:") {
		t.Fatalf("help: got %d out=%s", code, stdout.String())
	}
	stdout.Reset()
	if code := runCLI([]string{"version"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "zebractl") {
		t.Fatalf("version: got %d out=%s", code, stdout.String())
	}
	stderr.Reset()
	if code := runCLI([]string{"bogus"}, strings.NewReader(""), &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "unknown subcommand") {
		t.Fatalf("unknown cmd: got %d stderr=%s", code, stderr.String())
	}

	t.Setenv("ZEBRA_ENDPOINT", "http://[::1]:12345")
	if got := envOrDefault("ZEBRA_ENDPOINT", "fallback"); got != "http://[::1]:12345" {
		t.Fatalf("envOrDefault set: got %q", got)
	}
	if got := envOrDefault("ZEBRA_UNSET_VAR_TEST", "fallback"); got != "fallback" {
		t.Fatalf("envOrDefault unset: got %q", got)
	}
}

func TestCmdRunEdgeCases(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Invalid slug, >64-char slug, missing cmd, bad flag
	for _, args := range [][]string{
		{"run", "--slug", "bad/slug", "--", "echo", "hi"},
		{"run", "--slug", strings.Repeat("a", 65), "--", "echo", "hi"},
		{"run", "--slug", "ok"},
		{"run", "--bad-flag"},
	} {
		if code := runCLI(args, strings.NewReader(""), &stdout, &stderr); code != 2 {
			t.Fatalf("args %v: got %d, want 2", args, code)
		}
	}

	// --dry-run
	stdout.Reset()
	if code := runCLI([]string{"run", "--slug", "nightly", "--dry-run", "--", "echo", "hello"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "/beat/nightly") {
		t.Fatalf("dry-run failed: code=%d out=%s", code, stdout.String())
	}

	// --no-heartbeat and nonexistent command
	if code := runCLI([]string{"run", "--slug", "ok", "--no-heartbeat", "--", "sh", "-c", "exit 3"}, strings.NewReader(""), &stdout, &stderr); code != 3 {
		t.Fatalf("no-heartbeat exit code=%d, want 3", code)
	}
	stderr.Reset()
	if code := runCLI([]string{"run", "--slug", "ok", "--no-heartbeat", "--", "/nonexistent-zebractl-cmd"}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("nonexistent cmd exit code=%d, want 1", code)
	}

	// HTTP 500 heartbeat warning preserves wrapped exit code
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv500.Close()
	stderr.Reset()
	if code := runCLI([]string{"run", "--slug", "job1", "--endpoint", srv500.URL, "--", "sh", "-c", "exit 4"}, strings.NewReader(""), &stdout, &stderr); code != 4 || !strings.Contains(stderr.String(), "HTTP 500") {
		t.Fatalf("expected exit 4 and HTTP 500 warning, got code=%d stderr=%s", code, stderr.String())
	}

	// Invalid endpoint still preserves wrapped exit code
	stderr.Reset()
	if code := runCLI([]string{"run", "--slug", "job1", "--endpoint", "not-a-url", "--", "true"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stderr.String(), "invalid endpoint") {
		t.Fatalf("expected exit 0 with invalid endpoint warning, got code=%d stderr=%s", code, stderr.String())
	}
}

func TestCmdCheckEdgeCases(t *testing.T) {
	var stdout, stderr bytes.Buffer

	if code := runCLI([]string{"check", "--bad-flag"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("bad flag: got %d, want 2", code)
	}
	if code := runCLI([]string{"check", "--endpoint", "not-a-url"}, strings.NewReader(""), &stdout, &stderr); code != 2 {
		t.Fatalf("invalid url: got %d, want 2", code)
	}

	srvJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"extra_field":"hello"}`))
	}))
	defer srvJSON.Close()

	stdout.Reset()
	if code := runCLI([]string{"check", "--endpoint", srvJSON.URL + "/check", "--json"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), `"extra_field":"hello"`) {
		t.Fatalf("json mode failed: code=%d out=%s", code, stdout.String())
	}

	srvPlain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("plain-text-ok"))
	}))
	defer srvPlain.Close()
	stdout.Reset()
	if code := runCLI([]string{"check", "--endpoint", srvPlain.URL}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "plain-text-ok") {
		t.Fatalf("plain text failed: code=%d out=%s", code, stdout.String())
	}

	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("busy"))
	}))
	defer srv500.Close()
	if code := runCLI([]string{"check", "--endpoint", srv500.URL}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("503 failed: got %d, want 1", code)
	}

	srv500.Close() // closed port exercises connection error
	if code := runCLI([]string{"check", "--endpoint", srv500.URL}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("closed server: got %d, want 1", code)
	}
}
