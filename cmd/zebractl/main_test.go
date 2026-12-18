package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReadCloser struct{}

func (errReadCloser) Read([]byte) (int, error) { return 0, errors.New("read fault") }
func (errReadCloser) Close() error             { return nil }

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
	outStr := stdout.String()
	if !strings.Contains(outStr, "fd7a:eb7a:42::2/128") {
		t.Fatalf("expected tunnel IPv6 in init output:\n%s", outStr)
	}
	for _, want := range []string{
		"zzsink@[fd7a:eb7a::1]:tank/backups/your-slug/host",
		"--no-privilege-elevation",
		"--compress=none",
		"--no-sync-snap",
		`--sendoptions="w"`,
	} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("expected %q in init output:\n%s", want, outStr)
		}
	}
	// Ensure --write does NOT echo raw WireGuard private key to stdout.
	wgPrivRaw, _ := os.ReadFile(filepath.Join(dir, "wg.key"))
	if strings.Contains(outStr, strings.TrimSpace(string(wgPrivRaw))) {
		t.Fatalf("stdout leaked private key when --write was enabled:\n%s", outStr)
	}
	if !strings.Contains(outStr, "<contents of ") {
		t.Fatalf("expected path placeholder in wg-quick snippet:\n%s", outStr)
	}

	// Second init without --force atomically refuses via O_EXCL.
	stderr.Reset()
	if code2 := runCLI([]string{"init", "--write", "--dir", dir}, strings.NewReader(""), &stdout, &stderr); code2 == 0 || !strings.Contains(stderr.String(), "already exists") {
		t.Fatalf("expected already exists rejection, code=%d stderr=%s", code2, stderr.String())
	}

	// Widen mode to 0644 on wg.key, then run --write --force and verify atomic replace resets it to 0600.
	_ = os.Chmod(filepath.Join(dir, "wg.key"), 0o644)
	stdout.Reset()
	stderr.Reset()
	if code3 := runCLI([]string{"init", "--write", "--force", "--dir", dir, "--comment", "nas2"}, strings.NewReader(""), &stdout, &stderr); code3 != 0 {
		t.Fatalf("init --force failed %d: %s", code3, stderr.String())
	}
	infoAfter, _ := os.Stat(filepath.Join(dir, "wg.key"))
	if infoAfter.Mode().Perm() != 0o600 {
		t.Fatalf("--force did not restore 0600 permissions, got %v", infoAfter.Mode().Perm())
	}

	// Init without --write prints PrivateKey inline so operator can copy it.
	stdout.Reset()
	if code4 := runCLI([]string{"init", "--tunnel-v6", "fd7a:eb7a:77::2/128"}, strings.NewReader(""), &stdout, &stderr); code4 != 0 || !strings.Contains(stdout.String(), "WireGuard PrivateKey") {
		t.Fatalf("expected stdout private key prompt without --write, code=%d out=%s", code4, stdout.String())
	}

	// Init error branches: bad flag, bad SSH comment, mkdir blocked by regular file, read-only dir on writeKeyFile
	if c := runCLI([]string{"init", "--bad-flag"}, strings.NewReader(""), &stdout, &stderr); c != 2 {
		t.Fatalf("init bad flag=%d, want 2", c)
	}
	if c := runCLI([]string{"init", "--comment", "bad\nline"}, strings.NewReader(""), &stdout, &stderr); c != 1 {
		t.Fatalf("init bad comment=%d, want 1", c)
	}
	fileAsDir := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(fileAsDir, []byte("x"), 0o600)
	if c := runCLI([]string{"init", "--write", "--dir", fileAsDir}, strings.NewReader(""), &stdout, &stderr); c != 1 {
		t.Fatalf("init fileAsDir=%d, want 1", c)
	}
	if os.Geteuid() != 0 {
		roDir := t.TempDir()
		_ = os.Chmod(roDir, 0o500)
		defer os.Chmod(roDir, 0o700)
		if c := runCLI([]string{"init", "--write", "--dir", roDir}, strings.NewReader(""), &stdout, &stderr); c != 1 {
			t.Fatalf("init roDir=%d, want 1", c)
		}
		if err := writeKeyFile(filepath.Join(roDir, "f"), "d", 0o600, true); err == nil {
			t.Fatal("expected force write failure in read-only dir")
		}
	}
	// Missing parent directory with !force triggers open error; existing directory under --force triggers rename failure + cleanup.
	if err := writeKeyFile(filepath.Join(t.TempDir(), "missing-subdir", "k"), "d", 0o600, false); err == nil {
		t.Fatal("expected missing parent dir error")
	}
	dirTarget := filepath.Join(t.TempDir(), "existing-dir")
	_ = os.MkdirAll(filepath.Join(dirTarget, "nested"), 0o700)
	if err := writeKeyFile(dirTarget, "d", 0o600, true); err == nil {
		t.Fatal("expected rename over existing non-empty dir error")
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

	for _, args := range [][]string{
		{"run", "--slug", "bad/slug", "--", "echo", "hi"},
		{"run", "--slug", strings.Repeat("a", 65), "--", "echo", "hi"},
		{"run", "--slug", "ok", "--timeout", "0s", "--", "echo", "hi"},
		{"run", "--slug", "nightly", "--dry-run", "--endpoint", "file:///etc/passwd", "--", "echo"},
		{"run", "--slug", "ok"},
		{"run", "--bad-flag"},
	} {
		if code := runCLI(args, strings.NewReader(""), &stdout, &stderr); code != 2 {
			t.Fatalf("args %v: got %d, want 2 (stderr=%s)", args, code, stderr.String())
		}
	}

	stdout.Reset()
	if code := runCLI([]string{"run", "--slug", "nightly", "--dry-run", "--", "echo", "hello"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "/beat/nightly") {
		t.Fatalf("dry-run failed: code=%d out=%s", code, stdout.String())
	}

	if code := runCLI([]string{"run", "--slug", "ok", "--no-heartbeat", "--", "sh", "-c", "exit 3"}, strings.NewReader(""), &stdout, &stderr); code != 3 {
		t.Fatalf("no-heartbeat exit code=%d, want 3", code)
	}
	if code := runCLI([]string{"run", "--slug", "ok", "--no-heartbeat", "--", "sh", "-c", "kill -9 $$"}, strings.NewReader(""), &stdout, &stderr); code != 137 {
		t.Fatalf("killed child expected exit 137 (128+SIGKILL), got %d", code)
	}
	stderr.Reset()
	if code := runCLI([]string{"run", "--slug", "ok", "--no-heartbeat", "--", "/nonexistent-zebractl-cmd"}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("nonexistent cmd exit code=%d, want 1", code)
	}

	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv500.Close()
	stderr.Reset()
	if code := runCLI([]string{"run", "--slug", "job1", "--endpoint", srv500.URL, "--", "sh", "-c", "exit 4"}, strings.NewReader(""), &stdout, &stderr); code != 4 || !strings.Contains(stderr.String(), "HTTP 500") {
		t.Fatalf("expected exit 4 and HTTP 500 warning, got code=%d stderr=%s", code, stderr.String())
	}

	// Non-http endpoint & redirect rejection both warn without clobbering exit code
	stderr.Reset()
	if code := runCLI([]string{"run", "--slug", "job1", "--endpoint", "ftp://example.com", "--", "true"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stderr.String(), "invalid http/https endpoint") {
		t.Fatalf("expected exit 0 with ftp endpoint warning, got code=%d stderr=%s", code, stderr.String())
	}

	srvRedir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.invalid/", http.StatusFound)
	}))
	defer srvRedir.Close()
	stderr.Reset()
	if code := runCLI([]string{"run", "--slug", "job1", "--endpoint", srvRedir.URL, "--", "true"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stderr.String(), "redirects disabled") {
		t.Fatalf("expected disabled redirect warning, got code=%d stderr=%s", code, stderr.String())
	}
	if err := sendHeartbeat("://bad-url", time.Second); err == nil {
		t.Fatal("expected sendHeartbeat request build error")
	}
}

func TestCmdRunSignalForwardsAndBoundsHeartbeatTimeout(t *testing.T) {
	var gotPath, gotExit string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotExit = r.URL.Query().Get("exit")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	origClient := newHTTPClient
	t.Cleanup(func() { newHTTPClient = origClient })
	var observedTimeout time.Duration
	newHTTPClient = func(timeout time.Duration) *http.Client {
		observedTimeout = timeout
		return origClient(timeout)
	}

	// Child prints "ready" then sleeps; test sends SIGTERM to our own process once ready.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	go func() {
		buf := make([]byte, 16)
		_, _ = pr.Read(buf)
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}()

	var stderr bytes.Buffer
	code := runCLI([]string{
		"run", "--slug", "sig-job", "--endpoint", srv.URL, "--timeout", "30s", "--",
		"sh", "-c", "echo ready; exec sleep 30",
	}, strings.NewReader(""), pw, &stderr)
	_ = pw.Close()

	if code != 128+int(syscall.SIGTERM) {
		t.Fatalf("got exit code %d, want %d (stderr=%s)", code, 128+int(syscall.SIGTERM), stderr.String())
	}
	if gotPath != "/beat/sig-job" || gotExit != "143" {
		t.Fatalf("unexpected heartbeat path=%q exit=%q", gotPath, gotExit)
	}
	if observedTimeout != 3*time.Second {
		t.Fatalf("expected signaled heartbeat timeout bounded to 3s, got %v", observedTimeout)
	}
}

func TestCmdCheckEdgeCases(t *testing.T) {
	var stdout, stderr bytes.Buffer

	for _, args := range [][]string{
		{"check", "--bad-flag"},
		{"check", "--timeout", "-1s"},
		{"check", "--endpoint", "file:///etc/passwd"},
	} {
		if code := runCLI(args, strings.NewReader(""), &stdout, &stderr); code != 2 {
			t.Fatalf("args %v: got %d, want 2", args, code)
		}
	}

	srvJSON := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"extra_field":"hello"}`))
	}))
	defer srvJSON.Close()

	stdout.Reset()
	if code := runCLI([]string{"check", "--endpoint", srvJSON.URL + "/check", "--json"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), `"extra_field":"hello"`) {
		t.Fatalf("json mode failed: code=%d out=%s", code, stdout.String())
	}

	// Formatted non-json check prints both preferred and extra keys
	stdout.Reset()
	if code := runCLI([]string{"check", "--endpoint", srvJSON.URL + "/check"}, strings.NewReader(""), &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "extra_field:") {
		t.Fatalf("formatted mode failed: code=%d out=%s", code, stdout.String())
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
	if code := runCLI([]string{"check", "--endpoint", srv500.URL}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("503 failed: got %d, want 1", code)
	}
	srv500.Close()
	if code := runCLI([]string{"check", "--endpoint", srv500.URL}, strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("closed server: got %d, want 1", code)
	}

	// Body read error via injected HTTP client
	origClient := newHTTPClient
	t.Cleanup(func() { newHTTPClient = origClient })
	newHTTPClient = func(timeout time.Duration) *http.Client {
		return &http.Client{
			Timeout: timeout,
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: errReadCloser{}}, nil
			}),
		}
	}
	if code := runCLI([]string{"check", "--endpoint", "http://example.invalid/check"}, strings.NewReader(""), &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "read response failed") {
		t.Fatalf("expected body read failure, code=%d stderr=%s", code, stderr.String())
	}
}

func TestNIT1138IntervalGraceCheckStripAndSchemaAlignment(t *testing.T) {
	var gotPath, gotInterval, gotGrace string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/check" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"ok":true,"node_id":"zz-node-01","tenant":"alice","tier":"vault_250g","tunnel_ipv6":"fd7a:eb7a::100","endpoint_ip":"198.51.100.55","endpoint_port":51822,"endpoint_asn":"AS14593","endpoint_org":"SpaceX Starlink","handshake_age_sec":4,"hold_days":30,"egress_frozen":false}`))
		case strings.HasPrefix(r.URL.Path, "/beat/") && r.Method == http.MethodPost:
			gotPath = r.URL.Path
			gotInterval = r.URL.Query().Get("interval_sec")
			gotGrace = r.URL.Query().Get("grace_sec")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// ZEBRA_ENDPOINT ending with /check works for BOTH check and run without /check/beat/...
	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"run", "--slug", "nightly", "--endpoint", srv.URL + "/check", "--interval", "4h", "--grace", "30m", "--", "true"},
		strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run with /check suffix failed: code=%d stderr=%s", code, stderr.String())
	}
	if gotPath != "/beat/nightly" || gotInterval != "14400" || gotGrace != "1800" {
		t.Fatalf("unexpected beat request path=%q interval_sec=%q grace_sec=%q", gotPath, gotInterval, gotGrace)
	}

	// Negative --interval / --grace rejected
	if c := runCLI([]string{"run", "--slug", "nightly", "--interval", "-1m", "--", "true"}, strings.NewReader(""), &stdout, &stderr); c != 2 {
		t.Fatalf("expected exit 2 for negative interval, got %d", c)
	}

	// cmdCheck formats actual zz-supervisor /check fields in preferred order
	stdout.Reset()
	stderr.Reset()
	if c := runCLI([]string{"check", "--endpoint", srv.URL + "/check"}, strings.NewReader(""), &stdout, &stderr); c != 0 {
		t.Fatalf("check failed: code=%d stderr=%s", c, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"node_id:", "tenant:", "tier:", "tunnel_ipv6:", "endpoint_ip:", "endpoint_port:", "51822", "endpoint_asn:", "AS14593", "hold_days:", "egress_frozen:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in check output:\n%s", want, out)
		}
	}
}

func TestNIT1139InitValidationTildePrecheckAndNoWriteSSHKey(t *testing.T) {
	var stdout, stderr bytes.Buffer

	// Without --write: prints SSH private key PEM and uses placeholder --sshkey instead of non-existent file path.
	if c := runCLI([]string{"init", "--tunnel-v6", "fd7a:eb7a::2/128"}, strings.NewReader(""), &stdout, &stderr); c != 0 {
		t.Fatalf("init without --write failed: code=%d stderr=%s", c, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "BEGIN OPENSSH PRIVATE KEY") || !strings.Contains(out, "--sshkey=<PATH_TO_SAVED_SSH_PRIVATE_KEY>") {
		t.Fatalf("expected inline SSH private key and placeholder --sshkey without --write:\n%s", out)
	}
	if strings.Contains(out, "--sshkey=/") && strings.Contains(out, "id_ed25519_zebractl") {
		t.Fatalf("unexpected non-existent --sshkey path when --write is omitted:\n%s", out)
	}
	if !strings.Contains(out, "AllowedIPs = fd7a:eb7a::1/128") {
		t.Fatalf("expected narrowed AllowedIPs = fd7a:eb7a::1/128:\n%s", out)
	}

	// Control/newline injection rejected in all init string flags.
	for _, flagName := range []string{"--tunnel-v6", "--server-pubkey", "--endpoint", "--target-host", "--dataset", "--ssh-user"} {
		stderr.Reset()
		if c := runCLI([]string{"init", flagName, "bad\nvalue"}, strings.NewReader(""), &stdout, &stderr); c != 2 {
			t.Fatalf("expected exit 2 for newline in %s, got %d (stderr=%s)", flagName, c, stderr.String())
		}
	}

	// Leading ~/ expands properly when HOME is set, and unset HOME with --write without explicit dir fails cleanly.
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	stdout.Reset()
	stderr.Reset()
	if c := runCLI([]string{"init", "--write", "--dir", "~/custom-zz"}, strings.NewReader(""), &stdout, &stderr); c != 0 {
		t.Fatalf("init --dir ~/custom-zz failed: code=%d stderr=%s", c, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(tmpHome, "custom-zz", "id_ed25519_zebractl")); err != nil {
		t.Fatalf("expected ~/ expansion to write key file: %v", err)
	}

	// Pre-check prevents partial wg.key/wg.pub write if id_ed25519_zebractl already exists.
	partialDir := filepath.Join(t.TempDir(), "partial")
	_ = os.MkdirAll(partialDir, 0o700)
	_ = os.WriteFile(filepath.Join(partialDir, "id_ed25519_zebractl"), []byte("existing"), 0o600)
	stderr.Reset()
	if c := runCLI([]string{"init", "--write", "--dir", partialDir}, strings.NewReader(""), &stdout, &stderr); c == 0 {
		t.Fatalf("expected pre-check error when id_ed25519_zebractl exists")
	}
	if _, err := os.Stat(filepath.Join(partialDir, "wg.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected pre-check to prevent partial wg.key creation, stat err=%v", err)
	}

	t.Setenv("HOME", "")
	stderr.Reset()
	if c := runCLI([]string{"init", "--write"}, strings.NewReader(""), &stdout, &stderr); c != 2 {
		t.Fatalf("expected exit 2 when HOME unset for --write without --dir, got %d (stderr=%s)", c, stderr.String())
	}
}

func TestNIT1140IgnoresSIGTERMGraceKillAndHeartbeat(t *testing.T) {
	origGrace := signalKillGrace
	signalKillGrace = 150 * time.Millisecond
	t.Cleanup(func() { signalKillGrace = origGrace })

	var gotPath, gotExit string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotExit = r.URL.Query().Get("exit")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	go func() {
		buf := make([]byte, 16)
		_, _ = pr.Read(buf)
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
	}()

	start := time.Now()
	var stderr bytes.Buffer
	code := runCLI([]string{
		"run", "--slug", "hung-job", "--endpoint", srv.URL, "--timeout", "5s", "--",
		"sh", "-c", "trap '' TERM; echo ready; while true; do sleep 1; done",
	}, strings.NewReader(""), pw, &stderr)
	_ = pw.Close()

	if time.Since(start) > 3*time.Second {
		t.Fatalf("expected bounded force-kill after signalKillGrace, took %v", time.Since(start))
	}
	if code != 128+int(syscall.SIGTERM) {
		t.Fatalf("expected exit 143 on signaled hung child, got %d (stderr=%s)", code, stderr.String())
	}
	if gotPath != "/beat/hung-job" || gotExit != "143" {
		t.Fatalf("expected failure heartbeat /beat/hung-job?exit=143, got path=%q exit=%q", gotPath, gotExit)
	}
}
