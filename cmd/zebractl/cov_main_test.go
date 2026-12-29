package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCovResolveInitDirAndInitHomeUnset(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)

	got, err := resolveInitDir("")
	if err != nil || got != filepath.Join(home, ".config", "zebractl") {
		t.Fatalf("resolveInitDir(\"\") = (%q, %v)", got, err)
	}
	got, err = resolveInitDir("~")
	if err != nil || got != home {
		t.Fatalf("resolveInitDir(\"~\") = (%q, %v)", got, err)
	}

	// HOME unset fails cmdInit --write when dir requires home resolution.
	t.Setenv("HOME", "")
	var out, errBuf bytes.Buffer
	rc := cmdInit([]string{"--write", "--dir", "~/keys"}, &out, &errBuf)
	if rc != 2 || !strings.Contains(errBuf.String(), "HOME unset") {
		t.Fatalf("expected rc=2 HOME unset, got rc=%d stderr=%q", rc, errBuf.String())
	}
}

func TestCovWriteKeyFileErrors(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "k.pem")

	// force=false on missing parent directory.
	if err := writeKeyFile(filepath.Join(dir, "nope", "k.pem"), "x", 0o600, false); err == nil {
		t.Fatal("expected error for missing parent dir with force=false")
	}

	// force=false on pre-existing file returns already-exists error.
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyFile(target, "new", 0o600, false); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected already exists error, got %v", err)
	}

	// force=true on missing parent directory fails CreateTemp.
	if err := writeKeyFile(filepath.Join(dir, "nope", "k.pem"), "x", 0o600, true); err == nil {
		t.Fatal("expected error for missing parent dir with force=true")
	}

	// force=true when target is an existing directory fails Rename and cleans up temp file.
	asDir := filepath.Join(dir, "existing_dir")
	if err := os.Mkdir(asDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyFile(asDir, "new", 0o600, true); err == nil || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("expected rename error, got %v", err)
	}
}

func TestCovRunSignaledChildExitCode(t *testing.T) {
	var out, errBuf bytes.Buffer
	// Child kills itself with SIGTERM without zebractl sending a signal -> ExitCode() < 0, WaitStatus.Signaled() == true.
	rc := runCLI([]string{"run", "--slug", "sig-self", "--no-heartbeat", "--", "sh", "-c", "kill -TERM $$"}, nil, &out, &errBuf)
	if rc != 128+15 {
		t.Fatalf("expected rc=143 for self-SIGTERM child, got rc=%d stderr=%q", rc, errBuf.String())
	}
}

func TestCovNewHTTPClientDisablesRedirects(t *testing.T) {
	cli := newHTTPClient(1)
	if cli.CheckRedirect == nil {
		t.Fatal("expected CheckRedirect to be set")
	}
	if err := cli.CheckRedirect(nil, nil); err == nil || !strings.Contains(err.Error(), "redirects disabled") {
		t.Fatalf("expected redirects disabled error, got %v", err)
	}
}
