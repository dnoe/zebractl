package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func findGoToolZebractl(t *testing.T) string {
	t.Helper()
	if gr := runtime.GOROOT(); gr != "" {
		cand := filepath.Join(gr, "bin", "go")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	p, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("cannot locate go binary: %v", err)
	}
	return p
}

func TestZebractlE2ESubprocess(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "zebractl")
	buildOut, err := exec.Command(findGoToolZebractl(t), "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go build zebractl: %v\n%s", err, string(buildOut))
	}

	// 1. Real subprocess `zebractl init --write` + ssh-keygen validation.
	keysDir := filepath.Join(dir, "keys")
	initOut, err := exec.Command(bin,
		"init", "--write",
		"--dir", keysDir,
		"--tunnel-v6", "fd7a:eb7a:1001::2/128",
		"--server-pubkey", "TEST_SERVER_PUBKEY=",
		"--comment", "e2e@nas",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("E2E init failed: %v\n%s", err, string(initOut))
	}

	wgPriv, _ := os.ReadFile(filepath.Join(keysDir, "wg.key"))
	if strings.Contains(string(initOut), strings.TrimSpace(string(wgPriv))) {
		t.Fatalf("E2E init leaked WG private key to stdout")
	}
	if sshKeygen, err := exec.LookPath("ssh-keygen"); err == nil {
		pubOut, err := exec.Command(sshKeygen, "-y", "-f", filepath.Join(keysDir, "id_ed25519_zebractl")).CombinedOutput()
		if err != nil {
			t.Fatalf("ssh-keygen -y failed: %v (%s)", err, string(pubOut))
		}
		wantPub, _ := os.ReadFile(filepath.Join(keysDir, "id_ed25519_zebractl.pub"))
		if strings.TrimSpace(string(pubOut)) != strings.TrimSpace(string(wantPub)) {
			t.Fatalf("ssh-keygen pub mismatch: %q vs %q", string(pubOut), string(wantPub))
		}
	}

	// 2. Real subprocess `zebractl run` and `zebractl check` against live HTTP server.
	var mu sync.Mutex
	var beats []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/check" && r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"ok":true,"wan_ip":"198.51.100.77","asn":"AS64512","tunnel_v6":"fd7a:eb7a:1001::2"}`))
		case strings.HasPrefix(r.URL.Path, "/beat/") && r.Method == http.MethodPost:
			mu.Lock()
			beats = append(beats, r.URL.Path+"?"+r.URL.RawQuery)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	chkOut, err := exec.Command(bin, "check", "--endpoint", srv.URL).CombinedOutput()
	if err != nil || !strings.Contains(string(chkOut), "198.51.100.77") || !strings.Contains(string(chkOut), "AS64512") {
		t.Fatalf("E2E check failed: %v\n%s", err, string(chkOut))
	}

	// Successful command preserves stdin->stdout and fires exit=0 beat.
	var runStdout bytes.Buffer
	runCmd := exec.Command(bin, "run", "--slug", "e2e-ok", "--endpoint", srv.URL, "--", "cat")
	runCmd.Stdin = strings.NewReader("stdin-ok-data")
	runCmd.Stdout = &runStdout
	if err := runCmd.Run(); err != nil || runStdout.String() != "stdin-ok-data" {
		t.Fatalf("E2E run ok failed: err=%v out=%q", err, runStdout.String())
	}

	// Failing command preserves exit code 42 and fires exit=42 beat.
	failCmd := exec.Command(bin, "run", "--slug", "e2e-fail", "--endpoint", srv.URL, "--", "sh", "-c", "exit 42")
	err = failCmd.Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 42 {
		t.Fatalf("expected exit 42 from E2E run, got %v", err)
	}

	// Signaled zebractl forwards SIGTERM to child, returns 143, and still posts exit=143 heartbeat.
	sigCmd := exec.Command(bin, "run", "--slug", "e2e-sig", "--endpoint", srv.URL, "--timeout", "30s", "--",
		"sh", "-c", "echo ready; exec sleep 30")
	sigStdout, err := sigCmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := sigCmd.Start(); err != nil {
		t.Fatalf("start signaled E2E run: %v", err)
	}
	readyBuf := make([]byte, 5)
	if _, err := sigStdout.Read(readyBuf); err != nil {
		t.Fatalf("read ready marker: %v", err)
	}
	_ = sigCmd.Process.Signal(syscall.SIGTERM)
	err = sigCmd.Wait()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 143 {
		t.Fatalf("expected exit 143 from signaled E2E run, got %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(beats)
		mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(beats) != 3 || !strings.Contains(beats[0], "/beat/e2e-ok?") || !strings.Contains(beats[0], "exit=0") ||
		!strings.Contains(beats[1], "/beat/e2e-fail?") || !strings.Contains(beats[1], "exit=42") ||
		!strings.Contains(beats[2], "/beat/e2e-sig?") || !strings.Contains(beats[2], "exit=143") {
		t.Fatalf("unexpected E2E beats: %v", beats)
	}
}
