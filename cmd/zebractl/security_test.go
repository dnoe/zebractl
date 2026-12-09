package main

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteKeyFileSymlinkSafety(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.txt")
	_ = os.WriteFile(victim, []byte("DO-NOT-TOUCH"), 0o644)

	linkPath := filepath.Join(dir, "wg.key")
	if err := os.Symlink(victim, linkPath); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	// Without --force: must refuse via O_EXCL and leave victim intact.
	if err := writeKeyFile(linkPath, "NEW-KEY", 0o600, false); err == nil {
		t.Fatal("expected O_EXCL failure when target is a symlink")
	}
	vData, _ := os.ReadFile(victim)
	if string(vData) != "DO-NOT-TOUCH" {
		t.Fatalf("victim was modified on !force symlink write: %q", string(vData))
	}

	// With --force: atomic rename replaces symlink itself with 0600 file, leaving victim untouched.
	if err := writeKeyFile(linkPath, "NEW-KEY", 0o600, true); err != nil {
		t.Fatalf("force replace symlink failed: %v", err)
	}
	vDataAfter, _ := os.ReadFile(victim)
	if string(vDataAfter) != "DO-NOT-TOUCH" {
		t.Fatalf("victim was modified via symlink follow on --force: %q", string(vDataAfter))
	}
	fi, err := os.Lstat(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected replaced regular file 0600, got mode %v", fi.Mode())
	}
}

func TestAdversarialURLsRedirectsAndBodyCap(t *testing.T) {
	for _, bad := range []string{
		"",
		"://no-scheme",
		"file:///etc/passwd",
		"gopher://127.0.0.1:70/",
		"javascript:alert(1)",
		"http://",
	} {
		if _, err := buildBeatURL(bad, "job", 0, 1); err == nil {
			t.Fatalf("buildBeatURL unexpectedly accepted %q", bad)
		}
		if _, err := buildCheckURL(bad); err == nil {
			t.Fatalf("buildCheckURL unexpectedly accepted %q", bad)
		}
	}

	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example/", status)
		}))
		var out, errBuf bytes.Buffer
		code := runCLI([]string{"check", "--endpoint", srv.URL}, strings.NewReader(""), &out, &errBuf)
		srv.Close()
		if code != 1 || !strings.Contains(errBuf.String(), "redirects disabled") {
			t.Fatalf("redirect status %d was not blocked cleanly: code=%d err=%s", status, code, errBuf.String())
		}
	}

	// Oversized 1 MiB response does not OOM/panic due to io.LimitReader.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("A"), 1<<20))
	}))
	defer bigSrv.Close()
	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"check", "--endpoint", bigSrv.URL}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("oversized body failed code=%d err=%s", code, errBuf.String())
	}
	if out.Len() > 65*1024 {
		t.Fatalf("response was not bounded at 64 KiB, got %d bytes", out.Len())
	}
}

func TestIPv6LoopbackRunAndCheck(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback [::1] unavailable: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/check":
			_, _ = w.Write([]byte(`{"ok":true,"tunnel_v6":"::1"}`))
		case "/beat/v6-job":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"check", "--endpoint", srv.URL}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("IPv6 check failed code=%d err=%s", code, errBuf.String())
	}
	if code := runCLI([]string{"run", "--slug", "v6-job", "--endpoint", srv.URL, "--", "true"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("IPv6 run failed code=%d err=%s", code, errBuf.String())
	}
}

func FuzzBuildBeatURL(f *testing.F) {
	f.Add("http://[fd7a:eb7a::1]:8080", "nightly-zfs", 0, int64(120))
	f.Add("file:///etc/passwd", "../etc", 1, int64(0))
	f.Fuzz(func(t *testing.T, ep, slug string, exitCode int, durMs int64) {
		u, err := buildBeatURL(ep, slug, exitCode, durMs)
		if err != nil {
			return
		}
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			t.Fatalf("accepted non-http scheme: %q", u)
		}
	})
}

func FuzzBuildCheckURL(f *testing.F) {
	f.Add("http://[fd7a:eb7a::1]:8080")
	f.Add("https://echo.zpoolzebra.net/check")
	f.Add("ftp://bad")
	f.Fuzz(func(t *testing.T, ep string) {
		u, err := buildCheckURL(ep)
		if err != nil {
			return
		}
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			t.Fatalf("accepted non-http check URL: %q", u)
		}
	})
}

func FuzzIsSafeSlug(f *testing.F) {
	f.Add("nightly-pg")
	f.Add("../escape")
	f.Add(strings.Repeat("a", 65))
	f.Fuzz(func(t *testing.T, s string) {
		if !isSafeSlug(s) {
			return
		}
		if len(s) == 0 || len(s) > 64 || strings.ContainsAny(s, "/\\?&# ") {
			t.Fatalf("unsafe slug accepted: %q", s)
		}
	})
}
