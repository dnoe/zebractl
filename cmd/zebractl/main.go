// Command zebractl is an optional single-binary helper for ZpoolZebra and
// self-hosted WireGuard + ZFS replication setups.
//
// Subcommands:
//
//	zebractl run --slug nightly-pg -- pg_dump ...
//	zebractl check [--endpoint http://[fd7a:eb7a::1]:8080/check]
//	zebractl init [--write] [--tunnel-v6 fd7a:eb7a:1001::2/128]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dnoe/zebractl/internal/keys"
)

const defaultTunnelEndpoint = "http://[fd7a:eb7a::1]:8080"

var (
	version         = "dev"
	commit          = "none"
	signalKillGrace = 5 * time.Second
)

var newHTTPClient = func(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("HTTP redirects disabled")
		},
	}
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "run":
		return cmdRun(args[1:], stdin, stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "init":
		return cmdInit(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		_, _ = fmt.Fprintf(stdout, "zebractl %s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		_, _ = fmt.Fprintf(stderr, "zebractl: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `zebractl - client helper for ZpoolZebra & WireGuard ZFS replication

Usage:
  zebractl run --slug <job> [flags] -- <command> [args...]
  zebractl check [--endpoint URL] [--json]
  zebractl init [--write] [--dir PATH] [--tunnel-v6 CIDR] [flags]
  zebractl version

Environment:
  ZEBRA_ENDPOINT   Default supervisor/check URL (defaults to http://[fd7a:eb7a::1]:8080)`)
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func cmdRun(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		slug        string
		endpoint    string
		timeout     time.Duration
		interval    time.Duration
		grace       time.Duration
		dryRun      bool
		noHeartbeat bool
	)
	fs.StringVar(&slug, "slug", "", "Required job slug reported to /beat/<slug>")
	fs.StringVar(&endpoint, "endpoint", envOrDefault("ZEBRA_ENDPOINT", defaultTunnelEndpoint), "Base URL of the tunnel heartbeat listener")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "HTTP timeout for the heartbeat ping")
	fs.DurationVar(&interval, "interval", 0, "Expected schedule interval sent as interval_sec to arm stale-cron alerts (e.g. 4h)")
	fs.DurationVar(&grace, "grace", 0, "Optional grace period sent as grace_sec before alerting (e.g. 30m)")
	fs.BoolVar(&dryRun, "dry-run", false, "Print the wrapped command and heartbeat URL without executing")
	fs.BoolVar(&noHeartbeat, "no-heartbeat", false, "Execute the wrapped command without sending a heartbeat")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if !isSafeSlug(slug) {
		_, _ = fmt.Fprintln(stderr, "zebractl run: valid --slug is required (letters, digits, '.', '_', '-')")
		return 2
	}
	if timeout <= 0 {
		_, _ = fmt.Fprintln(stderr, "zebractl run: --timeout must be positive")
		return 2
	}
	if interval < 0 || grace < 0 {
		_, _ = fmt.Fprintln(stderr, "zebractl run: --interval and --grace must be non-negative")
		return 2
	}
	if len(cmdArgs) == 0 {
		_, _ = fmt.Fprintln(stderr, "zebractl run: missing command after '--'")
		return 2
	}

	if dryRun {
		dryURL, err := buildBeatURLWithSchedule(endpoint, slug, 0, 0, interval, grace)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "zebractl run: %v\n", err)
			return 2
		}
		_, _ = fmt.Fprintf(stdout, "command: %s\nheartbeat: %s\n", strings.Join(cmdArgs, " "), dryURL)
		return 0
	}

	start := time.Now()
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	exitCode := 0
	var receivedSig syscall.Signal
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(stderr, "zebractl run: failed to start %q: %v\n", cmdArgs[0], err)
		exitCode = 1
	} else {
		sigCh := make(chan os.Signal, 4)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		doneCh := make(chan error, 1)
		go func() {
			doneCh <- cmd.Wait()
		}()

		var waitErr error
		var killTimer *time.Timer
		var killTimerCh <-chan time.Time
		forcedKill := false
		waiting := true
		for waiting {
			select {
			case waitErr = <-doneCh:
				waiting = false
			case sig := <-sigCh:
				if s, ok := sig.(syscall.Signal); ok && receivedSig == 0 {
					receivedSig = s
				}
				if cmd.Process != nil {
					if s, ok := sig.(syscall.Signal); ok {
						_ = syscall.Kill(-cmd.Process.Pid, s)
					} else {
						_ = cmd.Process.Signal(sig)
					}
				}
				if killTimer == nil {
					killTimer = time.NewTimer(signalKillGrace)
					killTimerCh = killTimer.C
				}
			case <-killTimerCh:
				killTimerCh = nil
				forcedKill = true
				if cmd.Process != nil {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
					_ = cmd.Process.Kill()
				}
			}
		}
		if killTimer != nil {
			killTimer.Stop()
		}
		signal.Stop(sigCh)

		if waitErr != nil {
			var exitErr *exec.ExitError
			if errors.As(waitErr, &exitErr) {
				if forcedKill && receivedSig != 0 {
					exitCode = 128 + int(receivedSig)
				} else {
					exitCode = exitErr.ExitCode()
					if exitCode < 0 {
						if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
							exitCode = 128 + int(ws.Signal())
						} else if receivedSig != 0 {
							exitCode = 128 + int(receivedSig)
						} else {
							exitCode = 1
						}
					}
				}
			} else {
				_, _ = fmt.Fprintf(stderr, "zebractl run: wait %q: %v\n", cmdArgs[0], waitErr)
				exitCode = 1
			}
		}
	}
	durMs := time.Since(start).Milliseconds()

	if !noHeartbeat {
		hbTimeout := timeout
		if receivedSig != 0 {
			hbTimeout = min(timeout, 3*time.Second)
		}
		beatURL, err := buildBeatURLWithSchedule(endpoint, slug, exitCode, durMs, interval, grace)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "zebractl run: invalid endpoint URL: %v\n", err)
		} else if err := sendHeartbeat(beatURL, hbTimeout); err != nil {
			// Warn to stderr so cron logs record connectivity issues without masking command exit code.
			_, _ = fmt.Fprintf(stderr, "zebractl run: heartbeat warning (%s): %v\n", beatURL, err)
		}
	}
	return exitCode
}

func buildBeatURL(endpoint, slug string, exitCode int, durMs int64) (string, error) {
	return buildBeatURLWithSchedule(endpoint, slug, exitCode, durMs, 0, 0)
}

func buildBeatURLWithSchedule(endpoint, slug string, exitCode int, durMs int64, interval, grace time.Duration) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid http/https endpoint %q", endpoint)
	}
	cleanPath := strings.TrimRight(u.Path, "/")
	cleanPath = strings.TrimSuffix(cleanPath, "/check")
	u.Path = cleanPath + "/beat/" + url.PathEscape(slug)
	q := u.Query()
	q.Set("exit", strconv.Itoa(exitCode))
	q.Set("dur_ms", strconv.FormatInt(durMs, 10))
	if interval > 0 {
		q.Set("interval_sec", strconv.FormatInt(int64(interval.Seconds()), 10))
	}
	if grace > 0 {
		q.Set("grace_sec", strconv.FormatInt(int64(grace.Seconds()), 10))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func sendHeartbeat(beatURL string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, beatURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "zebractl/"+version)
	resp, err := newHTTPClient(timeout).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		endpoint string
		timeout  time.Duration
		asJSON   bool
	)
	fs.StringVar(&endpoint, "endpoint", envOrDefault("ZEBRA_ENDPOINT", defaultTunnelEndpoint), "Diagnostic endpoint or base URL")
	fs.DurationVar(&timeout, "timeout", 5*time.Second, "HTTP request timeout")
	fs.BoolVar(&asJSON, "json", false, "Print raw JSON response")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if timeout <= 0 {
		_, _ = fmt.Fprintln(stderr, "zebractl check: --timeout must be positive")
		return 2
	}

	targetURL, err := buildCheckURL(endpoint)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zebractl check: %v\n", err)
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zebractl check: %v\n", err)
		return 1
	}
	req.Header.Set("User-Agent", "zebractl/"+version)

	resp, err := newHTTPClient(timeout).Do(req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zebractl check: request to %s failed: %v\n", targetURL, err)
		return 1
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zebractl check: read response failed: %v\n", err)
		return 1
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = fmt.Fprintf(stderr, "zebractl check: %s returned HTTP %d: %s\n", targetURL, resp.StatusCode, strings.TrimSpace(string(body)))
		return 1
	}

	if asJSON {
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(body)))
		return 0
	}

	var parsed map[string]any
	if err := json.Unmarshal(body, &parsed); err != nil {
		_, _ = fmt.Fprintln(stdout, strings.TrimSpace(string(body)))
		return 0
	}

	_, _ = fmt.Fprintf(stdout, "Endpoint: %s\n", targetURL)
	preferred := []string{
		"ok", "node_id", "tenant", "tier", "tunnel_ipv6",
		"endpoint_ip", "endpoint_port", "endpoint_asn", "endpoint_org",
		"handshake_age_sec", "last_handshake", "hold_days", "egress_frozen",
		"remote_ip", "wan_ip", "client_ip", "asn", "asn_org", "org",
		"cgnat_port", "remote_port", "tunnel_v6",
	}
	printed := make(map[string]bool)
	for _, k := range preferred {
		if v, exists := parsed[k]; exists {
			_, _ = fmt.Fprintf(stdout, "  %-18s %v\n", k+":", v)
			printed[k] = true
		}
	}
	var rest []string
	for k := range parsed {
		if !printed[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		_, _ = fmt.Fprintf(stdout, "  %-18s %v\n", k+":", parsed[k])
	}
	return 0
}

func buildCheckURL(endpoint string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid http/https endpoint %q", endpoint)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/check"
	}
	return u.String(), nil
}

func hasControlOrNewline(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func resolveInitDir(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" || trimmed == "~" || strings.HasPrefix(trimmed, "~/") {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", errors.New("cannot determine home directory (HOME unset); pass --dir explicitly")
		}
		if trimmed == "" {
			return filepath.Join(home, ".config", "zebractl"), nil
		}
		if trimmed == "~" {
			return home, nil
		}
		return filepath.Join(home, strings.TrimPrefix(trimmed, "~/")), nil
	}
	return trimmed, nil
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)

	defaultDir := "~/.config/zebractl"
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		defaultDir = filepath.Join(home, ".config", "zebractl")
	}

	var (
		dir          string
		writeFiles   bool
		force        bool
		tunnelV6     string
		serverPubKey string
		endpoint     string
		targetHost   string
		dataset      string
		sshUser      string
		comment      string
	)
	fs.StringVar(&dir, "dir", defaultDir, "Directory where keys are written when --write is set")
	fs.BoolVar(&writeFiles, "write", false, "Write generated WireGuard and SSH keys to --dir (mode 0600)")
	fs.BoolVar(&force, "force", false, "Overwrite existing key files when --write is set")
	fs.StringVar(&tunnelV6, "tunnel-v6", "fd7a:eb7a:0000::2/128", "Assigned WireGuard IPv6 /128 address")
	fs.StringVar(&serverPubKey, "server-pubkey", "<SERVER_WG_PUBLIC_KEY>", "Server WireGuard public key")
	fs.StringVar(&endpoint, "endpoint", "ingest.zpoolzebra.net:51820", "Server WireGuard UDP endpoint")
	fs.StringVar(&targetHost, "target-host", "[fd7a:eb7a::1]", "Remote SSH host inside the WireGuard tunnel")
	fs.StringVar(&dataset, "dataset", "tank/backups/your-slug/host", "Remote ZFS target dataset path")
	fs.StringVar(&sshUser, "ssh-user", "zzsink", "Remote SSH replication username")
	fs.StringVar(&comment, "comment", "zebractl", "SSH public key comment")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	for _, kv := range []struct {
		flag string
		val  string
	}{
		{"--tunnel-v6", tunnelV6},
		{"--server-pubkey", serverPubKey},
		{"--endpoint", endpoint},
		{"--target-host", targetHost},
		{"--dataset", dataset},
		{"--ssh-user", sshUser},
	} {
		if strings.TrimSpace(kv.val) == "" || hasControlOrNewline(kv.val) {
			_, _ = fmt.Fprintf(stderr, "zebractl init: invalid %s value (empty or contains control/newline characters)\n", kv.flag)
			return 2
		}
	}

	resolvedDir, dirErr := resolveInitDir(dir)
	if writeFiles && dirErr != nil {
		_, _ = fmt.Fprintf(stderr, "zebractl init: %v\n", dirErr)
		return 2
	}
	if dirErr == nil {
		dir = resolvedDir
	}

	wgKP, err := keys.GenerateWireGuard()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zebractl init: %v\n", err)
		return 1
	}
	sshKP, err := keys.GenerateSSHEd25519(comment)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "zebractl init: %v\n", err)
		return 1
	}

	wgPrivPath := filepath.Join(dir, "wg.key")
	sshPrivPath := filepath.Join(dir, "id_ed25519_zebractl")
	wgSnippetPriv := wgKP.PrivateKey
	syncoidSSHKey := "<PATH_TO_SAVED_SSH_PRIVATE_KEY>"
	if writeFiles {
		files := []struct {
			path string
			data string
			mode os.FileMode
		}{
			{wgPrivPath, wgKP.PrivateKey + "\n", 0o600},
			{filepath.Join(dir, "wg.pub"), wgKP.PublicKey + "\n", 0o644},
			{sshPrivPath, sshKP.PrivateKeyPEM, 0o600},
			{filepath.Join(dir, "id_ed25519_zebractl.pub"), sshKP.PublicKeyLine + "\n", 0o644},
		}
		if !force {
			for _, f := range files {
				if _, sErr := os.Lstat(f.path); sErr == nil {
					_, _ = fmt.Fprintf(stderr, "zebractl init: %s already exists (pass --force to overwrite)\n", f.path)
					return 1
				}
			}
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			_, _ = fmt.Fprintf(stderr, "zebractl init: mkdir %s: %v\n", dir, err)
			return 1
		}
		for _, f := range files {
			if err := writeKeyFile(f.path, f.data, f.mode, force); err != nil {
				_, _ = fmt.Fprintf(stderr, "zebractl init: %v\n", err)
				return 1
			}
		}
		wgSnippetPriv = fmt.Sprintf("<contents of %s>", wgPrivPath)
		syncoidSSHKey = sshPrivPath
		_, _ = fmt.Fprintf(stdout, "Wrote keypair files into %s (private keys 0600)\n\n", dir)
	}

	_, _ = fmt.Fprintf(stdout, "=== Public Keys (register these in your server/portal) ===\n")
	_, _ = fmt.Fprintf(stdout, "WireGuard PublicKey: %s\n", wgKP.PublicKey)
	_, _ = fmt.Fprintf(stdout, "SSH Ed25519 PubKey:  %s\n\n", sshKP.PublicKeyLine)

	if !writeFiles {
		_, _ = fmt.Fprintf(stdout, "WireGuard PrivateKey (keep secret!): %s\n", wgKP.PrivateKey)
		_, _ = fmt.Fprintf(stdout, "SSH Ed25519 PrivateKey (save as chmod 0600 file and keep secret!):\n%s\n", sshKP.PrivateKeyPEM)
		_, _ = fmt.Fprintf(stdout, "(Tip: pass --write to save keys to %s with 0600 permissions)\n\n", dir)
	}

	_, _ = fmt.Fprintf(stdout, "=== /etc/wireguard/zpoolzebra.conf (wg-quick / Linux) ===\n")
	_, _ = fmt.Fprintf(stdout, `[Interface]
PrivateKey = %s
Address = %s
MTU = 1420

[Peer]
PublicKey = %s
Endpoint = %s
AllowedIPs = fd7a:eb7a::1/128
PersistentKeepalive = 25

`, wgSnippetPriv, tunnelV6, serverPubKey, endpoint)

	_, _ = fmt.Fprintf(stdout, "=== Replication Command (syncoid + zebractl heartbeat) ===\n")
	_, _ = fmt.Fprintf(stdout, "zebractl run --slug nightly-zfs --interval 24h --grace 30m -- \\\n")
	_, _ = fmt.Fprintf(stdout, "  syncoid --sshkey=%s --no-privilege-elevation --no-sync-snap --compress=none --sendoptions=\"w\" \\\n", syncoidSSHKey)
	_, _ = fmt.Fprintf(stdout, "  tank/data %s@%s:%s\n", sshUser, targetHost, dataset)

	return 0
}

// writeKeyFile writes key material safely: atomic O_EXCL creation when force is
// false, or temp-file + explicit chmod + rename when force is true so secret
// files always land with the exact target permissions.
func writeKeyFile(path, data string, mode os.FileMode, force bool) error {
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%s already exists (pass --force to overwrite)", path)
			}
			return fmt.Errorf("create %s: %w", path, err)
		}
		_, wErr := io.WriteString(f, data)
		cErr := f.Close()
		if wErr != nil {
			_ = os.Remove(path)
			return fmt.Errorf("write %s: %w", path, wErr)
		}
		if cErr != nil {
			_ = os.Remove(path)
			return fmt.Errorf("close %s: %w", path, cErr)
		}
		return nil
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".zebractl-tmp-*")
	if err != nil {
		return fmt.Errorf("temp file for %s: %w", path, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if _, err := io.WriteString(tmp, data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func isSafeSlug(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
