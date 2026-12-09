package keys

import (
	"crypto/ecdh"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateWireGuard(t *testing.T) {
	kp, err := GenerateWireGuard()
	if err != nil {
		t.Fatalf("GenerateWireGuard failed: %v", err)
	}
	privBytes, err := base64.StdEncoding.DecodeString(kp.PrivateKey)
	if err != nil || len(privBytes) != 32 {
		t.Fatalf("invalid WG private key len=%d err=%v", len(privBytes), err)
	}
	pubBytes, err := base64.StdEncoding.DecodeString(kp.PublicKey)
	if err != nil || len(pubBytes) != 32 {
		t.Fatalf("invalid WG public key len=%d err=%v", len(pubBytes), err)
	}

	reconstructed, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		t.Fatalf("NewPrivateKey failed: %v", err)
	}
	gotPub := base64.StdEncoding.EncodeToString(reconstructed.PublicKey().Bytes())
	if gotPub != kp.PublicKey {
		t.Fatalf("derived pubkey %q != %q", gotPub, kp.PublicKey)
	}
}

func TestGenerateSSHEd25519AndVerifyWithSSHKeygen(t *testing.T) {
	kp, err := GenerateSSHEd25519("backup@nas")
	if err != nil {
		t.Fatalf("GenerateSSHEd25519 failed: %v", err)
	}
	if !strings.HasPrefix(kp.PrivateKeyPEM, "-----BEGIN OPENSSH PRIVATE KEY-----\n") {
		t.Fatalf("missing OpenSSH PEM header: %q", kp.PrivateKeyPEM)
	}
	if !strings.HasPrefix(kp.PublicKeyLine, "ssh-ed25519 ") || !strings.HasSuffix(kp.PublicKeyLine, " backup@nas") {
		t.Fatalf("unexpected public key line: %q", kp.PublicKeyLine)
	}

	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed; skipping external verification")
	}

	tmpKey := filepath.Join(t.TempDir(), "id_ed25519_zebractl")
	if err := os.WriteFile(tmpKey, []byte(kp.PrivateKeyPEM), 0o600); err != nil {
		t.Fatalf("write temp key: %v", err)
	}
	out, err := exec.Command(sshKeygen, "-y", "-f", tmpKey).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -y rejected generated key: %v (%s)", err, string(out))
	}
	gotPub := strings.TrimSpace(string(out))
	if gotPub != kp.PublicKeyLine {
		t.Fatalf("ssh-keygen -y output %q != %q", gotPub, kp.PublicKeyLine)
	}

	// Empty comment yields two space-separated fields and distinct keys across invocations.
	kpEmpty, err := GenerateSSHEd25519("")
	if err != nil {
		t.Fatalf("GenerateSSHEd25519 empty comment: %v", err)
	}
	if fields := strings.Fields(kpEmpty.PublicKeyLine); len(fields) != 2 {
		t.Fatalf("expected 2 fields with empty comment, got %q", kpEmpty.PublicKeyLine)
	}
	if kpEmpty.PublicKeyLine == kp.PublicKeyLine {
		t.Fatal("consecutive keys unexpectedly matched")
	}
}
