package keys

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type errAfterReader struct {
	limit int
	read  int
}

func (e *errAfterReader) Read(p []byte) (int, error) {
	if e.read >= e.limit {
		return 0, errors.New("rng exhausted")
	}
	rem := e.limit - e.read
	if len(p) > rem {
		p = p[:rem]
	}
	n, err := rand.Read(p)
	e.read += n
	return n, err
}

func TestGenerateWireGuard(t *testing.T) {
	kp1, err := GenerateWireGuard()
	if err != nil {
		t.Fatalf("GenerateWireGuard failed: %v", err)
	}
	kp2, err := GenerateWireGuard()
	if err != nil {
		t.Fatalf("GenerateWireGuard #2 failed: %v", err)
	}
	priv1Bytes, err := base64.StdEncoding.DecodeString(kp1.PrivateKey)
	if err != nil || len(priv1Bytes) != 32 {
		t.Fatalf("invalid WG private key len=%d err=%v", len(priv1Bytes), err)
	}
	for i := 0; i < 16; i++ {
		kp, kErr := GenerateWireGuard()
		if kErr != nil {
			t.Fatalf("GenerateWireGuard #%d failed: %v", i, kErr)
		}
		raw, dErr := base64.StdEncoding.DecodeString(kp.PrivateKey)
		if dErr != nil || len(raw) != 32 {
			t.Fatalf("bad key len=%d err=%v", len(raw), dErr)
		}
		if raw[0]&7 != 0 || raw[31]&128 != 0 || raw[31]&64 != 64 {
			t.Fatalf("unclamped X25519 WireGuard private key bits: raw[0]=%08b raw[31]=%08b", raw[0], raw[31])
		}
	}
	pub1Bytes, err := base64.StdEncoding.DecodeString(kp1.PublicKey)
	if err != nil || len(pub1Bytes) != 32 {
		t.Fatalf("invalid WG public key len=%d err=%v", len(pub1Bytes), err)
	}
	priv2Bytes, _ := base64.StdEncoding.DecodeString(kp2.PrivateKey)
	pub2Bytes, _ := base64.StdEncoding.DecodeString(kp2.PublicKey)

	priv1, err := ecdh.X25519().NewPrivateKey(priv1Bytes)
	if err != nil {
		t.Fatalf("NewPrivateKey failed: %v", err)
	}
	gotPub1 := base64.StdEncoding.EncodeToString(priv1.PublicKey().Bytes())
	if gotPub1 != kp1.PublicKey {
		t.Fatalf("derived pubkey %q != %q", gotPub1, kp1.PublicKey)
	}

	// Verify X25519 ECDH key agreement between two generated pairs.
	priv2, _ := ecdh.X25519().NewPrivateKey(priv2Bytes)
	pub1, _ := ecdh.X25519().NewPublicKey(pub1Bytes)
	pub2, _ := ecdh.X25519().NewPublicKey(pub2Bytes)
	secA, err := priv1.ECDH(pub2)
	if err != nil {
		t.Fatalf("ECDH A failed: %v", err)
	}
	secB, err := priv2.ECDH(pub1)
	if err != nil || string(secA) != string(secB) {
		t.Fatalf("ECDH shared secret mismatch: err=%v", err)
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

func TestKeygenValidationAndRNGFailures(t *testing.T) {
	for _, badComment := range []string{
		"user\nssh-ed25519 AAAA",
		"user\x00host",
		"user\thost",
		"bad\x7f",
		"nonascii-\x80",
		"utf8-café",
		strings.Repeat("a", 129),
	} {
		if _, err := GenerateSSHEd25519(badComment); err == nil {
			t.Fatalf("expected comment rejection for %q", badComment)
		}
	}

	// Trimming whitespace + exact 128-char printable ASCII comment must succeed.
	exact128 := strings.Repeat("a", 128)
	kp128, err := GenerateSSHEd25519("  " + exact128 + "\n")
	if err != nil {
		t.Fatalf("expected 128-char printable ASCII comment to succeed: %v", err)
	}
	if !strings.HasSuffix(kp128.PublicKeyLine, " "+exact128) {
		t.Fatalf("expected normalized 128-char comment in pubkey line, got %q", kp128.PublicKeyLine)
	}

	orig := randReader
	t.Cleanup(func() { randReader = orig })

	// Immediate RNG failure triggers error in both generators.
	randReader = &errAfterReader{limit: 0}
	if _, err := GenerateWireGuard(); err == nil {
		t.Fatal("expected WireGuard RNG error")
	}
	if _, err := GenerateSSHEd25519("ok"); err == nil {
		t.Fatal("expected Ed25519 RNG error")
	}

	// Fail after 32-byte Ed25519 seed to exercise checkint io.ReadFull failure.
	randReader = &errAfterReader{limit: 32}
	if _, err := GenerateSSHEd25519("ok"); err == nil || !strings.Contains(err.Error(), "checkint") {
		t.Fatalf("expected checkint RNG error, got %v", err)
	}
	_ = io.EOF
}
