package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func readSSHString(t *testing.T, r *bytes.Reader) []byte {
	t.Helper()
	var n uint32
	if err := binary.Read(r, binary.BigEndian, &n); err != nil {
		t.Fatalf("read SSH string length: %v", err)
	}
	if int(n) > r.Len() {
		t.Fatalf("SSH string length %d exceeds remaining %d bytes", n, r.Len())
	}
	b := make([]byte, n)
	if _, err := r.Read(b); err != nil {
		t.Fatalf("read SSH string payload: %v", err)
	}
	return b
}

func TestOpenSSHPrivateKeyWireStructureAndSignVerify(t *testing.T) {
	for _, comment := range []string{"", "nas@home", "backup-key-with-longer-comment@example"} {
		kp, err := GenerateSSHEd25519(comment)
		if err != nil {
			t.Fatalf("GenerateSSHEd25519(%q): %v", comment, err)
		}

		// Verify 70-col PEM wrapping.
		lines := strings.Split(strings.TrimSpace(kp.PrivateKeyPEM), "\n")
		if len(lines) < 3 || lines[0] != "-----BEGIN OPENSSH PRIVATE KEY-----" || lines[len(lines)-1] != "-----END OPENSSH PRIVATE KEY-----" {
			t.Fatalf("bad PEM armor for %q", comment)
		}
		var b64Joined strings.Builder
		for _, ln := range lines[1 : len(lines)-1] {
			if len(ln) > 70 {
				t.Fatalf("PEM body line len %d > 70", len(ln))
			}
			b64Joined.WriteString(ln)
		}

		raw, err := base64.StdEncoding.DecodeString(b64Joined.String())
		if err != nil {
			t.Fatalf("base64 decode PEM body: %v", err)
		}
		const magic = "openssh-key-v1\x00"
		if !bytes.HasPrefix(raw, []byte(magic)) {
			t.Fatal("missing openssh-key-v1 magic")
		}

		r := bytes.NewReader(raw[len(magic):])
		if cipher := string(readSSHString(t, r)); cipher != "none" {
			t.Fatalf("cipher=%q, want none", cipher)
		}
		if kdf := string(readSSHString(t, r)); kdf != "none" {
			t.Fatalf("kdf=%q, want none", kdf)
		}
		if opts := readSSHString(t, r); len(opts) != 0 {
			t.Fatalf("expected empty kdfoptions, got %x", opts)
		}
		var numKeys uint32
		if err := binary.Read(r, binary.BigEndian, &numKeys); err != nil || numKeys != 1 {
			t.Fatalf("numKeys=%d err=%v, want 1", numKeys, err)
		}
		pubBlob := readSSHString(t, r)
		privSection := readSSHString(t, r)
		if r.Len() != 0 {
			t.Fatalf("unexpected trailing bytes in key envelope: %d", r.Len())
		}
		if len(privSection)%8 != 0 {
			t.Fatalf("private section length %d not a multiple of 8", len(privSection))
		}

		// Public key line must match wire pubBlob verbatim.
		fields := strings.Fields(kp.PublicKeyLine)
		wantLinePub, err := base64.StdEncoding.DecodeString(fields[1])
		if err != nil || !bytes.Equal(wantLinePub, pubBlob) {
			t.Fatalf("public key line blob mismatch")
		}

		pr := bytes.NewReader(privSection)
		var check1, check2 uint32
		_ = binary.Read(pr, binary.BigEndian, &check1)
		_ = binary.Read(pr, binary.BigEndian, &check2)
		if check1 != check2 {
			t.Fatalf("checkint mismatch: %d != %d", check1, check2)
		}
		if kt := string(readSSHString(t, pr)); kt != "ssh-ed25519" {
			t.Fatalf("priv keytype=%q", kt)
		}
		pub32 := readSSHString(t, pr)
		priv64 := readSSHString(t, pr)
		gotComment := string(readSSHString(t, pr))
		if len(pub32) != ed25519.PublicKeySize || len(priv64) != ed25519.PrivateKeySize {
			t.Fatalf("bad ed25519 key lengths pub=%d priv=%d", len(pub32), len(priv64))
		}
		if gotComment != comment {
			t.Fatalf("comment=%q, want %q", gotComment, comment)
		}

		// Check deterministic 1,2,3... padding to block size 8.
		padBytes := make([]byte, pr.Len())
		_, _ = pr.Read(padBytes)
		for i, pb := range padBytes {
			if pb != byte(i+1) {
				t.Fatalf("bad padding byte at %d: got %d, want %d", i, pb, i+1)
			}
		}

		// Verify extracted private key signs and validates against extracted public key.
		msg := []byte("zpoolzebra-ed25519-verification")
		sig := ed25519.Sign(ed25519.PrivateKey(priv64), msg)
		if !ed25519.Verify(ed25519.PublicKey(pub32), msg, sig) {
			t.Fatal("ed25519 Sign/Verify roundtrip failed")
		}
	}
}

func TestWireGuardKeyEntropyAndUniqueness(t *testing.T) {
	const count = 200
	seenPriv := make(map[string]bool, count)
	seenPub := make(map[string]bool, count)
	var prevPriv *ecdh.PrivateKey

	for i := 0; i < count; i++ {
		kp, err := GenerateWireGuard()
		if err != nil {
			t.Fatal(err)
		}
		if seenPriv[kp.PrivateKey] || seenPub[kp.PublicKey] {
			t.Fatalf("duplicate WireGuard key detected at iteration %d", i)
		}
		seenPriv[kp.PrivateKey] = true
		seenPub[kp.PublicKey] = true

		privRaw, _ := base64.StdEncoding.DecodeString(kp.PrivateKey)
		pubRaw, _ := base64.StdEncoding.DecodeString(kp.PublicKey)
		priv, err := ecdh.X25519().NewPrivateKey(privRaw)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ecdh.X25519().NewPublicKey(pubRaw)
		if err != nil {
			t.Fatal(err)
		}
		if prevPriv != nil {
			s1, err := prevPriv.ECDH(pub)
			if err != nil || len(s1) != 32 {
				t.Fatalf("ECDH failed at %d: %v", i, err)
			}
		}
		prevPriv = priv
	}
}

func FuzzGenerateSSHEd25519Comment(f *testing.F) {
	f.Add("alice@nas")
	f.Add("user\nssh-ed25519 AAAA")
	f.Add("")

	f.Fuzz(func(t *testing.T, comment string) {
		kp, err := GenerateSSHEd25519(comment)
		if err != nil {
			return
		}
		if strings.ContainsAny(kp.PublicKeyLine, "\n\r\x00") {
			t.Fatalf("public key line contains newline/nul: %q", kp.PublicKeyLine)
		}
	})
}

func BenchmarkGenerateWireGuard(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := GenerateWireGuard(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerateSSHEd25519(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := GenerateSSHEd25519("bench@nas"); err != nil {
			b.Fatal(err)
		}
	}
}
