// Package keys generates pure-Go WireGuard (Curve25519) and OpenSSH (ed25519)
// keypairs with zero external dependencies.
package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// randReader defaults to crypto/rand.Reader and may be overridden in tests.
var randReader io.Reader = rand.Reader

// WireGuardKeypair holds base64-encoded X25519 keys suitable for wg(8) / wg-quick.
type WireGuardKeypair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// SSHKeypair holds an OpenSSH PEM private key and authorized_keys public line.
type SSHKeypair struct {
	PrivateKeyPEM string `json:"private_key_pem"`
	PublicKeyLine string `json:"public_key_line"`
}

// GenerateWireGuard creates a new Curve25519 WireGuard keypair using clamped X25519 scalars matching wg(8).
func GenerateWireGuard() (WireGuardKeypair, error) {
	var raw [32]byte
	if _, err := io.ReadFull(randReader, raw[:]); err != nil {
		return WireGuardKeypair{}, fmt.Errorf("generate X25519 key: %w", err)
	}
	raw[0] &= 248
	raw[31] = (raw[31] & 127) | 64
	priv, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		return WireGuardKeypair{}, fmt.Errorf("generate X25519 key: %w", err)
	}
	return WireGuardKeypair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// GenerateSSHEd25519 creates a new ed25519 keypair encoded in OpenSSH v1 format.
func GenerateSSHEd25519(comment string) (SSHKeypair, error) {
	cleanComment := strings.TrimSpace(comment)
	if len(cleanComment) > 128 {
		return SSHKeypair{}, errors.New("SSH key comment must be at most 128 characters")
	}
	for i := 0; i < len(cleanComment); i++ {
		if cleanComment[i] < 0x20 || cleanComment[i] > 0x7e {
			return SSHKeypair{}, errors.New("SSH key comment must contain only printable ASCII characters")
		}
	}

	pub, priv, err := ed25519.GenerateKey(randReader)
	if err != nil {
		return SSHKeypair{}, fmt.Errorf("generate ed25519 key: %w", err)
	}
	var checkBytes [4]byte
	if _, err := io.ReadFull(randReader, checkBytes[:]); err != nil {
		return SSHKeypair{}, fmt.Errorf("generate checkint: %w", err)
	}
	checkInt := binary.BigEndian.Uint32(checkBytes[:])

	pubBlob := encodeSSHPublicBlob(pub)
	pubLine := "ssh-ed25519 " + base64.StdEncoding.EncodeToString(pubBlob)
	if cleanComment != "" {
		pubLine += " " + cleanComment
	}

	pemStr := encodeOpenSSHPrivateKey(pubBlob, pub, priv, cleanComment, checkInt)
	return SSHKeypair{
		PrivateKeyPEM: pemStr,
		PublicKeyLine: pubLine,
	}, nil
}

func encodeSSHPublicBlob(pub ed25519.PublicKey) []byte {
	var buf bytes.Buffer
	writeSSHString(&buf, []byte("ssh-ed25519"))
	writeSSHString(&buf, pub)
	return buf.Bytes()
}

func encodeOpenSSHPrivateKey(pubBlob []byte, pub ed25519.PublicKey, priv ed25519.PrivateKey, comment string, checkInt uint32) string {
	var privSection bytes.Buffer
	_ = binary.Write(&privSection, binary.BigEndian, checkInt)
	_ = binary.Write(&privSection, binary.BigEndian, checkInt)
	writeSSHString(&privSection, []byte("ssh-ed25519"))
	writeSSHString(&privSection, pub)
	writeSSHString(&privSection, priv) // 64 bytes: 32-byte seed || 32-byte pubkey
	writeSSHString(&privSection, []byte(comment))

	// Pad to cipher block size (8 bytes for "none") with 1, 2, 3, ...
	const blockSize = 8
	for pad := byte(1); privSection.Len()%blockSize != 0; pad++ {
		privSection.WriteByte(pad)
	}

	var raw bytes.Buffer
	raw.WriteString("openssh-key-v1\x00")
	writeSSHString(&raw, []byte("none")) // ciphername
	writeSSHString(&raw, []byte("none")) // kdfname
	writeSSHString(&raw, nil)            // kdfoptions
	_ = binary.Write(&raw, binary.BigEndian, uint32(1))
	writeSSHString(&raw, pubBlob)
	writeSSHString(&raw, privSection.Bytes())

	encoded := base64.StdEncoding.EncodeToString(raw.Bytes())
	var pem bytes.Buffer
	pem.WriteString("-----BEGIN OPENSSH PRIVATE KEY-----\n")
	for i := 0; i < len(encoded); i += 70 {
		end := i + 70
		if end > len(encoded) {
			end = len(encoded)
		}
		pem.WriteString(encoded[i:end])
		pem.WriteByte('\n')
	}
	pem.WriteString("-----END OPENSSH PRIVATE KEY-----\n")
	return pem.String()
}

func writeSSHString(buf *bytes.Buffer, b []byte) {
	_ = binary.Write(buf, binary.BigEndian, uint32(len(b)))
	buf.Write(b)
}
