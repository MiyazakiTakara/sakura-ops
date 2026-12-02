package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const maxKeyFileBytes = 4 << 10

// KeyID names a release public key: "rel-ed25519:" and the first 16 bytes of the SHA-256 of the raw key, in hex. The prefix keeps
// it apart from the command signer's key ids ("ed25519:...", internal/signing): the release key is a different key for a different
// purpose (docs/19-release-plan.md) and an id of one kind never names the other.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "rel-ed25519:" + hex.EncodeToString(h[:16])
}

// openRegular opens path without following a symlink and returns the file with its metadata. Errors never contain file content.
func openRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w (a symlink is refused)", path, unwrapPath(err))
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, st, nil
}

func unwrapPath(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// LoadPrivateKey reads an Ed25519 private key (PKCS#8 PEM, "PRIVATE KEY") from a file that must be a regular file (not a symlink),
// owned by the caller, with no group or other permission bits (so 0600 or 0400) and at most 4 KiB. The key is never logged and no
// error contains key material.
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	f, st, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("signing key %s: mode %04o is too open; it must be 0600 or 0400 (no group or other access)", path, st.Mode().Perm())
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || int(sys.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("signing key %s: not owned by the user running the tool", path)
	}
	b, err := readLimited(f, maxKeyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: %w", path, err)
	}
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(bytesTrim(rest)) != 0 {
		return nil, fmt.Errorf("signing key %s: expected exactly one PKCS#8 PEM block (PRIVATE KEY)", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("signing key %s: not a PKCS#8 private key", path)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("signing key %s: not an Ed25519 key", path)
	}
	return priv, nil
}

// LoadPublicKey reads an Ed25519 public key (SPKI PEM, "PUBLIC KEY") from a regular file (not a symlink) of at most 4 KiB.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	f, _, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := readLimited(f, maxKeyFileBytes)
	if err != nil {
		return nil, fmt.Errorf("public key %s: %w", path, err)
	}
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" || len(bytesTrim(rest)) != 0 {
		return nil, fmt.Errorf("public key %s: expected exactly one SPKI PEM block (PUBLIC KEY)", path)
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("public key %s: not an SPKI public key", path)
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key %s: not an Ed25519 key", path)
	}
	return pub, nil
}

// MarshalPublicKeyPEM and MarshalPrivateKeyPEM write the formats openssl reads (`openssl pkey`, `openssl pkeyutl`).
func MarshalPublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

func MarshalPrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func readLimited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return b, nil
}

func bytesTrim(b []byte) []byte {
	for len(b) > 0 && (b[0] == '\n' || b[0] == '\r' || b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}
