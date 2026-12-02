package release

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeKeyFile(t *testing.T, dir, name string, b []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // WriteFile is subject to the umask
		t.Fatal(err)
	}
	return p
}

func TestLoadPrivateKeyAcceptsOnlyAStrictFile(t *testing.T) {
	priv, pub := newKey(t)
	pemb, _ := MarshalPrivateKeyPEM(priv)
	dir := t.TempDir()

	good := writeKeyFile(t, dir, "good.key", pemb, 0o600)
	got, err := LoadPrivateKey(good)
	if err != nil || !got.Equal(priv) {
		t.Fatalf("0600 key: %v", err)
	}
	if _, err := LoadPrivateKey(writeKeyFile(t, dir, "ro.key", pemb, 0o400)); err != nil {
		t.Fatalf("0400 key: %v", err)
	}

	for _, mode := range []os.FileMode{0o640, 0o644, 0o604, 0o660, 0o666, 0o700 | 0o070} {
		_, err := LoadPrivateKey(writeKeyFile(t, dir, "loose.key", pemb, mode))
		if err == nil || !strings.Contains(err.Error(), "too open") {
			t.Errorf("mode %04o: err = %v", mode, err)
		}
	}

	// Symlink to a perfectly good key file.
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(link); err == nil {
		t.Error("symlink accepted")
	}
	if _, err := LoadPrivateKey(dir); err == nil {
		t.Error("directory accepted")
	}
	if _, err := LoadPrivateKey(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}

	// Content problems: wrong type, trailing data, oversize, RSA/ECDSA key, the public key.
	pubPEM, _ := MarshalPublicKeyPEM(pub)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(ec)
	cases := map[string][]byte{
		"public key":      pubPEM,
		"ecdsa":           pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"two blocks":      append(append([]byte{}, pemb...), pemb...),
		"trailing":        append(append([]byte{}, pemb...), []byte("junk")...),
		"oversize":        append(append([]byte{}, pemb...), []byte(strings.Repeat("\n", maxKeyFileBytes))...),
		"garbage":         []byte("not a key"),
		"wrong pem label": pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}),
	}
	for name, b := range cases {
		if _, err := LoadPrivateKey(writeKeyFile(t, dir, "c.key", b, 0o600)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Whatever goes wrong, the error text must not contain the key material.
func TestLoadPrivateKeyErrorsNeverContainTheKey(t *testing.T) {
	priv, _ := newKey(t)
	pemb, _ := MarshalPrivateKeyPEM(priv)
	body := strings.Split(strings.TrimSpace(string(pemb)), "\n")[1]
	dir := t.TempDir()
	for name, mk := range map[string]func() string{
		"loose":    func() string { return writeKeyFile(t, dir, "a", pemb, 0o644) },
		"trailing": func() string { return writeKeyFile(t, dir, "b", append(append([]byte{}, pemb...), "x"...), 0o600) },
		"label": func() string {
			return writeKeyFile(t, dir, "c", []byte(strings.Replace(string(pemb), "PRIVATE KEY", "OTHER KEY", 2)), 0o600)
		},
	} {
		_, err := LoadPrivateKey(mk())
		if err == nil || strings.Contains(err.Error(), body) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestLoadPublicKey(t *testing.T) {
	priv, pub := newKey(t)
	dir := t.TempDir()
	pubPEM, _ := MarshalPublicKeyPEM(pub)
	got, err := LoadPublicKey(writeKeyFile(t, dir, "p.pub", pubPEM, 0o644))
	if err != nil || !got.Equal(pub) {
		t.Fatalf("public key: %v", err)
	}
	privPEM, _ := MarshalPrivateKeyPEM(priv)
	if _, err := LoadPublicKey(writeKeyFile(t, dir, "q.pub", privPEM, 0o644)); err == nil {
		t.Error("a private key was accepted as a public key")
	}
	link := filepath.Join(dir, "l.pub")
	os.Symlink(filepath.Join(dir, "p.pub"), link)
	if _, err := LoadPublicKey(link); err == nil {
		t.Error("symlink accepted")
	}
}

func TestKeyIDIsDistinctFromCommandSignerIDs(t *testing.T) {
	_, pub := newKey(t)
	id := KeyID(pub)
	if !strings.HasPrefix(id, "rel-ed25519:") || !keyIDRE.MatchString(id) {
		t.Fatalf("id = %q", id)
	}
	if KeyID(pub) != id {
		t.Fatal("not deterministic")
	}
}
