package release

import (
	"crypto/ed25519"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

// opensslMajor returns the major version of the openssl on PATH, or 0 when there is none.
func opensslMajor() int {
	out, err := exec.Command("openssl", "version").Output()
	if err != nil {
		return 0
	}
	m := regexp.MustCompile(`^OpenSSL (\d+)\.`).FindStringSubmatch(string(out))
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// `openssl pkeyutl -verify -rawin` for Ed25519 exists from OpenSSL 3.0 (Ubuntu 24.04: 3.0.x). OpenSSL 1.1.1 (Oracle Linux 8) has no
// -rawin, so there the Go verifier (sakuraops-release verify) is the verification path (ADR-0004). The skip is that documented
// platform limit, not a missing test: scripts/package-ci.sh runs the same openssl commands in CI and fails there when openssl is
// too old on the runner.
func TestOpenSSLVerifiesTheSameBytes(t *testing.T) {
	if opensslMajor() < 3 {
		t.Skip("openssl 3 or newer is needed for `pkeyutl -verify -rawin` (ADR-0004: on OpenSSL 1.1.1 hosts use the Go verifier)")
	}
	dir := t.TempDir()
	pubPEM, _ := MarshalPublicKeyPEM(vectorKey().Public().(ed25519.PublicKey))
	pubFile := filepath.Join(dir, "pub.pem")
	os.WriteFile(pubFile, pubPEM, 0o644)
	man, _ := os.ReadFile(filepath.Join("testdata", "manifest.golden.json"))
	sig, _ := os.ReadFile(filepath.Join("testdata", "manifest.golden.json.sig"))
	verify := func(m, s []byte) error {
		mf, sf := filepath.Join(dir, "m"), filepath.Join(dir, "s")
		os.WriteFile(mf, m, 0o644)
		os.WriteFile(sf, s, 0o644)
		return exec.Command("openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pubFile, "-in", mf, "-sigfile", sf).Run()
	}
	if err := verify(man, sig); err != nil {
		t.Fatalf("openssl does not verify the golden signature: %v", err)
	}
	bad := append([]byte(nil), man...)
	bad[10] ^= 1
	if err := verify(bad, sig); err == nil {
		t.Fatal("openssl verified a tampered manifest")
	}
	if err := verify(man, sig[:63]); err == nil {
		t.Fatal("openssl verified a truncated signature")
	}
}
