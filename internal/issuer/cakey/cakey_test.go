package cakey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
)

func caDir(t *testing.T) string {
	d := filepath.Join(t.TempDir(), "ca")
	if _, _, err := Init(d, "Test CA", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestInitWritesAProfileCAWithTheRightModes(t *testing.T) {
	d := filepath.Join(t.TempDir(), "ca")
	cert, id, err := Init(d, "SakuraOps lab agent CA", 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := agentident.CheckCA(cert); err != nil {
		t.Fatal(err)
	}
	if id != agentident.IssuerKeyID(cert) || !strings.HasPrefix(id, "sha256:") {
		t.Fatalf("id %q", id)
	}
	for name, want := range map[string]os.FileMode{KeyFile: 0o600, CertFile: 0o644} {
		st, err := os.Stat(filepath.Join(d, name))
		if err != nil || st.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", name, st, err)
		}
	}
	if st, _ := os.Stat(d); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode().Perm())
	}
	// The directory holds exactly the two files (no temporaries).
	if ents, _ := os.ReadDir(d); len(ents) != 2 {
		t.Fatalf("files %v", ents)
	}
	// 5 years by default.
	if got := cert.NotAfter.Sub(cert.NotBefore); got < 5*365*24*time.Hour || got > 5*365*24*time.Hour+time.Hour {
		t.Fatalf("validity %v", got)
	}
	ca, err := Load(d, time.Now())
	if err != nil || ca.IssuerKeyID() != id {
		t.Fatalf("load: %v", err)
	}
	if !strings.Contains(string(ca.CertPEM()), "BEGIN CERTIFICATE") || strings.Contains(string(ca.CertPEM()), "PRIVATE") {
		t.Fatal("CertPEM")
	}
}

func TestInitRefusesToOverwriteAnything(t *testing.T) {
	d := caDir(t)
	before, _ := os.ReadFile(filepath.Join(d, KeyFile))
	if _, _, err := Init(d, "Again", 0, time.Now()); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("second init: %v", err)
	}
	// Either file alone is enough to refuse.
	if err := os.Remove(filepath.Join(d, CertFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Init(d, "Again", 0, time.Now()); err == nil {
		t.Fatal("init over an existing key")
	}
	if after, _ := os.ReadFile(filepath.Join(d, KeyFile)); string(before) != string(after) {
		t.Fatal("the CA key was replaced")
	}
}

func TestInitValidatesItsInput(t *testing.T) {
	d := filepath.Join(t.TempDir(), "ca")
	for name, f := range map[string]func() error{
		"empty name":    func() error { _, _, e := Init(d, "", 0, time.Now()); return e },
		"long name":     func() error { _, _, e := Init(d, strings.Repeat("a", 65), 0, time.Now()); return e },
		"control char":  func() error { _, _, e := Init(d, "a\nb", 0, time.Now()); return e },
		"non-ASCII":     func() error { _, _, e := Init(d, "Sakurą", 0, time.Now()); return e },
		"tiny validity": func() error { _, _, e := Init(d, "x", time.Hour, time.Now()); return e },
		"huge validity": func() error { _, _, e := Init(d, "x", 20*365*24*time.Hour, time.Now()); return e },
		"relative dir":  func() error { _, _, e := Init("ca", "x", 0, time.Now()); return e },
	} {
		if err := f(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := os.Stat(d); err == nil {
		t.Error("a directory was created by a refused init")
	}
}

func TestLoadRefusesUnsafeKeyFiles(t *testing.T) {
	d := caDir(t)
	k := filepath.Join(d, KeyFile)
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o666} {
		if err := os.Chmod(k, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(d, time.Now()); err == nil || !strings.Contains(err.Error(), "mode 0600") {
			t.Errorf("key mode %04o accepted: %v", mode, err)
		}
	}
	if err := os.Chmod(k, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(d, time.Now()); err != nil {
		t.Fatal(err)
	}
	// A symlinked key is refused.
	real := filepath.Join(t.TempDir(), "real.key")
	b, _ := os.ReadFile(k)
	if err := os.WriteFile(real, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(k); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, k); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(d, time.Now()); err == nil {
		t.Fatal("a symlinked CA key was accepted")
	}
}

func TestLoadRefusesAWorldWritableDirectory(t *testing.T) {
	d := caDir(t)
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(d, time.Now()); err == nil {
		t.Fatal("loaded from a world-writable directory")
	}
}

func TestLoadRefusesAMismatchedOrExpiredOrWrongCA(t *testing.T) {
	d1, d2 := caDir(t), caDir(t)
	// The certificate of CA 2 with the key of CA 1.
	b, _ := os.ReadFile(filepath.Join(d2, CertFile))
	if err := os.Remove(filepath.Join(d1, CertFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d1, CertFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(d1, time.Now()); err == nil || !strings.Contains(err.Error(), "does not belong") {
		t.Fatalf("mismatch: %v", err)
	}
	// Expired and not yet valid.
	d3 := caDir(t)
	if _, err := Load(d3, time.Now().Add(6*365*24*time.Hour)); err == nil {
		t.Fatal("expired CA accepted")
	}
	if _, err := Load(d3, time.Now().Add(-time.Hour)); err == nil {
		t.Fatal("not-yet-valid CA accepted")
	}
	// A certificate that is not a profile CA (a general-purpose CA).
	d4 := filepath.Join(t.TempDir(), "ca")
	if err := os.Mkdir(d4, 0o700); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "general"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	if err := os.WriteFile(filepath.Join(d4, KeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d4, CertFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(d4, time.Now()); err == nil {
		t.Fatal("a general-purpose CA (no clientAuth restriction, no pathlen 0) was accepted")
	}
	// Missing files.
	if _, err := Load(filepath.Join(t.TempDir(), "none"), time.Now()); err == nil {
		t.Fatal("missing directory accepted")
	}
}

func TestRandomSerialsAre128BitAndDistinct(t *testing.T) {
	seen := map[string]bool{}
	big128 := false
	for i := 0; i < 200; i++ {
		n, err := RandomSerial()
		if err != nil {
			t.Fatal(err)
		}
		if n.Sign() <= 0 || n.BitLen() > 128 {
			t.Fatalf("serial %v", n)
		}
		if n.BitLen() > 120 {
			big128 = true
		}
		if seen[n.String()] {
			t.Fatal("duplicate serial")
		}
		seen[n.String()] = true
	}
	if !big128 {
		t.Fatal("serials are not drawn from the full 128-bit range")
	}
}
