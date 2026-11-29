package agentkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

const agent = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

func dir(t *testing.T) string {
	d := t.TempDir()
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestGenerateLoadAndCSR(t *testing.T) {
	p := filepath.Join(dir(t), "agent.key")
	priv, err := Generate(p)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	if _, err := Generate(p); !errors.Is(err, secretfile.ErrExist) {
		t.Fatalf("a key was overwritten: %v", err)
	}
	got, err := Load(p)
	if err != nil || !got.Equal(priv) {
		t.Fatalf("load: %v", err)
	}
	csrPEM, err := CSR(priv, agent)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(csrPEM), "PRIVATE") {
		t.Fatal("the request carries key material")
	}
	blk, _ := pem.Decode(csrPEM)
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("csr: %v", err)
	}
	if pub, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&priv.PublicKey) {
		t.Fatal("the request names another key")
	}
	if _, err := CSR(priv, "not-a-uuid"); err == nil {
		t.Fatal("bad agent id accepted")
	}
	// Loose permissions are refused.
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); !errors.Is(err, secretfile.ErrMode) {
		t.Fatalf("group-readable key: %v", err)
	}
}

func TestLoadRefusesOtherKeyTypes(t *testing.T) {
	d := dir(t)
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	p := filepath.Join(d, "p384")
	if err := secretfile.WriteNew(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); !errors.Is(err, ErrKeyFormat) {
		t.Fatalf("P-384: %v", err)
	}
	g := filepath.Join(d, "junk")
	if err := secretfile.WriteNew(g, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(g); !errors.Is(err, ErrKeyFormat) {
		t.Fatalf("junk: %v", err)
	}
}

func TestMatches(t *testing.T) {
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &a.PublicKey, a)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	if err := Matches(a, c); err != nil {
		t.Fatal(err)
	}
	if err := Matches(b, c); !errors.Is(err, ErrMismatch) {
		t.Fatalf("another key matched: %v", err)
	}
}
