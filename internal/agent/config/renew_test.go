package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuer"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer/cakey"
)

// renewalPEM issues a certificate with the real profile template, for key (a renewal keeps the key).
func (w *idWorld) renewalPEM(t *testing.T, agent, host string, nb, na time.Time, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	serial, _ := cakey.RandomSerial()
	tmpl, err := issuer.Template(agent, host, serial.Bytes(), nb, na)
	if err != nil {
		t.Fatal(err)
	}
	der, err := w.ca.Sign(tmpl, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestInstallRenewedReplacesTheCertificateAtomically(t *testing.T) {
	nb, na := time.Now().Add(-5*24*time.Hour), time.Now().Add(2*24*time.Hour)
	w := newIdWorld(t, idAgent, idHost, nb, na)
	l := w.cfg(t, idAgent, idHost)
	before, err := LoadIdentity(l, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := l.RenewalCSR()
	if err != nil || !strings.Contains(string(csr), "CERTIFICATE REQUEST") {
		t.Fatalf("%v", err)
	}
	fresh := w.renewalPEM(t, idAgent, idHost, time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour), w.key)
	if err := l.InstallRenewed(fresh, time.Now()); err != nil {
		t.Fatal(err)
	}
	after, err := LoadIdentity(l, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if after.Serial == before.Serial || !after.NotAfter.After(before.NotAfter) {
		t.Fatalf("the file must now hold the renewal: %s -> %s", before.Serial, after.Serial)
	}
	if st, _ := os.Stat(w.certFile); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}
}

func TestInstallRenewedRefusesAndKeepsTheOldCertificate(t *testing.T) {
	nb, na := time.Now().Add(-5*24*time.Hour), time.Now().Add(2*24*time.Hour)
	other := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	fnb, fna := time.Now().Add(-time.Minute), time.Now().Add(7*24*time.Hour)
	cases := []struct {
		name string
		pem  func(w *idWorld) []byte
	}{
		{"another key", func(w *idWorld) []byte { return w.renewalPEM(t, idAgent, idHost, fnb, fna, k2) }},
		{"another agent", func(w *idWorld) []byte { return w.renewalPEM(t, other, idHost, fnb, fna, w.key) }},
		{"another host", func(w *idWorld) []byte { return w.renewalPEM(t, idAgent, other, fnb, fna, w.key) }},
		{"ends earlier than the current one", func(w *idWorld) []byte {
			return w.renewalPEM(t, idAgent, idHost, fnb, time.Now().Add(24*time.Hour), w.key)
		}},
		{"expired", func(w *idWorld) []byte {
			return w.renewalPEM(t, idAgent, idHost, time.Now().Add(-3*time.Hour), time.Now().Add(-2*time.Hour), w.key)
		}},
		{"garbage", func(w *idWorld) []byte { return []byte("not a certificate") }},
		{"a foreign CA", func(w *idWorld) []byte {
			f := newIdWorld(t, idAgent, idHost, nb, na)
			return f.renewalPEM(t, idAgent, idHost, fnb, fna, w.key)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newIdWorld(t, idAgent, idHost, nb, na)
			l := w.cfg(t, idAgent, idHost)
			old, _ := os.ReadFile(w.certFile)
			if err := l.InstallRenewed(tc.pem(w), time.Now()); err == nil {
				t.Fatal("accepted")
			}
			now, _ := os.ReadFile(w.certFile)
			if string(now) != string(old) {
				t.Fatal("a refused renewal changed the certificate file")
			}
		})
	}
}

func TestInstallRenewedNeedsAnEnrolledAgent(t *testing.T) {
	l, err := Parse([]byte(doc("")))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.InstallRenewed([]byte("x"), time.Now()); err == nil {
		t.Fatal("an agent without a certificate cannot install a renewal")
	}
	if _, err := l.RenewalCSR(); err == nil {
		t.Fatal("an agent without a certificate cannot build a renewal request")
	}
}
