package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/agentkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer/cakey"
)

const (
	idAgent = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	idHost  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

type idWorld struct {
	state, caFile, certFile string
	ca                      *cakey.CA
	key                     *ecdsa.PrivateKey
}

// newIdWorld: a state directory with the agent key, a CA and a certificate issued with the real profile template.
func newIdWorld(t *testing.T, agent, host string, nb, na time.Time) *idWorld {
	t.Helper()
	d := t.TempDir()
	state := filepath.Join(d, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	caDir := filepath.Join(d, "ca")
	if _, _, err := cakey.Init(caDir, "Test CA", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	ca, err := cakey.Load(caDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key, err := agentkey.Generate(filepath.Join(state, KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	w := &idWorld{state: state, caFile: filepath.Join(caDir, cakey.CertFile), certFile: filepath.Join(d, "agent.crt"), ca: ca, key: key}
	w.issue(t, agent, host, nb, na, key)
	return w
}

func (w *idWorld) issue(t *testing.T, agent, host string, nb, na time.Time, key *ecdsa.PrivateKey) {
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
	_ = os.Remove(w.certFile)
	if err := os.WriteFile(w.certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (w *idWorld) cfg(t *testing.T, agent, host string) *Loaded {
	t.Helper()
	l, err := Parse([]byte(doc(fmt.Sprintf(`,"state_dir":%q,"agent_id":%q,"cert_file":%q,"ca_bundle":%q`, w.state, agent, w.certFile, w.caFile))))
	if err != nil {
		t.Fatal(err)
	}
	l.HostID = host // doc() fixes the host; tests vary it after parsing
	return l
}

func valid() (time.Time, time.Time) {
	return time.Now().Add(-time.Minute), time.Now().Add(7 * 24 * time.Hour)
}

func TestLoadIdentityAcceptsItsOwnCertificate(t *testing.T) {
	nb, na := valid()
	w := newIdWorld(t, idAgent, idHost, nb, na)
	id, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now())
	if err != nil || id == nil {
		t.Fatalf("%v", err)
	}
	if id.AgentID != idAgent || id.HostID != idHost || id.IssuerKeyID != w.ca.IssuerKeyID() || len(id.Serial) != 32 {
		t.Fatalf("%+v", id)
	}
}

func TestLoadIdentityWithoutACertificateIsNotEnrolled(t *testing.T) {
	l, err := Parse([]byte(doc("")))
	if err != nil {
		t.Fatal(err)
	}
	if id, err := LoadIdentity(l, time.Now()); id != nil || err != nil {
		t.Fatalf("%v %v", id, err)
	}
}

func TestLoadIdentityRefusals(t *testing.T) {
	nb, na := valid()
	other := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	t.Run("another agent id in the configuration", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if _, err := LoadIdentity(w.cfg(t, other, idHost), time.Now()); err == nil || !strings.Contains(err.Error(), "another agent_id") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("another host id in the configuration", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if _, err := LoadIdentity(w.cfg(t, idAgent, other), time.Now()); err == nil || !strings.Contains(err.Error(), "another host_id") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("certificate of another host", func(t *testing.T) {
		w := newIdWorld(t, idAgent, other, nb, na)
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now()); err == nil {
			t.Fatal("a certificate for another host was accepted")
		}
	})
	t.Run("a CA that did not issue it", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		foreign := newIdWorld(t, idAgent, idHost, nb, na)
		w.caFile = foreign.caFile
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now()); err == nil || !strings.Contains(err.Error(), "chain") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("expired", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now().Add(8*24*time.Hour)); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("not yet valid", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now().Add(-time.Hour)); err == nil || !strings.Contains(err.Error(), "not valid yet") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("the key is not the certificate's", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		w.issue(t, idAgent, idHost, nb, na, k2) // the certificate now certifies a key the agent does not hold
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now()); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("no key", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if err := os.Remove(filepath.Join(w.state, KeyFileName)); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now()); err == nil {
			t.Fatal("started without the private key")
		}
	})
	t.Run("key readable by others", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if err := os.Chmod(filepath.Join(w.state, KeyFileName), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now()); err == nil || !strings.Contains(err.Error(), "0600") {
			t.Fatalf("%v", err)
		}
	})
	t.Run("certificate file writable by others", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if err := os.Chmod(w.certFile, 0o666); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now()); err == nil {
			t.Fatal("a world-writable certificate file was accepted")
		}
	})
	t.Run("CA bundle writable by others", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if err := os.Chmod(w.caFile, 0o666); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now()); err == nil {
			t.Fatal("a world-writable trust anchor was accepted")
		}
	})
	t.Run("a certificate that is not an agent certificate", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		ca, _ := os.ReadFile(w.caFile)
		if err := os.Remove(w.certFile); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(w.certFile, ca, 0o644); err != nil { // the CA certificate presented as the agent's
			t.Fatal(err)
		}
		if _, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now()); err == nil {
			t.Fatal("the CA certificate was accepted as an agent certificate")
		}
	})
	t.Run("secrets never appear in the error", func(t *testing.T) {
		w := newIdWorld(t, idAgent, idHost, nb, na)
		if err := os.Chmod(filepath.Join(w.state, KeyFileName), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := LoadIdentity(w.cfg(t, idAgent, idHost), time.Now())
		b, _ := os.ReadFile(filepath.Join(w.state, KeyFileName))
		if err != nil && (strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), string(b[:20]))) {
			t.Fatal("the error leaks key material")
		}
	})
}

func TestParseValidatesTheIdentityMembers(t *testing.T) {
	agent := `,"agent_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"`
	bad := map[string]string{
		"cert without a bundle":    doc(agent + `,"cert_file":"/x/agent.crt"`),
		"cert without an agent id": doc(`,"cert_file":"/x/agent.crt","ca_bundle":"/x/ca.crt"`),
		"bundle without a cert":    doc(agent + `,"ca_bundle":"/x/ca.crt"`),
		"relative cert path":       doc(agent + `,"cert_file":"agent.crt","ca_bundle":"/x/ca.crt"`),
		"relative bundle path":     doc(agent + `,"cert_file":"/x/agent.crt","ca_bundle":"ca.crt"`),
	}
	for n, d := range bad {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
	if _, err := Parse([]byte(doc(agent + `,"cert_file":"/x/agent.crt","ca_bundle":"/x/ca.crt"`))); err != nil {
		t.Fatal(err)
	}
}
