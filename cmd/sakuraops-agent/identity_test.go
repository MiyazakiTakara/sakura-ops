package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/config"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/agentkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer/cakey"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

func writeCfg(t *testing.T, state, agentID, extra string) string {
	t.Helper()
	p := key().Public().(ed25519.PublicKey)
	doc := fmt.Sprintf(`{"state_dir":%q,"host_id":%q,"agent_id":%q,"trust_keys":[{"key_id":%q,"public_key":%q}]%s}`,
		state, host, agentID, signing.KeyID(p), hex.EncodeToString(p), extra)
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestKeygenCSRWritesTheKeyLocallyAndPrintsOnlyTheRequest(t *testing.T) {
	cfg, state := setup(t, agent)
	e, out, errb := testEnv(os.Geteuid())
	if code := run([]string{"keygen-csr", "-config", cfg}, e); code != exitOK {
		t.Fatal(code, errb.String())
	}
	keyPath := filepath.Join(state, config.KeyFileName)
	st, err := os.Stat(keyPath)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key %v %v", st, err)
	}
	if strings.Contains(out.String(), "PRIVATE") || strings.Contains(errb.String(), "PRIVATE") {
		t.Fatal("key material was printed")
	}
	blk, _ := pem.Decode(out.Bytes())
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("stdout is not a CSR: %q", out.String())
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatalf("csr: %v", err)
	}
	priv, err := agentkey.Load(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if pub, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&priv.PublicKey) {
		t.Fatal("the request is for another key than the one on disk")
	}
	before, _ := os.ReadFile(keyPath)
	// A second run never replaces the key.
	e, out2, errb2 := testEnv(os.Geteuid())
	if code := run([]string{"keygen-csr", "-config", cfg}, e); code != exitConfig || !strings.Contains(errb2.String(), "refusing to overwrite") || out2.Len() != 0 {
		t.Fatalf("second run: %d %q %q", code, errb2.String(), out2.String())
	}
	if after, _ := os.ReadFile(keyPath); string(before) != string(after) {
		t.Fatal("the key was replaced")
	}
}

func TestKeygenCSRRefusals(t *testing.T) {
	cfg, state := setup(t, "")
	e, out, errb := testEnv(os.Geteuid())
	if code := run([]string{"keygen-csr", "-config", cfg}, e); code != exitConfig || !strings.Contains(errb.String(), "agent_id") || out.Len() != 0 {
		t.Fatalf("no agent id: %d %q", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(state, config.KeyFileName)); err == nil {
		t.Fatal("a key was created without an agent id")
	}
	cfg2, state2 := setup(t, agent)
	e, _, errb = testEnv(0)
	if code := run([]string{"keygen-csr", "-config", cfg2}, e); code != exitConfig || !strings.Contains(errb.String(), "root") {
		t.Fatalf("root: %d %q", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(state2, config.KeyFileName)); err == nil {
		t.Fatal("root created a key")
	}
	// A state directory that is not 0700 is refused before anything is written.
	cfg3, state3 := setup(t, agent)
	if err := os.Chmod(state3, 0o755); err != nil {
		t.Fatal(err)
	}
	e, _, errb = testEnv(os.Geteuid())
	if code := run([]string{"keygen-csr", "-config", cfg3}, e); code != exitConfig || !strings.Contains(errb.String(), "0700") {
		t.Fatalf("state dir: %d %q", code, errb.String())
	}
}

// enrolled builds a state directory with a key and a certificate issued with the real template.
func enrolled(t *testing.T, certAgent, certHost string) (cfgPath, state string) {
	t.Helper()
	d := t.TempDir()
	state = filepath.Join(d, "state")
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
	k, err := agentkey.Generate(filepath.Join(state, config.KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := cakey.RandomSerial()
	tmpl, err := issuer.Template(certAgent, certHost, serial.Bytes(), time.Now().Add(-time.Minute), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.Sign(tmpl, &k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(d, "agent.crt")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return writeCfg(t, state, agent, fmt.Sprintf(`,"cert_file":%q,"ca_bundle":%q`, certFile, filepath.Join(caDir, cakey.CertFile))), state
}

func TestCheckReportsAVerifiedIdentity(t *testing.T) {
	cfg, _ := enrolled(t, agent, host)
	e, out, errb := testEnv(os.Geteuid())
	if code := run([]string{"check", "-config", cfg}, e); code != exitOK {
		t.Fatal(code, errb.String())
	}
	s := out.String()
	for _, want := range []string{"identity: ok", "cert_serial: ", "cert_issuer_key_id: sha256:", "cert_not_after: "} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %q", want, s)
		}
	}
	if strings.Contains(s, "PRIVATE") || strings.Contains(s, "BEGIN") {
		t.Error("check printed key or certificate bytes")
	}
}

func TestACertificateOfAnotherAgentOrHostRefusesEveryCommand(t *testing.T) {
	otherAgent := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	for name, c := range map[string][2]string{"another agent": {otherAgent, host}, "another host": {agent, otherAgent}} {
		cfg, state := enrolled(t, c[0], c[1])
		for _, cmd := range []string{"check", "run", "offer-file"} {
			e, _, errb := testEnv(os.Geteuid())
			args := []string{cmd, "-config", cfg}
			if cmd == "offer-file" {
				args = append(args, "-envelope", "/dev/null", "-signature", "/dev/null")
			}
			if code := run(args, e); code != exitConfig || !strings.Contains(errb.String(), "identity") {
				t.Errorf("%s/%s: exit %d %q", name, cmd, code, errb.String())
			}
		}
		// Refusing to start must not have opened the journal.
		if _, err := os.Stat(filepath.Join(state, "journal.log")); err == nil {
			t.Errorf("%s: the journal was opened although the identity check failed", name)
		}
	}
}

func TestAnExpiredCertificateRefusesTheStart(t *testing.T) {
	cfg, _ := enrolled(t, agent, host)
	e, _, errb := testEnv(os.Geteuid())
	e.now = func() time.Time { return time.Now().Add(48 * time.Hour) }
	if code := run([]string{"check", "-config", cfg}, e); code != exitConfig || !strings.Contains(errb.String(), "expired") {
		t.Fatalf("%d %q", code, errb.String())
	}
}
