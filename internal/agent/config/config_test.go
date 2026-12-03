package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

func testPub() (string, string) {
	seed := sha256.Sum256([]byte("sakuraops/test-vector/agent-config/v1/never-use"))
	p := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	return signing.KeyID(p), hex.EncodeToString(p)
}

func doc(extra string) string {
	id, pub := testPub()
	return fmt.Sprintf(`{"host_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","trust_keys":[{"key_id":%q,"public_key":%q}]%s}`, id, pub, extra)
}

func TestParse(t *testing.T) {
	l, err := Parse([]byte(doc("")))
	if err != nil {
		t.Fatal(err)
	}
	if l.StateDir != DefaultStateDir || l.AgentID != "" || len(l.Allow) != 3 || l.Allow[0].ID != "agent.ping" || l.Allow[1].ID != "agent.version" || l.Allow[2].ID != "linux.facts" || l.Simulator || l.MaxConcurrent != 1 || l.MaxSkewSecs != 30 {
		t.Fatalf("%+v", l)
	}
	l, err = Parse([]byte(doc(`,"allow":[],"agent_id":"eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"`)))
	if err != nil || len(l.Allow) != 0 || l.AgentID == "" {
		t.Fatal(err, l)
	}
}

func TestParseRefusals(t *testing.T) {
	id, pub := testPub()
	bad := map[string]string{
		"unknown member":     doc(`,"debug":true`),
		"relative state dir": doc(`,"state_dir":"state"`),
		"bad host":           strings.Replace(doc(""), "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "NOT-A-UUID", 1),
		"bad agent":          doc(`,"agent_id":"x"`),
		"concurrency":        doc(`,"max_concurrent":2`),
		"skew":               doc(`,"max_skew_seconds":31`),
		"no keys":            `{"host_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","trust_keys":[]}`,
		"key id mismatch":    fmt.Sprintf(`{"host_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","trust_keys":[{"key_id":"ed25519:%s","public_key":%q}]}`, strings.Repeat("0", 32), pub),
		"short key":          fmt.Sprintf(`{"host_id":"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","trust_keys":[{"key_id":%q,"public_key":"abcd"}]}`, id),
		"duplicate allow":    doc(`,"allow":[{"action_id":"a.b","version":1},{"action_id":"a.b","version":1}]`),
		"allow version zero": doc(`,"allow":[{"action_id":"a.b","version":0}]`),
		"trailing":           doc("") + `{}`,
		"not json":           `host_id: x`,
	}
	for n, d := range bad {
		if _, err := Parse([]byte(d)); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
}

func TestLoadFileChecks(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "agent.json")
	os.WriteFile(p, []byte(doc("")), 0o640)
	if _, err := Load(p); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o660)
	if _, err := Load(p); err == nil {
		t.Error("group-writable config accepted")
	}
	os.Chmod(p, 0o644)
	os.WriteFile(filepath.Join(d, "big.json"), []byte(strings.Repeat(" ", maxConfigBytes+1)), 0o600)
	if _, err := Load(filepath.Join(d, "big.json")); err == nil {
		t.Error("oversized config accepted")
	}
	os.Symlink(p, filepath.Join(d, "link.json"))
	if _, err := Load(filepath.Join(d, "link.json")); err == nil {
		t.Error("symlinked config accepted")
	}
	if _, err := Load(d); err == nil {
		t.Error("directory accepted")
	}
}

func TestCheckStateDir(t *testing.T) {
	euid := os.Geteuid()
	d := t.TempDir()
	os.Chmod(d, 0o700)
	if err := CheckStateDir(d, euid); err != nil {
		t.Fatal(err)
	}
	if err := CheckStateDir(d, euid+1); err == nil {
		t.Error("wrong owner accepted")
	}
	os.Chmod(d, 0o750)
	if err := CheckStateDir(d, euid); err == nil {
		t.Error("0750 accepted")
	}
	os.Chmod(d, 0o700)
	link := filepath.Join(t.TempDir(), "link")
	os.Symlink(d, link)
	if err := CheckStateDir(link, euid); err == nil {
		t.Error("symlink accepted")
	}
	f := filepath.Join(d, "file")
	os.WriteFile(f, nil, 0o600)
	if err := CheckStateDir(f, euid); err == nil {
		t.Error("file accepted")
	}
	if err := CheckStateDir(filepath.Join(d, "missing"), euid); err == nil {
		t.Error("missing accepted")
	}
}

func TestRefuseRoot(t *testing.T) {
	zero, one := func() int { return 0 }, func() int { return 1000 }
	if RefuseRoot(zero, one) == nil || RefuseRoot(one, zero) == nil || RefuseRoot(zero, zero) == nil {
		t.Error("root accepted")
	}
	if err := RefuseRoot(one, one); err != nil {
		t.Error(err)
	}
}

// The all-zero UUID is the placeholder of the packaged skeleton (NEXT-024); it names no host, so a configuration that still has it
// is not provisioned and must be refused, with trust keys present or not.
func TestParseRefusesTheNilHostID(t *testing.T) {
	d := strings.Replace(doc(""), "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", "00000000-0000-0000-0000-000000000000", 1)
	if _, err := Parse([]byte(d)); err == nil || !strings.Contains(err.Error(), "host_id") {
		t.Fatalf("err = %v", err)
	}
}
