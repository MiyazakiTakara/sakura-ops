package signkey_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing/signkey"
)

// TEST KEY ONLY: derived from a published label, never use.
func testKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("sakuraops/test-vector/signkey/v1/" + label + "/never-use"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func sp(s string) *string { return &s }

var t0 = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func command() signing.Command {
	params := map[string]any{"message": "hello", "count": int64(3)}
	d, _ := signing.ParamsDigestOf(params)
	return signing.Command{ProtocolVersion: 1, CommandID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", StepID: "one",
		HostID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ActionID: "sakura.simulator.echo", ActionVersion: 1, Params: params, ParamsDigest: d,
		PlanID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PlanDigest: "sha256:" + strings.Repeat("ab", 32), PolicyRevision: 2,
		IssuedAt: t0, ExpiresAt: t0.Add(2 * time.Minute), Nonce: "00112233445566778899aabbccddeeff", ApprovalClass: "D0", TimeoutSeconds: 10}
}

func cancel() signing.Cancel {
	return signing.Cancel{ProtocolVersion: 1, CommandID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", HostID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		ReasonCode: "plan_cancelled", IssuedAt: t0, ExpiresAt: t0.Add(2 * time.Minute), Nonce: "ffeeddccbbaa99887766554433221100"}
}

func trust(t *testing.T, keys ...ed25519.PrivateKey) signing.TrustSet {
	t.Helper()
	var pubs []ed25519.PublicKey
	for _, k := range keys {
		pubs = append(pubs, k.Public().(ed25519.PublicKey))
	}
	ts, err := signing.NewTrustSet(pubs...)
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func TestSignVerifyRoundTrip(t *testing.T) {
	key := testKey("A")
	s, err := signkey.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	sc, err := s.SignCommand(command())
	if err != nil {
		t.Fatal(err)
	}
	if sc.KeyID != signing.KeyID(key.Public().(ed25519.PublicKey)) {
		t.Fatal("key id")
	}
	got, err := signing.VerifyCommand(sc.Envelope, sc.Signature, trust(t, key), t0.Add(time.Second), signing.Options{})
	if err != nil || got.Params["message"] != "hello" {
		t.Fatal(err)
	}
	again, _ := s.SignCommand(command())
	if !bytes.Equal(again.Signature, sc.Signature) {
		t.Fatal("signing is not deterministic")
	}
	// Rotation: a second key signs, both pinned.
	other, _ := signkey.NewSigner(testKey("B"))
	sb, _ := other.SignCommand(command())
	if _, err := signing.VerifyCommand(sb.Envelope, sb.Signature, trust(t, key, testKey("B")), t0.Add(time.Second), signing.Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := signing.VerifyCommand(sb.Envelope, sb.Signature, trust(t, key), t0.Add(time.Second), signing.Options{}); signing.CodeOf(err) != signing.CodeUnknownKey {
		t.Fatal(err)
	}
}

func TestSignerRefusesInvalidCommands(t *testing.T) {
	s, _ := signkey.NewSigner(testKey("A"))
	mod := func(f func(*signing.Command)) signing.Command { c := command(); f(&c); return c }
	for name, c := range map[string]signing.Command{
		"foreign key id":   mod(func(c *signing.Command) { c.KeyID = signing.KeyID(testKey("B").Public().(ed25519.PublicKey)) }),
		"approval class":   mod(func(c *signing.Command) { c.ApprovalClass = "D1" }),
		"ttl 301":          mod(func(c *signing.Command) { c.ExpiresAt = c.IssuedAt.Add(301 * time.Second) }),
		"digest mismatch":  mod(func(c *signing.Command) { c.Params = map[string]any{"message": "other"} }),
		"bad nonce":        mod(func(c *signing.Command) { c.Nonce = "short" }),
		"one adapter":      mod(func(c *signing.Command) { c.AdapterID = sp("simulator") }),
		"float param":      mod(func(c *signing.Command) { c.Params = map[string]any{"x": 1.5} }),
		"zero timeout":     mod(func(c *signing.Command) { c.TimeoutSeconds = 0 }),
		"upper-case uuid":  mod(func(c *signing.Command) { c.HostID = strings.ToUpper(c.HostID) }),
		"sub-second time":  mod(func(c *signing.Command) { c.IssuedAt = c.IssuedAt.Add(time.Millisecond) }),
		"unknown protocol": mod(func(c *signing.Command) { c.ProtocolVersion = 2 }),
		"bad param name":   mod(func(c *signing.Command) { c.Params = map[string]any{"Bad-Name": "x"} }),
	} {
		if _, err := s.SignCommand(c); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func TestCancelSignVerify(t *testing.T) {
	key := testKey("A")
	s, _ := signkey.NewSigner(key)
	sc, err := s.SignCancel(cancel())
	if err != nil {
		t.Fatal(err)
	}
	now := t0.Add(time.Second)
	if _, err := signing.VerifyCancel(sc.Envelope, sc.Signature, trust(t, key), now, signing.Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := signing.VerifyCommand(sc.Envelope, sc.Signature, trust(t, key), now, signing.Options{}); err == nil {
		t.Fatal("a cancel verified as a command")
	}
	bad := cancel()
	bad.ReasonCode = "Not A Code"
	if _, err := s.SignCancel(bad); err == nil {
		t.Fatal("bad reason signed")
	}
	bad = cancel()
	bad.ExpiresAt = bad.IssuedAt.Add(time.Hour)
	if _, err := s.SignCancel(bad); err == nil {
		t.Fatal("long ttl cancel signed")
	}
}

func TestKeyFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "signing.pem")
	pub, err := signkey.GenerateKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	priv, err := signkey.LoadKeyFile(path)
	if err != nil || !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Fatalf("load: %v", err)
	}
	before, _ := os.ReadFile(path)
	if _, err := signkey.GenerateKeyFile(path); err != signkey.ErrKeyFileExist {
		t.Fatalf("overwrite: %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the key changed")
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Fatalf("leftovers: %v", es)
	}
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o666, 0o610} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := signkey.LoadKeyFile(path); err != signkey.ErrKeyFileMode {
			t.Errorf("mode %o accepted: %v", mode, err)
		}
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := signkey.LoadKeyFile(path); err != nil {
		t.Errorf("0400 refused: %v", err)
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := signkey.LoadKeyFile(link); err == nil {
		t.Error("symlink accepted")
	}
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := signkey.LoadKeyFile(junk); err != signkey.ErrKeyFormat {
		t.Errorf("junk: %v", err)
	}
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := signkey.GenerateKeyFile(filepath.Join(open, "k.pem")); err == nil {
		t.Error("world-writable directory accepted")
	}
}
