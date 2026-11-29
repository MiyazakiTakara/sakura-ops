package signing

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustSign(t testing.TB, key ed25519.PrivateKey, c Command) Signed {
	t.Helper()
	s, err := NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.SignCommand(c)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSignVerifyRoundTrip(t *testing.T) {
	c := goodCommand(keyA)
	c.KeyID = "" // the signer sets it
	sc := mustSign(t, keyA, c)
	if sc.KeyID != KeyID(pubOf(keyA)) || !strings.HasPrefix(sc.KeyID, "ed25519:") || len(sc.KeyID) != len("ed25519:")+32 {
		t.Fatalf("key id %q", sc.KeyID)
	}
	got, err := VerifyCommand(sc.Envelope, sc.Signature, trustAB(t), ts(fxIssued).Add(time.Second), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got.CommandID != c.CommandID || got.Params["message"] != "hello" || got.Params["count"] != int64(3) ||
		got.Params["loud"] != false || len(got.Params["tags"].([]string)) != 2 || got.RunID != nil || got.AgentID != nil {
		t.Fatalf("decoded %+v", got)
	}
	// Ed25519 is deterministic: the same envelope signs to the same bytes (the fixture relies on it).
	again := mustSign(t, keyA, c)
	if !bytes.Equal(again.Signature, sc.Signature) || !bytes.Equal(again.Envelope, sc.Envelope) {
		t.Fatal("signing is not deterministic")
	}
}

func TestKeyIDForm(t *testing.T) {
	id := KeyID(pubOf(keyA))
	if !keyIDRE.MatchString(id) {
		t.Fatalf("key id %q", id)
	}
	if KeyID(pubOf(keyA)) == KeyID(pubOf(keyB)) {
		t.Fatal("distinct keys, same id")
	}
}

func TestSignerRefusesInvalidCommands(t *testing.T) {
	s, _ := NewSigner(keyA)
	mod := func(f func(*Command)) Command { c := goodCommand(keyA); f(&c); return c }
	for name, c := range map[string]Command{
		"foreign key id":        mod(func(c *Command) { c.KeyID = KeyID(pubOf(keyB)) }),
		"approval class":        mod(func(c *Command) { c.ApprovalClass = "D1" }),
		"ttl 301":               mod(func(c *Command) { c.ExpiresAt = c.IssuedAt.Add(301 * time.Second) }),
		"digest mismatch":       mod(func(c *Command) { c.Params = map[string]any{"message": "other"} }),
		"bad nonce":             mod(func(c *Command) { c.Nonce = "short" }),
		"one adapter field":     mod(func(c *Command) { c.AdapterID = sp("simulator") }),
		"bad type in params":    mod(func(c *Command) { c.Params = map[string]any{"x": 1.5} }),
		"zero timeout":          mod(func(c *Command) { c.TimeoutSeconds = 0 }),
		"upper-case uuid":       mod(func(c *Command) { c.HostID = strings.ToUpper(c.HostID) }),
		"sub-second issued_at":  mod(func(c *Command) { c.IssuedAt = c.IssuedAt.Add(time.Millisecond) }),
		"policy revision zero":  mod(func(c *Command) { c.PolicyRevision = 0 }),
		"unknown protocol":      mod(func(c *Command) { c.ProtocolVersion = 2 }),
		"too many params":       mod(func(c *Command) { c.Params = manyParams(MaxParams + 1) }),
		"long string param":     mod(func(c *Command) { c.Params = map[string]any{"m": strings.Repeat("x", MaxParamString+1)} }),
		"bad param name":        mod(func(c *Command) { c.Params = map[string]any{"Bad-Name": "x"} }),
		"action without dot":    mod(func(c *Command) { c.ActionID = "echo" }),
		"digest of other plan":  mod(func(c *Command) { c.PlanDigest = "sha256:zz" }),
		"timeout over an hour":  mod(func(c *Command) { c.TimeoutSeconds = MaxTimeout + 1 }),
		"agent id not a uuid":   mod(func(c *Command) { c.AgentID = sp("agent") }),
		"adapter version empty": mod(func(c *Command) { c.AdapterID, c.AdapterVersion = sp("simulator"), sp("") }),
	} {
		if c.Params != nil {
			if d, err := ParamsDigestOf(c.Params); err == nil && name != "digest mismatch" && name != "bad type in params" {
				c.ParamsDigest = d
			}
		}
		if _, err := s.SignCommand(c); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

func manyParams(n int) map[string]any {
	m := map[string]any{}
	for i := 0; i < n; i++ {
		m["p"+strings.Repeat("a", i%5)+string(rune('a'+i%26))+string(rune('a'+i/26))] = "x"
	}
	return m
}

func TestRotationTrustSet(t *testing.T) {
	old, nw := goodCommand(keyA), goodCommand(keyB)
	sa, sb := mustSign(t, keyA, old), mustSign(t, keyB, nw)
	now := ts(fxIssued).Add(time.Second)
	both := trustAB(t)
	onlyNew, _ := NewTrustSet(pubOf(keyB))
	onlyOld, _ := NewTrustSet(pubOf(keyA))
	for name, tc := range map[string]struct {
		s     Signed
		trust TrustSet
		want  Code
	}{
		"old key, both pinned":  {sa, both, ""},
		"new key, both pinned":  {sb, both, ""},
		"old key after removal": {sa, onlyNew, CodeUnknownKey},
		"new key before add":    {sb, onlyOld, CodeUnknownKey},
	} {
		_, err := VerifyCommand(tc.s.Envelope, tc.s.Signature, tc.trust, now, Options{})
		if CodeOf(err) != tc.want || (tc.want == "" && err != nil) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestTrustSetConstruction(t *testing.T) {
	if _, err := NewTrustSet(); err == nil {
		t.Error("empty set")
	}
	if _, err := NewTrustSet(pubOf(keyA), pubOf(keyA)); err == nil {
		t.Error("duplicate")
	}
	if _, err := NewTrustSet(ed25519.PublicKey("short")); err == nil {
		t.Error("short key")
	}
	var many []ed25519.PublicKey
	for i := 0; i <= MaxTrustedKeys; i++ {
		many = append(many, pubOf(testKey(string(rune('a'+i)))))
	}
	if _, err := NewTrustSet(many...); err == nil {
		t.Error("too many")
	}
	ts, _ := NewTrustSet(pubOf(keyA), pubOf(keyB))
	if len(ts.KeyIDs()) != 2 {
		t.Error("ids")
	}
}

func TestVerifyOptions(t *testing.T) {
	c := goodCommand(keyA)
	now := ts(fxIssued).Add(time.Second)
	plain := mustSign(t, keyA, c)
	c.AgentID, c.RunID, c.AdapterID, c.AdapterVersion = sp("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), sp("dddddddd-dddd-4ddd-8ddd-dddddddddddd"), sp("simulator"), sp("1")
	full := mustSign(t, keyA, c)
	v := func(s Signed, o Options) Code {
		_, err := VerifyCommand(s.Envelope, s.Signature, trustAB(t), now, o)
		return CodeOf(err)
	}
	if v(plain, Options{ExpectHostID: c.HostID}) != "" {
		t.Error("own host")
	}
	if v(plain, Options{ExpectHostID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc"}) != CodeWrongHost {
		t.Error("other host")
	}
	if v(plain, Options{RequireAgentID: true}) != CodeWrongAgent || v(plain, Options{ExpectAgentID: *c.AgentID}) != CodeWrongAgent {
		t.Error("null agent_id must not satisfy an agent binding")
	}
	if v(full, Options{ExpectAgentID: *c.AgentID, RequireAgentID: true, RequireRunID: true, RequireAdapter: true}) != "" {
		t.Error("fully bound")
	}
	if v(full, Options{ExpectAgentID: "ffffffff-ffff-4fff-8fff-ffffffffffff"}) != CodeWrongAgent {
		t.Error("other agent")
	}
	if v(plain, Options{RequireRunID: true}) != CodeRunRequired || v(plain, Options{RequireAdapter: true}) != CodeAdapterRequired {
		t.Error("run/adapter required")
	}
}

func TestOversizeAndGarbage(t *testing.T) {
	big := bytes.Repeat([]byte("a"), MaxEnvelopeBytes+1)
	if _, err := VerifyCommand(big, nil, trustAB(t), time.Now(), Options{}); CodeOf(err) != CodeOversize {
		t.Fatal(err)
	}
	for _, in := range []string{"", "null", "[]", "{}", "\xef\xbb\xbf{}", `{"a":1} {"b":2}`, "{\"a\":\"\xff\"}"} {
		if _, err := VerifyCommand([]byte(in), make([]byte, 64), trustAB(t), time.Now(), Options{}); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestCancelSignVerify(t *testing.T) {
	s, _ := NewSigner(keyA)
	c := goodCancel(keyA)
	c.KeyID = ""
	sc, err := s.SignCancel(c)
	if err != nil {
		t.Fatal(err)
	}
	now := ts(fxIssued).Add(time.Second)
	got, err := VerifyCancel(sc.Envelope, sc.Signature, trustAB(t), now, Options{ExpectHostID: c.HostID})
	if err != nil || got.ReasonCode != "plan_cancelled" {
		t.Fatal(err)
	}
	if _, err := VerifyCommand(sc.Envelope, sc.Signature, trustAB(t), now, Options{}); err == nil {
		t.Fatal("a cancel verified as a command")
	}
	bad := c
	bad.ReasonCode = "Not A Code"
	if _, err := s.SignCancel(bad); err == nil {
		t.Fatal("bad reason signed")
	}
	bad = c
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
	pub, err := GenerateKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	priv, err := LoadKeyFile(path)
	if err != nil || !bytes.Equal(pubOf(priv), pub) {
		t.Fatalf("load: %v", err)
	}
	// No overwrite, and nothing left behind.
	before, _ := os.ReadFile(path)
	if _, err := GenerateKeyFile(path); err != ErrKeyFileExist {
		t.Fatalf("overwrite: %v", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("the key changed")
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Fatalf("leftovers: %v", es)
	}
	// Permissions: group or world access refuses the load.
	for _, mode := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o666, 0o610} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKeyFile(path); err != ErrKeyFileMode {
			t.Errorf("mode %o accepted: %v", mode, err)
		}
	}
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(path); err != nil {
		t.Errorf("0400 refused: %v", err)
	}
	// A symbolic link is refused, so is garbage.
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(link); err == nil {
		t.Error("symlink accepted")
	}
	junk := filepath.Join(dir, "junk.pem")
	if err := os.WriteFile(junk, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadKeyFile(junk); err != ErrKeyFormat {
		t.Errorf("junk: %v", err)
	}
	// World-writable directory is refused for generation.
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateKeyFile(filepath.Join(open, "k.pem")); err == nil {
		t.Error("world-writable directory accepted")
	}
}

// FuzzVerifyCommand: no panic, and an accepted envelope is canonical, signed by a pinned key and valid.
func FuzzVerifyCommand(f *testing.F) {
	good := goodCommand(keyA)
	b, _ := good.Canonical()
	sig := ed25519.Sign(keyA, signedBytes(DomainCommand, b))
	f.Add(b, sig)
	f.Add([]byte(`{}`), sig)
	f.Add([]byte(`{"a":1.5}`), []byte{})
	f.Add(append([]byte{' '}, b...), sig)
	trust, _ := NewTrustSet(pubOf(keyA), pubOf(keyB))
	now := ts(fxIssued).Add(time.Second)
	f.Fuzz(func(t *testing.T, env, sig []byte) {
		c, err := VerifyCommand(env, sig, trust, now, Options{})
		if err != nil {
			return
		}
		again, cerr := c.Canonical()
		if cerr != nil || !bytes.Equal(again, env) {
			t.Fatalf("accepted a non-canonical envelope: %q", env)
		}
		if c.Validate() != nil {
			t.Fatal("accepted an invalid command")
		}
	})
}

// FuzzVerifyCancel is the same for cancel envelopes.
func FuzzVerifyCancel(f *testing.F) {
	cn := goodCancel(keyA)
	b, _ := cn.Canonical()
	sig := ed25519.Sign(keyA, signedBytes(DomainCancel, b))
	f.Add(b, sig)
	f.Add([]byte(`{"command_id":1}`), sig)
	trust, _ := NewTrustSet(pubOf(keyA))
	now := ts(fxIssued).Add(time.Second)
	f.Fuzz(func(t *testing.T, env, sig []byte) {
		c, err := VerifyCancel(env, sig, trust, now, Options{})
		if err != nil {
			return
		}
		again, cerr := c.Canonical()
		if cerr != nil || !bytes.Equal(again, env) {
			t.Fatalf("accepted a non-canonical cancel: %q", env)
		}
	})
}
