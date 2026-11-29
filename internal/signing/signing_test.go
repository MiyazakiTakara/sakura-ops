package signing

import (
	"bytes"
	"crypto/ed25519"
	"testing"
	"time"
)

// mustSign signs like the signer does (validate, canonicalize, Ed25519 over domain || bytes) without importing signkey.
type signed struct {
	Envelope, Signature []byte
	KeyID               string
}

func mustSign(t testing.TB, key ed25519.PrivateKey, c Command) signed {
	t.Helper()
	c.KeyID = KeyID(pubOf(key))
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	env, err := c.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return signed{env, ed25519.Sign(key, signedBytes(DomainCommand, env)), c.KeyID}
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

func TestRotationTrustSet(t *testing.T) {
	old, nw := goodCommand(keyA), goodCommand(keyB)
	sa, sb := mustSign(t, keyA, old), mustSign(t, keyB, nw)
	now := ts(fxIssued).Add(time.Second)
	both := trustAB(t)
	onlyNew, _ := NewTrustSet(pubOf(keyB))
	onlyOld, _ := NewTrustSet(pubOf(keyA))
	for name, tc := range map[string]struct {
		s     signed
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
	v := func(s signed, o Options) Code {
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
