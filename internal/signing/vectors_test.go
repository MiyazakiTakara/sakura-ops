package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// TEST VECTORS ONLY. The keys below are derived from published labels, so anyone can compute them: they sign
// nothing real and must never be configured anywhere. No key file is committed; the fixtures hold the public
// halves and signatures.

func testKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("sakuraops/test-vector/signing/v1/" + label + "/never-use"))
	return ed25519.NewKeyFromSeed(seed[:])
}

var (
	keyA = testKey("A")
	keyB = testKey("B")
	keyC = testKey("C") // never trusted
)

func pubOf(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func trustAB(t testing.TB) TrustSet {
	t.Helper()
	ts, err := NewTrustSet(pubOf(keyA), pubOf(keyB))
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

const (
	fxIssued  = "2026-03-04T05:06:07Z"
	fxExpires = "2026-03-04T05:08:07Z"
)

func ts(s string) time.Time {
	t, err := time.Parse(TimeFormat, s)
	if err != nil {
		panic(err)
	}
	return t
}

func sp(s string) *string { return &s }

// goodCommand is the base of every vector.
func goodCommand(key ed25519.PrivateKey) Command {
	params := map[string]any{"message": "hello", "count": int64(3), "loud": false, "tags": []string{"a", "b"}}
	d, err := ParamsDigestOf(params)
	if err != nil {
		panic(err)
	}
	return Command{
		ProtocolVersion: 1, CommandID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", RunID: nil, StepID: "one", AgentID: nil,
		HostID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", ActionID: "sakura.simulator.echo", ActionVersion: 1,
		Params: params, ParamsDigest: d, PlanID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		PlanDigest:     "sha256:" + strings.Repeat("ab", 32),
		PolicyRevision: 2, IssuedAt: ts(fxIssued), ExpiresAt: ts(fxExpires), Nonce: "00112233445566778899aabbccddeeff",
		ApprovalClass: "D0", TimeoutSeconds: 10, KeyID: KeyID(pubOf(key)),
	}
}

func goodCancel(key ed25519.PrivateKey) Cancel {
	return Cancel{ProtocolVersion: 1, CommandID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", HostID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
		ReasonCode: "plan_cancelled", IssuedAt: ts(fxIssued), ExpiresAt: ts(fxExpires), Nonce: "ffeeddccbbaa99887766554433221100", KeyID: KeyID(pubOf(key))}
}

func rawSign(key ed25519.PrivateKey, domain string, env []byte) string {
	return hex.EncodeToString(ed25519.Sign(key, signedBytes(domain, env)))
}

// canonOf canonicalizes a model after the edit.
func canonOf(m map[string]any, edit func(map[string]any)) []byte {
	if edit != nil {
		edit(m)
	}
	b, _, err := task.Canonicalize(m)
	if err != nil {
		panic(err)
	}
	return b
}

// Vector is one fixture entry.
type Vector struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // "command" or "cancel": which verifier the entry is fed to
	Envelope  string `json:"envelope"`
	Signature string `json:"signature"` // hex
	Now       string `json:"now"`
	Expect    string `json:"expect"` // "ok" or a Code
	Note      string `json:"note,omitempty"`
}

// Fixture is the content of api/fixtures/signing/vectors.json.
type Fixture struct {
	Comment  string   `json:"comment"`
	Verifier []Pinned `json:"pinned"`
	Vectors  []Vector `json:"vectors"`
}

// Pinned is a trusted public key of the fixture (hex of the 32 raw bytes).
type Pinned struct {
	Label string `json:"label"`
	ID    string `json:"key_id"`
	Pub   string `json:"pub_hex"`
}

func buildFixture() Fixture {
	mk := func(name, kind, env, sig, now, expect, note string) Vector {
		return Vector{Name: name, Kind: kind, Envelope: env, Signature: sig, Now: now, Expect: expect, Note: note}
	}
	good := goodCommand(keyA)
	goodB := canonOf(mustModel(good), nil)
	now := "2026-03-04T05:06:17Z" // issued_at + 10 s
	var vs []Vector
	add := func(v Vector) { vs = append(vs, v) }

	signedCmd := func(key ed25519.PrivateKey, env []byte) string { return rawSign(key, DomainCommand, env) }
	add(mk("good", "command", string(goodB), signedCmd(keyA, goodB), now, "ok", "null run_id, agent_id, adapter"))
	{
		c := goodCommand(keyB)
		b := canonOf(mustModel(c), nil)
		add(mk("good-rotated-key", "command", string(b), signedCmd(keyB, b), now, "ok", "signed by the second pinned key"))
	}
	{
		c := goodCommand(keyA)
		c.RunID, c.AgentID, c.AdapterID, c.AdapterVersion = sp("dddddddd-dddd-4ddd-8ddd-dddddddddddd"), sp("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), sp("simulator"), sp("1.0.0")
		b := canonOf(mustModel(c), nil)
		add(mk("good-all-fields-set", "command", string(b), signedCmd(keyA, b), now, "ok", "run, agent and adapter present"))
	}
	// Tampering after signing.
	{
		tampered := strings.Replace(string(goodB), `"message":"hello"`, `"message":"hellp"`, 1)
		add(mk("tampered-param", "command", tampered, signedCmd(keyA, goodB), now, "bad_signature", "one character of a param changed; signature of the original"))
		other := strings.Replace(string(goodB), `"host_id":"bbbbbbbb`, `"host_id":"bbbbbbbc`, 1)
		add(mk("tampered-host", "command", other, signedCmd(keyA, goodB), now, "bad_signature", ""))
	}
	// Canonical form.
	{
		// Same members, different order: move key_id first.
		kid := `"key_id":"` + good.KeyID + `"`
		without := strings.Replace(string(goodB), `,`+kid, ``, 1)
		reordered := `{` + kid + `,` + strings.TrimPrefix(without, `{`)
		add(mk("non-canonical-key-order", "command", reordered, signedCmd(keyA, []byte(reordered)), now, "not_canonical", "validly signed, but the bytes are not the canonical form"))
		spaced := strings.Replace(string(goodB), `,"command_id"`, `, "command_id"`, 1)
		add(mk("non-canonical-whitespace", "command", spaced, signedCmd(keyA, []byte(spaced)), now, "not_canonical", "validly signed, whitespace added"))
	}
	// Domain separation.
	add(mk("wrong-domain", "command", string(goodB), rawSign(keyA, DomainCancel, goodB), now, "bad_signature", "command bytes signed with the cancel separator"))
	add(mk("no-domain", "command", string(goodB), hex.EncodeToString(ed25519.Sign(keyA, goodB)), now, "bad_signature", "signature over the bare bytes"))
	{
		cb := canonOf(goodCancel(keyA).model(), nil)
		add(mk("cancel-as-command", "command", string(cb), rawSign(keyA, DomainCancel, cb), now, "unknown_field", "a valid cancel fed to the command verifier"))
		add(mk("command-as-cancel", "cancel", string(goodB), signedCmd(keyA, goodB), now, "unknown_field", "a valid command fed to the cancel verifier"))
		add(mk("good-cancel", "cancel", string(cb), rawSign(keyA, DomainCancel, cb), now, "ok", ""))
		// A cancel signature can never be moved onto a command, nor a command signature onto a cancel.
		add(mk("cancel-signature-on-command", "command", string(goodB), rawSign(keyA, DomainCancel, cb), now, "bad_signature", ""))
		add(mk("command-signature-on-cancel", "cancel", string(cb), signedCmd(keyA, goodB), now, "bad_signature", ""))
	}
	// Time.
	add(mk("expired", "command", string(goodB), signedCmd(keyA, goodB), fxExpires, "expired", "now == expires_at"))
	add(mk("last-second-valid", "command", string(goodB), signedCmd(keyA, goodB), "2026-03-04T05:08:06Z", "ok", "now == expires_at - 1 s"))
	add(mk("not-yet-valid", "command", string(goodB), signedCmd(keyA, goodB), "2026-03-04T05:05:36Z", "not_yet_valid", "now == issued_at - 31 s"))
	add(mk("skew-boundary-valid", "command", string(goodB), signedCmd(keyA, goodB), "2026-03-04T05:05:37Z", "ok", "now == issued_at - 30 s"))
	{
		b := canonOf(mustModel(good), func(m map[string]any) { m["expires_at"] = "2026-03-04T05:11:08Z" })
		add(mk("ttl-too-long", "command", string(b), signedCmd(keyA, b), now, "ttl_too_long", "TTL 301 s"))
		b = canonOf(mustModel(good), func(m map[string]any) { m["expires_at"] = "2026-03-04T05:11:07Z" })
		add(mk("ttl-exactly-max", "command", string(b), signedCmd(keyA, b), now, "ok", "TTL 300 s"))
		b = canonOf(mustModel(good), func(m map[string]any) { m["expires_at"] = fxIssued })
		add(mk("ttl-zero", "command", string(b), signedCmd(keyA, b), now, "ttl_too_long", ""))
	}
	// Keys.
	{
		c := goodCommand(keyC)
		b := canonOf(mustModel(c), nil)
		add(mk("unknown-key", "command", string(b), signedCmd(keyC, b), now, "unknown_key", "key_id not pinned"))
		forged := canonOf(mustModel(good), nil) // names key A
		add(mk("key-id-forged", "command", string(forged), signedCmd(keyC, forged), now, "bad_signature", "names a pinned key, signed by another"))
	}
	// Strictness.
	{
		b := canonOf(mustModel(good), func(m map[string]any) { m["extra"] = "x" })
		add(mk("unknown-field", "command", string(b), signedCmd(keyA, b), now, "unknown_field", "validly signed extra member"))
		b = canonOf(mustModel(good), func(m map[string]any) { delete(m, "nonce") })
		add(mk("missing-field", "command", string(b), signedCmd(keyA, b), now, "missing_field", "no nonce"))
		dup := strings.Replace(string(goodB), `{"action_id"`, `{"nonce":"00000000000000000000000000000000","action_id"`, 1)
		add(mk("duplicate-key", "command", dup, signedCmd(keyA, []byte(dup)), now, "duplicate_key", "nonce twice"))
		fl := strings.Replace(string(goodB), `"policy_revision":2`, `"policy_revision":2.0`, 1)
		add(mk("float", "command", fl, signedCmd(keyA, []byte(fl)), now, "float_not_allowed", ""))
		b = canonOf(mustModel(good), func(m map[string]any) { m["params"].(map[string]any)["message"] = "changed" })
		add(mk("params-digest-mismatch", "command", string(b), signedCmd(keyA, b), now, "params_digest_mismatch", "param edited, digest not recomputed, validly signed"))
		b = canonOf(mustModel(good), func(m map[string]any) { m["approval_class"] = "D1" })
		add(mk("approval-class-d1", "command", string(b), signedCmd(keyA, b), now, "invalid_field", ""))
		b = canonOf(mustModel(good), func(m map[string]any) { m["protocol_version"] = int64(2) })
		add(mk("protocol-version-2", "command", string(b), signedCmd(keyA, b), now, "unsupported_version", ""))
		b = canonOf(mustModel(good), func(m map[string]any) { m["params"].(map[string]any)["nested"] = map[string]any{"a": "b"} })
		add(mk("params-nested-object", "command", string(b), signedCmd(keyA, b), now, "invalid_field", "params hold scalars and string lists only"))
		add(mk("not-json", "command", "garbage", signedCmd(keyA, []byte("garbage")), now, "malformed", ""))
		add(mk("short-signature", "command", string(goodB), "00ff", now, "bad_signature", ""))
	}
	return Fixture{
		Comment: "TEST VECTORS ONLY - keys derived from published labels, never use. Regenerate: SAKURAOPS_UPDATE_FIXTURES=1 go test ./internal/signing",
		Verifier: []Pinned{
			{"A", KeyID(pubOf(keyA)), hex.EncodeToString(pubOf(keyA))},
			{"B", KeyID(pubOf(keyB)), hex.EncodeToString(pubOf(keyB))},
		},
		Vectors: vs,
	}
}

func mustModel(c Command) map[string]any {
	m, err := c.model()
	if err != nil {
		panic(err)
	}
	return m
}

const fixturePath = "../../api/fixtures/signing/vectors.json"

func renderFixture(f Fixture) []byte {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

func TestFixtureIsCurrent(t *testing.T) {
	want := renderFixture(buildFixture())
	if os.Getenv("SAKURAOPS_UPDATE_FIXTURES") == "1" {
		if err := os.WriteFile(fixturePath, want, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("../../api/fixtures/signing/good-command.canonical.json", canonOf(mustModel(goodCommand(keyA)), nil), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatal("api/fixtures/signing/vectors.json is stale; regenerate with SAKURAOPS_UPDATE_FIXTURES=1 go test ./internal/signing and review the diff")
	}
}

// TestVectors feeds the COMMITTED fixture (not the generated one) to the verifiers.
func TestVectors(t *testing.T) {
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var f Fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	var pubs []ed25519.PublicKey
	for _, p := range f.Verifier {
		b, err := hex.DecodeString(p.Pub)
		if err != nil || KeyID(b) != p.ID {
			t.Fatalf("pinned key %s is inconsistent", p.Label)
		}
		pubs = append(pubs, b)
	}
	trust, err := NewTrustSet(pubs...)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) < 25 {
		t.Fatalf("fixture too small: %d", len(f.Vectors))
	}
	seen := map[string]bool{}
	for _, v := range f.Vectors {
		if seen[v.Name] {
			t.Fatalf("duplicate vector %s", v.Name)
		}
		seen[v.Name] = true
		t.Run(v.Name, func(t *testing.T) {
			sig, _ := hex.DecodeString(v.Signature)
			now := ts(v.Now)
			var err error
			switch v.Kind {
			case "command":
				_, err = VerifyCommand([]byte(v.Envelope), sig, trust, now, Options{})
			case "cancel":
				_, err = VerifyCancel([]byte(v.Envelope), sig, trust, now, Options{})
			default:
				t.Fatalf("kind %q", v.Kind)
			}
			if v.Expect == "ok" {
				if err != nil {
					t.Fatalf("want ok, got %v", err)
				}
				return
			}
			if got := CodeOf(err); string(got) != v.Expect {
				t.Fatalf("want %s, got %v", v.Expect, err)
			}
		})
	}
	// The explicit sets named in the task must all be present.
	for _, n := range []string{"good", "tampered-param", "non-canonical-key-order", "wrong-domain", "cancel-as-command", "expired", "not-yet-valid",
		"ttl-too-long", "unknown-key", "unknown-field", "duplicate-key", "float"} {
		if !seen[n] {
			t.Errorf("missing vector %s", n)
		}
	}
}
