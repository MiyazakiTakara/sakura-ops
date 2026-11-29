package signing

import (
	"crypto/ed25519"
	"errors"
	"sort"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// MaxTrustedKeys bounds a trust set (rotation needs two; a few more cover a staged rollout).
const MaxTrustedKeys = 8

// TrustSet is the set of pinned public keys, by key id. An agent is configured with it and never learns a key
// from an envelope or from the network. During a rotation it holds the old and the new key.
type TrustSet struct{ keys map[string]ed25519.PublicKey }

// NewTrustSet builds a trust set from public keys. It refuses an empty set, a malformed key and a duplicate.
func NewTrustSet(pubs ...ed25519.PublicKey) (TrustSet, error) {
	if len(pubs) == 0 || len(pubs) > MaxTrustedKeys {
		return TrustSet{}, errors.New("signing: a trust set holds 1 to 8 keys")
	}
	m := make(map[string]ed25519.PublicKey, len(pubs))
	for _, p := range pubs {
		if len(p) != ed25519.PublicKeySize {
			return TrustSet{}, errors.New("signing: not an Ed25519 public key")
		}
		id := KeyID(p)
		if _, dup := m[id]; dup {
			return TrustSet{}, errors.New("signing: duplicate key in the trust set")
		}
		m[id] = append(ed25519.PublicKey(nil), p...)
	}
	return TrustSet{keys: m}, nil
}

// Lookup returns the public key for a key id.
func (t TrustSet) Lookup(keyID string) (ed25519.PublicKey, bool) {
	k, ok := t.keys[keyID]
	return k, ok
}

// KeyIDs lists the pinned key ids, sorted.
func (t TrustSet) KeyIDs() []string {
	out := make([]string, 0, len(t.keys))
	for id := range t.keys {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Options are the verifier's own expectations. All are optional here and mandatory in the agent (P06).
type Options struct {
	// ExpectHostID, when set, must equal host_id (the agent's own host).
	ExpectHostID string
	// ExpectAgentID, when set, must equal agent_id. RequireAgentID additionally refuses a null agent_id; the
	// agent must set both, because a command without agent_id is not bound to one agent.
	ExpectAgentID  string
	RequireAgentID bool
	// RequireRunID refuses a null run_id (runs exist from P07).
	RequireRunID bool
	// RequireAdapter refuses null adapter_id/adapter_version (host facts exist from NEXT-018).
	RequireAdapter bool
}

func mapTaskErr(err error) *Error {
	var te *task.Error
	if errors.As(err, &te) {
		switch {
		case te.HasCode(task.CodeDuplicateKey):
			return fail(CodeDuplicateKey, "")
		case te.HasCode(task.CodeFloatNotAllowed), te.HasCode(task.CodeNaNInfNotAllowed):
			return fail(CodeFloat, "")
		case te.HasCode(task.CodeInputTooLarge):
			return fail(CodeOversize, "")
		}
	}
	return fail(CodeMalformed, "")
}

// decodeEnvelope runs the strict part shared by commands and cancels: size, strict JSON, exact member set,
// canonical form. It returns the object.
func decodeEnvelope(env []byte, fields []string) (map[string]any, *Error) {
	if len(env) > MaxEnvelopeBytes {
		return nil, fail(CodeOversize, "")
	}
	tree, err := task.DecodeStrictJSON(env)
	if err != nil {
		return nil, mapTaskErr(err)
	}
	obj, ok := tree.(map[string]any)
	if !ok {
		return nil, fail(CodeMalformed, "")
	}
	allowed := make(map[string]bool, len(fields))
	for _, f := range fields {
		allowed[f] = true
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !allowed[k] {
			return nil, fail(CodeUnknownField, k)
		}
	}
	for _, f := range fields {
		if _, present := obj[f]; !present {
			return nil, fail(CodeMissingField, f)
		}
	}
	canon, _, err := task.Canonicalize(obj)
	if err != nil || string(canon) != string(env) {
		return nil, fail(CodeNotCanonical, "")
	}
	return obj, nil
}

// checkSignature selects the pinned key named by key_id and verifies the signature over domain || envelope.
func checkSignature(obj map[string]any, env, sig []byte, domain string, trust TrustSet) *Error {
	id, ok := obj["key_id"].(string)
	if !ok {
		return fail(CodeInvalidField, "key_id")
	}
	pub, found := trust.Lookup(id)
	if !found {
		return fail(CodeUnknownKey, "key_id")
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, signedBytes(domain, env), sig) {
		return fail(CodeBadSignature, "")
	}
	return nil
}

func window(issued, expires, now time.Time) *Error {
	if now.Add(MaxSkew * time.Second).Before(issued) {
		return fail(CodeNotYetValid, "issued_at")
	}
	if !now.Before(expires) {
		return fail(CodeExpired, "expires_at")
	}
	return nil
}

// VerifyCommand verifies a signed command envelope and returns the typed command. Checks, in this order: size;
// strict JSON (no duplicate keys, no floats, UTF-8); exactly the members of the envelope (unknown_field,
// missing_field); the bytes are the canonical form; key_id is pinned in trust; the Ed25519 signature over the
// command domain separator and the bytes; every field (type, format, range, params_digest, TTL <= MaxTTL); the
// time window [issued_at - MaxSkew, expires_at); the verifier's Options. It is pure: it keeps no nonce state
// (the caller records the nonce before it acknowledges) and reads no clock (now is a parameter).
func VerifyCommand(env, sig []byte, trust TrustSet, now time.Time, opts Options) (Command, error) {
	obj, err := decodeEnvelope(env, commandFields)
	if err != nil {
		return Command{}, err
	}
	if err := checkSignature(obj, env, sig, DomainCommand, trust); err != nil {
		return Command{}, err
	}
	c, err := commandFromTree(obj)
	if err != nil {
		return Command{}, err
	}
	if err := c.Validate(); err != nil {
		return Command{}, err
	}
	if err := window(c.IssuedAt, c.ExpiresAt, now); err != nil {
		return Command{}, err
	}
	switch {
	case opts.ExpectHostID != "" && c.HostID != opts.ExpectHostID:
		return Command{}, fail(CodeWrongHost, "host_id")
	case (opts.RequireAgentID || opts.ExpectAgentID != "") && c.AgentID == nil:
		return Command{}, fail(CodeWrongAgent, "agent_id")
	case opts.ExpectAgentID != "" && *c.AgentID != opts.ExpectAgentID:
		return Command{}, fail(CodeWrongAgent, "agent_id")
	case opts.RequireRunID && c.RunID == nil:
		return Command{}, fail(CodeRunRequired, "run_id")
	case opts.RequireAdapter && c.AdapterID == nil:
		return Command{}, fail(CodeAdapterRequired, "adapter_id")
	}
	return c, nil
}

// VerifyCancel verifies a signed cancel envelope: the same strict decoding and window as a command, with the
// cancel domain separator. A command signature never verifies here and a cancel signature never verifies as a
// command. Options.ExpectHostID and ExpectAgentID/RequireAgentID apply.
func VerifyCancel(env, sig []byte, trust TrustSet, now time.Time, opts Options) (Cancel, error) {
	obj, err := decodeEnvelope(env, cancelFields)
	if err != nil {
		return Cancel{}, err
	}
	if err := checkSignature(obj, env, sig, DomainCancel, trust); err != nil {
		return Cancel{}, err
	}
	c, err := cancelFromTree(obj)
	if err != nil {
		return Cancel{}, err
	}
	if err := c.Validate(); err != nil {
		return Cancel{}, err
	}
	if err := window(c.IssuedAt, c.ExpiresAt, now); err != nil {
		return Cancel{}, err
	}
	switch {
	case opts.ExpectHostID != "" && c.HostID != opts.ExpectHostID:
		return Cancel{}, fail(CodeWrongHost, "host_id")
	case (opts.RequireAgentID || opts.ExpectAgentID != "") && c.AgentID == nil:
		return Cancel{}, fail(CodeWrongAgent, "agent_id")
	case opts.ExpectAgentID != "" && *c.AgentID != opts.ExpectAgentID:
		return Cancel{}, fail(CodeWrongAgent, "agent_id")
	}
	return c, nil
}

// ParseCommand decodes a command envelope strictly (the same checks as VerifyCommand up to and including the
// canonical form and the field validation) WITHOUT checking the signature or the clock. It is for the signer's
// own journal rows, whose bytes it wrote itself; an agent must never use it.
func ParseCommand(env []byte) (Command, error) {
	obj, err := decodeEnvelope(env, commandFields)
	if err != nil {
		return Command{}, err
	}
	c, err := commandFromTree(obj)
	if err != nil {
		return Command{}, err
	}
	if err := c.Validate(); err != nil {
		return Command{}, err
	}
	return c, nil
}
