package signing

import (
	"crypto/ed25519"
	"testing"
	"time"
)

// NEXT-021 security review: executable negatives for the envelope. Every member of both
// envelopes is under the signature, a signature never crosses domains or keys, and the
// validity window has exact edges on both sides.

func mutate(v any) any {
	switch x := v.(type) {
	case string:
		return x + "0"
	case int, int64:
		return int64(1234)
	case nil:
		return "00000000-0000-4000-8000-000000000000"
	case map[string]any:
		y := map[string]any{}
		for k, vv := range x {
			y[k] = vv
		}
		y["zz"] = "x"
		return y
	}
	return "changed"
}

func TestEveryMemberOfBothEnvelopesIsCoveredByTheSignature(t *testing.T) {
	trust := trustAB(t)
	now := ts(fxIssued).Add(time.Second)

	cmd := goodCommand(keyA)
	cmd.AgentID, cmd.RunID = sp("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"), sp("dddddddd-dddd-4ddd-8ddd-dddddddddddd")
	s := mustSign(t, keyA, cmd)
	if _, err := VerifyCommand(s.Envelope, s.Signature, trust, now, Options{}); err != nil {
		t.Fatalf("control: %v", err)
	}
	model := mustModel(cmd)
	model["key_id"] = cmd.KeyID
	for field := range model {
		m := mustModel(cmd)
		m["key_id"] = KeyID(pubOf(keyA))
		m[field] = mutate(m[field])
		if field == "key_id" {
			// Substitution by another PINNED key id: the named key does not verify the signature of the other.
			m[field] = KeyID(pubOf(keyB))
		}
		env := canonOf(m, nil)
		_, err := VerifyCommand(env, s.Signature, trust, now, Options{})
		if CodeOf(err) != CodeBadSignature {
			t.Errorf("command member %q changed after signing: %v (want bad_signature)", field, err)
		}
	}

	can := goodCancel(keyA)
	can.AgentID = sp("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
	cenv, err := can.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	csig := ed25519.Sign(keyA, signedBytes(DomainCancel, cenv))
	if _, err := VerifyCancel(cenv, csig, trust, now, Options{}); err != nil {
		t.Fatalf("control cancel: %v", err)
	}
	for field := range can.model() {
		m := can.model()
		m[field] = mutate(m[field])
		if field == "key_id" {
			m[field] = KeyID(pubOf(keyB))
		}
		_, err := VerifyCancel(canonOf(m, nil), csig, trust, now, Options{})
		if CodeOf(err) != CodeBadSignature {
			t.Errorf("cancel member %q changed after signing: %v (want bad_signature)", field, err)
		}
	}
}

func TestSignaturesNeverCrossDomainsOrKeys(t *testing.T) {
	trust := trustAB(t)
	now := ts(fxIssued).Add(time.Second)
	cmd, can := goodCommand(keyA), goodCancel(keyA)
	cenv, _ := cmd.Canonical()
	xenv, _ := can.Canonical()

	// A command signature is no cancel signature and vice versa, even over the same member set.
	if _, err := VerifyCommand(cenv, ed25519.Sign(keyA, signedBytes(DomainCancel, cenv)), trust, now, Options{}); CodeOf(err) != CodeBadSignature {
		t.Errorf("command envelope signed with the cancel domain: %v", err)
	}
	if _, err := VerifyCancel(xenv, ed25519.Sign(keyA, signedBytes(DomainCommand, xenv)), trust, now, Options{}); CodeOf(err) != CodeBadSignature {
		t.Errorf("cancel envelope signed with the command domain: %v", err)
	}
	// Plain Ed25519 without any domain separator.
	if _, err := VerifyCommand(cenv, ed25519.Sign(keyA, cenv), trust, now, Options{}); CodeOf(err) != CodeBadSignature {
		t.Errorf("signature without a domain: %v", err)
	}
	// A cancel envelope fed to the command verifier and the reverse: refused before any signature matters.
	if _, err := VerifyCommand(xenv, ed25519.Sign(keyA, signedBytes(DomainCancel, xenv)), trust, now, Options{}); err == nil {
		t.Error("cancel accepted as command")
	}
	if _, err := VerifyCancel(cenv, ed25519.Sign(keyA, signedBytes(DomainCommand, cenv)), trust, now, Options{}); err == nil {
		t.Error("command accepted as cancel")
	}
	// An untrusted key, naming itself: unknown_key. An untrusted key naming a trusted id: bad_signature.
	evil := goodCommand(keyC)
	s := mustSign(t, keyC, evil)
	if _, err := VerifyCommand(s.Envelope, s.Signature, trust, now, Options{}); CodeOf(err) != CodeUnknownKey {
		t.Errorf("untrusted key: %v", err)
	}
	evil.KeyID = KeyID(pubOf(keyA))
	env, _ := evil.Canonical()
	if _, err := VerifyCommand(env, ed25519.Sign(keyC, signedBytes(DomainCommand, env)), trust, now, Options{}); CodeOf(err) != CodeBadSignature {
		t.Errorf("untrusted key claiming a trusted id: %v", err)
	}
	// Truncated, empty and over-long signatures.
	good := mustSign(t, keyA, goodCommand(keyA))
	for _, sig := range [][]byte{nil, good.Signature[:63], append(append([]byte{}, good.Signature...), 0)} {
		if _, err := VerifyCommand(good.Envelope, sig, trust, now, Options{}); CodeOf(err) != CodeBadSignature {
			t.Errorf("signature of %d bytes: %v", len(sig), err)
		}
	}
}

func TestValidityWindowHasExactEdgesInBothDirections(t *testing.T) {
	trust := trustAB(t)
	c := goodCommand(keyA)
	s := mustSign(t, keyA, c)
	at := func(now time.Time) Code {
		_, err := VerifyCommand(s.Envelope, s.Signature, trust, now, Options{})
		return CodeOf(err)
	}
	issued, expires := c.IssuedAt, c.ExpiresAt
	for name, tc := range map[string]struct {
		now  time.Time
		want Code
	}{
		"clock behind by exactly the allowed skew": {issued.Add(-MaxSkew * time.Second), ""},
		"clock behind by one second more":          {issued.Add(-MaxSkew*time.Second - time.Second), CodeNotYetValid},
		"clock far behind":                         {issued.Add(-time.Hour), CodeNotYetValid},
		"last valid second":                        {expires.Add(-time.Second), ""},
		"exactly at expiry":                        {expires, CodeExpired},
		"clock ahead (late delivery)":              {expires.Add(time.Hour), CodeExpired},
	} {
		if got := at(tc.now); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	// TTL edges, re-signed by the trusted key: 300 s is the longest, 301 s and non-positive are refused.
	for name, tc := range map[string]struct {
		ttl  time.Duration
		want Code
	}{"300": {300 * time.Second, ""}, "301": {301 * time.Second, CodeTTLTooLong}, "0": {0, CodeTTLTooLong}, "-1": {-time.Second, CodeTTLTooLong}} {
		m := mustModel(c)
		m["expires_at"] = c.IssuedAt.Add(tc.ttl).UTC().Format(TimeFormat)
		env := canonOf(m, nil)
		sig := ed25519.Sign(keyA, signedBytes(DomainCommand, env))
		_, err := VerifyCommand(env, sig, trust, issued.Add(time.Second), Options{})
		if CodeOf(err) != tc.want {
			t.Errorf("ttl %s: %v, want %q", name, err, tc.want)
		}
	}
}
