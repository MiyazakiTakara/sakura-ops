// Package signing implements the signed command and cancel envelopes of the agent protocol (NEXT-015b,
// docs/13-agent-protocol.md, docs/dev/signing.md).
//
// A command envelope is a typed JSON document, serialized as RFC 8785 canonical bytes (task.Canonicalize, the
// one canonicalisation of the hub). The Ed25519 signature covers a domain separator followed by those bytes:
//
//	command: "sakuraops-command-v1\x00" || canonical JSON
//	cancel:  "sakuraops-cancel-v1\x00"  || canonical JSON
//
// The separators make a signature for one kind of message useless for the other, and for any other signed
// document of SakuraOps. Protobuf is never signed. The envelope names its own key (key_id), a pinned trust set
// maps key ids to public keys, and Verify is pure: it has no clock of its own, no state and no I/O. Replay
// protection (the nonce journal) is the verifier's job; the library only checks that the nonce is well formed.
//
// This package never holds policy: it does not decide whether a command SHOULD be signed (the signer process
// does, internal/signer) and it does not decide whether an agent runs it (the agent's local policy does).
package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
)

// Wire constants. They are part of the protocol: changing one needs a new protocol version.
const (
	// ProtocolVersion is the only envelope version defined.
	ProtocolVersion = 1

	// DomainCommand and DomainCancel are prepended to the canonical bytes before signing.
	DomainCommand = "sakuraops-command-v1\x00"
	DomainCancel  = "sakuraops-cancel-v1\x00"

	// MaxTTL is the longest validity of an envelope (expires_at - issued_at).
	MaxTTL = 300 // seconds
	// MaxSkew is how far in the future issued_at may be at verification time (verifier clock skew).
	MaxSkew = 30 // seconds

	// MaxEnvelopeBytes bounds an envelope (and the signer's request size is far smaller).
	MaxEnvelopeBytes = 64 << 10

	// ApprovalD0 is the only approval class the MVP signs.
	ApprovalD0 = "D0"

	// TimeFormat is the format of issued_at and expires_at: UTC, whole seconds.
	TimeFormat = "2006-01-02T15:04:05Z"

	keyIDPrefix = "ed25519:"
	keyIDHexLen = 32
	nonceBytes  = 16
)

// KeyID returns the identifier of a public key: "ed25519:" + the first 32 hex digits of SHA-256(public key).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return keyIDPrefix + hex.EncodeToString(sum[:])[:keyIDHexLen]
}

// signedBytes is what Ed25519 signs: the domain separator followed by the canonical envelope bytes.
func signedBytes(domain string, canonical []byte) []byte {
	b := make([]byte, 0, len(domain)+len(canonical))
	b = append(b, domain...)
	return append(b, canonical...)
}

// SignedBytes is what Ed25519 signs: the domain separator followed by the canonical envelope bytes. It is exported for the
// signing package (internal/signing/signkey); verification code uses it through VerifyCommand and VerifyCancel.
func SignedBytes(domain string, canonical []byte) []byte { return signedBytes(domain, canonical) }
