package signing

import (
	"crypto/ed25519"
	"errors"
)

// Signer signs envelopes with one Ed25519 private key. Only the signer process (cmd/sakuraops-signer) ever
// constructs one outside tests; the hub and the agent never hold a private key.
type Signer struct {
	priv  ed25519.PrivateKey
	pub   ed25519.PublicKey
	keyID string
}

// Signed is a signed envelope: the canonical bytes, the signature over domain || bytes, and the key id.
type Signed struct {
	Envelope  []byte
	Signature []byte
	KeyID     string
}

// NewSigner wraps a private key.
func NewSigner(priv ed25519.PrivateKey) (*Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("signing: not an Ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("signing: not an Ed25519 private key")
	}
	return &Signer{priv: priv, pub: pub, keyID: KeyID(pub)}, nil
}

// KeyID returns the id of the signing key.
func (s *Signer) KeyID() string { return s.keyID }

// PublicKey returns a copy of the public key.
func (s *Signer) PublicKey() ed25519.PublicKey { return append(ed25519.PublicKey(nil), s.pub...) }

// SignCommand validates the command, fixes its key_id to this signer's key and signs it. The caller fills every
// other field (including nonce and times); an invalid command is never signed.
func (s *Signer) SignCommand(c Command) (Signed, error) {
	if c.KeyID != "" && c.KeyID != s.keyID {
		return Signed{}, fail(CodeInvalidField, "key_id")
	}
	c.KeyID = s.keyID
	if err := c.Validate(); err != nil {
		return Signed{}, err
	}
	canon, err := c.Canonical()
	if err != nil {
		return Signed{}, err
	}
	if len(canon) > MaxEnvelopeBytes {
		return Signed{}, fail(CodeOversize, "")
	}
	return Signed{Envelope: canon, Signature: ed25519.Sign(s.priv, signedBytes(DomainCommand, canon)), KeyID: s.keyID}, nil
}

// SignCancel validates the cancel envelope and signs it with the cancel domain separator.
func (s *Signer) SignCancel(c Cancel) (Signed, error) {
	if c.KeyID != "" && c.KeyID != s.keyID {
		return Signed{}, fail(CodeInvalidField, "key_id")
	}
	c.KeyID = s.keyID
	if err := c.Validate(); err != nil {
		return Signed{}, err
	}
	canon, err := c.Canonical()
	if err != nil {
		return Signed{}, err
	}
	return Signed{Envelope: canon, Signature: ed25519.Sign(s.priv, signedBytes(DomainCancel, canon)), KeyID: s.keyID}, nil
}
