package agentident

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// MaxRoots bounds the pinned CA set (two are enough for a rotation).
const MaxRoots = 4

// Roots is the pinned set of agent CAs. It is built from configuration (a file the operator controls), never from the
// network, an envelope or the hub.
type Roots struct {
	pool *x509.CertPool
	cas  []*x509.Certificate
}

// NewRoots validates and pins the CAs (1 to MaxRoots, each passing CheckCA, no duplicates).
func NewRoots(cas ...*x509.Certificate) (*Roots, error) {
	if len(cas) < 1 || len(cas) > MaxRoots {
		return nil, fmt.Errorf("agentident: 1 to %d CA certificates are required", MaxRoots)
	}
	r := &Roots{pool: x509.NewCertPool()}
	seen := map[string]bool{}
	for _, ca := range cas {
		if err := CheckCA(ca); err != nil {
			return nil, err
		}
		k := IssuerKeyID(ca)
		if seen[k] {
			return nil, errors.New("agentident: duplicate CA key in the bundle")
		}
		seen[k] = true
		r.pool.AddCert(ca)
		r.cas = append(r.cas, ca)
	}
	return r, nil
}

// ParseRootsPEM reads a CA bundle: one to MaxRoots CERTIFICATE blocks and nothing else.
func ParseRootsPEM(b []byte) (*Roots, error) {
	var cas []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 {
			return nil, errors.New("agentident: the CA bundle holds a block that is not a plain CERTIFICATE")
		}
		c, err := ParseCertDER(blk.Bytes)
		if err != nil {
			return nil, err
		}
		cas = append(cas, c)
		if len(cas) > MaxRoots {
			break
		}
	}
	if len(trimSpace(b)) != 0 {
		return nil, errors.New("agentident: trailing data after the CA bundle")
	}
	return NewRoots(cas...)
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == '\n' || b[0] == '\r' || b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}

// IssuerKeyIDs lists the pinned issuers.
func (r *Roots) IssuerKeyIDs() []string {
	out := make([]string, 0, len(r.cas))
	for _, ca := range r.cas {
		out = append(out, IssuerKeyID(ca))
	}
	return out
}

// Pool returns a copy-safe pool for tls.Config.ClientCAs / RootCAs (the caller must not rely on it for the profile: use
// Verify or VerifyPeer as well).
func (r *Roots) Pool() *x509.CertPool { return r.pool.Clone() }

// Verify checks a leaf certificate at time now: the profile, and a chain of exactly two (leaf, pinned CA) for the
// clientAuth purpose that is valid at now. The returned Identity carries the issuer key id of the CA that signed it.
func (r *Roots) Verify(leaf *x509.Certificate, now time.Time) (Identity, error) {
	id, err := CheckProfile(leaf)
	if err != nil {
		return Identity{}, err
	}
	if now.Before(leaf.NotBefore) {
		return Identity{}, fail(CodeNotYetValid, "the certificate is not valid yet")
	}
	if !now.Before(leaf.NotAfter) {
		return Identity{}, fail(CodeExpired, "the certificate has expired")
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: r.pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return Identity{}, fail(CodeChain, "the certificate does not chain to a pinned agent CA")
	}
	for _, ch := range chains {
		if len(ch) == 2 {
			id.IssuerKeyID = IssuerKeyID(ch[1])
			return id, nil
		}
	}
	return Identity{}, fail(CodeChain, "the chain must be exactly the certificate and a pinned CA")
}

// VerifyPeer is Verify for the certificates a TLS peer presented (tls.ConnectionState.PeerCertificates): exactly one
// certificate, the leaf. A peer that sends extra certificates is refused rather than ignored.
func (r *Roots) VerifyPeer(peer []*x509.Certificate, now time.Time) (Identity, error) {
	if len(peer) != 1 {
		return Identity{}, fail(CodeChain, "exactly one certificate must be presented")
	}
	return r.Verify(peer[0], now)
}

// ParseCertPEM parses exactly one CERTIFICATE PEM block and nothing else.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 || len(trimSpace(rest)) != 0 {
		return nil, errNoPEM
	}
	return ParseCertDER(blk.Bytes)
}
