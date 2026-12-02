// Package agentkey is the agent's own key and certificate request: the ECDSA P-256 private key is generated on the host, written
// to a 0600 file in the agent's state directory and never leaves it; only a certificate signing request (public key plus a
// proof of possession) is printed. The issuer ignores the request's subject and names (docs/dev/issuer.md), so the request
// carries nothing but the key.
package agentkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

const maxKeyFile = 4096

// Errors (never contain key material).
var (
	ErrKeyFormat = errors.New("agentkey: key file is not a PKCS#8 PEM ECDSA P-256 private key")
	ErrMismatch  = errors.New("agentkey: the private key does not match the certificate")
)

// Generate creates a new P-256 key at path (mode 0600, atomic, never overwrites: secretfile.ErrExist) and returns it.
func Generate(path string) (*ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	if err := secretfile.WriteNew(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return priv, nil
}

// Load reads and checks a private key file (regular, not a symlink, owned by the current user, no group or world access).
func Load(path string) (*ecdsa.PrivateKey, error) {
	b, err := secretfile.ReadPrivate(path, maxKeyFile)
	if err != nil {
		return nil, err
	}
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(blk.Headers) != 0 || len(rest) > 1 {
		return nil, ErrKeyFormat
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, ErrKeyFormat
	}
	priv, ok := k.(*ecdsa.PrivateKey)
	if !ok || priv.Curve != elliptic.P256() {
		return nil, ErrKeyFormat
	}
	return priv, nil
}

// CSR builds the PEM certificate request for priv. The Subject (CN=agent:<agentID>) is informative only.
func CSR(priv *ecdsa.PrivateKey, agentID string) ([]byte, error) {
	if !agentident.IsUUID(agentID) {
		return nil, errors.New("agentkey: agent id must be a lower-case UUID")
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: agentident.CNPrefix + agentID},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// EnrollCSR builds the certificate request of an enrollment claim: the key and its proof of possession, nothing else (no subject,
// no names, no extensions). The agent id is not known yet at claim time; the issuer ignores the subject in any case.
func EnrollCSR(priv *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{SignatureAlgorithm: x509.ECDSAWithSHA256}, priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// SignPoP signs msg (agentident.PoPMessage) with the agent's key: ECDSA over SHA-256, ASN.1 encoded.
func SignPoP(priv *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	h := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, priv, h[:])
}

// Matches reports whether priv is the private half of the certificate's key.
func Matches(priv *ecdsa.PrivateKey, cert *x509.Certificate) error {
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&priv.PublicKey) {
		return ErrMismatch
	}
	return nil
}
