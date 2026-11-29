// Package cakey holds the lab agent CA's private key: generation, the file checks and the signing call. Only the issuer
// process (cmd/sakuraops-issuer) links it; TestHubLinksNoIssuerCode keeps it out of the hub, the gateway and the agent.
//
// The CA is ECDSA P-256 with an ECDSA-SHA256 signature: the lab PKI of the mTLS spike (docs/dev/spike-results.md) used it,
// every TLS 1.3 stack supports it for client authentication (Ed25519 client certificates are not universally accepted),
// and one curve for the CA and the agents keeps the verifier profile to a single case. The CA certificate is restricted to
// the clientAuth purpose with pathlen 0, so a copy of it pinned as a server root verifies nothing.
package cakey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

// File names inside the CA directory.
const (
	KeyFile  = "ca.key"
	CertFile = "ca.crt"

	// DefaultCAValidity is the lifetime of a new lab CA certificate (docs/dev/issuer.md: rotation in the lab).
	DefaultCAValidity = 5 * 365 * 24 * time.Hour
	maxCAValidity     = 10 * 365 * 24 * time.Hour
	maxKeyFile        = 4096
	maxCertFile       = 8192
)

// CA is a loaded CA: the key never leaves this value.
type CA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

// Init creates a new lab CA in dir (created with mode 0700 when absent): ca.key (0600) and ca.crt (0644). It refuses to
// run when either file exists. It returns the CA certificate and its issuer key id; nothing secret.
func Init(dir, name string, validity time.Duration, now time.Time) (*x509.Certificate, string, error) {
	if len(name) < 1 || len(name) > 64 {
		return nil, "", errors.New("cakey: the CA name must be 1 to 64 characters")
	}
	for _, r := range name {
		if r < 0x20 || r > 0x7e {
			return nil, "", errors.New("cakey: the CA name must be printable ASCII")
		}
	}
	if validity <= 0 {
		validity = DefaultCAValidity
	}
	if validity > maxCAValidity || validity < 24*time.Hour {
		return nil, "", errors.New("cakey: the CA validity must be between 1 day and 10 years")
	}
	if !filepath.IsAbs(dir) {
		return nil, "", errors.New("cakey: the CA directory must be an absolute path")
	}
	keyPath, certPath := filepath.Join(dir, KeyFile), filepath.Join(dir, CertFile)
	for _, p := range []string{keyPath, certPath} {
		if _, err := os.Lstat(p); err == nil {
			return nil, "", fmt.Errorf("cakey: %s already exists (refusing to overwrite a CA)", filepath.Base(p))
		}
	}
	if st, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, "", err
		}
	} else if err != nil || !st.IsDir() {
		return nil, "", errors.New("cakey: the CA directory is not usable")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	serial, err := RandomSerial()
	if err != nil {
		return nil, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-agentident.NotBeforeSkew).UTC().Truncate(time.Second),
		NotAfter:              now.Add(validity).UTC().Truncate(time.Second),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, "", err
	}
	if err := agentident.CheckCA(cert); err != nil {
		return nil, "", err // a template bug must never reach a file
	}
	kder, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, "", err
	}
	if err := secretfile.WriteNew(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return nil, "", err
	}
	if err := secretfile.WriteNew(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		_ = os.Remove(keyPath) // the key file is the one this call just created
		return nil, "", err
	}
	return cert, agentident.IssuerKeyID(cert), nil
}

// Load reads the CA from dir and checks it: the key file is a regular file owned by the current user with no group or world
// access (secretfile.ErrMode otherwise), the certificate passes agentident.CheckCA, is valid at now, and belongs to the key.
func Load(dir string, now time.Time) (*CA, error) {
	if di, err := os.Stat(dir); err != nil || !di.IsDir() || di.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("cakey: the CA directory must exist and must not be group- or world-writable")
	}
	kb, err := secretfile.ReadPrivate(filepath.Join(dir, KeyFile), maxKeyFile)
	if err != nil {
		return nil, fmt.Errorf("cakey: CA key: %w", err)
	}
	blk, _ := pem.Decode(kb)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("cakey: the CA key file is not a PKCS#8 PEM private key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	priv, ok := k.(*ecdsa.PrivateKey)
	if err != nil || !ok || priv.Curve != elliptic.P256() {
		return nil, errors.New("cakey: the CA key must be an ECDSA P-256 private key")
	}
	cb, err := secretfile.ReadPublic(filepath.Join(dir, CertFile), maxCertFile)
	if err != nil {
		return nil, fmt.Errorf("cakey: CA certificate: %w", err)
	}
	cert, err := agentident.ParseCertPEM(cb)
	if err != nil {
		return nil, fmt.Errorf("cakey: CA certificate: %w", err)
	}
	if err := agentident.CheckCA(cert); err != nil {
		return nil, err
	}
	if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&priv.PublicKey) {
		return nil, errors.New("cakey: the CA certificate does not belong to the CA key")
	}
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, errors.New("cakey: the CA certificate is not valid now")
	}
	return &CA{key: priv, cert: cert}, nil
}

// Cert is the CA certificate (public).
func (c *CA) Cert() *x509.Certificate { return c.cert }

// CertPEM is the CA certificate in PEM (public).
func (c *CA) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

// IssuerKeyID identifies the CA key in the registry.
func (c *CA) IssuerKeyID() string { return agentident.IssuerKeyID(c.cert) }

// Sign signs a leaf template for pub. It is the only operation that uses the private key.
func (c *CA) Sign(tmpl *x509.Certificate, pub crypto.PublicKey) ([]byte, error) {
	return x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, c.key)
}

// RandomSerial returns 128 random bits, never zero.
func RandomSerial() (*big.Int, error) {
	for i := 0; i < 8; i++ {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, err
		}
		n := new(big.Int).SetBytes(b[:])
		if n.Sign() > 0 {
			return n, nil
		}
	}
	return nil, errors.New("cakey: no random serial")
}
