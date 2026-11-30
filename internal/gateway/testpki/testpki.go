// Package testpki generates throwaway agent and server PKI in memory for tests of the gateway and the agent transport:
// an agent CA, client certificates with an arbitrary (even seconds-long) validity that the issuer's floor would never produce,
// and a server certificate. It exists so that tests can exercise expiry on a live connection and certificate shapes without
// the issuer process. Nothing here is used by a production binary and nothing it produces is ever committed.
package testpki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
)

// CA is a test agent CA.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

func serial(t testing.TB) *big.Int {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[0] &= 0x7f
	b[0] |= 0x40
	return new(big.Int).SetBytes(b)
}

// NewCA creates an agent CA that satisfies agentident.CheckCA.
func NewCA(t testing.TB) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: serial(t), Subject: pkix.Name{CommonName: "test agent CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &CA{Cert: c, Key: key}
}

// Roots pins the CA the way a gateway does.
func (c *CA) Roots(t testing.TB) *agentident.Roots {
	t.Helper()
	r, err := agentident.NewRoots(c.Cert)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// PEM is the CA certificate as a bundle.
func (c *CA) PEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Cert.Raw})
}

// Agent is an issued test client certificate with its key.
type Agent struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	Serial  string
	Issuer  string
	AgentID string
	HostID  string
}

// TLS returns the pair for tls.Config.Certificates.
func (a *Agent) TLS() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{a.Cert.Raw}, PrivateKey: a.Key, Leaf: a.Cert}
}

// Fingerprint is the SPKI fingerprint of the agent's key (agentident.Identity.KeyFingerprint).
func (a *Agent) Fingerprint() string {
	return agentident.SPKIFingerprint(a.Cert.RawSubjectPublicKeyInfo)
}

// CertPEM and KeyPEM serialise for files (tests only).
func (a *Agent) CertPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.Cert.Raw})
}

// KeyPEM is the PKCS#8 private key.
func (a *Agent) KeyPEM(t testing.TB) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(a.Key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// Issue signs an agent certificate in the exact profile of the issuer (CN, two URI SANs, clientAuth, digitalSignature, P-256)
// with the given validity window.
func (c *CA) Issue(t testing.TB, agentID, hostID string, notBefore, notAfter time.Time) *Agent {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	au, _ := url.Parse(agentident.AgentURIPrefix + agentID)
	hu, _ := url.Parse(agentident.HostURIPrefix + hostID)
	tmpl := &x509.Certificate{SerialNumber: serial(t), Subject: pkix.Name{CommonName: agentident.CNPrefix + agentID},
		NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs: []*url.URL{au, hu}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &key.PublicKey, c.Key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id, err := agentident.CheckProfile(leaf)
	if err != nil {
		t.Fatalf("testpki produced a certificate outside the profile: %v", err)
	}
	return &Agent{Cert: leaf, Key: key, Serial: id.Serial, Issuer: agentident.IssuerKeyID(c.Cert), AgentID: agentID, HostID: hostID}
}

// Server is a test server certificate with its own CA (a separate trust root).
type Server struct {
	Cert tls.Certificate
	Pool *x509.CertPool
	CA   *x509.Certificate
}

// NewServer creates a server CA and a serverAuth certificate for the given DNS name and IPs.
func NewServer(t testing.TB, dns string, ips ...net.IP) *Server {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: serial(t), Subject: pkix.Name{CommonName: "test server CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: serial(t), Subject: pkix.Name{CommonName: "gateway"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{dns}, IPAddresses: ips, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &Server{Cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, Pool: pool, CA: ca}
}

// CAPEM is the server CA certificate as a file body.
func (s *Server) CAPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.CA.Raw})
}
