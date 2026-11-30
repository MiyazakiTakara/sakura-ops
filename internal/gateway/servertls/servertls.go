// Package servertls is the gateway's server certificate: a lab generator and the loader. The agent pins the server CA (a file
// it is configured with) and verifies the DNS name or IP address of the gateway, so this CA is a SEPARATE trust root from the agent
// CA (which signs client certificates): a leaked client CA cannot impersonate the gateway, and the server CA cannot sign agent
// certificates (the agent profile and the pinned agent CA bundle do not include it).
//
// The generator is for labs and runbooks (docs/dev/gateway.md). It creates a fresh P-256 CA, signs one server certificate with
// it and DISCARDS the CA private key: nothing can issue another certificate for this CA, and rotation means running the
// generator again and re-pinning. Production deployments bring their own PKI; the loader accepts any certificate that
// satisfies the checks below.
package servertls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

// File names in the output directory.
const (
	CAFile   = "server-ca.crt"
	CertFile = "server.crt"
	KeyFile  = "server.key"

	// MaxValidity of a generated certificate; the lab default is 30 days.
	MaxValidity     = 90 * 24 * time.Hour
	DefaultValidity = 30 * 24 * time.Hour
	maxFile         = 16 << 10
)

func serial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	b[0] |= 0x40
	return new(big.Int).SetBytes(b), nil
}

// Generate writes server-ca.crt, server.crt (0644) and server.key (0600) into dir (created 0700 when absent; no file is
// ever overwritten). names are DNS names or IP addresses for the certificate's SAN; at least one is required.
func Generate(dir string, names []string, validity time.Duration, now time.Time) error {
	if len(names) == 0 {
		return errors.New("servertls: at least one DNS name or IP address is required")
	}
	if validity <= 0 || validity > MaxValidity {
		return fmt.Errorf("servertls: validity must be between 1ns and %s", MaxValidity)
	}
	var dns []string
	var ips []net.IP
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
			continue
		}
		if n == "" || len(n) > 253 || n[0] == '*' {
			return fmt.Errorf("servertls: invalid name %q (wildcards are not generated)", n)
		}
		dns = append(dns, n)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	sn, err := serial()
	if err != nil {
		return err
	}
	caTmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "SakuraOps lab gateway server CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(validity + time.Hour), IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	if sn, err = serial(); err != nil {
		return err
	}
	leafTmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "sakuraops-gateway"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(validity), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: dns, IPAddresses: ips, BasicConstraintsValid: true}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return err
	}
	enc := func(t string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: t, Bytes: der}) }
	// The private key is written first and alone: if anything below fails nothing public points at it.
	if err := secretfile.WriteNew(filepath.Join(dir, KeyFile), enc("PRIVATE KEY", keyDER), 0o600); err != nil {
		return err
	}
	if err := secretfile.WriteNew(filepath.Join(dir, CertFile), enc("CERTIFICATE", leafDER), 0o644); err != nil {
		return err
	}
	return secretfile.WriteNew(filepath.Join(dir, CAFile), enc("CERTIFICATE", caDER), 0o644)
}

// Load reads the server certificate and key. The key file must be private (secretfile.ReadPrivate), the certificate a serverAuth
// leaf that is currently valid and matches the key.
func Load(certFile, keyFile string, now time.Time) (tls.Certificate, *x509.Certificate, error) {
	cb, err := secretfile.ReadPublic(certFile, maxFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("server certificate: %w", err)
	}
	kb, err := secretfile.ReadPrivate(keyFile, maxFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("server key: %w", err)
	}
	pair, err := tls.X509KeyPair(cb, kb)
	if err != nil {
		return tls.Certificate{}, nil, errors.New("server certificate and key do not match or are malformed")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, errors.New("server certificate is malformed")
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, nil, errors.New("server certificate is not valid now")
	}
	hasServer := false
	for _, u := range leaf.ExtKeyUsage {
		hasServer = hasServer || u == x509.ExtKeyUsageServerAuth
	}
	if !hasServer || leaf.IsCA {
		return tls.Certificate{}, nil, errors.New("server certificate must be a serverAuth leaf")
	}
	if len(leaf.DNSNames)+len(leaf.IPAddresses) == 0 {
		return tls.Certificate{}, nil, errors.New("server certificate has no DNS name or IP address SAN")
	}
	pair.Leaf = leaf
	return pair, leaf, nil
}
