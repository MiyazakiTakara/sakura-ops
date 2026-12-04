package config

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/agentkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

// KeyFileName is the agent's private key inside the state directory (0600, owned by the agent user, never leaves the host).
const KeyFileName = "agent.key"

const (
	maxCertFile = 8 << 10
	maxCAFile   = 4 * 8 << 10
)

// KeyPath is the private key file of this agent.
func (l *Loaded) KeyPath() string { return filepath.Join(l.StateDir, KeyFileName) }

// Identity is the agent's verified client identity.
type Identity struct {
	agentident.Identity
	Roots *agentident.Roots
	// Cert and Key are the certificate and private key that passed every check, read once: the transport presents exactly these
	// (no second read that could see a different file).
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// LoadIdentity verifies the configured certificate: it chains to the pinned CA bundle and satisfies the agent profile at
// now, it names exactly this agent_id and host_id (a certificate of another agent or host is a configuration error and the
// agent refuses to start), and the private key in the state directory is its key. It returns nil, nil when no certificate is
// configured (not enrolled). The messages never contain key or certificate bytes.
func LoadIdentity(l *Loaded, now time.Time) (*Identity, error) {
	if l.CertFile == "" {
		return nil, nil
	}
	cb, err := secretfile.ReadPublic(l.CABundle, maxCAFile)
	if err != nil {
		return nil, fmt.Errorf("identity: CA bundle: %w", err)
	}
	roots, err := agentident.ParseRootsPEM(cb)
	if err != nil {
		return nil, fmt.Errorf("identity: CA bundle: %w", err)
	}
	b, err := secretfile.ReadPublic(l.CertFile, maxCertFile)
	if err != nil {
		return nil, fmt.Errorf("identity: certificate: %w", err)
	}
	cert, err := agentident.ParseCertPEM(b)
	if err != nil {
		return nil, fmt.Errorf("identity: certificate: %w", err)
	}
	id, err := roots.Verify(cert, now)
	if err != nil {
		return nil, fmt.Errorf("identity: certificate: %w", err)
	}
	if id.AgentID != l.AgentID {
		return nil, errors.New("identity: the certificate names another agent_id than the configuration")
	}
	if id.HostID != l.HostID {
		return nil, errors.New("identity: the certificate names another host_id than the configuration")
	}
	priv, err := agentkey.Load(l.KeyPath())
	if err != nil {
		return nil, fmt.Errorf("identity: private key: %w", err)
	}
	if err := agentkey.Matches(priv, cert); err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	return &Identity{Identity: id, Roots: roots, Cert: cert, Key: priv}, nil
}

// RenewalCSR builds the certificate request of a renewal: a request made with the agent's CURRENT key (the renewal keeps the key; the issuer
// refuses another one). Only the key and the proof of possession matter, the subject is informative.
func (l *Loaded) RenewalCSR() ([]byte, error) {
	if l.AgentID == "" || l.CertFile == "" {
		return nil, errors.New("renewal: the agent is not enrolled")
	}
	priv, err := agentkey.Load(l.KeyPath())
	if err != nil {
		return nil, fmt.Errorf("renewal: private key: %w", err)
	}
	return agentkey.CSR(priv, l.AgentID)
}

// InstallRenewed verifies a renewed certificate with every check LoadIdentity makes at start (pinned CA bundle, profile, this agent_id and
// host_id, the key in the state directory, validity at now) and only then replaces the certificate file atomically. It additionally demands that
// the serial differs from the current certificate's and that the new certificate does not end earlier. A certificate that fails any check is
// never written, and the old file stays.
func (l *Loaded) InstallRenewed(certPEM []byte, now time.Time) error {
	cur, err := LoadIdentity(l, now)
	if err != nil {
		return fmt.Errorf("renewal: current certificate: %w", err)
	}
	if cur == nil {
		return errors.New("renewal: the agent is not enrolled")
	}
	cert, err := agentident.ParseCertPEM(certPEM)
	if err != nil {
		return fmt.Errorf("renewal: new certificate: %w", err)
	}
	id, err := cur.Roots.Verify(cert, now)
	if err != nil {
		return fmt.Errorf("renewal: new certificate: %w", err)
	}
	if id.AgentID != l.AgentID || id.HostID != l.HostID {
		return errors.New("renewal: the new certificate names another agent or host")
	}
	if err := agentkey.Matches(cur.Key, cert); err != nil {
		return fmt.Errorf("renewal: %w", err)
	}
	if id.Serial == cur.Serial || id.NotAfter.Before(cur.NotAfter) {
		return errors.New("renewal: the new certificate is not a renewal of the current one")
	}
	return secretfile.Replace(l.CertFile, certPEM, 0o644)
}
