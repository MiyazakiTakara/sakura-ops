package transport

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/config"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

const maxCAFile = 4 * 8 << 10

// CredentialsFrom builds the per-attempt credential check from the agent configuration: config.LoadIdentity verifies the
// certificate against the pinned agent CA bundle, the agent profile, the agent_id and host_id of the configuration, the
// private key in the state directory and the validity at the given time. An expired, not-yet-valid or mismatched certificate
// is an error and the agent does not connect with it.
func CredentialsFrom(l *config.Loaded) Credentials {
	return func(now time.Time) (tls.Certificate, agentident.Identity, error) {
		id, err := config.LoadIdentity(l, now)
		if err != nil {
			return tls.Certificate{}, agentident.Identity{}, err
		}
		if id == nil {
			return tls.Certificate{}, agentident.Identity{}, errors.New("no certificate configured (not enrolled)")
		}
		return tls.Certificate{Certificate: [][]byte{id.Cert.Raw}, PrivateKey: id.Key, Leaf: id.Cert}, id.Identity, nil
	}
}

// LoadServerCAs reads the pinned server CA bundle: one to four CERTIFICATE blocks, each a CA, and nothing else; the file must
// not be writable by group or others (a writable pin lets another user choose whom the agent trusts).
func LoadServerCAs(path string) (*x509.CertPool, error) {
	b, err := secretfile.ReadPublic(path, maxCAFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	n := 0
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 {
			return nil, errors.New("server CA: the bundle holds a block that is not a plain CERTIFICATE")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || !c.IsCA || !c.BasicConstraintsValid {
			return nil, errors.New("server CA: a bundle entry is not a CA certificate")
		}
		pool.AddCert(c)
		if n++; n > 4 {
			return nil, errors.New("server CA: at most four certificates")
		}
	}
	if n == 0 {
		return nil, errors.New("server CA: the bundle holds no certificate")
	}
	for _, c := range b {
		if c != '\n' && c != '\r' && c != ' ' && c != '\t' {
			return nil, errors.New("server CA: trailing data after the bundle")
		}
	}
	return pool, nil
}

// FromConfig builds the Client of a configured agent. cfg.Gateway must be set.
func FromConfig(l *config.Loaded, c Core, version, digest string, log *slog.Logger, proto *action.Protocol) (*Client, error) {
	if l.Gateway == nil {
		return nil, errors.New("transport: no gateway configured")
	}
	pool, err := LoadServerCAs(l.Gateway.ServerCA)
	if err != nil {
		return nil, err
	}
	return New(Config{Address: l.Gateway.Address, ServerName: l.Gateway.ServerName, ServerCAs: pool, Credentials: CredentialsFrom(l),
		Core: c, AgentID: l.AgentID, HostID: l.HostID, AgentVersion: version, BuildDigest: digest, Protocol: proto, Logger: log,
		Renewal: &Renewal{CSR: l.RenewalCSR, Install: l.InstallRenewed}})
}
