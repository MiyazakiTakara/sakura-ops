package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

// NEXT-021 security review: fake-agent certificates. Every certificate below is either
// not issued by the pinned agent CA or outside the issuer's profile; none may ever reach a
// ServerHello, and the registry must never see a stream for the identity it names.

type certSpec struct {
	name     string
	selfSign bool
	agentID  string
	hostID   string
	uris     []string // overrides the two profile URIs when set
	noURIs   bool
	eku      []x509.ExtKeyUsage
	rsaKey   bool
	notAfter time.Time
}

func (r *rig) forged(t *testing.T, s certSpec) tls.Certificate {
	t.Helper()
	var priv any
	var pub any
	if s.rsaKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, &k.PublicKey
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pub = k, &k.PublicKey
	}
	uris := s.uris
	if uris == nil && !s.noURIs {
		uris = []string{agentident.AgentURIPrefix + s.agentID, agentident.HostURIPrefix + s.hostID}
	}
	var us []*url.URL
	for _, u := range uris {
		p, _ := url.Parse(u)
		us = append(us, p)
	}
	if s.eku == nil {
		s.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if s.notAfter.IsZero() {
		s.notAfter = time.Now().Add(time.Hour)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: agentident.CNPrefix + s.agentID},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: s.notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: s.eku, URIs: us, BasicConstraintsValid: true}
	parent, signer := r.ca.Cert, any(r.ca.Key)
	if s.selfSign {
		parent, signer = tmpl, priv
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// attempt reports whether the gateway answered a Hello over a connection that used cert.
func (r *rig) attempt(t *testing.T, cert tls.Certificate, agentID, hostID string) (answered bool) {
	t.Helper()
	tc := r.tlsConf(nil)
	tc.Certificates = []tls.Certificate{cert}
	cc, err := grpc.NewClient(r.addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	st, err := pb.NewAgentHubClient(cc).Connect(ctx)
	if err != nil {
		return false
	}
	if err := st.Send(helloMsg(agentID, hostID, "boot-x", 7)); err != nil {
		return false
	}
	m, err := st.Recv()
	if err != nil {
		return false
	}
	// A refusal is a ServerHello whose status is REJECTED, followed by the close.
	return m.GetServerHello().GetStatus() == pb.ServerHello_STATUS_OK
}

func TestForgedAgentCertificatesNeverGetAStream(t *testing.T) {
	r := newRig(t)
	good := r.agent(agentA, hostA)
	if !r.attempt(t, good.TLS(), agentA, hostA) {
		t.Fatal("control: the genuine certificate was refused")
	}
	// A second rig is an unrelated CA: its certificate names the same identity.
	other := newRig(t)
	otherCert := other.agent(agentA, hostA).TLS()

	cases := []struct {
		name        string
		cert        tls.Certificate
		agent, host string
	}{
		{"certificate of another CA, same identity", otherCert, agentA, hostA},
		{"self-signed, exact profile, same identity", r.forged(t, certSpec{selfSign: true, agentID: agentA, hostID: hostA}), agentA, hostA},
		{"pinned CA, third URI SAN smuggled in", r.forged(t, certSpec{agentID: agentA, hostID: hostA,
			uris: []string{agentident.AgentURIPrefix + agentA, agentident.HostURIPrefix + hostA, agentident.HostURIPrefix + hostB}}), agentA, hostA},
		{"pinned CA, two agent URIs", r.forged(t, certSpec{agentID: agentA, hostID: hostA,
			uris: []string{agentident.AgentURIPrefix + agentA, agentident.AgentURIPrefix + agentB}}), agentA, hostA},
		{"pinned CA, no SANs", r.forged(t, certSpec{agentID: agentA, hostID: hostA, noURIs: true}), agentA, hostA},
		{"pinned CA, server-auth EKU only", r.forged(t, certSpec{agentID: agentA, hostID: hostA, eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}), agentA, hostA},
		{"pinned CA, RSA key", r.forged(t, certSpec{agentID: agentA, hostID: hostA, rsaKey: true}), agentA, hostA},
		{"pinned CA, valid for the identity but the Hello claims another host", good.TLS(), agentA, hostB},
		{"pinned CA, valid for the identity but the Hello claims another agent", good.TLS(), agentB, hostA},
		{"pinned CA, valid certificate for an identity the registry has never heard of", r.forged(t, certSpec{
			agentID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", hostID: hostA}), "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", hostA},
		{"pinned CA, right agent paired with the wrong host (registry says host A)", r.forged(t, certSpec{agentID: agentA, hostID: hostB}), agentA, hostB},
	}
	for _, c := range cases {
		if r.attempt(t, c.cert, c.agent, c.host) {
			t.Errorf("%s: the gateway answered with a ServerHello", c.name)
		}
	}
	// No refused attempt left a stream for the identity: only the control opened (and closed) one.
	if got := r.st.Snapshot(agentB).Epoch; got != 0 {
		t.Errorf("agent B has an epoch (%d) though only forgeries named it", got)
	}
	if got := r.st.Snapshot("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").Epoch; got != 0 {
		t.Errorf("an unknown identity got an epoch (%d)", got)
	}
}
