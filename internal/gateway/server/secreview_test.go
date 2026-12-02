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
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

// NEXT-021 security review: fake-agent certificates. Every certificate below is either
// not issued by the pinned agent CA or outside the issuer's profile; none may ever reach a
// ServerHello, and the registry must never see a stream for the identity it names.

type certSpec struct {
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

// An agent controls event_seq of what it reports. The stored column is a 32-bit integer and a ResultAck is computed by
// scanning 1..max(seq) of the command, so an unbounded value was a truncating conversion and an expensive query for the
// database. The gateway refuses a sequence number beyond what any real command produces.
func TestEventSequenceNumbersAreBounded(t *testing.T) {
	id := "11111111-1111-4111-8111-111111111111"
	event := func(seq uint64) *pb.AgentMessage {
		return &pb.AgentMessage{Version: ver(), Body: &pb.AgentMessage_CommandEvent{CommandEvent: &pb.CommandEvent{CommandId: id, EventSeq: seq, Kind: "started"}}}
	}
	result := func(seq uint64) *pb.AgentMessage {
		return &pb.AgentMessage{Version: ver(), Body: &pb.AgentMessage_CommandResult{CommandResult: &pb.CommandResult{CommandId: id, EventSeq: seq, Outcome: pb.CommandResult_OUTCOME_SUCCEEDED}}}
	}
	// The control: small numbers pass and do not close the stream.
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	for _, m := range []*pb.AgentMessage{event(1), event(2), result(3), event(server.MaxEventSeq), result(server.MaxEventSeq)} {
		if err := c.st.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if r.st.Snapshot(agentA).CloseReason != "" {
		t.Fatal("a valid sequence number closed the stream")
	}
	for name, m := range map[string]*pb.AgentMessage{
		"event with sequence zero":     event(0),
		"result with sequence zero":    result(0),
		"event past the bound":         event(server.MaxEventSeq + 1),
		"result past the bound":        result(server.MaxEventSeq + 1),
		"event that wraps an int32":    event(1<<32 + 1),
		"event at the int32 sign bit":  event(1 << 31),
		"result at the uint64 maximum": result(^uint64(0)),
	} {
		r := newRig(t)
		c := r.dial(r.agent(agentA, hostA))
		c.hello(agentA, hostA, "b", 1)
		_ = c.st.Send(m)
		if ms, err := c.drain(3 * time.Second); err == nil || !hasCode(ms, pb.ProtocolError_CODE_INVALID_FIELD) {
			t.Errorf("%s accepted: %v %v", name, ms, err)
		}
	}
}

// F1: a CommandEvent is not a way to store a result. Only a CommandResult passes checkResult, so an event of kind "result" would be
// shown by the hub as the step's result without any contract check. (The control, kind "started", is in TestEventSequenceNumbersAreBounded.)
func TestACommandEventCannotCarryTheResultKind(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	m := &pb.AgentMessage{Version: ver(), Body: &pb.AgentMessage_CommandEvent{CommandEvent: &pb.CommandEvent{CommandId: "11111111-1111-4111-8111-111111111111", EventSeq: 1, Kind: "result"}}}
	_ = c.st.Send(m)
	if ms, err := c.drain(3 * time.Second); err == nil || !hasCode(ms, pb.ProtocolError_CODE_INVALID_FIELD) {
		t.Errorf("a plain event of kind result was accepted: %v %v", ms, err)
	}
}
