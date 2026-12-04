package issuer

import (
	"context"
	"crypto/ecdsa"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

const (
	renewUID  uint32 = 4001 // the gateway
	directUID uint32 = 1234
	enrollUID uint32 = 4002 // allowed to talk to the issuer, bound, no renewal power
)

// renewEnv is an issuer with a renewal peer, a direct uid (the lab helper) and a bound enrollment uid; agentA holds one certificate.
type renewEnv struct {
	*env
	csr  string
	key  *ecdsa.PrivateKey
	cert Issued
}

func newRenewEnv(t *testing.T) *renewEnv {
	t.Helper()
	e := newEnv(t, Config{DirectUIDs: []uint32{directUID}, RenewUIDs: []uint32{renewUID}})
	e.st.revoked = map[string]bool{}
	csr, key := newCSR(t)
	c, err := e.svc.Issue(context.Background(), directUID, agentA, csr)
	if err != nil {
		t.Fatal(err)
	}
	return &renewEnv{env: e, csr: csr, key: key, cert: c}
}

func (r *renewEnv) renew(uid uint32, agent, csr string, c Issued) (Issued, error) {
	return r.svc.Renew(context.Background(), uid, agent, csr, c.IssuerKeyID, c.Serial)
}

// halfLife moves the clock to the point where a renewal is allowed.
func (r *renewEnv) halfLife() {
	r.clock = r.cert.NotBefore.Add(r.cert.NotAfter.Sub(r.cert.NotBefore)/2 + time.Second)
}

func TestRenewalHappyPathKeepsTheKeyAndBindsToThePredecessor(t *testing.T) {
	r := newRenewEnv(t)
	r.halfLife()
	got, err := r.renew(renewUID, agentA, r.csr, r.cert)
	if err != nil {
		t.Fatal(err)
	}
	if got.Serial == r.cert.Serial {
		t.Fatal("a renewal must have a new serial")
	}
	c := parse(t, got.CertPEM)
	if pub, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&r.key.PublicKey) {
		t.Fatal("a renewal certifies the same key")
	}
	id, err := agentident.CheckProfile(c)
	if err != nil || id.AgentID != agentA || id.HostID != hostA {
		t.Fatalf("profile: %v %+v", err, id)
	}
	last := r.st.recs[len(r.st.recs)-1]
	if last.RenewedFrom == nil || last.RenewedFrom.Serial != r.cert.Serial || last.PeerUID != renewUID {
		t.Fatalf("the record must name its predecessor and the renewal peer: %+v", last)
	}
	// The predecessor stays valid (it is not revoked by a renewal; docs/dev/cert-lifecycle.md).
	if r.st.revoked[r.cert.Serial] {
		t.Fatal("a renewal must not revoke the old certificate")
	}
}

func TestRenewalIsIdempotentPerPredecessor(t *testing.T) {
	r := newRenewEnv(t)
	r.halfLife()
	a, err := r.renew(renewUID, agentA, r.csr, r.cert)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.renew(renewUID, agentA, r.csr, r.cert)
	if err != nil {
		t.Fatalf("a retry after a lost reply: %v", err)
	}
	if a.Serial != b.Serial || string(a.CertPEM) != string(b.CertPEM) {
		t.Fatal("a retry must return the same successor, not a second certificate")
	}
	if n := len(r.st.recs); n != 2 {
		t.Fatalf("%d certificates, want 2", n)
	}
	r.st.revoked[a.Serial] = true
	if _, err := r.renew(renewUID, agentA, r.csr, r.cert); refusalCode(err) != issuerwire.CodeCertRevoked {
		t.Fatalf("a revoked successor is not handed out again: %v", err)
	}
}

func TestRenewalRefusals(t *testing.T) {
	csr2, _ := newCSR(t)
	setHost := func(r *renewEnv, state string) {
		id := r.st.ids[agentA]
		id.HostState = state
		r.st.ids[agentA] = id
	}
	type req struct {
		agent, csr string
		cert       Issued
		uid        uint32
	}
	cases := []struct {
		name string
		mod  func(r *renewEnv) req
		want string
	}{
		{"too early", func(r *renewEnv) req { return req{agentA, r.csr, r.cert, renewUID} }, issuerwire.CodeRenewalTooEarly},
		{"expired", func(r *renewEnv) req {
			r.clock = r.cert.NotAfter.Add(time.Second)
			return req{agentA, r.csr, r.cert, renewUID}
		}, issuerwire.CodeCertExpired},
		{"revoked certificate", func(r *renewEnv) req {
			r.halfLife()
			r.st.revoked[r.cert.Serial] = true
			return req{agentA, r.csr, r.cert, renewUID}
		}, issuerwire.CodeCertRevoked},
		{"revoked identity", func(r *renewEnv) req {
			r.halfLife()
			id := r.st.ids[agentA]
			id.State = "revoked"
			r.st.ids[agentA] = id
			return req{agentA, r.csr, r.cert, renewUID}
		}, issuerwire.CodeIdentityRevoked},
		{"retired host", func(r *renewEnv) req {
			r.halfLife()
			setHost(r, "retired")
			return req{agentA, r.csr, r.cert, renewUID}
		}, issuerwire.CodeHostNotEligible},
		{"another agent's serial", func(r *renewEnv) req {
			r.halfLife()
			return req{agentB, r.csr, r.cert, renewUID}
		}, issuerwire.CodeCertNotFound},
		{"unknown serial", func(r *renewEnv) req {
			r.halfLife()
			c := r.cert
			c.Serial = strings.Repeat("0", 31) + "1"
			return req{agentA, r.csr, c, renewUID}
		}, issuerwire.CodeCertNotFound},
		{"unknown issuer", func(r *renewEnv) req {
			r.halfLife()
			c := r.cert
			c.IssuerKeyID = "sha256:" + strings.Repeat("a", 64)
			return req{agentA, r.csr, c, renewUID}
		}, issuerwire.CodeCertNotFound},
		{"another key", func(r *renewEnv) req {
			r.halfLife()
			return req{agentA, csr2, r.cert, renewUID}
		}, issuerwire.CodeRenewalKeyMismatch},
		{"enrollment uid", func(r *renewEnv) req {
			r.halfLife()
			return req{agentA, r.csr, r.cert, enrollUID}
		}, issuerwire.CodeOpNotAllowed},
		{"direct uid", func(r *renewEnv) req {
			r.halfLife()
			return req{agentA, r.csr, r.cert, directUID}
		}, issuerwire.CodeOpNotAllowed},
		{"malformed serial", func(r *renewEnv) req {
			r.halfLife()
			c := r.cert
			c.Serial = "ZZ"
			return req{agentA, r.csr, c, renewUID}
		}, issuerwire.CodeInvalidRequest},
		{"malformed agent", func(r *renewEnv) req {
			r.halfLife()
			return req{"not-a-uuid", r.csr, r.cert, renewUID}
		}, issuerwire.CodeInvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRenewEnv(t)
			q := tc.mod(r)
			before := len(r.st.recs)
			_, err := r.renew(q.uid, q.agent, q.csr, q.cert)
			if got := refusalCode(err); got != tc.want {
				t.Fatalf("code %q (%v), want %q", got, err, tc.want)
			}
			if len(r.st.recs) != before {
				t.Fatal("a refused renewal must not store a certificate")
			}
		})
	}
}

// A suspended host is not revoked: its agent keeps its certificate current so that resume finds a working identity.
func TestSuspendedHostMayRenew(t *testing.T) {
	r := newRenewEnv(t)
	r.halfLife()
	id := r.st.ids[agentA]
	id.HostState = "suspended"
	r.st.ids[agentA] = id
	if _, err := r.renew(renewUID, agentA, r.csr, r.cert); err != nil {
		t.Fatalf("a suspended host's agent renews: %v", err)
	}
}

func TestRenewalPeerCannotIssueAndRenewalNeedsConfiguration(t *testing.T) {
	r := newRenewEnv(t)
	csr, _ := newCSR(t)
	if _, err := r.svc.Issue(context.Background(), renewUID, agentB, csr); refusalCode(err) != issuerwire.CodeOpNotAllowed {
		t.Fatalf("the gateway must not enroll: %v", err)
	}
	// Renewal is off unless a renewal uid is configured.
	off := newEnv(t, Config{})
	c, err := off.svc.Issue(context.Background(), 1234, agentA, r.csr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.svc.Renew(context.Background(), 1234, agentA, r.csr, c.IssuerKeyID, c.Serial); refusalCode(err) != issuerwire.CodeOpNotAllowed {
		t.Fatalf("renewal must be off by default: %v", err)
	}
	if _, err := New(r.ca, r.st, Config{DirectUIDs: []uint32{5}, RenewUIDs: []uint32{5}}); err == nil {
		t.Fatal("a uid cannot be both direct and a renewal peer")
	}
}

func TestRenewalPeerIsIdentifiedForInfoRefusal(t *testing.T) {
	r := newRenewEnv(t)
	if !r.svc.IsRenewPeer(renewUID) || r.svc.IsRenewPeer(directUID) || r.svc.IsRenewPeer(enrollUID) {
		t.Fatal("only the renewal uid is a renewal peer (the server refuses it `info`)")
	}
}

func TestRenewalIsNotALoop(t *testing.T) {
	r := newRenewEnv(t)
	r.halfLife()
	a, err := r.renew(renewUID, agentA, r.csr, r.cert)
	if err != nil {
		t.Fatal(err)
	}
	// The successor itself cannot be renewed at once.
	if _, err := r.renew(renewUID, agentA, r.csr, a); refusalCode(err) != issuerwire.CodeRenewalTooEarly {
		t.Fatalf("renewal must not be a loop: %v", err)
	}
}
