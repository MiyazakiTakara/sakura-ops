package server_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/testpki"
)

// fakeRenewer records what the gateway asks the issuer and answers from a script.
type fakeRenewer struct {
	mu    sync.Mutex
	calls []renewCall
	err   error
}

type renewCall struct{ agentID, csr, issuerKeyID, serial string }

func (f *fakeRenewer) Renew(_ context.Context, agentID, csr, issuerKeyID, serial string) (server.Renewed, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, renewCall{agentID, csr, issuerKeyID, serial})
	if f.err != nil {
		return server.Renewed{}, f.err
	}
	return server.Renewed{CertPEM: []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), NotAfter: time.Now().Add(time.Hour).UTC()}, nil
}

func (f *fakeRenewer) seen() []renewCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]renewCall(nil), f.calls...)
}

func (r *rig) renewCall(a *testpki.Agent, csr []byte) (*pb.RenewReply, error) {
	r.t.Helper()
	cc, err := grpc.NewClient(r.addr, grpc.WithTransportCredentials(credentials.NewTLS(r.tlsConf(a))))
	if err != nil {
		r.t.Fatal(err)
	}
	defer cc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return pb.NewAgentHubClient(cc).Renew(ctx, &pb.RenewRequest{CsrPem: csr})
}

func withRenewer(f *fakeRenewer) rigOpt { return func(c *server.Config) { c.Renewer = f } }

// Renewal over the agent's own mTLS session: the gateway relays the PRESENTED certificate's agent id, issuer and serial, never a value of the request.
func TestRenewHappyPathRelaysThePresentedCertificate(t *testing.T) {
	f := &fakeRenewer{}
	r := newRig(t, withRenewer(f))
	a := r.agent(agentA, hostA)
	rep, err := r.renewCall(a, []byte("csr"))
	if err != nil || !rep.GetOk() || len(rep.GetCertificatePem()) == 0 || rep.GetNotAfter() == nil {
		t.Fatalf("%v %v", rep, err)
	}
	calls := f.seen()
	if len(calls) != 1 || calls[0].agentID != agentA || calls[0].serial != a.Serial || calls[0].issuerKeyID != a.Issuer || calls[0].csr != "csr" {
		t.Fatalf("the issuer must be asked with the presented certificate's identity: %+v", calls)
	}
	if r.srv.Stats().Renewals.Load() != 1 {
		t.Fatal("renewal counter")
	}
}

func TestRenewIsUnimplementedWithoutAnIssuer(t *testing.T) {
	r := newRig(t)
	if _, err := r.renewCall(r.agent(agentA, hostA), []byte("csr")); status.Code(err) != codes.Unimplemented {
		t.Fatalf("%v", err)
	}
}

func TestRenewRefusedForRevokedUnknownAndExpiredCertificates(t *testing.T) {
	f := &fakeRenewer{}
	r := newRig(t, withRenewer(f))
	revoked := r.agent(agentA, hostA)
	r.chk.Set(revoked.Serial, revocation.CertRevoked)
	if _, err := r.renewCall(revoked, []byte("csr")); err == nil {
		t.Fatal("a revoked certificate must not renew")
	}
	unknown := r.agent(agentB, hostB)
	r.chk.Set(unknown.Serial, revocation.Unknown)
	if _, err := r.renewCall(unknown, []byte("csr")); err == nil {
		t.Fatal("an unknown certificate must not renew")
	}
	expired := r.ca.Issue(t, agentA, hostA, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	if _, err := r.renewCall(expired, []byte("csr")); err == nil {
		t.Fatal("an expired certificate must not renew")
	}
	// No certificate at all: not an unauthenticated path to the issuer.
	if _, err := r.renewCall(nil, []byte("csr")); err == nil {
		t.Fatal("a call without a client certificate must fail")
	}
	// A certificate of a foreign CA.
	other := testpki.NewCA(t).Issue(t, agentA, hostA, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if _, err := r.renewCall(other, []byte("csr")); err == nil {
		t.Fatal("a certificate of another CA must not renew")
	}
	if n := len(f.seen()); n != 0 {
		t.Fatalf("the issuer must never be asked for these: %d calls", n)
	}
}

func TestRenewFailsClosedWhenTheRegistryIsDown(t *testing.T) {
	f := &fakeRenewer{}
	r := newRig(t, withRenewer(f))
	a := r.agent(agentA, hostA)
	r.chk.Fail(true)
	if _, err := r.renewCall(a, []byte("csr")); err == nil {
		t.Fatal("no renewal while the registry cannot be read")
	}
	if len(f.seen()) != 0 {
		t.Fatal("the issuer must not be asked")
	}
}

func TestRenewValidatesAndRateLimitsTheRequest(t *testing.T) {
	f := &fakeRenewer{}
	r := newRig(t, withRenewer(f))
	a := r.agent(agentA, hostA)
	if _, err := r.renewCall(a, nil); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("empty request: %v", err)
	}
	if _, err := r.renewCall(a, []byte(strings.Repeat("x", 9<<10))); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("oversized request: %v", err)
	}
	if _, err := r.renewCall(a, []byte("csr")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.renewCall(a, []byte("csr")); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("a second call within the gap: %v", err)
	}
	// Another agent is not limited by the first one.
	if _, err := r.renewCall(r.agent(agentB, hostB), []byte("csr")); err != nil {
		t.Fatal(err)
	}
}

func TestRenewRelaysTheIssuersRefusalCodeAndOnlyThat(t *testing.T) {
	f := &fakeRenewer{err: &server.RenewRefused{Code: "renewal_too_early"}}
	r := newRig(t, withRenewer(f))
	rep, err := r.renewCall(r.agent(agentA, hostA), []byte("csr"))
	if err != nil || rep.GetOk() || rep.GetCode() != "renewal_too_early" || len(rep.GetCertificatePem()) != 0 {
		t.Fatalf("%v %v", rep, err)
	}
	// An issuer that is down yields a fixed code, never its error text.
	f2 := &fakeRenewer{err: errors.New("dial unix /secret/path: connection refused")}
	r2 := newRig(t, withRenewer(f2))
	rep, err = r2.renewCall(r2.agent(agentA, hostA), []byte("csr"))
	if err != nil || rep.GetOk() || rep.GetCode() != "renewal_unavailable" || strings.Contains(rep.String(), "secret") {
		t.Fatalf("%v %v", rep, err)
	}
}

// Review F3: the registry is consulted again INSIDE Renew. The connection is established while the certificate is good; the certificate is
// revoked (or the registry's host differs) after the handshake and before the call on the same connection: the gateway must refuse, and the
// issuer must never be asked.
func TestRenewRechecksTheRegistryOnAnEstablishedConnection(t *testing.T) {
	for name, change := range map[string]func(r *rig, a *testpki.Agent){
		"revoked after the handshake": func(r *rig, a *testpki.Agent) { r.chk.Set(a.Serial, revocation.CertRevoked) },
		"registry names another host": func(r *rig, a *testpki.Agent) { r.chk.SetHost(agentA, hostB) },
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeRenewer{}
			r := newRig(t, withRenewer(f))
			a := r.agent(agentA, hostA)
			cc, err := grpc.NewClient(r.addr, grpc.WithTransportCredentials(credentials.NewTLS(r.tlsConf(a))))
			if err != nil {
				t.Fatal(err)
			}
			defer cc.Close()
			cc.Connect()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for s := cc.GetState(); s.String() != "READY"; s = cc.GetState() {
				if !cc.WaitForStateChange(ctx, s) {
					t.Fatalf("the connection did not become ready (%s)", s)
				}
			}
			change(r, a)
			if _, err := pb.NewAgentHubClient(cc).Renew(ctx, &pb.RenewRequest{CsrPem: []byte("csr")}); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("a changed registry verdict must refuse the call on the open connection: %v", err)
			}
			if len(f.seen()) != 0 {
				t.Fatal("the issuer was asked")
			}
		})
	}
}
