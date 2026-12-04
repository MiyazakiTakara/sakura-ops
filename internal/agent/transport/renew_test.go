package transport_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

type scriptedRenewer struct {
	mu    sync.Mutex
	calls int
	out   server.Renewed
	err   error
}

func (s *scriptedRenewer) Renew(context.Context, string, string, string, string) (server.Renewed, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	return s.out, s.err
}

func TestDueIsTwoThirdsOfTheLife(t *testing.T) {
	nb := time.Now()
	na := nb.Add(90 * time.Hour)
	if transport.Due(nb, na, nb.Add(59*time.Hour)) || !transport.Due(nb, na, nb.Add(60*time.Hour)) || !transport.Due(nb, na, na) {
		t.Fatal("due at two thirds")
	}
	if transport.Due(nb, nb, nb) {
		t.Fatal("an empty validity is never due")
	}
}

// The agent asks over its mTLS session; a certificate that is not due is not even sent; refusals surface with their stable code; a
// certificate the agent refuses locally is not installed.
func TestRenewOnceOverTheRealSession(t *testing.T) {
	rn := &scriptedRenewer{out: server.Renewed{CertPEM: []byte("new-cert"), NotAfter: time.Now().Add(time.Hour)}}
	e := newEnv(t, func(c *server.Config) { c.Renewer = rn })
	e.start()
	t.Cleanup(e.stop)
	var mu sync.Mutex
	var installed [][]byte
	var installErr error
	cfg := e.clientCfg(e.newCore())
	cfg.Renewal = &transport.Renewal{
		CSR: func() ([]byte, error) { return []byte("csr"), nil },
		Install: func(b []byte, _ time.Time) error {
			mu.Lock()
			defer mu.Unlock()
			installed = append(installed, b)
			return installErr
		},
	}
	cl, err := transport.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// The test certificate is valid for an hour from a minute ago: not due yet.
	if err := cl.RenewOnce(ctx, false); !errors.Is(err, transport.ErrRenewalNotDue) {
		t.Fatalf("%v", err)
	}
	if rn.calls != 0 {
		t.Fatal("a certificate that is not due must not reach the gateway")
	}
	if err := cl.RenewOnce(ctx, true); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if len(installed) != 1 || string(installed[0]) != "new-cert" {
		t.Fatalf("%q", installed)
	}
	mu.Unlock()

	// A refusal carries its code and installs nothing.
	rn.mu.Lock()
	rn.err = &server.RenewRefused{Code: "certificate_revoked"}
	rn.mu.Unlock()
	time.Sleep(5100 * time.Millisecond) // the gateway's per-agent gap between renewal calls
	var ref *transport.RenewalRefused
	if err := cl.RenewOnce(ctx, true); !errors.As(err, &ref) || ref.Code != "certificate_revoked" {
		t.Fatalf("%v", err)
	}
	// The agent's own verification has the last word.
	rn.mu.Lock()
	rn.err = nil
	rn.mu.Unlock()
	mu.Lock()
	installErr = errors.New("the new certificate names another host")
	mu.Unlock()
	time.Sleep(5100 * time.Millisecond)
	if err := cl.RenewOnce(ctx, true); err == nil {
		t.Fatal("a certificate refused by the agent's checks must be an error")
	}
}

// A gateway without an issuer says Unimplemented: the agent reports renewal_unsupported and keeps working.
func TestRenewAgainstAGatewayWithoutRenewal(t *testing.T) {
	e := newEnv(t)
	e.start()
	t.Cleanup(e.stop)
	cfg := e.clientCfg(e.newCore())
	cfg.Renewal = &transport.Renewal{CSR: func() ([]byte, error) { return []byte("csr"), nil }, Install: func([]byte, time.Time) error { return nil }}
	cl, err := transport.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var ref *transport.RenewalRefused
	if err := cl.RenewOnce(context.Background(), true); !errors.As(err, &ref) || ref.Code != "renewal_unsupported" {
		t.Fatalf("%v", err)
	}
}
