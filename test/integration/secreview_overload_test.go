//go:build integration

package integration

import (
	"net"
	"testing"
	"time"
)

// NEXT-021: the signer's socket under connection exhaustion and a client that says nothing.
// (The issuer's identical server is covered by a unit test in internal/issuer.)
func TestSignerSocketBoundsConnectionsAndSilentClients(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	p := w.e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{maxConns: 2, timeout: 800 * time.Millisecond})

	dial := func() net.Conn {
		c, err := net.Dial("unix", s.sock)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	// Two silent connections occupy every slot.
	a, b := dial(), dial()
	time.Sleep(100 * time.Millisecond)
	// The third is closed unanswered, at once (not held until a slot frees).
	c := dial()
	_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	if n, err := c.Read(make([]byte, 1)); err == nil || n != 0 || isTimeout(err) {
		t.Fatalf("an excess connection was served or held open: n=%d err=%v", n, err)
	}
	// The silent ones are cut at the request deadline, freeing their slots.
	for i, x := range []net.Conn{a, b} {
		_ = x.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := x.Read(make([]byte, 1)); err == nil || isTimeout(err) {
			t.Fatalf("silent connection %d was not closed at the request deadline: %v", i, err)
		}
	}
	// The service is usable again, and the journal shows only the one request that was real.
	if _, err := s.sign(newCommandID(t), p.Id, w.host.Id, "one"); err != nil {
		t.Fatalf("after the flood: %v", err)
	}
	if n := s.journalRows(); n != 1 {
		t.Fatalf("journal rows: %d", n)
	}
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}
