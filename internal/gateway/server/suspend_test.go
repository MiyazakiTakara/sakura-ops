package server_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

// oneCommand is a queue with one ready command; MarkOffered counts the offers.
type oneCommand struct {
	mu      sync.Mutex
	offered atomic.Int64
	cmd     server.Command
}

func (q *oneCommand) Open(context.Context, string, int) ([]server.Command, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	c := q.cmd
	c.Now = time.Now()
	c.ExpiresAt = c.Now.Add(time.Hour)
	return []server.Command{c}, nil
}

func (q *oneCommand) MarkOffered(context.Context, string, string, uint64, string, time.Duration) (bool, error) {
	q.offered.Add(1)
	return true, nil
}

func (q *oneCommand) Get(context.Context, string, string) (server.Command, bool, error) {
	return server.Command{}, false, nil
}
func (q *oneCommand) ApplyAck(context.Context, string, server.AckReport) error { return nil }
func (q *oneCommand) ApplyEvent(context.Context, string, server.EventReport) (server.EventOutcome, error) {
	return server.EventOutcome{}, nil
}

// NEXT-027: a suspended host gets no command from the gateway; the stream stays (a suspension is not a revocation) and after resume the same
// stream delivers.
func TestSuspendedHostGetsNoCommandAndResumeDelivers(t *testing.T) {
	q := &oneCommand{cmd: server.Command{ID: "11111111-1111-4111-8111-111111111111", HostID: hostA, Status: server.StatusReady,
		Envelope: []byte(`{"a":1}`), Signature: []byte("sig"), KeyID: "k"}}
	r := newRig(t, func(c *server.Config) { c.Commands = q })
	r.chk.SetHostState("suspended")
	c := r.dial(r.agent(agentA, hostA))
	sh := c.hello(agentA, hostA, "b", 1)
	if sh.GetStatus() != pb.ServerHello_STATUS_OK {
		t.Fatalf("a suspended host's agent may stay connected: %v", sh)
	}
	// Several delivery polls (the poll is 2 s, jittered, and a Hello wakes it) pass with nothing offered.
	time.Sleep(2500 * time.Millisecond)
	if n := q.offered.Load(); n != 0 {
		t.Fatalf("a suspended host was offered a command (%d)", n)
	}
	// The stream is still up: heartbeats are answered by the gateway still owning it.
	if err := c.st.Send(hbMsg(sh.GetConnectionEpoch(), 1, "b")); err != nil {
		t.Fatalf("the stream of a suspended host must stay open: %v", err)
	}
	// Resume: the next recheck (250 ms in this rig) sees the host active and the next poll delivers.
	r.chk.SetHostState("active")
	eventually(t, 8*time.Second, "the offer after resume", func() bool { return q.offered.Load() > 0 })
}
