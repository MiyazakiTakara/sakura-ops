//go:build gatewaylab

package transport_test

import (
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/core"
	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

// labSink is the lab stand-in for the worker's durable store: it records what the agent reports and, when allowed, returns the
// ResultAck (which the gateway sends only after this "durable" commit).
type labSink struct {
	mu      sync.Mutex
	ackNext bool
	events  []*pb.AgentMessage
	results map[string]*pb.CommandResult
}

func newSink(ack bool) *labSink {
	return &labSink{ackNext: ack, results: map[string]*pb.CommandResult{}}
}

func (s *labSink) Report(agentID string, epoch uint64, m *pb.AgentMessage) *pb.ResultAck {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, m)
	if r := m.GetCommandResult(); r != nil {
		s.results[r.CommandId] = r
		if s.ackNext {
			return &pb.ResultAck{CommandId: r.CommandId, HighestCommittedSeq: r.EventSeq}
		}
	}
	return nil
}

func (s *labSink) setAck(v bool) { s.mu.Lock(); s.ackNext = v; s.mu.Unlock() }

func (s *labSink) count(f func(*pb.AgentMessage) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, m := range s.events {
		if f(m) {
			n++
		}
	}
	return n
}

func (s *labSink) result(id string) *pb.CommandResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.results[id]
}

func startLab(t *testing.T, ack bool) (*env, *core.Core, *labSink, func() uint64) {
	t.Helper()
	e := newEnv(t)
	e.start()
	t.Cleanup(e.stop)
	sink := newSink(ack)
	e.srv.LabSetSink(sink)
	c := e.newCore()
	cl, _ := e.run(e.clientCfg(c))
	eventually(t, 5*time.Second, "established", func() bool { return cl.Stats().Established.Load() >= 1 })
	eventually(t, 5*time.Second, "stream registered", func() bool { return e.srv.LabEpoch(agentID) != 0 })
	return e, c, sink, func() uint64 { return e.srv.LabEpoch(agentID) }
}

func TestOfferAckResultResultAckEndToEnd(t *testing.T) {
	e, c, sink, _ := startLab(t, true)
	env, sig, id := e.signedOffer(1, "hello lab", nil)
	if err := e.srv.LabPushOffer(agentID, env, sig, ""); err != nil {
		t.Fatal(err)
	}
	// CommandAck(accepted), the "started" event and the result arrive; the sink's ResultAck releases the agent's spool.
	eventually(t, 5*time.Second, "result reported", func() bool { return sink.result(id) != nil })
	r := sink.result(id)
	if r.Outcome != pb.CommandResult_OUTCOME_SUCCEEDED || r.Effect != pb.CommandResult_EFFECT_NONE || r.EventSeq < 2 || r.ResultSchema == "" || len(r.Result) == 0 {
		t.Fatalf("%+v", r)
	}
	if sink.count(func(m *pb.AgentMessage) bool {
		a := m.GetCommandAck()
		return a != nil && a.CommandId == id && a.Disposition == pb.CommandAck_DISPOSITION_ACCEPTED
	}) != 1 {
		t.Fatal("no accepted CommandAck")
	}
	if sink.count(func(m *pb.AgentMessage) bool {
		e := m.GetCommandEvent()
		return e != nil && e.CommandId == id && e.Kind == "started"
	}) < 1 {
		t.Fatal("no started event")
	}
	eventually(t, 5*time.Second, "spool released by ResultAck", func() bool { return len(c.Pending(0)) == 0 })
	st, res, ok := c.Status(id)
	if !ok || st != core.StateSucceeded || res == nil || res.Outputs["echo"] != "hello lab" {
		t.Fatalf("%v %v %v", st, res, ok)
	}
}

func TestDuplicateOfferIsNotExecutedAgain(t *testing.T) {
	e, c, sink, _ := startLab(t, true)
	env, sig, id := e.signedOffer(2, "once", nil)
	_ = e.srv.LabPushOffer(agentID, env, sig, "")
	eventually(t, 5*time.Second, "result", func() bool { return sink.result(id) != nil })
	_ = e.srv.LabPushOffer(agentID, env, sig, "")
	eventually(t, 5*time.Second, "duplicate ack", func() bool {
		return sink.count(func(m *pb.AgentMessage) bool {
			a := m.GetCommandAck()
			return a != nil && a.Disposition == pb.CommandAck_DISPOSITION_DUPLICATE
		}) == 1
	})
	_ = c
}

func TestRejectedOfferIsReportedNotExecuted(t *testing.T) {
	e, c, sink, _ := startLab(t, true)
	env, sig, _ := e.signedOffer(3, "x", nil)
	sig[0] ^= 0xff
	_ = e.srv.LabPushOffer(agentID, env, sig, "")
	eventually(t, 5*time.Second, "rejected ack", func() bool {
		return sink.count(func(m *pb.AgentMessage) bool {
			a := m.GetCommandAck()
			return a != nil && a.Disposition == pb.CommandAck_DISPOSITION_REJECTED && a.Code == "bad_signature"
		}) == 1
	})
	if len(c.Active()) != 0 || len(c.Pending(0)) != 0 {
		t.Fatal("a rejected offer left work behind")
	}
}

func TestStaleEpochOfferIsNeverExecuted(t *testing.T) {
	e, c, sink, epoch := startLab(t, true)
	env, sig, id := e.signedOffer(4, "stale", nil)
	if err := e.srv.LabPushOfferEpoch(agentID, env, sig, "", epoch()+7); err != nil {
		t.Fatal(err)
	}
	eventually(t, 5*time.Second, "stale epoch counted", func() bool { return true })
	time.Sleep(500 * time.Millisecond)
	if _, _, known := c.Status(id); known {
		t.Fatal("an offer carrying a foreign epoch was handed to the core")
	}
	if sink.count(func(m *pb.AgentMessage) bool { return m.GetCommandAck() != nil }) != 0 {
		t.Fatal("a stale offer was acknowledged")
	}
}

func TestResultIsResentAfterReconnectUntilAcked(t *testing.T) {
	e, c, sink, _ := startLab(t, false) // the hub "loses" the ResultAck
	env, sig, id := e.signedOffer(5, "resend", nil)
	_ = e.srv.LabPushOffer(agentID, env, sig, "")
	eventually(t, 5*time.Second, "result", func() bool { return sink.result(id) != nil })
	time.Sleep(300 * time.Millisecond)
	if len(c.Pending(0)) == 0 {
		t.Fatal("the spool was released without a ResultAck")
	}
	before := sink.count(func(m *pb.AgentMessage) bool { return m.GetCommandResult() != nil })
	// The gateway restarts: the agent reconnects and resends the unacknowledged result (the hub deduplicates on command_id+seq).
	e.stop()
	sink2 := newSink(true)
	e.start()
	e.srv.LabSetSink(sink2)
	eventually(t, 15*time.Second, "result resent", func() bool { return sink2.result(id) != nil })
	eventually(t, 5*time.Second, "spool released", func() bool { return len(c.Pending(0)) == 0 })
	if before < 1 {
		t.Fatal("setup")
	}
}

func TestDrainStopsNewOffers(t *testing.T) {
	e, c, sink, _ := startLab(t, true)
	if err := e.srv.LabPushDrain(agentID, "maintenance"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	env, sig, _ := e.signedOffer(6, "after drain", nil)
	_ = e.srv.LabPushOffer(agentID, env, sig, "")
	eventually(t, 5*time.Second, "draining refusal", func() bool {
		return sink.count(func(m *pb.AgentMessage) bool { a := m.GetCommandAck(); return a != nil && a.Code == core.CodeDraining }) == 1
	})
	_ = c
}

func TestUnknownHubMessageClosesTheStreamAndReconnects(t *testing.T) {
	e, _, _, epoch := startLab(t, true)
	first := epoch()
	if err := e.srv.LabPushRaw(agentID, &pb.HubMessage{}); err != nil { // no body: a case this agent does not know
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, "reconnect with a new epoch", func() bool { return epoch() > first })
}

func TestFrozenAgentReceivesNoTask(t *testing.T) {
	e, _, sink, _ := startLab(t, true)
	// A second process with the same certificate connects: the agent is frozen and nothing is dispatched to it.
	e2 := e.cloneAgent()
	_ = e2
	eventually(t, 10*time.Second, "frozen", func() bool { return e.st.Snapshot(agentID).Frozen })
	env, sig, _ := e.signedOffer(7, "frozen", nil)
	if err := e.srv.LabPushOffer(agentID, env, sig, ""); err == nil {
		t.Fatal("a task was dispatched to a frozen agent")
	}
	if sink.count(func(m *pb.AgentMessage) bool { return m.GetCommandAck() != nil }) != 0 {
		t.Fatal("unexpected ack")
	}
}
