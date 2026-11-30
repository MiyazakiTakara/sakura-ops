package server_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

// Freeze and recovery (owner decision 2026-11-30, docs/dev/gateway.md "Freeze and recovery"): a half-open old stream of the same
// key is proven dead by a liveness probe and fenced; a live old stream, another key, a stream that cannot be probed and a stream
// held by another gateway instance all freeze, and nothing here ever lifts a freeze.

const probeBound = 500 * time.Millisecond

func recoveryRig(t *testing.T) *rig {
	return newRig(t, func(c *server.Config) { c.ProbeTimeout = probeBound; c.RecheckInterval = 30 * time.Second })
}

// helloV is a Hello that speaks protocol minor `minor`.
func helloV(agentID, hostID, boot string, nonce byte, minor uint32) *pb.AgentMessage {
	m := helloMsg(agentID, hostID, boot, nonce)
	m.Version.Minor = minor
	return m
}

func (c *client) helloV(agentID, hostID, boot string, nonce byte, minor uint32) *pb.ServerHello {
	c.t.Helper()
	if err := c.st.Send(helloV(agentID, hostID, boot, nonce, minor)); err != nil {
		c.t.Fatalf("send hello: %v", err)
	}
	m, err := c.recv(5 * time.Second)
	if err != nil || m.GetServerHello() == nil {
		c.t.Fatalf("server hello: %v %v", m, err)
	}
	return m.GetServerHello()
}

// answerProbes makes the client behave like a live agent: it reads and answers every LivenessProbe. The counter is the number of probes seen.
func (c *client) answerProbes() *atomic.Int64 {
	var n atomic.Int64
	go func() {
		for {
			m, err := c.st.Recv()
			if err != nil {
				return
			}
			if p := m.GetLivenessProbe(); p != nil {
				n.Add(1)
				_ = c.st.Send(&pb.AgentMessage{Version: &pb.ProtocolVersion{Major: 1, Minor: 1}, Body: &pb.AgentMessage_LivenessReply{LivenessReply: &pb.LivenessReply{Nonce: p.Nonce}}})
			}
		}
	}()
	return &n
}

func TestHalfOpenOldStreamIsProvenDeadAndTakenOver(t *testing.T) {
	r := recoveryRig(t)
	a := r.agent(agentA, hostA)
	c1 := r.dial(a)
	if sh := c1.helloV(agentA, hostA, "boot-one", 1, 1); sh.ConnectionEpoch != 1 || sh.Negotiated.Minor != 1 {
		t.Fatalf("%+v", sh)
	}
	// c1 never reads again: it will never answer the probe, like the half-open connection of a crashed process.
	c2 := r.dial(a)
	start := time.Now()
	sh := c2.helloV(agentA, hostA, "boot-two", 2, 1)
	took := time.Since(start)
	if sh.Status != pb.ServerHello_STATUS_OK || sh.ConnectionEpoch != 2 {
		t.Fatalf("the new stream must take over with a higher epoch: %+v", sh)
	}
	if took < probeBound || took > probeBound+2*time.Second {
		t.Fatalf("takeover took %s: it must wait for the probe bound (%s) and not much longer", took, probeBound)
	}
	got := r.st.Snapshot(agentA)
	if got.Frozen || got.Epoch != 2 || got.Boot != "boot-two" || got.Probe != "dead" {
		t.Fatalf("not frozen, epoch advanced, probe outcome recorded: %+v", got)
	}
	ms, err := c1.drain(5 * time.Second)
	if codeOf(err) != "Aborted" || !hasCode(ms, pb.ProtocolError_CODE_STALE_EPOCH) {
		t.Fatalf("the old stream must be closed and fenced: %v %v", ms, err)
	}
	if st := r.srv.Stats(); st.ProbesDead.Load() != 1 || st.ProbesAnswered.Load() != 0 {
		t.Fatalf("%d %d", st.ProbesDead.Load(), st.ProbesAnswered.Load())
	}
	// The new stream is a normal one.
	if err := c2.st.Send(hbMsg(2, 1, "boot-two")); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, "heartbeat of the new stream", func() bool { return r.st.Snapshot(agentA).Heartbeats >= 1 })
}

func TestLiveOldStreamIsARealDuplicate(t *testing.T) {
	r := recoveryRig(t)
	a := r.agent(agentA, hostA)
	c1 := r.dial(a)
	c1.helloV(agentA, hostA, "boot-one", 1, 1)
	probes := c1.answerProbes()
	c2 := r.dial(a)
	if err := c2.st.Send(helloV(agentA, hostA, "boot-two", 2, 1)); err != nil {
		t.Fatal(err)
	}
	ms, err := c2.drain(5 * time.Second)
	if codeOf(err) != "AlreadyExists" || !hasCode(ms, pb.ProtocolError_CODE_DUPLICATE_STREAM) {
		t.Fatalf("%v %v", ms, err)
	}
	got := r.st.Snapshot(agentA)
	if !got.Frozen || got.FrozenWhy != "duplicate_stream" || got.Epoch != 1 || got.Boot != "boot-one" || !got.Open || got.Probe != "answered" {
		t.Fatalf("frozen, old stream kept, outcome answered: %+v", got)
	}
	if probes.Load() != 1 || r.srv.Stats().ProbesAnswered.Load() != 1 {
		t.Fatalf("probes seen %d", probes.Load())
	}
}

func TestOldStreamOfMinorZeroCannotBeProbedAndFreezes(t *testing.T) {
	r := recoveryRig(t)
	a := r.agent(agentA, hostA)
	c1 := r.dial(a)
	c1.helloV(agentA, hostA, "boot-one", 1, 0) // an agent that does not know the probe
	c2 := r.dial(a)
	if err := c2.st.Send(helloV(agentA, hostA, "boot-two", 2, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := c2.drain(5 * time.Second); codeOf(err) != "AlreadyExists" {
		t.Fatalf("%v", err)
	}
	if got := r.st.Snapshot(agentA); !got.Frozen || got.Probe != "not_probeable" || got.Epoch != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestStreamHeldByAnotherGatewayInstanceIsNotTakenOver(t *testing.T) {
	r := recoveryRig(t)
	a := r.agent(agentA, hostA)
	if _, err := r.st.Open(context.Background(), server.OpenParams{AgentID: agentA, HostID: hostA, InstanceID: "gw-other", BootID: "boot-one", KeyFingerprint: a.Fingerprint(), OfflineAfter: time.Minute}); err != nil {
		t.Fatal(err)
	}
	c := r.dial(a)
	if err := c.st.Send(helloV(agentA, hostA, "boot-two", 2, 1)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.drain(5 * time.Second); codeOf(err) != "AlreadyExists" {
		t.Fatalf("%v", err)
	}
	if got := r.st.Snapshot(agentA); !got.Frozen || got.Probe != "not_probeable" || got.Instance != "gw-other" || got.Epoch != 1 {
		t.Fatalf("there is no channel to another instance: fail closed: %+v", got)
	}
}

func TestSameAgentIdWithAnotherKeyFreezesAndNeverAutoClears(t *testing.T) {
	r := recoveryRig(t)
	a := r.agent(agentA, hostA)
	other := r.agent(agentA, hostA) // a second certificate for the same agent id with a different key
	if a.Fingerprint() == other.Fingerprint() {
		t.Fatal("test setup: the keys must differ")
	}
	c1 := r.dial(a)
	c1.helloV(agentA, hostA, "boot-one", 1, 1)
	c1.answerProbes()
	c2 := r.dial(other)
	if err := c2.st.Send(helloV(agentA, hostA, "boot-one", 2, 1)); err != nil { // even the same boot id: it is the key that counts
		t.Fatal(err)
	}
	ms, err := c2.drain(5 * time.Second)
	if codeOf(err) != "AlreadyExists" || !hasCode(ms, pb.ProtocolError_CODE_DUPLICATE_STREAM) {
		t.Fatalf("%v %v", ms, err)
	}
	got := r.st.Snapshot(agentA)
	if !got.Frozen || got.FrozenWhy != "key_conflict" || got.Epoch != 1 || got.RejectWhy != "key_conflict" {
		t.Fatalf("%+v", got)
	}
	if st := r.srv.Stats(); st.ProbesDead.Load()+st.ProbesAnswered.Load()+st.ProbesUnproven.Load() != 0 {
		t.Fatal("a different key is never probed and never taken over")
	}
	// The first stream goes away; the second key connects: accepted (it is the only stream) but the freeze stays: nothing here lifts it.
	c1.close()
	eventually(t, 3*time.Second, "first stream closed", func() bool { return !r.st.Snapshot(agentA).Open })
	c3 := r.dial(other)
	if sh := c3.helloV(agentA, hostA, "boot-three", 3, 1); sh.ConnectionEpoch != 2 {
		t.Fatalf("%+v", sh)
	}
	if got := r.st.Snapshot(agentA); !got.Frozen || got.FrozenWhy != "key_conflict" {
		t.Fatalf("a freeze is never cleared automatically: %+v", got)
	}
}

func TestCloneAfterClearFreezesAgain(t *testing.T) {
	r := recoveryRig(t)
	a := r.agent(agentA, hostA)
	c1 := r.dial(a)
	c1.helloV(agentA, hostA, "boot-one", 1, 1)
	c1.answerProbes()
	c2 := r.dial(a)
	_ = c2.st.Send(helloV(agentA, hostA, "boot-two", 2, 1))
	if _, err := c2.drain(5 * time.Second); codeOf(err) != "AlreadyExists" {
		t.Fatalf("%v", err)
	}
	c1.close() // the operator stops the agent
	eventually(t, 3*time.Second, "closed", func() bool { return !r.st.Snapshot(agentA).Open })
	r.st.ClearFreeze(agentA) // the hub's clear (it refuses while a stream is live: tested against the real store)
	if r.st.Snapshot(agentA).Frozen {
		t.Fatal("cleared")
	}
	c3 := r.dial(a)
	c3.helloV(agentA, hostA, "boot-three", 3, 1)
	c3.answerProbes()
	if r.st.Snapshot(agentA).Frozen {
		t.Fatal("the legitimate agent must run unfrozen after the clear")
	}
	c4 := r.dial(a) // the clone is still around
	_ = c4.st.Send(helloV(agentA, hostA, "boot-clone", 4, 1))
	if _, err := c4.drain(5 * time.Second); codeOf(err) != "AlreadyExists" {
		t.Fatalf("%v", err)
	}
	if got := r.st.Snapshot(agentA); !got.Frozen || got.Boot != "boot-three" {
		t.Fatalf("frozen again, the legitimate stream kept: %+v", got)
	}
}

func TestProbeIsSharedAndAFloodOfHellosProbesOnce(t *testing.T) {
	r := recoveryRig(t)
	a := r.agent(agentA, hostA)
	c1 := r.dial(a)
	c1.helloV(agentA, hostA, "boot-one", 1, 1)
	probes := c1.answerProbes()
	for i := 0; i < 4; i++ {
		c := r.dial(a)
		_ = c.st.Send(helloV(agentA, hostA, "boot-x", byte(10+i), 1))
		if _, err := c.drain(5 * time.Second); codeOf(err) != "AlreadyExists" {
			t.Fatalf("%v", err)
		}
	}
	if n := probes.Load(); n < 1 || n > 4 {
		t.Fatalf("probes %d", n)
	}
	if !r.st.Snapshot(agentA).Frozen {
		t.Fatal("frozen")
	}
}

func TestRecheckAndProbeBounds(t *testing.T) {
	r := newRig(t)
	base := server.Config{Roots: r.ca.Roots(t), Checker: r.chk, State: r.st, ServerCert: r.ssl.Cert, InstanceID: "gw"}
	for name, mod := range map[string]func(*server.Config){
		"recheck below the floor": func(c *server.Config) { c.RecheckInterval = 50 * time.Millisecond },
		"recheck over the cap":    func(c *server.Config) { c.RecheckInterval = 31 * time.Second },
		"probe too short":         func(c *server.Config) { c.ProbeTimeout = 10 * time.Millisecond },
		"probe too long":          func(c *server.Config) { c.ProbeTimeout = 11 * time.Second },
	} {
		c := base
		mod(&c)
		if _, err := server.New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, d := range []time.Duration{server.MinRecheckInterval, server.MaxRecheckInterval} {
		c := base
		c.RecheckInterval = d
		if _, err := server.New(c); err != nil {
			t.Errorf("%s: %v", d, err)
		}
	}
	if server.MaxRecheckInterval != 30*time.Second || server.MinOperatorRecheckInterval != time.Second {
		t.Fatal("the hard cap (30 s) and the operator floor (1 s) are named in docs/dev/gateway.md and ADR 0003")
	}
}
