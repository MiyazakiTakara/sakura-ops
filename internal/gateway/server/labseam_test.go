//go:build gatewaylab

package server_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

func TestLabSeamPushesOnTheRealStreamWithTheStreamsEpoch(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	sh := c.hello(agentA, hostA, "b", 1)
	if err := r.srv.LabPushOffer(agentA, []byte("env"), []byte("sig"), "key"); err != nil {
		t.Fatal(err)
	}
	m, err := c.recv(3 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	o := m.GetCommandOffer()
	if o == nil || o.Epoch != sh.ConnectionEpoch || !bytes.Equal(o.Envelope, []byte("env")) || o.KeyId != "key" {
		t.Fatalf("%v", m)
	}
	if err := r.srv.LabPushOffer(agentB, nil, nil, ""); !errors.Is(err, server.ErrLabNoStream) {
		t.Fatalf("%v", err)
	}
}

func TestLabSeamRefusesWhileFrozenOrHostNotActive(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	c1 := r.dial(a)
	c1.hello(agentA, hostA, "one", 1)
	c2 := r.dial(a)
	_ = c2.st.Send(helloMsg(agentA, hostA, "two", 2))
	_, _ = c2.drain(3 * time.Second)
	eventually(t, 2*time.Second, "frozen", func() bool { return r.st.Snapshot(agentA).Frozen })
	if err := r.srv.LabPushOffer(agentA, []byte("e"), []byte("s"), "k"); !errors.Is(err, server.ErrLabFrozen) {
		t.Fatalf("a frozen agent must receive no task: %v", err)
	}
	r2 := newRig(t)
	r2.chk.SetHostState("suspended")
	c := r2.dial(r2.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	if err := r2.srv.LabPushOffer(agentA, []byte("e"), []byte("s"), "k"); !errors.Is(err, server.ErrLabHost) {
		t.Fatalf("a suspended host must receive no task: %v", err)
	}
}

func TestBackpressureClosesTheStream(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	// The client never reads again: flow control stops the writer, the bounded queue fills, the stream is closed.
	big := make([]byte, 200<<10)
	var last error
	for i := 0; i < 64 && last == nil; i++ {
		last = r.srv.LabPushOffer(agentA, big, []byte("s"), "k")
	}
	if !errors.Is(last, server.ErrLabQueue) {
		t.Fatalf("the queue never filled: %v", last)
	}
	eventually(t, 4*time.Second, "close recorded", func() bool { return r.st.Snapshot(agentA).CloseReason == "backpressure" })
}

func TestStaleEpochOfferIsCarriedAsGiven(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	if err := r.srv.LabPushOfferEpoch(agentA, []byte("e"), []byte("s"), "k", 99); err != nil {
		t.Fatal(err)
	}
	m, err := c.recv(3 * time.Second)
	if err != nil || m.GetCommandOffer().GetEpoch() != 99 {
		t.Fatalf("%v %v", m, err)
	}
	_ = pb.ProtocolVersion{}
}
