//go:build integration && gatewaylab

package integration

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/servertls"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/signer"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

type e2eSink struct {
	mu      sync.Mutex
	acks    []*pb.CommandAck
	events  []*pb.CommandEvent
	results map[string]*pb.CommandResult
}

func (s *e2eSink) Report(_ string, _ uint64, m *pb.AgentMessage) *pb.ResultAck {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch b := m.GetBody().(type) {
	case *pb.AgentMessage_CommandAck:
		s.acks = append(s.acks, b.CommandAck)
	case *pb.AgentMessage_CommandEvent:
		s.events = append(s.events, b.CommandEvent)
	case *pb.AgentMessage_CommandResult:
		if s.results == nil {
			s.results = map[string]*pb.CommandResult{}
		}
		s.results[b.CommandResult.CommandId] = b.CommandResult
		return &pb.ResultAck{CommandId: b.CommandResult.CommandId, HighestCommittedSeq: b.CommandResult.EventSeq}
	}
	return nil
}

func (s *e2eSink) result(id string) *pb.CommandResult {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.results[id]
}

// The end-to-end proof of NEXT-017b and NEXT-015c, with no test-side signing: a plan made through the hub API is signed by the REAL
// sakuraops-signer process (the signer role, the real database, a Unix socket with a peer-uid allow-list); the envelope carries the
// host's active agent identity; it goes through the real gateway stream (real PostgreSQL state, real revocation lookup) into the
// real sakuraops-agent PROCESS, which pins the signer's public key, verifies, journals, executes the simulator action and answers;
// the "worker" (a lab sink) commits and the ResultAck travels back. Then the identity is revoked and the signer refuses a command
// for the host. Only the push into the stream (the lab seam; the dispatcher is P07) and the sink (the worker's store) are lab stand-ins.
func TestLabEndToEndSignedCommandThroughTheGatewayToTheRealAgent(t *testing.T) {
	w := newGWWorld(t)
	e := w.e
	e.give("bob", "operator", "allow", "")
	bob := e.mustLogin("bob", bobPW)
	e.mustPublish(w.a, planTaskDoc("echo-plan"))
	plan := e.mustPlan(bob, planBody("echo-plan", inputs(map[string]any{"message": "end to end"}), w.host.Id))

	signerCl, signerPub, signerLogs := startSignerProcess(t, e)
	w.trustPub = signerPub // the agent pins the real signer's key
	_, cfg := w.agentDir(t, nil)
	st := openGateway(t, e.c, e.db)
	roots, err := agentident.ParseRootsPEM([]byte(mustRead(t, w.caFile)))
	if err != nil {
		t.Fatal(err)
	}
	checker, _ := revocation.New(st, revocation.Options{})
	cert, _, err := servertls.Load(filepath.Join(w.tlsDir, "server.crt"), filepath.Join(w.tlsDir, "server.key"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	sink := &e2eSink{}
	srv, err := server.New(server.Config{Roots: roots, Checker: checker, State: gwsql.New(st), ServerCert: cert, InstanceID: "gw-lab", HeartbeatInterval: time.Second,
		OfflineAfter: 3 * time.Second, RecheckInterval: time.Second, Sink: sink})
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:"+w.port)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(lis) }()
	t.Cleanup(func() { srv.Shutdown(2 * time.Second); <-done })

	ag := w.startAgent(t, cfg)
	w.waitConn(t, 30*time.Second, "online", status("online"))
	eventually2(t, 10*time.Second, func() bool { return srv.LabEpoch(w.id.AgentId) == 1 })

	cmdID := newCommandID(t)
	sg, err := signerCl.SignCommand(context.Background(), cmdID, plan.Id, w.host.Id, "one")
	if err != nil {
		t.Fatalf("the real signer refused: %v\n%s", err, signerLogs.String())
	}
	// The signed bytes carry the host's active identity, and nothing but the signer's key vouches for them.
	trust, _ := signing.NewTrustSet(signerPub)
	c, err := signing.VerifyCommand(sg.Envelope, sg.Signature, trust, time.Now(), signing.Options{ExpectHostID: w.host.Id, ExpectAgentID: w.id.AgentId, RequireAgentID: true})
	if err != nil || c.PlanDigest != plan.Digest {
		t.Fatalf("verify: %v", err)
	}
	if err := srv.LabPushOffer(w.id.AgentId, sg.Envelope, sg.Signature, sg.KeyID); err != nil {
		t.Fatal(err)
	}
	eventually2(t, 15*time.Second, func() bool { return sink.result(cmdID) != nil })
	r := sink.result(cmdID)
	if r.Outcome != pb.CommandResult_OUTCOME_SUCCEEDED || r.Effect != pb.CommandResult_EFFECT_NONE {
		t.Fatalf("%+v\n%s", r, ag.logs.String())
	}
	sink.mu.Lock()
	var accepted bool
	for _, a := range sink.acks {
		accepted = accepted || (a.CommandId == cmdID && a.Disposition == pb.CommandAck_DISPOSITION_ACCEPTED)
	}
	started := len(sink.events)
	sink.mu.Unlock()
	if !accepted || started < 1 {
		t.Fatalf("ack %v events %d", accepted, started)
	}
	t.Logf("GATE 3d/3e lab proof: plan -> real signer process (agent_id bound) -> real gateway stream (real PostgreSQL) -> real agent process -> CommandAck, started event, result (%s) -> ResultAck", r.ResultSchema)
	// The same offer again is a duplicate, not a second execution.
	_ = srv.LabPushOffer(w.id.AgentId, sg.Envelope, sg.Signature, sg.KeyID)
	eventually2(t, 10*time.Second, func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		for _, a := range sink.acks {
			if a.Disposition == pb.CommandAck_DISPOSITION_DUPLICATE {
				return true
			}
		}
		return false
	})

	// Revoke the identity through the hub API: the real signer refuses to sign for the host, for the old plan (the revocation
	// changed the host's policy) and for a new plan (no active identity).
	if rv := e.revokeAgent(w.a, w.id.AgentId, "key_compromise"); rv.code != 200 {
		t.Fatalf("revoke: %d %s", rv.code, rv.body)
	}
	if _, err := signerCl.SignCommand(context.Background(), cmdID, plan.Id, w.host.Id, "one"); err == nil {
		t.Fatal("the signer repeated a command of a revoked identity")
	}
	plan2 := e.mustPlan(bob, planBody("echo-plan", inputs(nil), w.host.Id))
	_, err = signerCl.SignCommand(context.Background(), newCommandID(t), plan2.Id, w.host.Id, "one")
	var ref *signer.Refusal
	if !errors.As(err, &ref) || ref.Code != signer.CodeAgentNotEnrolled {
		t.Fatalf("want agent_not_enrolled, got %v", err)
	}
	ag.stop()
}

func eventually2(t *testing.T, d time.Duration, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timeout")
}

func netRand(b []byte) (int, error) { return crand.Read(b) }
func hexOf(b []byte) string         { return hex.EncodeToString(b) }
