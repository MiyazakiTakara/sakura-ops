//go:build integration && gatewaylab

package integration

import (
	crand "crypto/rand"
	"encoding/hex"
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
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing/signkey"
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

// The end-to-end proof of NEXT-017b: a command signed with the real signing library goes through the real gateway stream (real
// PostgreSQL state, real revocation lookup) into the real agent PROCESS, which verifies, journals, executes the simulator action and
// answers; the "worker" (a lab sink) commits and the ResultAck travels back.
//
// Finding recorded in docs/dev/gateway.md: the real signer process (NEXT-015b) still emits agent_id = null (identity binding
// is P07/P08), which the agent core refuses by design (wrong/missing agent id). This test therefore signs with the signing
// library (signkey.Signer, the same code the signer process uses) and fills agent_id itself; proving signer -> agent needs the
// signer to learn the active identity (a P07/P08 change that needs its own grant), so it is NOT claimed here.
func TestLabEndToEndSignedCommandThroughTheGatewayToTheRealAgent(t *testing.T) {
	w := newGWWorld(t)
	_, cfg := w.agentDir(t, nil)
	e := w.e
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

	sg, err := signkey.NewSigner(w.trust)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	aid := w.id.AgentId
	params := map[string]any{"message": "end to end"}
	d, _ := signing.ParamsDigestOf(params)
	nonceB := make([]byte, 16)
	_, _ = netRand(nonceB)
	cmdID := newCommandID(t)
	cmd := signing.Command{ProtocolVersion: 1, CommandID: cmdID, StepID: "one", AgentID: &aid, HostID: w.host.Id, ActionID: "sakura.simulator.echo", ActionVersion: 1,
		Params: params, ParamsDigest: d, PlanID: newCommandID(t), PlanDigest: "sha256:" + hex64('c'), PolicyRevision: 2, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute),
		Nonce: hexOf(nonceB), ApprovalClass: "D0", TimeoutSeconds: 10, KeyID: sg.KeyID()}
	signed, err := sg.SignCommand(cmd)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.LabPushOffer(w.id.AgentId, signed.Envelope, signed.Signature, signed.KeyID); err != nil {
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
	t.Logf("GATE 3d/3e lab proof: signed command -> real gateway stream (real PostgreSQL) -> real agent process -> CommandAck, started event, result (%s) -> ResultAck", r.ResultSchema)
	// The same offer again is a duplicate, not a second execution.
	_ = srv.LabPushOffer(w.id.AgentId, signed.Envelope, signed.Signature, signed.KeyID)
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
