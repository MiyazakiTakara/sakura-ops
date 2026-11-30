//go:build gatewaylab

package server

// LAB-ONLY TEST SEAM (build tag gatewaylab). It lets an integration test push a pre-signed command through the REAL stream into
// the REAL agent core, because the queue and worker that will do this in production (P07) do not exist yet. It is compiled
// only with `-tags gatewaylab`; the production binary is built without it and TestGatewayLabSeamNotInProduction proves that
// neither the file nor its symbols are linked. It grants no authority: the agent verifies the signature, the trust set, the
// host and agent ids, the policy and the freshness exactly as for any offer, and the seam itself refuses to push while the agent
// is frozen, its host is not active, or the stream is fenced.

import (
	"errors"

	"google.golang.org/grpc/codes"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

// Errors of the seam.
var (
	ErrLabNoStream = errors.New("gateway lab seam: no established stream for the agent in this process")
	ErrLabFrozen   = errors.New("gateway lab seam: the agent is frozen (no new tasks until an operator clears it)")
	ErrLabHost     = errors.New("gateway lab seam: the host is not active")
	ErrLabQueue    = errors.New("gateway lab seam: the outbound queue is full; the stream was closed")
)

// LabSetSink installs the sink that receives reports and returns ResultAcks (the lab stand-in for the worker's durable store).
func (s *Server) LabSetSink(sk Sink) { s.sink.Store(&sk) }

// LabEpoch is the epoch of the agent's established stream in this process, 0 when there is none.
func (s *Server) LabEpoch(agentID string) uint64 {
	if ss := s.labFind(agentID); ss != nil {
		return ss.epoch
	}
	return 0
}

func (s *Server) labFind(agentID string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[agentID]
}

// labSession performs the checks a dispatcher must make before it sends a task.
func (s *Server) labSession(agentID string) (*session, error) {
	ss := s.labFind(agentID)
	if ss == nil {
		return nil, ErrLabNoStream
	}
	ctx, cancel := s.opCtx()
	defer cancel()
	frozen, err := s.cfg.State.Check(ctx, ss.id.AgentID, ss.epoch, s.cfg.InstanceID)
	if err != nil {
		return nil, err
	}
	if frozen || ss.frozen.Load() {
		return nil, ErrLabFrozen
	}
	if hs, _ := ss.hostState.Load().(string); hs != "active" && hs != "pending" {
		return nil, ErrLabHost
	}
	return ss, nil
}

func (s *Server) labPush(ss *session, body *pb.HubMessage) error {
	if !ss.enqueue(body) {
		ss.cancel(&closeErr{reason: CloseBackpressure, code: codes.ResourceExhausted, msg: "outbound queue full", pe: pb.ProtocolError_CODE_RATE_LIMITED})
		return ErrLabQueue
	}
	return nil
}

// LabPushOffer sends one CommandOffer carrying the stream's current epoch.
func (s *Server) LabPushOffer(agentID string, envelope, signature []byte, keyID string) error {
	return s.LabPushOfferEpoch(agentID, envelope, signature, keyID, 0)
}

// LabPushOfferEpoch is LabPushOffer with an explicit epoch (0: the stream's own): a test of fencing sends a stale one.
func (s *Server) LabPushOfferEpoch(agentID string, envelope, signature []byte, keyID string, epoch uint64) error {
	ss, err := s.labSession(agentID)
	if err != nil {
		return err
	}
	if epoch == 0 {
		epoch = ss.epoch
	}
	m := ss.hubMsg()
	m.Body = &pb.HubMessage_CommandOffer{CommandOffer: &pb.CommandOffer{Envelope: envelope, Signature: signature, KeyId: keyID, Epoch: epoch}}
	return s.labPush(ss, m)
}

// LabPushCancel sends a signed cancel (cancel works on a frozen agent too: it never starts anything).
func (s *Server) LabPushCancel(agentID string, envelope, signature []byte, keyID string) error {
	ss := s.labFind(agentID)
	if ss == nil {
		return ErrLabNoStream
	}
	m := ss.hubMsg()
	m.Body = &pb.HubMessage_CancelRequest{CancelRequest: &pb.CancelRequest{Envelope: envelope, Signature: signature, KeyId: keyID}}
	return s.labPush(ss, m)
}

// LabPushDrain sends Drain.
func (s *Server) LabPushDrain(agentID, reason string) error {
	ss := s.labFind(agentID)
	if ss == nil {
		return ErrLabNoStream
	}
	m := ss.hubMsg()
	m.Body = &pb.HubMessage_Drain{Drain: &pb.Drain{ReasonCode: reason}}
	return s.labPush(ss, m)
}

// LabPushRaw sends an arbitrary hub message (tests of an agent's fail-closed handling).
func (s *Server) LabPushRaw(agentID string, m *pb.HubMessage) error {
	ss := s.labFind(agentID)
	if ss == nil {
		return ErrLabNoStream
	}
	if m.Version == nil {
		m.Version = &pb.ProtocolVersion{Major: ProtocolMajor, Minor: ss.negMinor}
	}
	return s.labPush(ss, m)
}
