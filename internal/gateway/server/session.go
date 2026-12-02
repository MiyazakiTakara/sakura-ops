package server

import (
	"context"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
)

// hub implements the generated service.
type hub struct {
	pb.UnimplementedAgentHubServer
	s *Server
}

// Connect is the long-lived stream of one agent.
func (h *hub) Connect(stream pb.AgentHub_ConnectServer) error {
	s := h.s
	if !s.acquireStream() {
		s.stats.OverCapacity.Add(1)
		return status.Error(codes.ResourceExhausted, "gateway at capacity")
	}
	defer s.releaseStream()
	id, err := s.peerIdentity(stream.Context())
	if err != nil {
		return status.Error(codes.Unauthenticated, "certificate refused")
	}
	ss := &session{s: s, stream: stream, id: id, out: make(chan *pb.HubMessage, outQueue), writerDone: make(chan struct{}), readerDone: make(chan struct{}),
		bucket: bucket{tokens: inBurst, last: time.Now()}}
	ss.hostState.Store("")
	return ss.run()
}

// peerIdentity re-derives the identity from the TLS state of the connection (offline: the registry was consulted in the
// handshake and is consulted again at Hello).
func (s *Server) peerIdentity(ctx context.Context) (agentident.Identity, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return agentident.Identity{}, errors.New("no peer")
	}
	ti, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || ti.State.Version != tls.VersionTLS13 || ti.State.NegotiatedProtocol != "h2" {
		return agentident.Identity{}, errors.New("not TLS 1.3 h2")
	}
	return s.cfg.Roots.VerifyPeer(ti.State.PeerCertificates, s.now())
}

// closeErr says how and why a session ends. It is also the cancellation cause of the session context.
type closeErr struct {
	reason CloseReason
	reject RejectReason // pre-Hello endings are recorded as rejections
	code   codes.Code
	msg    string
	pe     pb.ProtocolError_Code // sent as ProtocolError when non-zero
	corr   string
	hello  pb.ServerHello_Status // sent as ServerHello (with msg as reason) when non-zero, before the ProtocolError
}

func (e *closeErr) Error() string { return string(e.reason) + ": " + e.msg }

var errClientClosed = &closeErr{reason: CloseClient, code: codes.OK}

type session struct {
	s      *Server
	stream pb.AgentHub_ConnectServer
	id     agentident.Identity
	ctx    context.Context
	cancel context.CancelCauseFunc
	start  time.Time

	out        chan *pb.HubMessage
	outMu      sync.Mutex
	outClosed  bool
	writerDone chan struct{}
	readerDone chan struct{} // closed when the Recv loop has ended (so its verdict, e.g. tooLarge, is known)

	opened    bool
	epoch     uint64
	negMinor  uint32
	bootID    string
	lastSeq   uint64
	lastWrite time.Time
	bucket    bucket

	frozen    atomic.Bool
	tooLarge  atomic.Bool  // the transport refused an oversized frame (it has already answered ResourceExhausted)
	hostState atomic.Value // string

	hbT, recheckT *time.Timer
	dl            deliveryState // NEXT-018b: delivery bookkeeping (delivery.go)

	// Liveness probe (freeze recovery): at most one in flight; concurrent askers share it.
	probeMu    sync.Mutex
	probeNonce []byte
	probeDone  chan struct{}
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) allow(now time.Time) bool {
	b.tokens += now.Sub(b.last).Seconds() * inRate
	if b.tokens > inBurst {
		b.tokens = inBurst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (ss *session) run() error {
	s := ss.s
	ss.start = s.now()
	ss.ctx, ss.cancel = context.WithCancelCause(ss.stream.Context())
	defer ss.cancel(nil)
	go ss.writer()
	in := make(chan *pb.AgentMessage)
	go ss.reader(in)

	helloT := time.NewTimer(s.cfg.HelloTimeout)
	defer helloT.Stop()
	helloC := helloT.C
	expiryT := time.NewTimer(ss.id.NotAfter.Sub(s.now()))
	defer expiryT.Stop()
	var hbC, recheckC <-chan time.Time
	defer func() {
		if ss.hbT != nil {
			ss.hbT.Stop()
		}
		if ss.recheckT != nil {
			ss.recheckT.Stop()
		}
	}()

	var cerr *closeErr
loop:
	for {
		select {
		case <-ss.ctx.Done():
			cerr = ss.cause()
			break loop
		case <-s.stop:
			cerr = &closeErr{reason: CloseShutdown, code: codes.Unavailable, msg: "the gateway is shutting down"}
			break loop
		case <-helloC:
			cerr = &closeErr{reason: CloseProtocolError, reject: RejectHandshake, code: codes.DeadlineExceeded, msg: "no Hello within the deadline", pe: pb.ProtocolError_CODE_HANDSHAKE_TIMEOUT}
			break loop
		case <-expiryT.C:
			cerr = &closeErr{reason: CloseCertificateExpired, code: codes.Unauthenticated, msg: "the certificate has expired", pe: pb.ProtocolError_CODE_UNAUTHENTICATED}
			break loop
		case <-hbC:
			cerr = &closeErr{reason: CloseHeartbeatTimeout, code: codes.DeadlineExceeded, msg: "no heartbeat within the offline window"}
			break loop
		case <-recheckC:
			if cerr = ss.recheck(); cerr != nil {
				break loop
			}
			ss.recheckT.Reset(jitter(s.cfg.RecheckInterval))
		case m := <-in:
			if cerr = ss.handle(m); cerr != nil {
				break loop
			}
			if ss.opened && helloC != nil {
				helloC = nil
				ss.hbT = time.NewTimer(s.cfg.OfflineAfter)
				hbC = ss.hbT.C
				ss.recheckT = time.NewTimer(jitter(s.cfg.RecheckInterval))
				recheckC = ss.recheckT.C
				ss.startDelivery()
			}
		}
	}
	return ss.end(cerr)
}

// jitter returns a duration in [0.8d, d]: rechecks of many streams do not align, and the bound is never exceeded.
func jitter(d time.Duration) time.Duration { return d - time.Duration(rand.Float64()*0.2*float64(d)) }

// cause is why the session context ended. The gRPC server answers an oversized frame itself (ResourceExhausted) and tears the
// stream down, which can cancel the context before our own cause is recorded; the flag keeps the reason.
func (ss *session) cause() *closeErr {
	// The Recv loop ends as soon as the stream context does; wait for it so that its verdict is not missed (a race otherwise).
	select {
	case <-ss.readerDone:
	case <-time.After(time.Second):
	}
	var ce *closeErr
	if errors.As(context.Cause(ss.ctx), &ce) {
		return ce
	}
	if ss.tooLarge.Load() {
		return &closeErr{reason: CloseProtocolError, code: codes.ResourceExhausted, msg: "frame too large", pe: pb.ProtocolError_CODE_FRAME_TOO_LARGE}
	}
	return errClientClosed
}

func (ss *session) reader(in chan<- *pb.AgentMessage) {
	defer close(ss.readerDone)
	for {
		m, err := ss.stream.Recv()
		if err != nil {
			switch {
			case errors.Is(err, io.EOF):
				ss.cancel(errClientClosed)
			case status.Code(err) == codes.ResourceExhausted:
				ss.tooLarge.Store(true)
				ss.cancel(&closeErr{reason: CloseProtocolError, code: codes.ResourceExhausted, msg: "frame too large", pe: pb.ProtocolError_CODE_FRAME_TOO_LARGE})
			default:
				ss.cancel(errClientClosed)
			}
			return
		}
		select {
		case in <- m:
		case <-ss.ctx.Done():
			return
		}
	}
}

func (ss *session) writer() {
	defer close(ss.writerDone)
	for m := range ss.out {
		if err := ss.stream.Send(m); err != nil {
			ss.cancel(errClientClosed)
			for range ss.out { // keep producers unblocked until the queue is closed
			}
			return
		}
	}
}

// enqueue puts a message on the bounded outbound queue; false means the queue is full or closed.
func (ss *session) enqueue(m *pb.HubMessage) bool {
	ss.outMu.Lock()
	defer ss.outMu.Unlock()
	if ss.outClosed {
		return false
	}
	select {
	case ss.out <- m:
		return true
	default:
		return false
	}
}

func (ss *session) finish() {
	ss.outMu.Lock()
	if !ss.outClosed {
		ss.outClosed = true
		close(ss.out)
	}
	ss.outMu.Unlock()
	select {
	case <-ss.writerDone:
	case <-time.After(2 * time.Second):
	}
}

func (ss *session) hubMsg() *pb.HubMessage {
	minor := ss.negMinor
	return &pb.HubMessage{Version: &pb.ProtocolVersion{Major: ProtocolMajor, Minor: minor}}
}

func (ss *session) end(cerr *closeErr) error {
	s := ss.s
	if cerr == nil {
		cerr = errClientClosed
	}
	if cerr.hello != 0 {
		m := ss.hubMsg()
		m.Body = &pb.HubMessage_ServerHello{ServerHello: &pb.ServerHello{Status: cerr.hello, Reason: cerr.msg,
			Negotiated: &pb.ProtocolVersion{Major: ProtocolMajor, Minor: ProtocolMinor}, ServerTime: timestamppb.New(s.now())}}
		ss.enqueue(m)
	}
	if cerr.pe != 0 {
		m := ss.hubMsg()
		m.Body = &pb.HubMessage_ProtocolError{ProtocolError: &pb.ProtocolError{Code: cerr.pe, CorrelationId: cerr.corr}}
		ss.enqueue(m)
	}
	ss.finish()
	ctx, cancel := s.opCtx()
	defer cancel()
	switch {
	case ss.opened:
		if err := s.cfg.State.Close(ctx, ss.id.AgentID, ss.epoch, s.cfg.InstanceID, cerr.reason); err != nil && !errors.Is(err, ErrFenced) {
			s.log.Error("recording the close failed", "agent_id", ss.id.AgentID, "err", err)
		}
	case cerr.reject != "":
		if err := s.cfg.State.Reject(ctx, ss.id.AgentID, ss.id.HostID, cerr.reject); err != nil {
			s.log.Error("recording the rejection failed", "agent_id", ss.id.AgentID, "err", err)
		}
		s.stats.Rejected.Add(1)
	}
	s.unregister(ss)
	s.stats.Closed.Add(1)
	s.log.Info("stream closed", "agent_id", ss.id.AgentID, "host_id", ss.id.HostID, "serial", ss.id.Serial, "epoch", ss.epoch,
		"reason", string(cerr.reason), "rejected", string(cerr.reject), "opened", ss.opened, "duration", s.now().Sub(ss.start).Round(time.Millisecond).String())
	if cerr.code == codes.OK {
		return nil
	}
	return status.Error(cerr.code, cerr.msg)
}

func protoErr(code pb.ProtocolError_Code, msg string, reason CloseReason, reject RejectReason) *closeErr {
	return &closeErr{reason: reason, reject: reject, code: codes.InvalidArgument, msg: msg, pe: code}
}

func (ss *session) handle(m *pb.AgentMessage) *closeErr {
	if !ss.bucket.allow(time.Now()) {
		return &closeErr{reason: CloseProtocolError, code: codes.ResourceExhausted, msg: "too many messages", pe: pb.ProtocolError_CODE_RATE_LIMITED}
	}
	if v := m.GetVersion(); v == nil || v.GetMajor() != ProtocolMajor {
		if !ss.opened {
			return &closeErr{reason: CloseProtocolError, reject: RejectVersion, code: codes.FailedPrecondition,
				msg: fmt.Sprintf("protocol major %d is not supported; this gateway speaks major %d", v.GetMajor(), ProtocolMajor),
				pe:  pb.ProtocolError_CODE_INCOMPATIBLE_VERSION, hello: pb.ServerHello_STATUS_INCOMPATIBLE_VERSION}
		}
		return protoErr(pb.ProtocolError_CODE_INCOMPATIBLE_VERSION, "envelope version changed", CloseProtocolError, "")
	}
	if !ss.opened {
		h := m.GetHello()
		if h == nil {
			code := pb.ProtocolError_CODE_INVALID_FIELD
			if m.GetBody() == nil {
				code = pb.ProtocolError_CODE_UNKNOWN_MESSAGE
			}
			return protoErr(code, "the first message must be Hello", CloseProtocolError, RejectInvalidHello)
		}
		return ss.hello(m.GetVersion(), h)
	}
	switch b := m.GetBody().(type) {
	case *pb.AgentMessage_Heartbeat:
		return ss.heartbeat(b.Heartbeat)
	case *pb.AgentMessage_LivenessReply:
		ss.probeReply(b.LivenessReply.GetNonce())
		return nil
	case *pb.AgentMessage_CommandAck, *pb.AgentMessage_CommandEvent, *pb.AgentMessage_CommandResult:
		return ss.report(m)
	case *pb.AgentMessage_ProtocolError:
		ss.s.log.Warn("agent reported a protocol error", "agent_id", ss.id.AgentID, "code", b.ProtocolError.GetCode().String())
		return &closeErr{reason: CloseProtocolError, code: codes.OK, msg: "the agent reported a protocol error"}
	case *pb.AgentMessage_Hello:
		return protoErr(pb.ProtocolError_CODE_INVALID_FIELD, "second Hello", CloseProtocolError, "")
	default: // oneof unset: a case from a newer minor, or nothing: fail closed
		return protoErr(pb.ProtocolError_CODE_UNKNOWN_MESSAGE, "unknown message type", CloseProtocolError, "")
	}
}

func okString(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func (ss *session) hello(v *pb.ProtocolVersion, h *pb.Hello) *closeErr {
	s := ss.s
	bad := func(msg string) *closeErr {
		return protoErr(pb.ProtocolError_CODE_INVALID_FIELD, msg, CloseProtocolError, RejectInvalidHello)
	}
	switch {
	case !okString(h.AgentVersion, 64) || len(h.BuildDigest) > maxStringField || (h.BuildDigest != "" && !okString(h.BuildDigest, maxStringField)):
		return bad("invalid agent_version or build_digest")
	case !okString(h.BootId, 64):
		return bad("invalid boot_id")
	case len(h.ConnectionNonce) < minNonce || len(h.ConnectionNonce) > maxNonce:
		return bad("connection_nonce must be 16 to 64 bytes")
	case len(h.Capabilities) > maxCapabilities || len(h.Resume) > maxResume:
		return bad("too many capabilities or resume entries")
	}
	for _, c := range h.Capabilities {
		if !okString(c, maxCapabilityLen) {
			return bad("invalid capability")
		}
	}
	for _, r := range h.Resume {
		if !okString(r.GetCommandId(), maxCommandIDLen) {
			return bad("invalid resume entry")
		}
	}
	if h.AgentId != ss.id.AgentID || h.HostId != ss.id.HostID {
		return &closeErr{reason: CloseProtocolError, reject: RejectIdentityMismatch, code: codes.PermissionDenied,
			msg: "agent_id or host_id does not match the certificate", pe: pb.ProtocolError_CODE_UNAUTHENTICATED, hello: pb.ServerHello_STATUS_REJECTED}
	}
	ctx, cancel := s.opCtx()
	res, err := s.cfg.Checker.Lookup(ctx, ss.id.IssuerKeyID, ss.id.Serial, ss.id.AgentID)
	cancel()
	if err != nil {
		return &closeErr{reason: CloseLookupFailed, reject: RejectNotAuthorised, code: codes.Unavailable, msg: "the registry is unavailable", pe: pb.ProtocolError_CODE_INTERNAL}
	}
	if ce := verdictClose(res); ce != nil {
		ce.reject, ce.hello = RejectNotAuthorised, pb.ServerHello_STATUS_REJECTED
		return ce
	}
	if res.HostID != ss.id.HostID {
		return &closeErr{reason: CloseCertificateRevoked, reject: RejectNotAuthorised, code: codes.Unauthenticated, msg: "the certificate is not accepted",
			pe: pb.ProtocolError_CODE_UNAUTHENTICATED, hello: pb.ServerHello_STATUS_REJECTED}
	}
	ss.hostState.Store(res.HostState)
	ss.negMinor = min(v.GetMinor(), ProtocolMinor)

	p := OpenParams{AgentID: ss.id.AgentID, HostID: ss.id.HostID, InstanceID: s.cfg.InstanceID, IssuerKeyID: ss.id.IssuerKeyID, Serial: ss.id.Serial,
		KeyFingerprint: ss.id.KeyFingerprint, BootID: h.BootId, AgentVersion: h.AgentVersion, BuildDigest: h.BuildDigest, ProtoMajor: v.GetMajor(), ProtoMinor: v.GetMinor(),
		NonceDigest: sha256.Sum256(h.ConnectionNonce), OfflineAfter: s.cfg.OfflineAfter,
		ActionCapabilities: ActionCapabilities(h.Capabilities)}
	var r OpenResult
	for attempt := 0; ; attempt++ {
		ctx, cancel = s.opCtx()
		r, err = s.cfg.State.Open(ctx, p)
		cancel()
		var pn *ProbeNeeded
		if !errors.As(err, &pn) {
			break
		}
		// A live stream of the same key but another boot id: prove it dead (a half-open connection of a crashed process) or
		// alive (a clone). After the third round without a stable picture, fail closed.
		out := ProbeNotProbeable
		if attempt < 2 {
			out = ss.probeOld(pn)
		}
		p.Probe = &Probe{Outcome: out, Epoch: pn.Epoch, InstanceID: pn.InstanceID}
	}
	switch {
	case errors.Is(err, ErrDuplicate):
		s.log.Warn("duplicate stream: the agent is frozen and the new stream closed", "agent_id", ss.id.AgentID, "serial", ss.id.Serial)
		return &closeErr{reason: CloseDuplicate, reject: RejectDuplicate, code: codes.AlreadyExists, msg: "another stream of this agent is live; the agent is frozen pending review",
			pe: pb.ProtocolError_CODE_DUPLICATE_STREAM, hello: pb.ServerHello_STATUS_REJECTED}
	case errors.Is(err, ErrKeyConflict):
		s.log.Warn("key conflict: a live stream of this agent id uses another key; the agent is frozen and the new stream closed", "agent_id", ss.id.AgentID, "serial", ss.id.Serial)
		return &closeErr{reason: CloseDuplicate, reject: RejectKeyConflict, code: codes.AlreadyExists, msg: "another stream of this agent id with another key is live; the agent is frozen pending review",
			pe: pb.ProtocolError_CODE_DUPLICATE_STREAM, hello: pb.ServerHello_STATUS_REJECTED}
	case errors.Is(err, ErrNonceReused):
		return &closeErr{reason: CloseProtocolError, reject: RejectNonceReuse, code: codes.InvalidArgument, msg: "connection_nonce was already used", pe: pb.ProtocolError_CODE_INVALID_FIELD,
			hello: pb.ServerHello_STATUS_REJECTED}
	case errors.Is(err, ErrNotAuthorised):
		return &closeErr{reason: CloseIdentityRevoked, reject: RejectNotAuthorised, code: codes.Unauthenticated, msg: "the certificate is not accepted",
			pe: pb.ProtocolError_CODE_UNAUTHENTICATED, hello: pb.ServerHello_STATUS_REJECTED}
	case err != nil:
		s.log.Error("opening the stream failed", "agent_id", ss.id.AgentID, "err", err)
		return &closeErr{reason: CloseLookupFailed, code: codes.Unavailable, msg: "the registry is unavailable", pe: pb.ProtocolError_CODE_INTERNAL}
	}
	if p.Probe != nil && p.Probe.Outcome == ProbeDead {
		s.log.Warn("the previous stream of this key did not answer the liveness probe: closed and fenced, the new stream took over",
			"agent_id", ss.id.AgentID, "serial", ss.id.Serial, "old_epoch", p.Probe.Epoch, "epoch", r.Epoch)
	}
	ss.opened, ss.epoch, ss.bootID = true, r.Epoch, h.BootId
	ss.frozen.Store(r.Frozen)
	ss.lastWrite = time.Now()
	if old := s.register(ss); old != nil && old != ss {
		old.cancel(&closeErr{reason: CloseFenced, code: codes.Aborted, msg: "superseded by a newer stream of the same agent", pe: pb.ProtocolError_CODE_STALE_EPOCH})
	}
	m := ss.hubMsg()
	m.Body = &pb.HubMessage_ServerHello{ServerHello: &pb.ServerHello{Status: pb.ServerHello_STATUS_OK,
		Negotiated: &pb.ProtocolVersion{Major: ProtocolMajor, Minor: ss.negMinor}, ConnectionEpoch: r.Epoch,
		HeartbeatIntervalSeconds: uint32(max(1, int(s.cfg.HeartbeatInterval/time.Second))), MaxFrameBytes: MaxFrame, ServerTime: timestamppb.New(s.now())}}
	if !ss.enqueue(m) {
		return &closeErr{reason: CloseBackpressure, code: codes.ResourceExhausted, msg: "outbound queue full"}
	}
	s.stats.Accepted.Add(1)
	s.log.Info("stream accepted", "agent_id", ss.id.AgentID, "host_id", ss.id.HostID, "serial", ss.id.Serial, "epoch", r.Epoch,
		"frozen", r.Frozen, "boot_changed", r.BootChanged, "took_over", r.TookOver, "agent_version", h.AgentVersion, "protocol", fmt.Sprintf("%d.%d", v.GetMajor(), v.GetMinor()))
	return nil
}

func (ss *session) heartbeat(h *pb.Heartbeat) *closeErr {
	s := ss.s
	switch {
	case h.Epoch != ss.epoch:
		return &closeErr{reason: CloseFenced, code: codes.Aborted, msg: "stale epoch", pe: pb.ProtocolError_CODE_STALE_EPOCH}
	case h.Seq <= ss.lastSeq:
		return protoErr(pb.ProtocolError_CODE_INVALID_FIELD, "heartbeat seq must increase", CloseProtocolError, "")
	case h.BootId != ss.bootID:
		return protoErr(pb.ProtocolError_CODE_INVALID_FIELD, "boot_id changed within a stream", CloseProtocolError, "")
	case len(h.ActiveCommandIds) > maxActiveCommands:
		return protoErr(pb.ProtocolError_CODE_INVALID_FIELD, "too many active_command_ids", CloseProtocolError, "")
	}
	for _, id := range h.ActiveCommandIds {
		if !okString(id, maxCommandIDLen) {
			return protoErr(pb.ProtocolError_CODE_INVALID_FIELD, "invalid active_command_id", CloseProtocolError, "")
		}
	}
	ss.lastSeq = h.Seq
	s.stats.HeartbeatsSeen.Add(1)
	// The liveness timer restarts on every valid heartbeat; the database write is skipped when the previous one is very recent
	// (a misbehaving agent cannot turn heartbeats into a write flood).
	ss.hbT.Reset(s.cfg.OfflineAfter)
	if time.Since(ss.lastWrite) >= minHeartbeatWrite(s.cfg.HeartbeatInterval) {
		ctx, cancel := s.opCtx()
		frozen, err := s.cfg.State.Heartbeat(ctx, ss.id.AgentID, ss.epoch, s.cfg.InstanceID)
		cancel()
		switch {
		case errors.Is(err, ErrFenced):
			return &closeErr{reason: CloseFenced, code: codes.Aborted, msg: "a newer stream owns this agent", pe: pb.ProtocolError_CODE_STALE_EPOCH}
		case err != nil:
			s.log.Warn("recording the heartbeat failed", "agent_id", ss.id.AgentID, "err", err)
		default:
			ss.lastWrite = time.Now()
			ss.frozen.Store(frozen)
		}
	}
	return nil
}

// minHeartbeatWrite is the shortest gap between two database writes of one stream.
func minHeartbeatWrite(interval time.Duration) time.Duration { return min(interval/4, time.Second) }

func (ss *session) report(m *pb.AgentMessage) *closeErr {
	bad := func(msg string) *closeErr {
		return protoErr(pb.ProtocolError_CODE_INVALID_FIELD, msg, CloseProtocolError, "")
	}
	switch b := m.GetBody().(type) {
	case *pb.AgentMessage_CommandAck:
		a := b.CommandAck
		// A refusal that happens before the envelope could be read (bad signature, draining, not enrolled...) has no command id:
		// that is allowed for REJECTED only, and it must carry its code.
		if a.GetCommandId() == "" {
			if a.GetDisposition() != pb.CommandAck_DISPOSITION_REJECTED || !okString(a.GetCode(), maxCommandIDLen) {
				return bad("invalid command_id")
			}
		} else if !okString(a.GetCommandId(), maxCommandIDLen) || len(a.GetCode()) > maxCommandIDLen {
			return bad("invalid command_id")
		}
	case *pb.AgentMessage_CommandEvent:
		e := b.CommandEvent
		if !okString(e.GetCommandId(), maxCommandIDLen) || e.GetEventSeq() == 0 || e.GetEventSeq() > MaxEventSeq || len(e.GetKind()) > maxEventKind || len(e.GetMetadata()) > maxEventPayload {
			return bad("invalid command event")
		}
		// "result" is the kind under which a CommandResult is stored, after checkResult. No plain event may claim it: the hub would show
		// it as the step's result without any contract check.
		if e.GetKind() == "result" {
			return bad("the result kind is reserved for CommandResult")
		}
	case *pb.AgentMessage_CommandResult:
		r := b.CommandResult
		if !okString(r.GetCommandId(), maxCommandIDLen) || r.GetEventSeq() == 0 || r.GetEventSeq() > MaxEventSeq || len(r.GetResult()) > maxEventPayload {
			return bad("invalid command result")
		}
	}
	if ss.s.cfg.Commands != nil {
		return ss.ingest(m)
	}
	if sk := ss.s.sink.Load(); sk != nil {
		if ack := (*sk).Report(ss.id.AgentID, ss.epoch, m); ack != nil {
			out := ss.hubMsg()
			out.Body = &pb.HubMessage_ResultAck{ResultAck: ack}
			if !ss.enqueue(out) {
				return &closeErr{reason: CloseBackpressure, code: codes.ResourceExhausted, msg: "outbound queue full", pe: pb.ProtocolError_CODE_RATE_LIMITED}
			}
		}
	}
	return nil
}

// recheck looks the certificate up again (revocation, identity, host, expiry) and checks the fence. Any failure of the lookup
// is a denial (fail closed).
func (ss *session) recheck() *closeErr {
	s := ss.s
	ctx, cancel := s.opCtx()
	res, err := s.cfg.Checker.Lookup(ctx, ss.id.IssuerKeyID, ss.id.Serial, ss.id.AgentID)
	cancel()
	if err != nil {
		s.log.Warn("revocation lookup failed: closing the stream (deny)", "agent_id", ss.id.AgentID, "err", err)
		return &closeErr{reason: CloseLookupFailed, code: codes.Unavailable, msg: "the registry is unavailable", pe: pb.ProtocolError_CODE_INTERNAL}
	}
	if ce := verdictClose(res); ce != nil {
		return ce
	}
	if res.HostID != ss.id.HostID {
		return &closeErr{reason: CloseCertificateRevoked, code: codes.Unauthenticated, msg: "the certificate is no longer valid", pe: pb.ProtocolError_CODE_UNAUTHENTICATED}
	}
	ss.hostState.Store(res.HostState)
	ctx, cancel = s.opCtx()
	frozen, err := s.cfg.State.Check(ctx, ss.id.AgentID, ss.epoch, s.cfg.InstanceID)
	cancel()
	switch {
	case errors.Is(err, ErrFenced):
		return &closeErr{reason: CloseFenced, code: codes.Aborted, msg: "a newer stream owns this agent", pe: pb.ProtocolError_CODE_STALE_EPOCH}
	case err != nil:
		return &closeErr{reason: CloseLookupFailed, code: codes.Unavailable, msg: "the registry is unavailable", pe: pb.ProtocolError_CODE_INTERNAL}
	}
	ss.frozen.Store(frozen)
	return nil
}

// verdictClose maps a revocation verdict that is not Good to the way the stream ends; nil for Good.
func verdictClose(res revocation.Result) *closeErr {
	reason := CloseCertificateRevoked
	switch res.Status {
	case revocation.Good:
		return nil
	case revocation.IdentityRevoked:
		reason = CloseIdentityRevoked
	case revocation.HostRetired:
		reason = CloseHostRetired
	case revocation.Expired:
		reason = CloseCertificateExpired
	}
	return &closeErr{reason: reason, code: codes.Unauthenticated, msg: "the certificate is no longer valid", pe: pb.ProtocolError_CODE_UNAUTHENTICATED}
}

// probeOld proves the stream that the registry reports live either dead or alive. Only a stream held by THIS process can be
// probed (there is no channel between gateway instances): anything else, and any stream that cannot take a probe, is
// ProbeNotProbeable, which freezes (fail closed). The result is counted; the registry records it in Open.
func (ss *session) probeOld(pn *ProbeNeeded) ProbeOutcome {
	s := ss.s
	out := ProbeNotProbeable
	if old := s.localSession(ss.id.AgentID); old != nil && old != ss && pn.InstanceID == s.cfg.InstanceID && old.epoch == pn.Epoch {
		out = old.liveness(ss.ctx, s.cfg.ProbeTimeout)
	}
	switch out {
	case ProbeDead:
		s.stats.ProbesDead.Add(1)
	case ProbeAnswered:
		s.stats.ProbesAnswered.Add(1)
	default:
		s.stats.ProbesUnproven.Add(1)
	}
	return out
}

// liveness sends a LivenessProbe on this (older) stream and waits for the echo for at most bound. No answer in time is ProbeDead:
// the caller then closes this stream (fenced by the new epoch). A stream that negotiated minor 0 or whose outbound queue is full
// cannot be probed. Concurrent askers share one probe, so a flood of Hellos cannot flood the old stream.
func (ss *session) liveness(ctx context.Context, bound time.Duration) ProbeOutcome {
	if ss.negMinor < 1 {
		return ProbeNotProbeable
	}
	ss.probeMu.Lock()
	if ss.probeDone == nil {
		nonce := make([]byte, 16)
		if _, err := crand.Read(nonce); err != nil {
			ss.probeMu.Unlock()
			return ProbeNotProbeable
		}
		m := ss.hubMsg()
		m.Body = &pb.HubMessage_LivenessProbe{LivenessProbe: &pb.LivenessProbe{Nonce: nonce}}
		if !ss.enqueue(m) {
			ss.probeMu.Unlock()
			return ProbeNotProbeable
		}
		ss.probeNonce, ss.probeDone = nonce, make(chan struct{})
	}
	done := ss.probeDone
	ss.probeMu.Unlock()
	t := time.NewTimer(bound)
	defer t.Stop()
	select {
	case <-done:
		return ProbeAnswered
	case <-t.C:
		ss.probeMu.Lock()
		select {
		case <-done: // answered at the last moment
			ss.probeMu.Unlock()
			return ProbeAnswered
		default:
		}
		if ss.probeDone == done {
			ss.probeNonce, ss.probeDone = nil, nil
		}
		ss.probeMu.Unlock()
		return ProbeDead
	case <-ctx.Done():
		return ProbeNotProbeable
	}
}

func (ss *session) probeReply(nonce []byte) {
	ss.probeMu.Lock()
	defer ss.probeMu.Unlock()
	if ss.probeDone != nil && subtle.ConstantTimeCompare(nonce, ss.probeNonce) == 1 {
		close(ss.probeDone)
		ss.probeNonce, ss.probeDone = nil, nil
	}
}
