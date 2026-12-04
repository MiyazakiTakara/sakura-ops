package transport

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"sort"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/core"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

// Protocol constants of the agent side.
const (
	MaxFrame      = 256 << 10
	ProtocolMajor = 1
	ProtocolMinor = 1

	helloTimeout    = 10 * time.Second
	maxHeartbeatSec = 45
	maxResume       = 64
	maxActiveIDs    = 64
	maxCaps         = 128
	// ResultSchema names the provisional result payload (docs/dev/gateway.md): JSON {"code","outputs"}; the typed result
	// schemas arrive with NEXT-022.
	ResultSchema = "sakuraops.agent.core-result/draft1"
)

// Core is what the transport needs from the agent core (*core.Core implements it).
type Core interface {
	Offer(ctx context.Context, envelope, signature []byte) core.Ack
	Cancel(ctx context.Context, envelope, signature []byte) core.Ack
	Pending(max int) []core.OutboxItem
	AckResult(commandID string, highest uint64) error
	Active() []string
	Capabilities() []core.Capability
	Drain()
}

var _ Core = (*core.Core)(nil)

// Credentials verifies and returns the client certificate for ONE connection attempt at time now. It must fail for an expired,
// not-yet-valid, mismatched or unverifiable certificate (config.LoadIdentity does).
type Credentials func(now time.Time) (tls.Certificate, agentident.Identity, error)

// Config configures a Client. Address, ServerName, ServerCAs, Credentials, Core, AgentID and HostID are required.
type Config struct {
	Address     string // host:port of the gateway
	ServerName  string // must be in the server certificate (DNS name or IP SAN)
	ServerCAs   *x509.CertPool
	Credentials Credentials
	Core        Core
	AgentID     string
	HostID      string

	AgentVersion string
	BuildDigest  string
	// Protocol, when set, receives the outcome of the protocol version check of each session (agent.version reports it): compatible after
	// a ServerHello OK whose negotiated major is the agent's, incompatible after an INCOMPATIBLE_VERSION refusal, unknown again when
	// the session ends.
	Protocol    *action.Protocol
	Logger      *slog.Logger
	Now         func() time.Time
	Backoff     Backoff
	StableAfter time.Duration // 0: StableAfter
	PollOutbox  time.Duration // 0: 1 s; how often the core's outbox is read
	// Sleep waits d or until ctx ends (tests inject a recorder); nil: a real timer.
	Sleep func(ctx context.Context, d time.Duration)
	// KeepaliveTime/Timeout: client pings (0: 30 s / 10 s). The gateway's enforcement minimum is 10 s.
	KeepaliveTime, KeepaliveTimeout time.Duration
	// Renewal, when set, makes Run renew the client certificate before it expires (NEXT-027, docs/dev/cert-lifecycle.md).
	Renewal *Renewal
}

// Stats are counters for tests and the `run` log.
type Stats struct {
	Attempts        atomic.Int64
	Established     atomic.Int64 // ServerHello OK received
	CredentialFails atomic.Int64
	LastEpoch       atomic.Uint64
	Heartbeats      atomic.Int64
	Offers          atomic.Int64
	StaleOffers     atomic.Int64
	Delays          atomic.Int64 // sleeps between attempts
}

// Client is the agent's gateway connection.
type Client struct {
	cfg   Config
	log   *slog.Logger
	boot  string
	stats Stats
	now   func() time.Time
}

// New validates the configuration. It generates the boot id: a random value for this process lifetime.
func New(cfg Config) (*Client, error) {
	if cfg.Address == "" || cfg.ServerName == "" || cfg.ServerCAs == nil || cfg.Credentials == nil || cfg.Core == nil || cfg.AgentID == "" || cfg.HostID == "" {
		return nil, errors.New("transport: Address, ServerName, ServerCAs, Credentials, Core, AgentID and HostID are required")
	}
	if cfg.Backoff.Max == 0 {
		cfg.Backoff = DefaultBackoff()
	}
	if cfg.Backoff.Min <= 0 || cfg.Backoff.Max < cfg.Backoff.Min || cfg.Backoff.FirstCap < cfg.Backoff.Min {
		return nil, errors.New("transport: invalid backoff")
	}
	if cfg.StableAfter == 0 {
		cfg.StableAfter = StableAfter
	}
	if cfg.PollOutbox == 0 {
		cfg.PollOutbox = time.Second
	}
	if cfg.KeepaliveTime == 0 {
		cfg.KeepaliveTime = 30 * time.Second
	}
	if cfg.KeepaliveTimeout == 0 {
		cfg.KeepaliveTimeout = 10 * time.Second
	}
	if cfg.AgentVersion == "" {
		cfg.AgentVersion = "dev"
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, log: cfg.Logger, boot: hex.EncodeToString(b[:]), now: cfg.Now}
	if c.log == nil {
		c.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c, nil
}

// Stats returns the counters.
func (c *Client) Stats() *Stats { return &c.stats }

// BootID is this process's boot id (random, per Client).
func (c *Client) BootID() string { return c.boot }

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// Run connects, serves the stream and reconnects with backoff until ctx ends. It returns nil on context cancellation.
func (c *Client) Run(ctx context.Context) error {
	if c.cfg.Renewal != nil {
		go c.renewLoop(ctx)
	}
	sl := c.cfg.Sleep
	if sl == nil {
		sl = sleep
	}
	attempt := 0
	for ctx.Err() == nil {
		c.stats.Attempts.Add(1)
		started := time.Now()
		up, err := c.once(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if up > 0 && up >= c.cfg.StableAfter {
			attempt = 0
		}
		d := c.cfg.Backoff.Delay(attempt)
		attempt++
		c.stats.Delays.Add(1)
		c.log.Warn("not connected; retrying", "err", errText(err), "was_established_for", up.Round(time.Millisecond).String(),
			"attempt_after_reset", attempt, "retry_in", d.Round(time.Millisecond).String(), "attempt_took", time.Since(started).Round(time.Millisecond).String())
		sl(ctx, d)
	}
	return nil
}

func errText(err error) string {
	if err == nil {
		return "closed"
	}
	if st, ok := status.FromError(err); ok {
		return st.Code().String() + ": " + st.Message()
	}
	return err.Error()
}

// once is one connection attempt. It returns how long the stream was established (0 if it never was) and why it ended.
func (c *Client) once(ctx context.Context) (time.Duration, error) {
	cert, ident, err := c.cfg.Credentials(c.now())
	if err != nil {
		c.stats.CredentialFails.Add(1)
		return 0, fmt.Errorf("refusing to connect: %w", err)
	}
	if ident.AgentID != c.cfg.AgentID || ident.HostID != c.cfg.HostID {
		c.stats.CredentialFails.Add(1)
		return 0, errors.New("refusing to connect: the certificate is not this agent's")
	}
	cc, err := c.dial(cert)
	if err != nil {
		return 0, err
	}
	defer cc.Close()
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := pb.NewAgentHubClient(cc).Connect(sctx)
	if err != nil {
		return 0, err
	}
	return c.serve(sctx, cancel, stream, ident)
}

// dial builds the gRPC client connection that presents cert: TLS 1.3, h2, the pinned server CA and the verified server name; the same for the
// stream and for a renewal call.
func (c *Client) dial(cert tls.Certificate) (*grpc.ClientConn, error) {
	tc := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: c.cfg.ServerCAs, ServerName: c.cfg.ServerName, NextProtos: []string{"h2"},
		Certificates: []tls.Certificate{cert},
	}
	return grpc.NewClient(c.cfg.Address,
		grpc.WithTransportCredentials(credentials.NewTLS(tc)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: c.cfg.KeepaliveTime, Timeout: c.cfg.KeepaliveTimeout, PermitWithoutStream: false}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(MaxFrame), grpc.MaxCallSendMsgSize(MaxFrame)),
		grpc.WithDisableRetry(),
		grpc.WithConnectParams(grpc.ConnectParams{Backoff: backoff.DefaultConfig, MinConnectTimeout: 10 * time.Second}),
	)
}

func (c *Client) msg(body any) *pb.AgentMessage {
	m := &pb.AgentMessage{Version: &pb.ProtocolVersion{Major: ProtocolMajor, Minor: ProtocolMinor}}
	switch b := body.(type) {
	case *pb.Hello:
		m.Body = &pb.AgentMessage_Hello{Hello: b}
	case *pb.Heartbeat:
		m.Body = &pb.AgentMessage_Heartbeat{Heartbeat: b}
	case *pb.CommandAck:
		m.Body = &pb.AgentMessage_CommandAck{CommandAck: b}
	case *pb.CommandEvent:
		m.Body = &pb.AgentMessage_CommandEvent{CommandEvent: b}
	case *pb.CommandResult:
		m.Body = &pb.AgentMessage_CommandResult{CommandResult: b}
	case *pb.ProtocolError:
		m.Body = &pb.AgentMessage_ProtocolError{ProtocolError: b}
	case *pb.LivenessReply:
		m.Body = &pb.AgentMessage_LivenessReply{LivenessReply: b}
	}
	return m
}

func (c *Client) hello() (*pb.Hello, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	h := &pb.Hello{AgentId: c.cfg.AgentID, HostId: c.cfg.HostID, AgentVersion: c.cfg.AgentVersion, BuildDigest: c.cfg.BuildDigest,
		BootId: c.boot, ConnectionNonce: nonce[:]}
	for _, cp := range c.cfg.Core.Capabilities() {
		if len(h.Capabilities) >= maxCaps-1 {
			break
		}
		h.Capabilities = append(h.Capabilities, fmt.Sprintf("action/%s@%d", cp.ActionID, cp.ActionVersion))
		h.Capabilities = append(h.Capabilities, fmt.Sprintf("adapter/%s@%s", cp.AdapterID, cp.AdapterVersion))
	}
	// Resume summary: what the journal or spool still holds.
	byCmd := map[string]*pb.ResumeEntry{}
	for _, it := range c.cfg.Core.Pending(0) {
		e := byCmd[it.CommandID]
		if e == nil {
			e = &pb.ResumeEntry{CommandId: it.CommandID}
			byCmd[it.CommandID] = e
		}
		if it.Seq > e.LastEventSeq {
			e.LastEventSeq = it.Seq
		}
		if it.Kind == "result" {
			e.ResultPending = true
		}
	}
	for _, id := range c.cfg.Core.Active() {
		if byCmd[id] == nil {
			byCmd[id] = &pb.ResumeEntry{CommandId: id}
		}
	}
	ids := make([]string, 0, len(byCmd))
	for id := range byCmd {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if len(h.Resume) >= maxResume {
			break
		}
		h.Resume = append(h.Resume, byCmd[id])
	}
	return h, nil
}

type recvResult struct {
	m   *pb.HubMessage
	err error
}

// serve runs one established stream. Sends happen only from this goroutine; a reader goroutine hands messages over.
func (c *Client) serve(ctx context.Context, cancel context.CancelFunc, st pb.AgentHub_ConnectClient, ident agentident.Identity) (time.Duration, error) {
	h, err := c.hello()
	if err != nil {
		return 0, err
	}
	if err := st.Send(c.msg(h)); err != nil {
		return 0, err
	}
	in := make(chan recvResult)
	go func() {
		for {
			m, err := st.Recv()
			select {
			case in <- recvResult{m, err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	// ServerHello within the deadline.
	wd := time.AfterFunc(helloTimeout, cancel)
	var first recvResult
	select {
	case first = <-in:
	case <-ctx.Done():
		wd.Stop()
		return 0, ctx.Err()
	}
	wd.Stop()
	if first.err != nil {
		return 0, first.err
	}
	sh := first.m.GetServerHello()
	if first.m.GetVersion().GetMajor() != ProtocolMajor || sh == nil {
		if pe := first.m.GetProtocolError(); pe != nil {
			return 0, fmt.Errorf("the gateway answered with a protocol error (%s)", pe.GetCode())
		}
		return 0, errors.New("the first frame from the gateway is not ServerHello")
	}
	if sh.GetStatus() == pb.ServerHello_STATUS_INCOMPATIBLE_VERSION {
		c.cfg.Protocol.Set(false)
	}
	if sh.GetStatus() != pb.ServerHello_STATUS_OK {
		return 0, fmt.Errorf("the gateway refused the connection (%s): %s", sh.GetStatus(), sh.GetReason())
	}
	if sh.GetNegotiated().GetMajor() != ProtocolMajor || sh.GetConnectionEpoch() == 0 || sh.GetHeartbeatIntervalSeconds() == 0 {
		return 0, errors.New("the gateway sent an invalid ServerHello")
	}
	c.cfg.Protocol.Set(true) // status OK and negotiated major == ProtocolMajor, both checked above
	defer c.cfg.Protocol.Reset()
	epoch := sh.GetConnectionEpoch()
	hb := time.Duration(min(sh.GetHeartbeatIntervalSeconds(), maxHeartbeatSec)) * time.Second
	c.stats.Established.Add(1)
	c.stats.LastEpoch.Store(epoch)
	up := time.Now()
	c.log.Info("connected", "epoch", epoch, "heartbeat_interval", hb.String(), "negotiated", fmt.Sprintf("%d.%d", sh.GetNegotiated().GetMajor(), sh.GetNegotiated().GetMinor()),
		"cert_serial", ident.Serial, "cert_not_after", ident.NotAfter.Format(time.RFC3339))

	s := &stream{c: c, st: st, epoch: epoch, bootID: c.boot, sent: map[string]uint64{}}
	hbT := time.NewTimer(jitterHB(hb))
	defer hbT.Stop()
	poll := time.NewTicker(c.cfg.PollOutbox)
	defer poll.Stop()
	if err := s.pump(); err != nil {
		return time.Since(up), err
	}
	for {
		select {
		case <-ctx.Done():
			return time.Since(up), ctx.Err()
		case r := <-in:
			if r.err != nil {
				return time.Since(up), r.err
			}
			if err := s.handle(ctx, r.m); err != nil {
				return time.Since(up), err
			}
			if err := s.pump(); err != nil {
				return time.Since(up), err
			}
		case <-hbT.C:
			if err := s.heartbeat(); err != nil {
				return time.Since(up), err
			}
			hbT.Reset(jitterHB(hb))
		case <-poll.C:
			if err := s.pump(); err != nil {
				return time.Since(up), err
			}
		}
	}
}

// jitterHB spreads heartbeats over 0.8-1.2 of the interval (docs/13: 30 s with jitter); the longest gap stays far below the
// gateway's 90 s offline window (the interval is capped at 45 s).
func jitterHB(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.8 + 0.4*mrand.Float64()))
}

type stream struct {
	c      *Client
	st     pb.AgentHub_ConnectClient
	epoch  uint64
	bootID string
	seq    uint64
	sent   map[string]uint64 // command id -> highest event seq sent on this connection
}

func (s *stream) send(m *pb.AgentMessage) error {
	if proto.Size(m) > MaxFrame {
		return errors.New("an outbound frame exceeds the maximum frame size")
	}
	return s.st.Send(m)
}

func (s *stream) heartbeat() error {
	s.seq++
	active := s.c.cfg.Core.Active()
	if len(active) > maxActiveIDs {
		active = active[:maxActiveIDs]
	}
	s.c.stats.Heartbeats.Add(1)
	return s.send(s.c.msg(&pb.Heartbeat{Epoch: s.epoch, Seq: s.seq, BootId: s.bootID, ActiveCommandIds: active, SentAt: timestamppb.New(s.c.now())}))
}

func dispositionOf(a core.Ack) pb.CommandAck_Disposition {
	switch a.Status {
	case core.AckAccepted:
		return pb.CommandAck_DISPOSITION_ACCEPTED
	case core.AckDuplicate:
		return pb.CommandAck_DISPOSITION_DUPLICATE
	default:
		return pb.CommandAck_DISPOSITION_REJECTED
	}
}

func (s *stream) handle(ctx context.Context, m *pb.HubMessage) error {
	if m.GetVersion().GetMajor() != ProtocolMajor {
		return errors.New("the gateway sent an envelope with another protocol major")
	}
	switch b := m.GetBody().(type) {
	case *pb.HubMessage_CommandOffer:
		o := b.CommandOffer
		if o.GetEpoch() != s.epoch {
			// An offer from an older (or newer) connection epoch is void: never executed, never acknowledged as accepted.
			s.c.stats.StaleOffers.Add(1)
			return s.send(s.c.msg(&pb.ProtocolError{Code: pb.ProtocolError_CODE_STALE_EPOCH}))
		}
		s.c.stats.Offers.Add(1)
		a := s.c.cfg.Core.Offer(ctx, o.GetEnvelope(), o.GetSignature())
		return s.send(s.c.msg(&pb.CommandAck{CommandId: a.CommandID, Disposition: dispositionOf(a), Code: a.Code}))
	case *pb.HubMessage_CancelRequest:
		r := b.CancelRequest
		a := s.c.cfg.Core.Cancel(ctx, r.GetEnvelope(), r.GetSignature())
		return s.send(s.c.msg(&pb.CommandAck{CommandId: a.CommandID, Disposition: dispositionOf(a), Code: a.Code}))
	case *pb.HubMessage_ResultAck:
		r := b.ResultAck
		if err := s.c.cfg.Core.AckResult(r.GetCommandId(), r.GetHighestCommittedSeq()); err != nil {
			// The hub acknowledged something this agent does not hold (or beyond it). The spool is untouched; tell the hub.
			s.c.log.Warn("ResultAck refused by the core", "command_id", r.GetCommandId(), "err", err)
			if errors.Is(err, core.ErrUnknownCommand) || errors.Is(err, core.ErrAckBeyond) {
				return s.send(s.c.msg(&pb.ProtocolError{Code: pb.ProtocolError_CODE_INVALID_FIELD, CorrelationId: r.GetCommandId()}))
			}
		}
		return nil
	case *pb.HubMessage_LivenessProbe:
		// The gateway asks whether this stream is alive (another connection of the same certificate arrived). Answer at once,
		// from the read loop; this touches no command state.
		if len(b.LivenessProbe.GetNonce()) > 64 {
			return errors.New("the gateway sent an over-long liveness nonce")
		}
		return s.send(s.c.msg(&pb.LivenessReply{Nonce: b.LivenessProbe.GetNonce()}))
	case *pb.HubMessage_Drain:
		s.c.cfg.Core.Drain()
		s.c.log.Info("drain requested by the gateway", "reason_code", b.Drain.GetReasonCode())
		return nil
	case *pb.HubMessage_ProtocolError:
		return fmt.Errorf("the gateway reported a protocol error (%s)", b.ProtocolError.GetCode())
	case *pb.HubMessage_ServerHello:
		return errors.New("a second ServerHello")
	default: // unset or unknown (a newer minor): fail closed
		_ = s.send(s.c.msg(&pb.ProtocolError{Code: pb.ProtocolError_CODE_UNKNOWN_MESSAGE}))
		return errors.New("an unknown message type from the gateway")
	}
}

func outcomeOf(st core.State) pb.CommandResult_Outcome {
	switch st {
	case core.StateSucceeded:
		return pb.CommandResult_OUTCOME_SUCCEEDED
	case core.StateExpired:
		return pb.CommandResult_OUTCOME_EXPIRED
	case core.StateCancelled:
		return pb.CommandResult_OUTCOME_CANCELED
	case core.StateTimedOut:
		return pb.CommandResult_OUTCOME_TIMED_OUT
	case core.StateUnknown:
		return pb.CommandResult_OUTCOME_UNKNOWN
	default:
		return pb.CommandResult_OUTCOME_FAILED
	}
}

func effectOf(e core.Effect) pb.CommandResult_Effect {
	switch e {
	case core.EffectNone:
		return pb.CommandResult_EFFECT_NONE
	case core.EffectChanged:
		return pb.CommandResult_EFFECT_CHANGED
	default:
		return pb.CommandResult_EFFECT_UNKNOWN
	}
}

type resultBody struct {
	Code    string         `json:"code,omitempty"`
	Outputs map[string]any `json:"outputs,omitempty"`
}

// pump sends the unreleased events and results of the core that were not yet sent on this connection (a new connection
// resends all of them: the hub deduplicates on (command_id, event_seq) and only a ResultAck releases the spool).
func (s *stream) pump() error {
	sent := 0
	for _, it := range s.c.cfg.Core.Pending(0) {
		if it.Seq <= s.sent[it.CommandID] {
			continue
		}
		if sent >= 32 {
			break
		}
		var m *pb.AgentMessage
		if it.Result == nil {
			m = s.c.msg(&pb.CommandEvent{CommandId: it.CommandID, EventSeq: it.Seq, Kind: it.Kind, ObservedAt: timestamppb.New(it.At)})
		} else {
			body, err := json.Marshal(resultBody{Code: it.Result.Code, Outputs: it.Result.Outputs})
			if err != nil {
				return fmt.Errorf("encoding a result: %w", err)
			}
			m = s.c.msg(&pb.CommandResult{CommandId: it.CommandID, EventSeq: it.Seq, Outcome: outcomeOf(it.Result.Outcome),
				Result: body, ResultSchema: ResultSchema, Effect: effectOf(it.Result.Effect), ObservedAt: timestamppb.New(time.Unix(it.Result.ObservedAt, 0).UTC())})
		}
		if proto.Size(m) > MaxFrame {
			// Cannot be sent; keep it in the spool (never dropped silently) and do not retry it in a loop on this connection.
			s.c.log.Error("an event or result exceeds the maximum frame size and stays in the spool", "command_id", it.CommandID, "seq", it.Seq)
			s.sent[it.CommandID] = it.Seq
			continue
		}
		if err := s.st.Send(m); err != nil {
			return err
		}
		s.sent[it.CommandID] = it.Seq
		sent++
	}
	return nil
}
