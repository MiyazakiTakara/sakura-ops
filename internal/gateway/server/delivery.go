package server

// Delivery of signed commands and ingestion of what agents report (NEXT-018b, docs/dev/gateway.md "Delivery and ingestion").
//
// The queue is the `commands` table (status ready -> offered -> acked -> running -> terminal); a LISTEN/NOTIFY signal only shortens
// the wait, polling every deliveryPoll is the source of truth. The gateway never signs anything: it sends the bytes the signer
// produced and the worker stored. Every database write that depends on this stream still owning the agent is fenced in SQL
// (Commands.MarkOffered); reports are facts of the agent and are accepted from any stream of that agent, idempotently.

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"time"

	"google.golang.org/grpc/codes"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

// Delivery constants.
const (
	// deliveryPoll is how often a stream looks for work when no wake-up arrives.
	deliveryPoll = 2 * time.Second
	// offerMargin: a command with less validity left than this is not offered (the worker declares it expired).
	offerMargin = 5 * time.Second
	// ackWait: an offer on this stream that is neither acknowledged nor refused for this long is offered again (same bytes).
	ackWait = 15 * time.Second
	// cancelResend: a stored cancel is sent again after this long while the command has no result.
	cancelResend = 10 * time.Second
	// DeadlineGrace is added to the envelope's timeout_seconds to form the deadline after which a started command without a
	// result is declared unknown by the worker.
	DeadlineGrace = 60 * time.Second
	maxOpenRows   = 8
	// maxResultPayload is the stored size of one event or result (the table checks 8 KiB).
	maxResultPayload = 7 * 1024
	maxMetadata      = 2 * 1024
)

// ResultSchemaDraft1 is the provisional result payload of the agent core (`{"code","outputs"}`); typed schemas: NEXT-022.
const ResultSchemaDraft1 = "sakuraops.agent.core-result/draft1"

// Command statuses (migration 00015).
const (
	StatusReady     = "ready"
	StatusOffered   = "offered"
	StatusAcked     = "acked"
	StatusRunning   = "running"
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusCancelled = "cancelled"
	StatusUnknown   = "unknown"
)

// Command is a command as the gateway reads it.
type Command struct {
	ID, HostID, Status string
	Envelope           []byte
	Signature          []byte
	KeyID              string
	ExpiresAt          time.Time
	CreatedAt          time.Time
	OfferEpoch         uint64
	OfferAttempts      int
	NextOfferAt        time.Time // zero: no back-off
	StartedAt          time.Time
	DeadlineAt         time.Time
	CancelEnvelope     []byte
	CancelSignature    []byte
	CancelKeyID        string
	CancelExpiresAt    time.Time
	Now                time.Time // the database's clock when the row was read
}

// AckReport is a CommandAck.
type AckReport struct {
	CommandID   string // empty: a refusal before the envelope could be read
	Disposition pb.CommandAck_Disposition
	Code        string
	Epoch       uint64 // the epoch of the stream the ack arrived on
}

// Final is the terminal state a result moves its command to.
type Final struct{ Status, Reason string }

// EventReport is one CommandEvent or CommandResult, already validated, ready to be stored.
type EventReport struct {
	CommandID string
	Seq       uint64
	Kind      string
	Payload   []byte // JSON object, at most maxResultPayload bytes
	Final     *Final // non-nil for a result
	// Facts is set when the result is a succeeded linux.facts command whose six facts were all read (status "ok"): the store records them
	// as the host's last known facts in the transaction that finishes the command. Nil for everything else.
	Facts *HostFacts
	// Resources is set when the result is a succeeded linux.resources command with a plausible, well-formed reading (ok or partial; see
	// resourcesFrom): the store records it as the host's last resource observation in the transaction that finishes the command.
	Resources *HostResources
	// Status and Updates are the NEXT-031/032 observations (see statusFrom, updatesFrom).
	Status  *HostStatus
	Updates *HostUpdates
	// DeadlineSecs is timeout_seconds + DeadlineGrace of the command, used when a `started` event moves it to running.
	DeadlineSecs int
}

// HostFacts are the facts of a host as reported by a succeeded linux.facts command (docs/dev/facts.md). Every field passed the same
// format rules as the table's CHECK constraints (ValidFacts), so storing them cannot fail on content.
type HostFacts struct {
	OSID, OSVersion, Kernel, Arch, BootID string
	UptimeSeconds                         int64
	ObservedAt                            time.Time
}

// EventOutcome is what storing an event produced.
type EventOutcome struct {
	Known   bool   // the command exists and belongs to this agent; false: nothing was stored and nothing may be acknowledged
	Highest uint64 // highest event seq stored without a gap
}

// Commands is the gateway's view of the queue (internal/gateway/sqlstore.Commands). Implementations are safe for concurrent use.
type Commands interface {
	// Open lists the agent's unfinished commands, oldest first.
	Open(ctx context.Context, agentID string, limit int) ([]Command, error)
	// MarkOffered moves ready|offered -> offered with this epoch, only while the stream still owns the agent (epoch, instance,
	// open, not frozen) and the command has validity left; false means nothing was marked and nothing may be sent.
	// Capabilities (issue #106): in the same transaction, under the locks of the command row and the agent's connection row, it checks
	// that the agent's ACTIVE identity has reported the command's action@version (plans.CheckCapabilities). If not it returns false
	// and an *OfferRefusedError: a command that was still ready is ended as rejected with the capability code, never sent.
	MarkOffered(ctx context.Context, agentID, instanceID string, epoch uint64, commandID string, margin time.Duration) (bool, error)
	// Get returns one command of this agent (never another agent's).
	Get(ctx context.Context, agentID, commandID string) (Command, bool, error)
	// ApplyAck applies an acknowledgement in one transaction.
	ApplyAck(ctx context.Context, agentID string, a AckReport) error
	// ApplyEvent stores the event (dedup on (command, seq)) and moves the command, in ONE transaction, before it returns.
	ApplyEvent(ctx context.Context, agentID string, e EventReport) (EventOutcome, error)
}

// OfferRefusedError is returned by Commands.MarkOffered (with ok false) when the command's action is not in the set the agent's
// active identity reported: nothing was marked offered and nothing may be sent. Rejected tells whether the command was ended as
// rejected with Code (it was still `ready`); a command that had already been offered is left alone, because the agent may hold it
// (a lost acknowledgement) and is not offered again.
type OfferRefusedError struct {
	Code, Action string
	Rejected     bool
}

func (e *OfferRefusedError) Error() string { return "offer refused: " + e.Code }

// deliveryState is the per-stream delivery bookkeeping.
type deliveryState struct {
	once       sync.Once
	wake       chan struct{}
	mu         sync.Mutex
	lastOffer  map[string]time.Time
	capLogged  map[string]bool // commands whose capability refusal was already logged and counted (once per command)
	lastCancel map[string]time.Time
}

func (d *deliveryState) init() {
	d.once.Do(func() {
		d.wake = make(chan struct{}, 1)
		d.lastOffer = map[string]time.Time{}
		d.capLogged = map[string]bool{}
		d.lastCancel = map[string]time.Time{}
	})
}

func (ss *session) kickDelivery() {
	if ss.s.cfg.Commands == nil {
		return
	}
	ss.dl.init()
	select {
	case ss.dl.wake <- struct{}{}:
	default:
	}
}

// WakeDelivery is called for a LISTEN/NOTIFY signal: every stream of this process looks for work now.
func (s *Server) WakeDelivery() {
	s.mu.Lock()
	list := make([]*session, 0, len(s.sessions))
	for _, ss := range s.sessions {
		list = append(list, ss)
	}
	s.mu.Unlock()
	for _, ss := range list {
		ss.kickDelivery()
	}
}

// startDelivery runs the delivery loop of an established stream (no-op without a Commands store).
func (ss *session) startDelivery() {
	if ss.s.cfg.Commands == nil {
		return
	}
	ss.dl.init()
	go ss.deliverLoop()
}

func (ss *session) deliverLoop() {
	ss.kickDelivery()
	for {
		select {
		case <-ss.ctx.Done():
			return
		case <-ss.dl.wake:
		case <-time.After(jitter(deliveryPoll)):
		}
		ss.deliverOnce()
	}
}

func (ss *session) deliverOnce() {
	s := ss.s
	ctx, cancel := context.WithTimeout(ss.ctx, s.cfg.LookupTimeout)
	defer cancel()
	rows, err := s.cfg.Commands.Open(ctx, ss.id.AgentID, maxOpenRows)
	if err != nil {
		if ss.ctx.Err() == nil {
			s.log.Warn("reading the agent's commands failed", "agent_id", ss.id.AgentID, "err", err)
		}
		return
	}
	if len(rows) == 0 {
		return
	}
	now := rows[0].Now
	// Cancels first: a cancel starts nothing, so it is also sent to a frozen agent or a suspended host.
	for _, c := range rows {
		if len(c.CancelEnvelope) == 0 || c.Status == StatusReady || !c.CancelExpiresAt.After(now.Add(2*time.Second)) {
			continue
		}
		ss.dl.mu.Lock()
		last := ss.dl.lastCancel[c.ID]
		due := last.IsZero() || time.Since(last) >= cancelResend
		if due {
			ss.dl.lastCancel[c.ID] = time.Now()
		}
		ss.dl.mu.Unlock()
		if !due {
			continue
		}
		m := ss.hubMsg()
		m.Body = &pb.HubMessage_CancelRequest{CancelRequest: &pb.CancelRequest{Envelope: c.CancelEnvelope, Signature: c.CancelSignature, KeyId: c.CancelKeyID}}
		if !ss.enqueue(m) {
			ss.cancel(&closeErr{reason: CloseBackpressure, code: codes.ResourceExhausted, msg: "outbound queue full", pe: pb.ProtocolError_CODE_RATE_LIMITED})
			return
		}
		s.stats.CancelsSent.Add(1)
	}
	if ss.frozen.Load() {
		return
	}
	if hs, _ := ss.hostState.Load().(string); hs != "active" && hs != "pending" {
		return
	}
	// One command in flight (the agent's max_concurrent is 1): only the oldest open command is considered, never a later one.
	c := rows[0]
	switch c.Status {
	case StatusAcked, StatusRunning:
		return
	case StatusOffered:
		ss.dl.mu.Lock()
		last := ss.dl.lastOffer[c.ID]
		ss.dl.mu.Unlock()
		sameStream := c.OfferEpoch == ss.epoch
		backoffDue := !c.NextOfferAt.IsZero() && !c.NextOfferAt.After(now)
		waited := !last.IsZero() && time.Since(last) >= ackWait
		if sameStream && !backoffDue && !waited {
			return // the answer to the offer on this stream is still due
		}
	case StatusReady:
	default:
		return
	}
	if len(c.CancelEnvelope) != 0 || !c.ExpiresAt.After(now.Add(offerMargin)) {
		return
	}
	ok, err := s.cfg.Commands.MarkOffered(ctx, ss.id.AgentID, s.cfg.InstanceID, ss.epoch, c.ID, offerMargin)
	var refused *OfferRefusedError
	if errors.As(err, &refused) {
		ss.dl.mu.Lock()
		first := !ss.dl.capLogged[c.ID]
		ss.dl.capLogged[c.ID] = true
		ss.dl.mu.Unlock()
		if first { // an already offered command stays refused on every poll: log and count it once
			s.stats.OffersCapabilityRefused.Add(1)
			s.log.Info("command not offered: the agent does not report its action", "agent_id", ss.id.AgentID, "command_id", c.ID, "code", refused.Code, "action", refused.Action, "rejected", refused.Rejected)
		}
		return
	}
	if err != nil {
		if ss.ctx.Err() == nil {
			s.log.Warn("marking a command offered failed", "agent_id", ss.id.AgentID, "command_id", c.ID, "err", err)
		}
		return
	}
	if !ok {
		s.stats.OffersFenced.Add(1)
		return
	}
	ss.dl.mu.Lock()
	ss.dl.lastOffer[c.ID] = time.Now()
	ss.dl.mu.Unlock()
	m := ss.hubMsg()
	m.Body = &pb.HubMessage_CommandOffer{CommandOffer: &pb.CommandOffer{Envelope: c.Envelope, Signature: c.Signature, KeyId: c.KeyID, Epoch: ss.epoch}}
	if !ss.enqueue(m) {
		ss.cancel(&closeErr{reason: CloseBackpressure, code: codes.ResourceExhausted, msg: "outbound queue full", pe: pb.ProtocolError_CODE_RATE_LIMITED})
		return
	}
	s.stats.OffersSent.Add(1)
}

var eventKindRE = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,62}$`)

// ingest handles a CommandAck, CommandEvent or CommandResult of an established stream when a Commands store is configured. A
// ResultAck is queued only after the database transaction that stored the result has committed.
func (ss *session) ingest(m *pb.AgentMessage) *closeErr {
	s := ss.s
	bad := func(msg string) *closeErr {
		return protoErr(pb.ProtocolError_CODE_INVALID_FIELD, msg, CloseProtocolError, "")
	}
	ctx, cancel := context.WithTimeout(ss.ctx, s.cfg.LookupTimeout)
	defer cancel()
	switch b := m.GetBody().(type) {
	case *pb.AgentMessage_CommandAck:
		a := b.CommandAck
		switch a.GetDisposition() {
		case pb.CommandAck_DISPOSITION_ACCEPTED, pb.CommandAck_DISPOSITION_DUPLICATE, pb.CommandAck_DISPOSITION_REJECTED:
		default:
			return bad("unknown disposition")
		}
		if err := s.cfg.Commands.ApplyAck(ctx, ss.id.AgentID, AckReport{CommandID: a.GetCommandId(), Disposition: a.GetDisposition(), Code: a.GetCode(), Epoch: ss.epoch}); err != nil {
			if ss.ctx.Err() == nil {
				s.log.Warn("recording an ack failed", "agent_id", ss.id.AgentID, "err", err)
			}
			return nil // nothing was committed; the agent repeats (a re-offer is answered again)
		}
		s.stats.AcksApplied.Add(1)
		ss.kickDelivery()
	case *pb.AgentMessage_CommandEvent:
		e := b.CommandEvent
		if !eventKindRE.MatchString(e.GetKind()) {
			return bad("invalid event kind")
		}
		payload := eventPayload(e)
		return ss.store(ctx, EventReport{CommandID: e.GetCommandId(), Seq: e.GetEventSeq(), Kind: e.GetKind(), Payload: payload}, false)
	case *pb.AgentMessage_CommandResult:
		r := b.CommandResult
		if r.GetOutcome() == pb.CommandResult_OUTCOME_UNSPECIFIED {
			return bad("result without an outcome")
		}
		cmd, found, err := s.cfg.Commands.Get(ctx, ss.id.AgentID, r.GetCommandId())
		if err != nil {
			if ss.ctx.Err() == nil {
				s.log.Warn("reading a command failed", "agent_id", ss.id.AgentID, "err", err)
			}
			return nil
		}
		if !found {
			s.stats.ReportsIgnored.Add(1)
			s.log.Warn("result for a command this agent does not own: ignored, not acknowledged", "agent_id", ss.id.AgentID)
			return nil
		}
		rep := s.checkResult(cmd, r)
		return ss.store(ctx, rep, true)
	}
	return nil
}

// store applies the event and, for a result, sends the ResultAck AFTER the commit.
func (ss *session) store(ctx context.Context, rep EventReport, isResult bool) *closeErr {
	s := ss.s
	out, err := s.cfg.Commands.ApplyEvent(ctx, ss.id.AgentID, rep)
	if err != nil {
		if ss.ctx.Err() == nil {
			s.log.Warn("storing an event failed: not acknowledged, the agent will resend", "agent_id", ss.id.AgentID, "err", err)
		}
		s.stats.IngestErrors.Add(1)
		return nil
	}
	if !out.Known {
		s.stats.ReportsIgnored.Add(1)
		s.log.Warn("event for a command this agent does not own: ignored, not acknowledged", "agent_id", ss.id.AgentID)
		return nil
	}
	s.stats.EventsStored.Add(1)
	ss.kickDelivery()
	if isResult && out.Highest >= rep.Seq {
		m := ss.hubMsg()
		m.Body = &pb.HubMessage_ResultAck{ResultAck: &pb.ResultAck{CommandId: rep.CommandID, HighestCommittedSeq: out.Highest}}
		if !ss.enqueue(m) {
			return &closeErr{reason: CloseBackpressure, code: codes.ResourceExhausted, msg: "outbound queue full", pe: pb.ProtocolError_CODE_RATE_LIMITED}
		}
		s.stats.ResultAcks.Add(1)
	}
	return nil
}

func eventPayload(e *pb.CommandEvent) []byte {
	p := map[string]any{}
	if e.GetMetadataSchema() != "" && len(e.GetMetadataSchema()) <= 128 {
		p["metadata_schema"] = e.GetMetadataSchema()
	}
	if md := e.GetMetadata(); len(md) > 0 {
		var obj map[string]any
		if len(md) <= maxMetadata && json.Unmarshal(md, &obj) == nil && obj != nil {
			p["metadata"] = obj
		} else {
			p["metadata_rejected"] = true
		}
	}
	b, err := json.Marshal(p)
	if err != nil || len(b) > maxResultPayload {
		return []byte(`{"metadata_rejected":true}`)
	}
	return b
}

var codeRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

func sanitizeCode(c, def string) string {
	if codeRE.MatchString(c) {
		return c
	}
	return def
}
