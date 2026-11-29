package core

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/journal"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

// Defaults and limits.
const (
	DefaultMaxConcurrent  = 1
	DefaultMaxUnacked     = 1000
	DefaultMaxJournal     = 8 << 20
	DefaultMaxSkew        = signing.MaxSkew * time.Second
	DefaultCompactAbove   = 1 << 20
	resultPersistAttempts = 3
	// Retention is how long after expires_at a settled command (nonce, command_id, envelope digest) is remembered.
	// The verifier accepts an envelope only before expires_at, so a replay can only succeed if the clock jumps back;
	// an hour covers a clock step of that size, and docs/13 asks for at least the acceptance window plus recovery.
	Retention = time.Hour
)

// AllowedAction is one entry of the local allow-list.
type AllowedAction struct {
	ID      string
	Version int64
}

// Config configures a Core. Trust, HostID and Actions are required.
type Config struct {
	Trust   signing.TrustSet // pinned from the agent's configuration, never from the network
	HostID  string
	AgentID string // empty: not enrolled, every command is refused (P08 provides the identity)
	Allow   []AllowedAction
	Actions action.Registry

	MaxConcurrent   int           // default 1
	MaxSkew         time.Duration // <= 30 s (the verifier's own bound); default 30 s
	MaxUnacked      int           // commands whose result is not yet acked (spool bound)
	MaxJournalBytes int64
	CompactAbove    int64 // rewrite the journal on prune only when it is larger than this (default 1 MiB)

	Clock       func() time.Time
	ClockSynced func() bool // default: assumed synchronised (the agent binary installs a kernel check)

	// Crash is a test hook called at named points ("accepted", "running", "result", "acked"); a non-nil error makes
	// the executing goroutine stop silently, like a process that died there. Nil in production.
	Crash func(point string) error
}

// Core is the agent core. Safe for concurrent use.
type Core struct {
	cfg   Config
	j     *journal.Journal
	allow map[AllowedAction]bool

	mu       sync.Mutex
	entries  map[string]*entry
	nonces   map[string]string // nonce -> command_id
	digests  map[string]string // envelope digest -> command_id
	seq      uint64
	closed   bool
	draining bool
	wg       sync.WaitGroup
}

// Open opens the journal in dir (the caller has checked the directory: owner, mode 0700, no symlink), replays it and
// settles what a crash left behind: a command that was accepted but never started is failed (agent_restarted) or
// expired, a command that was running is unknown (agent_restarted, effect unknown) and is never re-run.
func Open(dir string, cfg Config) (*Core, error) {
	if cfg.HostID == "" || cfg.Actions.Len() == 0 {
		return nil, errors.New("core: host id and actions are required")
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultMaxConcurrent
	}
	if cfg.MaxSkew <= 0 || cfg.MaxSkew > DefaultMaxSkew {
		cfg.MaxSkew = DefaultMaxSkew
	}
	if cfg.MaxUnacked <= 0 {
		cfg.MaxUnacked = DefaultMaxUnacked
	}
	if cfg.MaxJournalBytes <= 0 {
		cfg.MaxJournalBytes = DefaultMaxJournal
	}
	if cfg.CompactAbove <= 0 {
		cfg.CompactAbove = DefaultCompactAbove
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.ClockSynced == nil {
		cfg.ClockSynced = func() bool { return true }
	}
	c := &Core{cfg: cfg, allow: map[AllowedAction]bool{}, entries: map[string]*entry{}, nonces: map[string]string{}, digests: map[string]string{}}
	for _, a := range cfg.Allow {
		if _, ok := cfg.Actions.Lookup(a.ID, a.Version); !ok {
			return nil, fmt.Errorf("core: allow-listed action %s@%d is not implemented by this agent", a.ID, a.Version)
		}
		c.allow[a] = true
	}
	j, payloads, err := journal.Open(dir)
	if err != nil {
		return nil, err
	}
	c.j = j
	for _, p := range payloads {
		r, err := decode(p)
		if err == nil {
			err = c.apply(r)
		}
		if err != nil {
			j.Close()
			return nil, fmt.Errorf("%w: %v", journal.ErrCorrupt, err)
		}
	}
	if err := c.recover(); err != nil {
		j.Close()
		return nil, err
	}
	return c, nil
}

func (c *Core) now() time.Time { return c.cfg.Clock().UTC() }

func (c *Core) recover() error {
	now := c.now()
	for _, e := range c.sorted() {
		var res *Result
		switch e.state {
		case StateAccepted: // never started: no effect
			if now.Unix() >= e.expires {
				res = &Result{Outcome: StateExpired, Effect: EffectNone, Code: CodeExpiredBefore}
			} else {
				res = &Result{Outcome: StateFailed, Effect: EffectNone, Code: CodeAgentRestarted}
			}
		case StateRunning: // died while running
			res = &Result{Outcome: StateUnknown, Effect: EffectUnknown, Code: CodeAgentRestarted}
		default:
			continue
		}
		res.ObservedAt = now.Unix()
		if err := c.finishLocked(e, res); err != nil {
			return fmt.Errorf("core: recovery of %s: %w", e.id, err)
		}
	}
	return nil
}

func (c *Core) sorted() []*entry {
	out := make([]*entry, 0, len(c.entries))
	for _, e := range c.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].order < out[j].order })
	return out
}

// appendApply appends r durably and then applies it. On an append error nothing changed.
func (c *Core) appendApply(r rec) error {
	b, err := encode(r)
	if err != nil {
		return err
	}
	if err := c.j.Append(b); err != nil {
		return err
	}
	return c.apply(r)
}

// finishLocked persists the final result of e (state = result outcome) as one record. Caller holds c.mu (or is
// single-threaded, as in recovery).
func (c *Core) finishLocked(e *entry, res *Result) error {
	ev := &evRec{Seq: e.lastSeq() + 1, Kind: "result", At: res.ObservedAt, Result: res}
	return c.appendApply(rec{K: kindSt, C: e.id, State: res.Outcome, Code: res.Code, Event: ev})
}

func ack(status AckStatus, code string) Ack { return Ack{Status: status, Code: code} }

func (c *Core) dup(e *entry) Ack {
	a := Ack{CommandID: e.id, Status: AckDuplicate, State: e.state, Result: e.result()}
	if e.state == StateRejected {
		a.Code = e.code
	}
	return a
}

func (c *Core) crash(point string) bool {
	return c.cfg.Crash != nil && c.cfg.Crash(point) != nil
}

func (c *Core) activeLocked() int {
	n := 0
	for _, e := range c.entries {
		if !e.state.Terminal() {
			n++
		}
	}
	return n
}

func (c *Core) unackedLocked() int {
	n := 0
	for _, e := range c.entries {
		if !e.settled() {
			n++
		}
	}
	return n
}

// Offer handles one CommandOffer: the canonical envelope bytes and the signature. It verifies, applies local policy,
// journals and only then acknowledges. Accepted commands run asynchronously (see Wait). Order: closed/draining, not
// enrolled, clock, signing.VerifyCommand (trust set, host, agent), duplicate/tamper/replay, local policy, capacity,
// journal, ack, execute. A policy rejection of an authentic command is journaled (its nonce is spent, so the same
// bytes cannot be executed later after a policy change); a failure of verification, and the transient refusals
// busy, spool_full and journal_full, record nothing (a fresh signature or a retry of the same valid bytes is fine).
func (c *Core) Offer(ctx context.Context, envelope, signature []byte) Ack {
	if err := ctx.Err(); err != nil {
		return ack(AckRejected, "cancelled")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		return ack(AckRejected, CodeDraining)
	case c.draining:
		return ack(AckRejected, CodeDraining)
	case c.cfg.AgentID == "":
		return ack(AckRejected, CodeNotEnrolled)
	case !c.cfg.ClockSynced():
		return ack(AckRejected, CodeClockUnsynced)
	}
	now := c.now()
	cmd, err := signing.VerifyCommand(envelope, signature, c.cfg.Trust, now, signing.Options{
		ExpectHostID: c.cfg.HostID, ExpectAgentID: c.cfg.AgentID, RequireAgentID: true,
	})
	digest := signing.Digest(envelope)
	if err != nil {
		code := signing.CodeOf(err)
		// An authentic envelope that has expired since it was accepted: a redelivery asks for the stored status.
		// Identical bytes to a journaled (hence once verified) command grant no authority and start nothing.
		if code == signing.CodeExpired {
			if id, ok := c.digests[digest]; ok {
				return c.dup(c.entries[id])
			}
		}
		if code == "" {
			code = signing.CodeInternal
		}
		return ack(AckRejected, string(code))
	}
	if cmd.IssuedAt.After(now.Add(c.cfg.MaxSkew)) {
		return ack(AckRejected, string(signing.CodeNotYetValid))
	}
	if e, ok := c.entries[cmd.CommandID]; ok {
		if e.digest == digest {
			return c.dup(e)
		}
		return Ack{CommandID: cmd.CommandID, Status: AckRejected, Code: CodeTamper}
	}
	if _, ok := c.nonces[cmd.Nonce]; ok {
		return Ack{CommandID: cmd.CommandID, Status: AckRejected, Code: CodeReplay}
	}
	// Local policy, independent of the hub's.
	ent, code := c.policy(cmd)
	if code != "" {
		if err := c.appendApply(rec{K: kindCmd, C: cmd.CommandID, Nonce: cmd.Nonce, Digest: digest, Action: cmd.ActionID,
			Version: cmd.ActionVersion, State: StateRejected, Code: code, Issued: cmd.IssuedAt.Unix(), Expires: cmd.ExpiresAt.Unix(), At: now.Unix()}); err != nil {
			return Ack{CommandID: cmd.CommandID, Status: AckRejected, Code: CodeJournalError}
		}
		return Ack{CommandID: cmd.CommandID, Status: AckRejected, Code: code}
	}
	// Capacity (transient: nothing recorded).
	if c.activeLocked() >= c.cfg.MaxConcurrent {
		return Ack{CommandID: cmd.CommandID, Status: AckRejected, Code: CodeBusy}
	}
	if c.unackedLocked() >= c.cfg.MaxUnacked {
		return Ack{CommandID: cmd.CommandID, Status: AckRejected, Code: CodeSpoolFull}
	}
	if c.j.Size() >= c.cfg.MaxJournalBytes {
		_ = c.pruneLocked(now)
		if c.j.Size() >= c.cfg.MaxJournalBytes {
			return Ack{CommandID: cmd.CommandID, Status: AckRejected, Code: CodeJournalFull}
		}
	}
	// Journal BEFORE the ack: command id, nonce, envelope digest, state accepted.
	if err := c.appendApply(rec{K: kindCmd, C: cmd.CommandID, Nonce: cmd.Nonce, Digest: digest, Action: cmd.ActionID, Version: cmd.ActionVersion,
		State: StateAccepted, Issued: cmd.IssuedAt.Unix(), Expires: cmd.ExpiresAt.Unix(), At: now.Unix()}); err != nil {
		return Ack{CommandID: cmd.CommandID, Status: AckRejected, Code: CodeJournalError}
	}
	e := c.entries[cmd.CommandID]
	e.done = make(chan struct{})
	c.wg.Add(1)
	go c.execute(e, cmd, ent)
	return Ack{CommandID: cmd.CommandID, Status: AckAccepted, State: StateAccepted}
}

// policy applies the agent's own rules. It returns the registry entry or a rejection code.
func (c *Core) policy(cmd signing.Command) (action.Entry, string) {
	ent, ok := c.cfg.Actions.Lookup(cmd.ActionID, cmd.ActionVersion)
	if !ok {
		return action.Entry{}, CodeActionUnsupport
	}
	if !c.allow[AllowedAction{cmd.ActionID, cmd.ActionVersion}] {
		return action.Entry{}, CodeActionNotAllow
	}
	if cmd.ApprovalClass != "D0" || string(ent.Contract.Risk) != "D0" {
		return action.Entry{}, CodeRiskNotAllowed
	}
	if cmd.AdapterID != nil {
		if cmd.AdapterVersion == nil || *cmd.AdapterID != ent.AdapterID || *cmd.AdapterVersion != ent.AdapterVersion {
			return action.Entry{}, CodeAdapterUnsup
		}
	}
	if p, _ := ent.Contract.CheckParams(cmd.Params); p != "" {
		return action.Entry{}, CodeInvalidParams
	}
	if time.Duration(cmd.TimeoutSeconds)*time.Second > ent.Contract.Timeout {
		return action.Entry{}, CodeTimeoutTooLong
	}
	return ent, ""
}

func (c *Core) execute(e *entry, cmd signing.Command, ent action.Entry) {
	defer c.wg.Done()
	defer close(e.done)
	if c.crash("accepted") {
		return
	}
	c.mu.Lock()
	now := c.now()
	switch {
	case e.cancelRequested:
		c.finishRetry(e, &Result{Outcome: StateCancelled, Effect: EffectNone, Code: CodeCancelBefore, ObservedAt: now.Unix()})
		c.mu.Unlock()
		return
	case now.Unix() >= e.expires:
		c.finishRetry(e, &Result{Outcome: StateExpired, Effect: EffectNone, Code: CodeExpiredBefore, ObservedAt: now.Unix()})
		c.mu.Unlock()
		return
	}
	// running is journaled BEFORE the action starts. If this fails, the action has not started: fail the command.
	err := c.appendApply(rec{K: kindSt, C: e.id, State: StateRunning,
		Event: &evRec{Seq: e.lastSeq() + 1, Kind: "started", At: now.Unix()}})
	if err != nil {
		c.finishRetry(e, &Result{Outcome: StateFailed, Effect: EffectNone, Code: CodeJournalError, ObservedAt: now.Unix()})
		c.mu.Unlock()
		return
	}
	timeout := time.Duration(cmd.TimeoutSeconds) * time.Second
	if ct := ent.Contract.Timeout; ct < timeout {
		timeout = ct
	}
	rctx, cancel := context.WithTimeout(context.Background(), timeout)
	e.cancel = cancel
	c.mu.Unlock()
	defer cancel()
	if c.crash("running") {
		return
	}

	out, runErr, panicked := c.run(rctx, ent, cmd.Params)

	c.mu.Lock()
	defer c.mu.Unlock()
	e.cancel = nil
	done := c.now()
	res := &Result{ObservedAt: done.Unix()}
	switch {
	case panicked:
		res.Outcome, res.Effect, res.Code = StateFailed, EffectUnknown, CodeActionPanic
	case runErr == nil:
		res.Outcome, res.Effect, res.Outputs = StateSucceeded, EffectNone, out
		if ch, _ := out["changed"].(bool); ch {
			res.Effect = EffectChanged
		}
	case e.cancelRequested && errors.Is(runErr, context.Canceled):
		res.Outcome, res.Effect, res.Code = StateCancelled, EffectNone, CodeCancelled
	case c.closed && errors.Is(runErr, context.Canceled):
		res.Outcome, res.Effect, res.Code = StateCancelled, EffectNone, CodeAgentShutdown
	case errors.Is(runErr, context.DeadlineExceeded):
		res.Outcome, res.Effect, res.Code = StateTimedOut, EffectNone, CodeTimeout
	default:
		res.Outcome, res.Effect, res.Code = StateFailed, EffectNone, CodeActionError
	}
	// D0 actions change nothing; for any other class (not runnable today) an interrupted action is "unknown".
	if string(ent.Contract.Risk) != "D0" && res.Outcome != StateSucceeded {
		res.Effect = EffectUnknown
	}
	c.finishRetry(e, res)
	if c.cfg.Crash != nil {
		_ = c.cfg.Crash("result")
	}
}

func (c *Core) run(ctx context.Context, ent action.Entry, params map[string]any) (out action.Outputs, err error, panicked bool) {
	defer func() {
		if r := recover(); r != nil {
			out, err, panicked = nil, fmt.Errorf("action panicked"), true
		}
	}()
	out, err = ent.Impl.Run(ctx, params, c.now())
	return
}

// finishRetry persists the final result, retrying a transient journal error a few times. If it cannot, the command
// stays running in the journal and a restart makes it unknown: a result is never invented. Caller holds c.mu.
func (c *Core) finishRetry(e *entry, res *Result) {
	for i := 0; i < resultPersistAttempts; i++ {
		if err := c.finishLocked(e, res); err == nil {
			return
		}
		if c.closed {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// CancelAck is the answer to Cancel.
type CancelAck = Ack

// Cancel handles a signed cancel. It is verified with signing.VerifyCancel (cancel domain, same trust, host and
// agent) and acts only on a command this agent already knows. A running command is cancelled through its context
// (best effort; the result is "cancelled"), an accepted one that has not started is cancelled before it starts, a
// terminal one answers duplicate with its state. A cancel starts nothing and is not journaled: repeating it is harmless.
func (c *Core) Cancel(ctx context.Context, envelope, signature []byte) Ack {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		return ack(AckRejected, CodeDraining)
	case c.cfg.AgentID == "":
		return ack(AckRejected, CodeNotEnrolled)
	case !c.cfg.ClockSynced():
		return ack(AckRejected, CodeClockUnsynced)
	}
	cn, err := signing.VerifyCancel(envelope, signature, c.cfg.Trust, c.now(), signing.Options{
		ExpectHostID: c.cfg.HostID, ExpectAgentID: c.cfg.AgentID, RequireAgentID: true,
	})
	if err != nil {
		code := signing.CodeOf(err)
		if code == "" {
			code = signing.CodeInternal
		}
		return ack(AckRejected, string(code))
	}
	e, ok := c.entries[cn.CommandID]
	if !ok {
		return Ack{CommandID: cn.CommandID, Status: AckRejected, Code: CodeUnknownCommand}
	}
	if e.state.Terminal() {
		a := c.dup(e)
		a.Code = CodeAlreadyTerminal
		return a
	}
	e.cancelRequested = true
	if e.cancel != nil {
		e.cancel()
	}
	return Ack{CommandID: e.id, Status: AckAccepted, State: e.state}
}

// Pending returns up to max unreleased events, oldest command first, in sequence order within a command. It does not
// remove anything: only AckResult releases.
func (c *Core) Pending(max int) []OutboxItem {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []OutboxItem
	for _, e := range c.sorted() {
		for _, ev := range e.events {
			if ev.Seq <= e.acked {
				continue
			}
			if max > 0 && len(out) >= max {
				return out
			}
			it := OutboxItem{CommandID: e.id, Seq: ev.Seq, Kind: ev.Kind, At: time.Unix(ev.At, 0).UTC()}
			if ev.Result != nil {
				r := *ev.Result
				it.Result = &r
			}
			out = append(out, it)
		}
	}
	return out
}

// AckResult is ResultAck: the hub has durably stored every event of the command up to highest. The release is
// journaled before it takes effect. Idempotent; a lower value than already released is a no-op.
func (c *Core) AckResult(commandID string, highest uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	e, ok := c.entries[commandID]
	if !ok {
		return ErrUnknownCommand
	}
	if highest > e.lastSeq() {
		return ErrAckBeyond
	}
	if highest <= e.acked {
		return nil
	}
	if err := c.appendApply(rec{K: kindAck, C: commandID, Seq: highest}); err != nil {
		return err
	}
	if c.cfg.Crash != nil {
		_ = c.cfg.Crash("acked")
	}
	return c.pruneLocked(c.now())
}

// pruneLocked forgets settled commands (terminal, fully acked or rejected) older than Retention after their
// expires_at, by rewriting the journal. Unacknowledged results are never removed.
func (c *Core) pruneLocked(now time.Time) error {
	cut := now.Add(-Retention).Unix()
	var keep [][]byte
	drop := 0
	for _, e := range c.sorted() {
		if e.settled() && e.expires < cut {
			drop++
			continue
		}
		b, err := encode(e.snapshot())
		if err != nil {
			return err
		}
		keep = append(keep, b)
	}
	if drop == 0 || c.j.Size() < c.cfg.CompactAbove {
		return nil
	}
	if err := c.j.Compact(keep); err != nil {
		return err
	}
	for id, e := range c.entries {
		if e.settled() && e.expires < cut {
			delete(c.entries, id)
			delete(c.nonces, e.nonce)
			delete(c.digests, e.digest)
		}
	}
	return nil
}

// Prune runs the retention pass (the agent binary calls it periodically).
func (c *Core) Prune() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	return c.pruneLocked(c.now())
}

// Status returns the state and result of a known command.
func (c *Core) Status(commandID string) (State, *Result, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[commandID]
	if !ok {
		return "", nil, false
	}
	return e.state, e.result(), true
}

// Active lists the ids of commands that are accepted or running (heartbeat active_command_ids).
func (c *Core) Active() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, e := range c.sorted() {
		if !e.state.Terminal() {
			out = append(out, e.id)
		}
	}
	return out
}

// HasUnknown reports whether a command ended unknown and its result is not yet released. Mutating actions
// (not runnable today) must stay blocked until the hub reconciles it.
func (c *Core) HasUnknown() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries {
		if e.state == StateUnknown && !e.settled() {
			return true
		}
	}
	return false
}

// Capabilities lists what this agent will accept: the intersection of the allow-list and the compiled registry.
func (c *Core) Capabilities() []Capability {
	var out []Capability
	for a := range c.allow {
		if ent, ok := c.cfg.Actions.Lookup(a.ID, a.Version); ok {
			out = append(out, Capability{a.ID, a.Version, ent.AdapterID, ent.AdapterVersion})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ActionID != out[j].ActionID {
			return out[i].ActionID < out[j].ActionID
		}
		return out[i].ActionVersion < out[j].ActionVersion
	})
	return out
}

// Drain stops accepting new offers (Drain message); running commands finish.
func (c *Core) Drain() {
	c.mu.Lock()
	c.draining = true
	c.mu.Unlock()
}

// Wait blocks until the command's executor has finished (tests and graceful shutdown).
func (c *Core) Wait(commandID string) {
	c.mu.Lock()
	e := c.entries[commandID]
	var d chan struct{}
	if e != nil {
		d = e.done
	}
	c.mu.Unlock()
	if d != nil {
		<-d
	}
}

// Close stops accepting work, cancels running actions (their result is "cancelled", agent_shutdown), waits for the
// executors and releases the journal and the state directory lock.
func (c *Core) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	for _, e := range c.entries {
		if e.cancel != nil {
			e.cancel()
		}
	}
	c.mu.Unlock()
	c.wg.Wait()
	return c.j.Close()
}
