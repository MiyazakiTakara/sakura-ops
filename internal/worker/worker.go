// Package worker is the logic of the run worker process (cmd/sakuraops-worker, NEXT-018a, docs/dev/runs.md).
//
// The worker is a separate process with its own database role. It starts queued runs (outbox), claims host runs with a lease
// and a fence token, rechecks the plan for that host, has the signer sign the host's first command over the Unix socket
// (the command id is persisted BEFORE the call, so a crash and a retry ask for the same command) and stores the signed
// envelope as a ready command. It delivers nothing and reads no result (NEXT-018b). It links no signer logic.
package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Defaults.
const (
	DefaultLease       = 30 * time.Second
	DefaultPoll        = 2 * time.Second
	DefaultConcurrency = 4
	MaxConcurrency     = 32
	DefaultMaxAttempts = 5
)

// ErrFenceLost: the claim this worker believed it held was taken over (lease expired, higher fence) or ended. Every write of
// a stale worker is refused with it and has no effect.
var ErrFenceLost = errors.New("worker: fence lost")

// Claim is a host run the worker holds with a lease and a fence.
type Claim struct {
	HostRunID, RunID, HostID string
	Owner                    string // the lease owner (the worker instance id) the claim was made with
	Fence                    int64
	Attempts                 int
}

// PrepareKind is what the worker must do next for a claimed host run.
type PrepareKind int

const (
	// PrepareNothing: the current step needs no command (already ready, or nothing to do): release the claim.
	PrepareNothing PrepareKind = iota
	// PrepareSign: ask the signer for CommandID.
	PrepareSign
	// PrepareStale: the plan recheck found Reasons for this host: block it, never sign.
	PrepareStale
	// PrepareUnsupported: the host's ACTIVE agent identity has not reported the step's action@version (Reasons[0] is
	// capability_missing or capability_unknown, issue #106): block the host run with that reason, never sign.
	PrepareUnsupported
)

// Prepared is the result of the per-step transaction (recheck, command id reserved).
type Prepared struct {
	Kind      PrepareKind
	PlanID    string
	StepRunID string
	StepID    string
	CommandID string
	Reasons   []string // PrepareStale: recheck reasons in priority order
}

// StoredCommand is a signed command ready to be stored.
type StoredCommand struct {
	AgentID   string
	Envelope  []byte
	Signature []byte
	KeyID     string
	Digest    string
	ExpiresAt time.Time
}

// Store is the worker's persistence (internal/worker/sqlstore). Every method that writes for a claim is conditional on its fence and
// returns ErrFenceLost when the claim is no longer the caller's.
type Store interface {
	// StartRuns moves queued runs with a pending outbox row to running, one transaction each; it returns how many.
	StartRuns(ctx context.Context, now time.Time) (int, error)
	// Claim takes the next host run that needs work (fence + 1, lease until now+lease); ok is false when there is none.
	Claim(ctx context.Context, owner string, lease time.Duration, now time.Time) (Claim, bool, error)
	// Prepare, in one repeatable-read transaction: verifies the claim, rechecks the plan for the host, checks that the host's active
	// agent identity reported the step's action@version (plans.CheckCapabilities, issue #106), reserves the command id.
	Prepare(ctx context.Context, c Claim, now time.Time, avail plans.AvailabilityFunc) (Prepared, error)
	// Complete stores the command (status ready), marks the step ready and releases the claim, in one transaction.
	Complete(ctx context.Context, c Claim, p Prepared, cmd StoredCommand, now time.Time) error
	// Refuse ends the host run in state (blocked or failed) with reason, cancels its unstarted steps and settles the run.
	Refuse(ctx context.Context, c Claim, p Prepared, state, reason string, now time.Time) error
	// Retry releases the claim and delays the next claim until notBefore (attempts is the new count).
	Retry(ctx context.Context, c Claim, attempts int, notBefore, now time.Time) error
	// Release gives the claim back without changing the attempts (shutdown, nothing to do).
	Release(ctx context.Context, c Claim) error
	// Reconcile settles ONE run that has something to decide (a command that finished or timed out, a cancel request): in one
	// transaction under the run, host-run and command row locks it applies Decide to every host run. Cooldown lists commands whose
	// cancel signing failed a moment ago (skipped, so one broken signer call cannot starve other runs).
	Reconcile(ctx context.Context, now time.Time, grace time.Duration, cooldown []string) (Reconciled, error)
	// StoreCancel stores the signed cancel of a command (only while it is offered, acked or running) and wakes the gateway.
	StoreCancel(ctx context.Context, commandID string, c StoredCancel, now time.Time) error
}

// Reconciled is what one Reconcile call found and did.
type Reconciled struct {
	Found   bool     // a run was picked
	Changed bool     // state changed (commands, steps, host runs or the run)
	Cancels []string // commands that need a signed cancel (done outside the transaction)
}

// StoredCancel is a signed cancel ready to be stored.
type StoredCancel struct {
	Envelope, Signature []byte
	KeyID               string
	ExpiresAt           time.Time
}

// Signer is what the worker needs from the signer client.
type Signer interface {
	SignCommand(ctx context.Context, commandID, planID, hostID, stepID string) (signerclient.Signed, error)
	SignCancel(ctx context.Context, commandID, reasonCode string) (signerclient.Signed, error)
}

// Hooks are test seams (constructor arguments, never flags or settings).
type Hooks struct {
	// AfterSign runs after the signer answered and before the answer is stored. Returning ErrSimulatedCrash makes the worker
	// abandon the claim exactly as a killed process would (no release, no write).
	AfterSign func(c Claim, p Prepared) error
}

// ErrSimulatedCrash is returned by a test hook to simulate a killed process.
var ErrSimulatedCrash = errors.New("worker: simulated crash")

// Config of a Worker.
type Config struct {
	InstanceID  string
	Concurrency int
	Lease       time.Duration
	Poll        time.Duration
	MaxAttempts int
	// Grace is added to a command's expiry before it is declared expired or lost (default DefaultGrace = the agent's clock skew).
	Grace        time.Duration
	Now          func() time.Time
	Availability plans.AvailabilityFunc
	// Simulator is the hard simulator switch (default off); with Availability nil it decides the availability rule. The store must be
	// built with the same value (sqlstore.WithSimulator).
	Simulator task.SimulatorMode
	Logger    *slog.Logger
	Hooks     Hooks
}

// Stats are monotonically increasing counters (the process exposes them in its log; there is no metrics endpoint yet).
type Stats struct {
	RunsStarted, Claimed, Signed, Stale, Refused, Retried, FenceLost, Errors uint64
	CapabilityBlocked                                                        uint64
	Reconciled, CancelsSigned                                                uint64
}

// Worker claims and processes host runs.
type Worker struct {
	st    Store
	sg    Signer
	cfg   Config
	log   *slog.Logger
	avail plans.AvailabilityFunc
	wake  chan struct{}

	runsStarted, claimed, signed, stale, refused, retried, fenceLost, errs atomic.Uint64
	unsupported                                                            atomic.Uint64
	reconciled, cancelsSigned                                              atomic.Uint64

	cdMu     sync.Mutex
	cooldown map[string]time.Time // command id -> do not try to sign its cancel before
}

// New builds a worker.
func New(st Store, sg Signer, cfg Config) (*Worker, error) {
	if st == nil || sg == nil {
		return nil, errors.New("worker: store and signer are required")
	}
	if cfg.InstanceID == "" || len(cfg.InstanceID) > 64 || strings.ContainsAny(cfg.InstanceID, " \t\r\n") {
		return nil, errors.New("worker: instance id must be 1-64 characters without whitespace")
	}
	if cfg.Concurrency == 0 {
		cfg.Concurrency = DefaultConcurrency
	}
	if cfg.Concurrency < 1 || cfg.Concurrency > MaxConcurrency {
		return nil, fmt.Errorf("worker: concurrency must be 1..%d", MaxConcurrency)
	}
	if cfg.Lease == 0 {
		cfg.Lease = DefaultLease
	}
	if cfg.Lease < 5*time.Second || cfg.Lease > 10*time.Minute {
		return nil, errors.New("worker: lease must be between 5s and 10m")
	}
	if cfg.Poll == 0 {
		cfg.Poll = DefaultPoll
	}
	if cfg.Poll < 50*time.Millisecond || cfg.Poll > time.Minute {
		return nil, errors.New("worker: poll must be between 50ms and 1m")
	}
	if cfg.MaxAttempts == 0 {
		cfg.MaxAttempts = DefaultMaxAttempts
	}
	if cfg.Grace == 0 {
		cfg.Grace = DefaultGrace
	}
	if cfg.Grace < 0 || cfg.Grace > 5*time.Minute {
		return nil, errors.New("worker: grace must be between 0 and 5m")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	av := cfg.Availability
	if av == nil {
		av = task.AvailabilityFor(cfg.Simulator)
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Worker{st: st, sg: sg, cfg: cfg, log: log, avail: av, wake: make(chan struct{}, cfg.Concurrency), cooldown: map[string]time.Time{}}, nil
}

func (w *Worker) now() time.Time { return w.cfg.Now().UTC() }

// Wake is called for a LISTEN/NOTIFY signal: it only shortens the wait for the next poll.
func (w *Worker) Wake() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Stats returns the counters.
func (w *Worker) Stats() Stats {
	return Stats{RunsStarted: w.runsStarted.Load(), Claimed: w.claimed.Load(), Signed: w.signed.Load(), Stale: w.stale.Load(),
		Refused: w.refused.Load(), Retried: w.retried.Load(), FenceLost: w.fenceLost.Load(), Errors: w.errs.Load(),
		Reconciled: w.reconciled.Load(), CancelsSigned: w.cancelsSigned.Load(), CapabilityBlocked: w.unsupported.Load()}
}

// Run starts Concurrency loops and returns when ctx ends and every loop has finished its current host run (graceful: a host run
// that was claimed but not finished is released, not abandoned).
func (w *Worker) Run(ctx context.Context) error {
	var wg sync.WaitGroup
	for i := 0; i < w.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.loop(ctx)
		}()
	}
	wg.Wait()
	return ctx.Err()
}

func (w *Worker) loop(ctx context.Context) {
	for ctx.Err() == nil {
		worked := w.Step(ctx)
		if worked {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-w.wake:
		case <-time.After(w.cfg.Poll):
		}
	}
}

// Step does one unit of work: it starts queued runs, then claims and processes at most one host run. It reports whether it
// found anything to do. Safe for concurrent use.
func (w *Worker) Step(ctx context.Context) bool {
	worked := false
	for ctx.Err() == nil {
		n, err := w.st.StartRuns(ctx, w.now())
		if err != nil {
			w.fail("start runs", err)
			break
		}
		if n == 0 {
			break
		}
		w.runsStarted.Add(uint64(n))
		worked = true
	}
	if w.reconcile(ctx) {
		worked = true
	}
	for attempt := 0; attempt < 4 && ctx.Err() == nil; attempt++ {
		c, ok, err := w.st.Claim(ctx, w.cfg.InstanceID, w.cfg.Lease, w.now())
		if errors.Is(err, ErrHostBusy) {
			continue // another worker took the host between our read and our write; the next read sees it
		}
		if err != nil {
			w.fail("claim", err)
			return worked
		}
		if !ok {
			return worked
		}
		w.claimed.Add(1)
		w.handle(ctx, c)
		return true
	}
	return worked
}

// ErrHostBusy: the per-host lock (a running host run on the same host) refused the claim.
var ErrHostBusy = errors.New("worker: host busy")

func (w *Worker) fail(what string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	w.errs.Add(1)
	w.log.Error("worker step failed", "step", what, "err", err.Error())
}

// background returns a context for the writes that must still happen when ctx has ended (release on shutdown).
func background() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func (w *Worker) handle(ctx context.Context, c Claim) {
	p, err := w.st.Prepare(ctx, c, w.now(), w.avail)
	if err != nil {
		w.settle(c, err, "prepare")
		return
	}
	switch p.Kind {
	case PrepareNothing:
		w.settle(c, w.release(c), "release")
	case PrepareStale:
		reason := "plan_stale"
		if len(p.Reasons) > 0 {
			reason = p.Reasons[0]
		}
		w.stale.Add(1)
		w.log.Info("host run blocked: plan recheck failed", "host_run", c.HostRunID, "reasons", strings.Join(p.Reasons, ","))
		w.settle(c, w.refuse(ctx, c, p, "blocked", reason), "block")
	case PrepareUnsupported:
		reason := plans.CodeCapabilityUnknown // fail closed even if a store forgot the reason
		if len(p.Reasons) > 0 {
			reason = p.Reasons[0]
		}
		w.unsupported.Add(1)
		w.log.Info("host run blocked: the agent does not report the action of the step", "host_run", c.HostRunID, "step", p.StepID, "reason", reason)
		w.settle(c, w.refuse(ctx, c, p, "blocked", reason), "block")
	case PrepareSign:
		w.sign(ctx, c, p)
	}
}

func (w *Worker) release(c Claim) error {
	bg, cancel := background()
	defer cancel()
	return w.st.Release(bg, c)
}

func (w *Worker) refuse(ctx context.Context, c Claim, p Prepared, state, reason string) error {
	if ctx.Err() != nil { // shutting down: do not decide anything, give the claim back
		return w.release(c)
	}
	w.refused.Add(1)
	return w.st.Refuse(ctx, c, p, state, reason, w.now())
}

// settle counts a lost fence as the no-op it is and logs everything else.
func (w *Worker) settle(c Claim, err error, what string) {
	switch {
	case err == nil:
	case errors.Is(err, ErrFenceLost):
		w.fenceLost.Add(1)
		w.log.Warn("stale worker: the claim was taken over, write dropped", "host_run", c.HostRunID, "fence", c.Fence, "op", what)
	case errors.Is(err, context.Canceled):
	default:
		w.fail(what, err)
	}
}

// signerBlocks are refusals that mean "this host run must not run" (nothing was or will be delivered).
var signerBlocks = map[string]bool{
	signerwire.CodePlanStale: true, signerwire.CodeAgentNotEnrolled: true, signerwire.CodeAgentChanged: true,
	signerwire.CodeRuntimeParams: true, signerwire.CodeRiskNotAllowed: true, signerwire.CodeActionUnsupp: true, signerwire.CodeAdapterUnsupp: true,
}

func (w *Worker) sign(ctx context.Context, c Claim, p Prepared) {
	sg, err := w.sg.SignCommand(ctx, p.CommandID, p.PlanID, c.HostID, p.StepID)
	if err == nil && w.cfg.Hooks.AfterSign != nil {
		if herr := w.cfg.Hooks.AfterSign(c, p); errors.Is(herr, ErrSimulatedCrash) {
			return // a killed process writes nothing and releases nothing
		}
	}
	if err != nil {
		w.afterSignError(ctx, c, p, err)
		return
	}
	cmd, err := checkEnvelope(sg, p, c.HostID)
	if err != nil {
		w.log.Error("the signer's answer does not match the request", "host_run", c.HostRunID, "err", err.Error())
		w.settle(c, w.refuse(ctx, c, p, "failed", "signer_reply_invalid"), "refuse")
		return
	}
	if ctx.Err() != nil {
		// Shutting down after the signer answered: the command is journalled by the signer; the next claim gets the same
		// envelope back (same command id), so nothing is lost by not storing it now.
		w.settle(c, w.release(c), "release")
		return
	}
	if err := w.st.Complete(ctx, c, p, cmd, w.now()); err != nil {
		w.settle(c, err, "complete")
		return
	}
	w.signed.Add(1)
}

func (w *Worker) afterSignError(ctx context.Context, c Claim, p Prepared, err error) {
	var ref *signerwire.Refusal
	if errors.As(err, &ref) {
		switch {
		case ref.Code == signerwire.CodePlanStale:
			reason := "plan_stale"
			if len(ref.Reasons) > 0 {
				reason = orderedFirst(ref.Reasons)
			}
			w.stale.Add(1)
			w.settle(c, w.refuse(ctx, c, p, "blocked", reason), "block")
		case signerBlocks[ref.Code]:
			w.settle(c, w.refuse(ctx, c, p, "blocked", ref.Code), "block")
		case ref.Code == signerwire.CodeInternal:
			w.retry(ctx, c, err)
		case ref.Code == signerwire.CodeExpired:
			// The command was signed in an earlier attempt, its validity ran out before it was stored, so it was never
			// delivered: the step fails (a lost command needs a new plan: docs/dev/signing.md).
			w.settle(c, w.refuse(ctx, c, p, "failed", "command_expired_unstored"), "refuse")
		default:
			w.settle(c, w.refuse(ctx, c, p, "failed", "signer_"+ref.Code), "refuse")
		}
		return
	}
	if ctx.Err() != nil {
		w.settle(c, w.release(c), "release")
		return
	}
	w.retry(ctx, c, err)
}

// orderedFirst picks the reason a human should see first: the signer lists them sorted, plan-level ones are not marked, so the
// priority of docs/dev/plans.md is applied here.
func orderedFirst(rs []string) string {
	for _, r := range plans.AllReasons() {
		for _, x := range rs {
			if x == string(r) {
				return x
			}
		}
	}
	return rs[0]
}

func (w *Worker) retry(ctx context.Context, c Claim, cause error) {
	attempts := c.Attempts + 1
	w.log.Warn("signer unavailable, will retry", "host_run", c.HostRunID, "attempt", attempts, "err", cause.Error())
	if attempts >= w.cfg.MaxAttempts {
		w.settle(c, w.refuse(ctx, c, Prepared{}, "failed", "signer_unavailable"), "refuse")
		return
	}
	d := time.Duration(1<<min(attempts, 5)) * time.Second
	w.retried.Add(1)
	bg, cancel := background()
	defer cancel()
	w.settle(c, w.st.Retry(bg, c, attempts, w.now().Add(d), w.now()), "retry")
}

// checkEnvelope cross-checks the signer's answer with the request (the database trigger checks it again): this is not
// signature verification, which only the agent does against its pinned keys.
func checkEnvelope(sg signerclient.Signed, p Prepared, hostID string) (StoredCommand, error) {
	cmd, err := signing.ParseCommand(sg.Envelope)
	if err != nil {
		return StoredCommand{}, errors.New("envelope does not parse")
	}
	if cmd.CommandID != p.CommandID || cmd.PlanID != p.PlanID || cmd.HostID != hostID || cmd.StepID != p.StepID || cmd.KeyID != sg.KeyID {
		return StoredCommand{}, errors.New("envelope names another command, plan, host, step or key")
	}
	if cmd.AgentID == nil || !plans.IsUUID(*cmd.AgentID) {
		return StoredCommand{}, errors.New("envelope has no agent id")
	}
	if len(sg.Signature) != 64 {
		return StoredCommand{}, errors.New("signature has the wrong length")
	}
	return StoredCommand{AgentID: *cmd.AgentID, Envelope: sg.Envelope, Signature: sg.Signature, KeyID: sg.KeyID,
		Digest: signing.Digest(sg.Envelope), ExpiresAt: cmd.ExpiresAt}, nil
}
