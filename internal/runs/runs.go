// Package runs is the use-case layer of runs (NEXT-018a, docs/dev/runs.md): creating a run from a ready plan with an
// idempotency key, and reading runs. It runs nothing: the separate worker process (internal/worker) claims the queue.
package runs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Audit actions.
const (
	ActionCreate = "run.create"
	ActionCancel = "run.cancel"
)

// Errors.
var (
	ErrNotFound            = errors.New("runs: not found")
	ErrBadKey              = errors.New("runs: invalid idempotency key")
	ErrIdempotencyConflict = errors.New("runs: the idempotency key was used for another request")
	ErrPlanAlreadyRun      = errors.New("runs: the plan already started a run")
	ErrBadCursor           = errors.New("runs: invalid cursor")
)

// CodeRuntimeParams is the refusal of a plan whose steps need run-time values (a `when`, or a parameter that references
// another step's output): the signer cannot sign them before step results exist (docs/dev/signing.md).
const CodeRuntimeParams = "runtime_params_unsupported"

// RefusedError is a policy refusal (422).
type RefusedError struct {
	Code    string
	Message string
	StepID  string
}

func (e *RefusedError) Error() string { return "run refused: " + e.Code }

// StaleError is a plan that no longer passes its recheck (409 plan_stale).
type StaleError struct{ Result plans.Result }

func (e *StaleError) Error() string { return "plan is stale" }

var keyForm = regexp.MustCompile(`^[A-Za-z0-9._~:-]{8,128}$`)

// Run states.
const (
	StateQueued    = "queued"
	StateRunning   = "running"
	StateSucceeded = "succeeded"
	StateFailed    = "failed"
	StatePartial   = "partial"
	StateCancelled = "cancelled"
)

// CommandRef is the status of a step's command. The signed bytes are never part of it.
type CommandRef struct {
	CommandID string
	Status    string
	KeyID     string
	ExpiresAt time.Time
	Reason    string // stable code of how the command ended (rejection code, expiry, timeout...), empty while it has none
}

// StepRun is one step of one host.
type StepRun struct {
	Index   int
	StepID  string
	State   string
	Reason  string
	Command *CommandRef
	Result  *StepResult // the agent's result of the step's command, when one was stored
}

// HostRun is the run of one target host.
type HostRun struct {
	HostID      string
	State       string
	Reason      string
	CurrentStep int
	StepCount   int
	CreatedAt   time.Time
	StartedAt   *time.Time
	FinishedAt  *time.Time
	Steps       []StepRun
}

// Run is a run with its host runs (HostRuns is nil in list pages).
type Run struct {
	ID         string
	PlanID     string
	CreatedBy  string
	State      string
	CreatedAt  time.Time
	StartedAt  *time.Time
	FinishedAt *time.Time
	// CancelRequestedAt is when a cancel was requested (the request is not the end: the final state comes from the agents).
	CancelRequestedAt *time.Time
	HostRuns          []HostRun
}

// NewRun is a validated creation request, ready for the transaction.
type NewRun struct {
	ID            string
	PlanID        string
	Key           string
	RequestDigest string
	Avail         plans.AvailabilityFunc
	Simulator     bool // the hub runs with -simulator=lab (zero value: off)
}

// StepPlan is what the step policy found in the stored task: the step ids in order and the distinct "<action>@<version>" pairs the
// steps use (plans.ActionRefsOf), which the run-start capability check needs.
type StepPlan struct {
	StepIDs    []string
	ActionRefs []string
}

// StepPolicy inspects the verified plan and the stored task bytes inside the creation transaction and returns the steps, or a
// *RefusedError.
type StepPolicy func(p plans.Plan, taskCanonical []byte) (StepPlan, error)

// Store is the persistence of runs; internal/store implements it.
type Store interface {
	// CreateRun runs one transaction: replay by key, visibility, run.plan on every target, one run per plan, the recheck WITH
	// host locks, the step policy, the rows, the outbox row, the work signal and the audit row. created is false for a replay.
	CreateRun(ctx context.Context, c admin.Check, in NewRun, policy StepPolicy, ev auth.AuditEvent) (r Run, created bool, err error)
	GetRun(ctx context.Context, sub authz.Subject, id string) (Run, error)
	// CancelRun records the cancel request of a run the actor may cancel (run.cancel.own for the creator, run.cancel.any in scope
	// on every target), with its audit row, in one transaction. recorded is false when the run is finished or the request already
	// exists (nothing changes, nothing is audited).
	CancelRun(ctx context.Context, c admin.Check, id string, ev auth.AuditEvent) (r Run, recorded bool, err error)
	ListRuns(ctx context.Context, sub authz.Subject, after admin.Cursor, limit int, state string) ([]Run, error)
	RecordAudit(ctx context.Context, ev auth.AuditEvent) error
}

// Config of the service.
type Config struct {
	Now          func() time.Time
	Availability plans.AvailabilityFunc // default task.Availability (construction-time test seam)
	Simulator    task.SimulatorMode     // hard simulator switch, default off; decides the default availability
}

// Service is the run use-case layer.
type Service struct {
	st    Store
	comp  *task.Compiler
	cfg   Config
	log   *slog.Logger
	avail plans.AvailabilityFunc
}

// New builds the service. comp compiles stored task documents to find the steps.
func New(st Store, comp *task.Compiler, cfg Config, log *slog.Logger) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	av := cfg.Availability
	if av == nil {
		av = task.AvailabilityFor(cfg.Simulator)
	}
	return &Service{st: st, comp: comp, cfg: cfg, log: log, avail: av}
}

func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

// RequestDigest is the digest of a run-creation request. The request has no members besides the plan in the path, so the
// digest is over the plan id with a domain prefix; a different plan under the same key is a different request.
func RequestDigest(planID string) string {
	h := sha256.Sum256([]byte("sakuraops-run-request-v1\x00" + strings.ToLower(planID)))
	return "sha256:" + hex.EncodeToString(h[:])
}

func (s *Service) fail(ctx context.Context, a admin.Actor, details map[string]string, err error) error {
	code := failureCode(err)
	if code == "" {
		return err
	}
	ev := s.event(a, ActionCreate, details)
	ev.Result, ev.Code = auth.ResultFailure, code
	if aerr := s.st.RecordAudit(ctx, ev); aerr != nil {
		s.log.Error("audit write failed", "action", ActionCreate, "code", code)
	}
	return err
}

func (s *Service) event(a admin.Actor, action string, details map[string]string) auth.AuditEvent {
	return auth.AuditEvent{OccurredAt: s.now(), ActorUserID: a.UserID, Action: action, Result: auth.ResultSuccess,
		Code: "ok", ClientAddr: a.ClientAddr, RequestID: a.RequestID, Details: details}
}

func failureCode(err error) string {
	var den *admin.DeniedError
	var ref *RefusedError
	var capRef *plans.RefusedError
	var stale *StaleError
	switch {
	case errors.As(err, &den):
		return den.Decision.Code
	case errors.As(err, &ref):
		return ref.Code
	case errors.As(err, &capRef):
		return capRef.Code // capability_missing / capability_unknown at run start (issue #106)
	case errors.As(err, &stale):
		return "plan_stale"
	case errors.Is(err, ErrIdempotencyConflict):
		return "idempotency_conflict"
	case errors.Is(err, ErrPlanAlreadyRun):
		return "plan_already_run"
	}
	return ""
}

// Create starts a run of a ready plan. created is false when the same key and request replay an existing run.
func (s *Service) Create(ctx context.Context, a admin.Actor, planID, key string) (Run, bool, error) {
	planID = strings.ToLower(planID)
	if !plans.IsUUID(planID) {
		return Run{}, false, plans.ErrNotFound
	}
	if !keyForm.MatchString(key) {
		return Run{}, false, ErrBadKey
	}
	id, err := plans.NewID()
	if err != nil {
		return Run{}, false, err
	}
	in := NewRun{ID: id, PlanID: planID, Key: key, RequestDigest: RequestDigest(planID), Avail: s.avail, Simulator: s.cfg.Simulator.Enabled()}
	ev := s.event(a, ActionCreate, map[string]string{"run_id": id, "plan_id": planID})
	r, created, err := s.st.CreateRun(ctx, admin.Check{Actor: a, Now: s.now()}, in, s.stepPolicy, ev)
	if err != nil {
		return Run{}, false, s.fail(ctx, a, map[string]string{"plan_id": planID}, err)
	}
	return r, created, nil
}

// stepPolicy lists the steps and refuses a plan that needs run-time values: every step of every host would have to be
// signed before any result exists, and the signer refuses `when` and `{output: ...}` parameters (runtime_params_unsupported).
func (s *Service) stepPolicy(p plans.Plan, canonical []byte) (StepPlan, error) {
	def, err := s.comp.Compile(canonical, task.FormatJSON)
	if err != nil || def.Digest != p.TaskDigest {
		return StepPlan{}, plans.ErrIntegrity
	}
	ids := make([]string, 0, len(def.Task.Steps))
	for _, st := range def.Task.Steps {
		refused := st.When != nil
		for _, v := range st.With {
			if v.Ref != nil && v.Ref.IsOutput() {
				refused = true
			}
		}
		if refused {
			return StepPlan{}, &RefusedError{Code: CodeRuntimeParams, StepID: st.ID,
				Message: "A step uses a condition or the output of another step; runs cannot sign those yet."}
		}
		ids = append(ids, st.ID)
	}
	if len(ids) == 0 {
		return StepPlan{}, plans.ErrIntegrity
	}
	return StepPlan{StepIDs: ids, ActionRefs: plans.ActionRefsOf(def.Task.Steps)}, nil
}

// Get returns a run the subject may see (same visibility as its plan), else ErrNotFound.
func (s *Service) Get(ctx context.Context, sub authz.Subject, id string) (Run, error) {
	id = strings.ToLower(id)
	if !plans.IsUUID(id) {
		return Run{}, ErrNotFound
	}
	return s.st.GetRun(ctx, sub, id)
}

// List returns the subject's own runs, newest first. state, when not empty, keeps only runs in that state (before paging).
func (s *Service) List(ctx context.Context, sub authz.Subject, after admin.Cursor, limit int, state string) ([]Run, error) {
	return s.st.ListRuns(ctx, sub, after, limit, state)
}

// Cancel requests the cancel of a run. It records the request durably and returns at once: queued host runs and commands that
// were never offered are cancelled by the worker, commands the agent holds receive a signed cancel, and the final state comes
// from the agent's result (cancelled, or completed when the result won the race). Idempotent.
func (s *Service) Cancel(ctx context.Context, a admin.Actor, id string) (Run, bool, error) {
	id = strings.ToLower(id)
	if !plans.IsUUID(id) {
		return Run{}, false, ErrNotFound
	}
	r, recorded, err := s.st.CancelRun(ctx, admin.Check{Actor: a, Now: s.now()}, id, s.event(a, ActionCancel, map[string]string{"run_id": id}))
	if err != nil {
		var den *admin.DeniedError
		if errors.As(err, &den) {
			ev := s.event(a, ActionCancel, map[string]string{"run_id": id})
			ev.Result, ev.Code = auth.ResultFailure, den.Decision.Code
			if aerr := s.st.RecordAudit(ctx, ev); aerr != nil {
				s.log.Error("audit write failed", "action", ActionCancel, "code", den.Decision.Code)
			}
		}
		return Run{}, false, err
	}
	return r, recorded, nil
}
