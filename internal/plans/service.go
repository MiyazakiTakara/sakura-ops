package plans

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

var slugForm = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

// TaskVersionRow is a published task version as the planner reads it.
type TaskVersionRow struct {
	ID        string
	Retired   bool
	Digest    string
	Canonical []byte
	Risk      string
	Actions   []string
}

// NewPlan is a validated creation request, ready for the transaction. The task, the bound inputs and the
// policy that needs no database are already checked; the store rechecks the actor, the hosts and the task row
// inside the transaction.
type NewPlan struct {
	ID            string
	Rule          TaskRule
	TaskVersionID string
	Risk          string
	Inputs        []byte // canonical bound inputs
	InputsDigest  string
	HostIDs       []string // sorted, distinct, lower-case
	TTL           time.Duration
	// Simulator: the hub runs with -simulator=lab (zero value: off). CheckTarget and CheckCapabilities read it.
	Simulator bool
}

// Store is the persistence of plans; internal/store implements it. CreatePlan and CancelPlan run in one
// transaction: advisory lock, recheck of the actor on every target, the change and the audit row.
type Store interface {
	// TaskVersionForPlan reads a published version. ErrTaskNotFound when there is none.
	TaskVersionForPlan(ctx context.Context, slug string, version int) (TaskVersionRow, error)
	// CreatePlan: admin.ErrNotFound when a target is missing or not readable by the actor (nothing says which),
	// *admin.DeniedError when the actor lacks run.plan on a readable target, *RefusedError, ErrPlanLimit,
	// ErrTaskRetired and ErrTaskChanged.
	CreatePlan(ctx context.Context, c admin.Check, np NewPlan, ev auth.AuditEvent) (Plan, error)
	// GetPlan returns a plan the subject may see: ErrNotFound when it is absent or invisible.
	GetPlan(ctx context.Context, sub authz.Subject, id string) (Plan, error)
	// ListPlans returns the subject's own plans, newest first, after the cursor; only plans whose every target the
	// subject may still read.
	ListPlans(ctx context.Context, sub authz.Subject, after admin.Cursor, limit int) ([]Plan, error)
	// CancelPlan cancels a ready plan; changed is false when it already was cancelled (nothing is audited).
	CancelPlan(ctx context.Context, c admin.Check, id string, ev auth.AuditEvent) (p Plan, changed bool, err error)
	// CheckPlan rechecks a plan the subject may see against the live state, as the creator is now.
	CheckPlan(ctx context.Context, sub authz.Subject, id string, now time.Time, avail AvailabilityFunc) (Result, error)
	RecordAudit(ctx context.Context, ev auth.AuditEvent) error
}

// Config of the service.
type Config struct {
	Now func() time.Time
	// Availability decides whether every action of a task has an accepted adapter. Default task.Availability.
	// It is a construction-time dependency (tests), never configurable from outside the process.
	Availability AvailabilityFunc
	// Simulator is the hard simulator switch (default off). With Availability nil it decides the availability rule.
	Simulator task.SimulatorMode
}

// Service is the plan use-case layer.
type Service struct {
	st    Store
	comp  *task.Compiler
	cfg   Config
	log   *slog.Logger
	avail AvailabilityFunc
}

// New builds the service. comp compiles stored task documents for input binding.
func New(st Store, comp *task.Compiler, cfg Config, log *slog.Logger) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	avail := cfg.Availability
	if avail == nil {
		avail = task.AvailabilityFor(cfg.Simulator)
	}
	return &Service{st: st, comp: comp, cfg: cfg, log: log, avail: avail}
}

func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

// CreateRequest is the API request of a plan.
type CreateRequest struct {
	TaskSlug    string
	TaskVersion int
	Inputs      map[string]any
	HostIDs     []string
	TTL         time.Duration // 0: DefaultTTL
}

func (s *Service) event(a admin.Actor, action string, details map[string]string) auth.AuditEvent {
	return auth.AuditEvent{OccurredAt: s.now(), ActorUserID: a.UserID, Action: action, Result: auth.ResultSuccess,
		Code: "ok", ClientAddr: a.ClientAddr, RequestID: a.RequestID, Details: details}
}

// fail records a refused mutation (best effort). Only fixed codes and well-formed ids are recorded, never
// request values.
func (s *Service) fail(ctx context.Context, a admin.Actor, action string, details map[string]string, err error) error {
	if code := failureCode(err); code != "" {
		ev := s.event(a, action, details)
		ev.Result, ev.Code = auth.ResultFailure, code
		if aerr := s.st.RecordAudit(ctx, ev); aerr != nil {
			s.log.Error("audit write failed", "action", action, "code", code)
		}
	}
	return err
}

func failureCode(err error) string {
	var den *admin.DeniedError
	var ref *RefusedError
	var inv *InvalidInputsError
	switch {
	case errors.As(err, &den):
		return den.Decision.Code
	case errors.As(err, &ref):
		return ref.Code
	case errors.As(err, &inv):
		return "invalid_inputs"
	case errors.Is(err, ErrPlanLimit):
		return "plan_limit"
	case errors.Is(err, ErrTaskRetired):
		return "task_retired"
	case errors.Is(err, ErrTaskChanged):
		return "task_changed"
	case errors.Is(err, ErrTaskNotFound):
		return "task_not_found"
	case errors.Is(err, admin.ErrNotFound), errors.Is(err, ErrNotFound):
		return "not_found"
	}
	return ""
}

// Create freezes a plan. Needs run.plan (and host.read) on EVERY target host, rechecked inside the
// transaction; a target the actor cannot see makes the whole request 404 (admin.ErrNotFound, nothing says which
// host), a visible target without run.plan makes it 403; there is never a partial plan.
func (s *Service) Create(ctx context.Context, a admin.Actor, req CreateRequest) (Plan, error) {
	details := map[string]string{}
	if slugForm.MatchString(req.TaskSlug) && req.TaskVersion >= 1 {
		details["task"] = req.TaskSlug + "@" + strconv.Itoa(req.TaskVersion)
	}
	details["targets"] = strconv.Itoa(len(req.HostIDs))
	fail := func(err error) (Plan, error) { return Plan{}, s.fail(ctx, a, ActionCreate, details, err) }

	// 1. shape
	if !slugForm.MatchString(req.TaskSlug) || req.TaskVersion < 1 || req.TaskVersion > 2147483647 {
		return fail(ErrTaskNotFound)
	}
	ttl := req.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return fail(&RefusedError{Code: CodeInvalidTTL, Message: "The time to live must be between 1 minute and 24 hours."})
	}
	hostIDs, rerr := normalizeHosts(req.HostIDs)
	if rerr != nil {
		return fail(rerr)
	}

	// 2. the task version
	row, err := s.st.TaskVersionForPlan(ctx, req.TaskSlug, req.TaskVersion)
	if err != nil {
		return fail(err)
	}
	if row.Retired {
		return fail(ErrTaskRetired)
	}
	if !digestEqual(DigestOf(row.Canonical), row.Digest) {
		return Plan{}, ErrIntegrity
	}
	details["digest"] = row.Digest

	// 3. policy that needs no host: risk, availability
	if task.Risk(row.Risk).Rank() > MaxRunnableRisk.Rank() {
		return fail(&RefusedError{Code: CodeRiskNotAllowed, Message: "Only D0 tasks can be planned."})
	}
	for _, act := range row.Actions {
		if ok, why := s.avail([]string{act}); !ok {
			if why == task.ReasonSimulatorDisabled {
				return fail(&RefusedError{Code: CodeSimulatorDisabled, Message: "The simulator is disabled on this server.", Action: act})
			}
			return fail(&RefusedError{Code: CodeActionUnavailable, Message: "An action of the task has no accepted adapter yet.", Action: act})
		}
	}

	// 4. bind the inputs (defaults are applied here, once)
	def, err := s.comp.Compile(row.Canonical, task.FormatJSON)
	if err != nil || def.Digest != row.Digest {
		return Plan{}, ErrIntegrity
	}
	bound, issues := s.comp.BindInputs(def.Task, req.Inputs)
	if len(issues) > 0 {
		return fail(&InvalidInputsError{Issues: issues})
	}

	np := NewPlan{Rule: TaskRule{Slug: req.TaskSlug, Version: req.TaskVersion, Digest: row.Digest, Actions: row.Actions, ActionRefs: ActionRefsOf(def.Task.Steps)},
		TaskVersionID: row.ID, Risk: row.Risk, Inputs: bound.Canonical, InputsDigest: bound.Digest, HostIDs: hostIDs, TTL: ttl, Simulator: s.cfg.Simulator.Enabled()}
	if np.ID, err = NewID(); err != nil {
		return Plan{}, err
	}
	ev := s.event(a, ActionCreate, map[string]string{"plan_id": np.ID, "task": details["task"], "digest": row.Digest,
		"targets": strconv.Itoa(len(hostIDs)), "risk": row.Risk})
	p, err := s.st.CreatePlan(ctx, admin.Check{Actor: a, Now: s.now()}, np, ev)
	if err != nil {
		return fail(err)
	}
	p.Status = p.EffectiveStatus(s.now())
	return p, nil
}

// normalizeHosts validates and sorts the explicit host ids: 1..MaxTargets distinct canonical UUIDs
// (upper-case is accepted and lower-cased). A malformed id is a refusal of the request shape, not a host lookup.
func normalizeHosts(in []string) ([]string, *RefusedError) {
	if len(in) == 0 {
		return nil, &RefusedError{Code: CodeNoTargets, Message: "At least one target host is required."}
	}
	if len(in) > MaxTargets {
		return nil, &RefusedError{Code: CodeTooManyTargets, Message: "A plan has at most " + strconv.Itoa(MaxTargets) + " targets."}
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, h := range in {
		n := strings.ToLower(h)
		if !IsUUID(n) {
			return nil, &RefusedError{Code: CodeInvalidTarget, Message: "A target is not a valid host id."}
		}
		if seen[n] {
			return nil, &RefusedError{Code: CodeDuplicateTarget, Message: "A host is listed twice."}
		}
		seen[n] = true
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// Get returns a plan the subject may see (host.read on every target, and the subject created it or may cancel
// any run on every target); anything else is ErrNotFound. The stored plan is verified against its digest.
func (s *Service) Get(ctx context.Context, sub authz.Subject, id string) (Plan, error) {
	if !IsUUID(strings.ToLower(id)) {
		return Plan{}, ErrNotFound
	}
	p, err := s.st.GetPlan(ctx, sub, strings.ToLower(id))
	if err != nil {
		return Plan{}, err
	}
	p.Status = p.EffectiveStatus(s.now())
	return p, nil
}

// List returns the subject's own plans, newest first.
func (s *Service) List(ctx context.Context, sub authz.Subject, after admin.Cursor, limit int) ([]Plan, error) {
	ps, err := s.st.ListPlans(ctx, sub, after, limit)
	if err != nil {
		return nil, err
	}
	now := s.now()
	for i := range ps {
		ps[i].Status = ps[i].EffectiveStatus(now)
	}
	return ps, nil
}

// Cancel cancels a ready plan: the creator with run.cancel.own, or anyone with run.cancel.any, on every target.
// Cancelling a cancelled plan is a no-op. The plan stays readable.
func (s *Service) Cancel(ctx context.Context, a admin.Actor, id string) (Plan, error) {
	id = strings.ToLower(id)
	if !IsUUID(id) {
		return Plan{}, ErrNotFound
	}
	details := map[string]string{"plan_id": id}
	p, _, err := s.st.CancelPlan(ctx, admin.Check{Actor: a, Now: s.now()}, id, s.event(a, ActionCancel, map[string]string{"plan_id": id}))
	if err != nil {
		return Plan{}, s.fail(ctx, a, ActionCancel, details, err)
	}
	p.Status = p.EffectiveStatus(s.now())
	return p, nil
}

// Check is the dry-run recheck of a plan the subject may see: the live state of the task, the hosts and the
// creator's permissions against the frozen plan. It changes nothing.
func (s *Service) Check(ctx context.Context, sub authz.Subject, id string) (Result, error) {
	id = strings.ToLower(id)
	if !IsUUID(id) {
		return Result{}, ErrNotFound
	}
	return s.st.CheckPlan(ctx, sub, id, s.now(), s.avail)
}
