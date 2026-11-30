package signer

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing/signkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Defaults.
const (
	// DefaultTTL is the validity of a signed command and cancel (never more than signing.MaxTTL).
	DefaultTTL = 120 * time.Second
)

// Refusal codes. They are part of the signer's protocol.
const (
	CodeInvalidRequest   = "invalid_request"
	CodePlanNotFound     = "plan_not_found"
	CodeHostNotInPlan    = "host_not_in_plan"
	CodeStepNotFound     = "step_not_found"
	CodePlanStale        = "plan_stale" // Reasons lists the recheck reasons
	CodeRuntimeParams    = "runtime_params_unsupported"
	CodeRiskNotAllowed   = "risk_not_allowed"
	CodeActionUnsupp     = "action_unsupported"
	CodeAdapterUnsupp    = "adapter_unsupported"
	CodeCommandConflict  = "command_id_conflict"
	CodeStepAlreadyDone  = "step_already_signed"
	CodeExpired          = "expired"
	CodeUnknownCommand   = "unknown_command"
	CodeReasonNotAllowed = "reason_not_allowed"
	CodeInternal         = "internal_error"
	// CodeAgentNotEnrolled: the host has no ACTIVE agent identity (none was ever created, or every one is revoked).
	CodeAgentNotEnrolled = "agent_not_enrolled"
	// CodeAgentChanged: a repeat of a journalled command whose agent identity is no longer the host's active one
	// (revoked, or replaced). The stored envelope is never returned and nothing is signed again under another identity.
	CodeAgentChanged = "agent_changed"
)

// AllowedCancelReasons are the reason codes a cancel may carry.
var AllowedCancelReasons = []string{"operator_cancel", "plan_cancelled", "plan_stale", "host_suspended", "policy_changed"}

// Refusal is a request the signer declines. It carries a stable code and, for a stale plan, the recheck reasons.
type Refusal struct {
	Code    string
	Reasons []string
}

func (r *Refusal) Error() string {
	if len(r.Reasons) > 0 {
		return "signer refused: " + r.Code + " (" + strings.Join(r.Reasons, ",") + ")"
	}
	return "signer refused: " + r.Code
}

func refuse(code string) *Refusal { return &Refusal{Code: code} }

// CommandRequest is everything a caller may say about a command.
type CommandRequest struct {
	CommandID string
	PlanID    string
	HostID    string
	StepID    string
}

// CancelRequest asks for a cancel of a journalled command.
type CancelRequest struct {
	CommandID  string
	ReasonCode string
}

// JournalEntry is a signed command as stored.
type JournalEntry struct {
	CommandID, Nonce, PlanID, HostID, StepID string
	Envelope                                 []byte
	EnvelopeDigest                           string
	Signature                                []byte
	KeyID                                    string
	IssuedAt, ExpiresAt                      time.Time
}

// CancelEntry is a signed cancel as stored.
type CancelEntry struct {
	CommandID, HostID, ReasonCode, Nonce string
	Envelope                             []byte
	EnvelopeDigest                       string
	Signature                            []byte
	KeyID                                string
	IssuedAt, ExpiresAt                  time.Time
}

// Response is a signed envelope. Replay is true when a stored envelope is returned again.
type Response struct {
	Envelope  []byte
	Signature []byte
	KeyID     string
	ExpiresAt time.Time
	Replay    bool
}

// Store gives the service one database transaction at a time. The implementation (internal/store) runs it in a
// repeatable-read read-write transaction as the signer role, rolls back on error and retries the whole function
// when a concurrent request committed the same command (ErrRetry).
type Store interface {
	InTx(ctx context.Context, fn func(Tx) error) error
}

// Tx is the reads and the two inserts the signer performs; nothing else.
type Tx interface {
	Journal(ctx context.Context, commandID string) (JournalEntry, bool, error)
	JournalByStep(ctx context.Context, planID, hostID, stepID string) (JournalEntry, bool, error)
	// Plan loads and VERIFIES the plan (digest, document, columns, inputs). plans.ErrNotFound or plans.ErrIntegrity.
	Plan(ctx context.Context, planID string) (plans.Plan, error)
	// TaskCanonical returns the stored canonical bytes of the plan's task version.
	TaskCanonical(ctx context.Context, p plans.Plan) ([]byte, error)
	// Recheck compares the plan with the live state (plans.Evaluate), without locks (the signer role cannot lock).
	Recheck(ctx context.Context, p plans.Plan, now time.Time, avail plans.AvailabilityFunc) (plans.Result, error)
	// ActiveAgent returns the id of the host's single active agent identity; ok is false when there is none.
	ActiveAgent(ctx context.Context, hostID string) (agentID string, ok bool, err error)
	InsertJournal(ctx context.Context, e JournalEntry) error
	LatestCancel(ctx context.Context, commandID string) (CancelEntry, bool, error)
	InsertCancel(ctx context.Context, e CancelEntry) error
}

// Config tunes a Service. Every field has a safe default.
type Config struct {
	Now          func() time.Time
	TTL          time.Duration // 1 s .. signing.MaxTTL
	Availability plans.AvailabilityFunc
	Registry     *task.Registry
}

// Service signs commands and cancels. Safe for concurrent use.
type Service struct {
	sig   *signkey.Signer
	st    Store
	comp  *task.Compiler
	reg   task.Registry
	cfg   Config
	avail plans.AvailabilityFunc
}

// New builds a Service. The task compiler and the action registry are the compiled-in builtins unless Config.Registry says
// otherwise (tests only).
func New(sig *signkey.Signer, st Store, cfg Config) (*Service, error) {
	if sig == nil || st == nil {
		return nil, errors.New("signer: key and store are required")
	}
	reg := task.BuiltinRegistry()
	if cfg.Registry != nil {
		reg = *cfg.Registry
	}
	comp, err := task.NewCompiler(reg)
	if err != nil {
		return nil, err
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.TTL == 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.TTL < time.Second || cfg.TTL > signing.MaxTTL*time.Second {
		return nil, errors.New("signer: ttl must be between 1 s and 300 s")
	}
	av := plans.AvailabilityFunc(task.Availability)
	if cfg.Availability != nil {
		av = cfg.Availability
	}
	return &Service{sig: sig, st: st, comp: comp, reg: reg, cfg: cfg, avail: av}, nil
}

// KeyID is the id of the signing key.
func (s *Service) KeyID() string { return s.sig.KeyID() }

// PublicKey is the public half of the signing key.
func (s *Service) PublicKey() []byte { return s.sig.PublicKey() }

func (s *Service) now() time.Time { return s.cfg.Now().UTC().Truncate(time.Second) }

var stepRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

// planLevel are the recheck reasons that are about the plan, not one host.
var planLevel = map[plans.Reason]bool{
	plans.ReasonIntegrity: true, plans.ReasonCancelled: true, plans.ReasonExpired: true, plans.ReasonTaskRetired: true,
	plans.ReasonTaskDigestMismatch: true, plans.ReasonActionUnavailable: true,
}

// hostReasons returns the recheck reasons that stop a command for one host: plan-level ones and that host's own.
// A stale sibling host does not stop this one.
func hostReasons(res plans.Result, host string) []string {
	set := map[plans.Reason]bool{}
	for _, r := range res.Reasons {
		if planLevel[r] {
			set[r] = true
		}
	}
	found := false
	for _, t := range res.Targets {
		if t.HostID == host {
			found = true
			for _, r := range t.Reasons {
				set[r] = true
			}
		}
	}
	if !found {
		set[plans.ReasonActorLostPermission] = true
	}
	out := make([]string, 0, len(set))
	for r := range set {
		out = append(out, string(r))
	}
	sort.Strings(out)
	return out
}

// SignCommand signs the command for (plan, host, step), or refuses with a *Refusal.
func (s *Service) SignCommand(ctx context.Context, req CommandRequest) (Response, error) {
	if !plans.IsUUID(req.CommandID) || !plans.IsUUID(req.PlanID) || !plans.IsUUID(req.HostID) || !stepRE.MatchString(req.StepID) {
		return Response{}, refuse(CodeInvalidRequest)
	}
	var out Response
	err := s.st.InTx(ctx, func(tx Tx) error {
		now := s.now()
		stored, found, err := tx.Journal(ctx, req.CommandID)
		if err != nil {
			return err
		}
		if found {
			if stored.PlanID != req.PlanID || stored.HostID != req.HostID || stored.StepID != req.StepID {
				return refuse(CodeCommandConflict)
			}
			if !now.Before(stored.ExpiresAt) {
				return refuse(CodeExpired)
			}
		} else {
			other, dup, err := tx.JournalByStep(ctx, req.PlanID, req.HostID, req.StepID)
			if err != nil {
				return err
			}
			if dup && other.CommandID != req.CommandID {
				return refuse(CodeStepAlreadyDone)
			}
		}

		p, err := tx.Plan(ctx, req.PlanID)
		switch {
		case errors.Is(err, plans.ErrNotFound):
			return refuse(CodePlanNotFound)
		case errors.Is(err, plans.ErrIntegrity):
			return &Refusal{Code: CodePlanStale, Reasons: []string{string(plans.ReasonIntegrity)}}
		case err != nil:
			return err
		}
		var target *plans.Target
		for i := range p.Targets {
			if p.Targets[i].HostID == req.HostID {
				target = &p.Targets[i]
			}
		}
		if target == nil {
			return refuse(CodeHostNotInPlan)
		}
		res, err := tx.Recheck(ctx, p, now, s.avail)
		if err != nil {
			return err
		}
		if rs := hostReasons(res, req.HostID); len(rs) > 0 {
			return &Refusal{Code: CodePlanStale, Reasons: rs}
		}
		agentID, enrolled, err := tx.ActiveAgent(ctx, req.HostID)
		if err != nil {
			return err
		}
		if found { // same command, same step, still valid, plan still sound, same agent: the same bytes again
			orig, perr := signing.ParseCommand(stored.Envelope)
			if perr != nil {
				return perr
			}
			if !enrolled || orig.AgentID == nil || *orig.AgentID != agentID {
				return refuse(CodeAgentChanged)
			}
			out = Response{Envelope: stored.Envelope, Signature: stored.Signature, KeyID: stored.KeyID, ExpiresAt: stored.ExpiresAt, Replay: true}
			return nil
		}

		if !enrolled {
			return refuse(CodeAgentNotEnrolled)
		}
		cmd, err := s.build(ctx, tx, p, *target, req, agentID, now)
		if err != nil {
			return err
		}
		signed, err := s.sig.SignCommand(cmd)
		if err != nil {
			return err
		}
		e := JournalEntry{CommandID: cmd.CommandID, Nonce: cmd.Nonce, PlanID: cmd.PlanID, HostID: cmd.HostID, StepID: cmd.StepID,
			Envelope: signed.Envelope, EnvelopeDigest: signing.Digest(signed.Envelope), Signature: signed.Signature, KeyID: signed.KeyID,
			IssuedAt: cmd.IssuedAt, ExpiresAt: cmd.ExpiresAt}
		if err := tx.InsertJournal(ctx, e); err != nil {
			return err
		}
		out = Response{Envelope: signed.Envelope, Signature: signed.Signature, KeyID: signed.KeyID, ExpiresAt: cmd.ExpiresAt}
		return nil
	})
	if err != nil {
		return Response{}, err
	}
	return out, nil
}

// build derives the command from the frozen plan. Nothing in it comes from the caller except the ids that select
// the plan, the host and the step.
func (s *Service) build(ctx context.Context, tx Tx, p plans.Plan, tg plans.Target, req CommandRequest, agentID string, now time.Time) (signing.Command, error) {
	if task.Risk(p.Risk).Rank() > plans.MaxRunnableRisk.Rank() {
		return signing.Command{}, refuse(CodeRiskNotAllowed)
	}
	if tg.Adapter != "" {
		// An adapter in the plan needs an adapter version the plan does not carry yet (host facts, NEXT-018).
		return signing.Command{}, refuse(CodeAdapterUnsupp)
	}
	canon, err := tx.TaskCanonical(ctx, p)
	if err != nil {
		return signing.Command{}, err
	}
	def, err := s.comp.Compile(canon, task.FormatJSON)
	if err != nil || def.Digest != p.TaskDigest {
		return signing.Command{}, &Refusal{Code: CodePlanStale, Reasons: []string{string(plans.ReasonTaskDigestMismatch)}}
	}
	var step *task.Step
	for i := range def.Task.Steps {
		if def.Task.Steps[i].ID == req.StepID {
			step = &def.Task.Steps[i]
		}
	}
	if step == nil {
		return signing.Command{}, refuse(CodeStepNotFound)
	}
	// Params that depend on another step's output, and steps behind a condition, cannot be decided before a run exists.
	if step.When != nil {
		return signing.Command{}, refuse(CodeRuntimeParams)
	}
	for _, v := range step.With {
		if v.Ref != nil && v.Ref.IsOutput() {
			return signing.Command{}, refuse(CodeRuntimeParams)
		}
	}
	if ok, _ := s.avail([]string{step.Action}); !ok {
		return signing.Command{}, refuse(CodeActionUnsupp)
	}
	contract, ok := s.reg.Lookup(step.Action, step.Version)
	if !ok {
		return signing.Command{}, refuse(CodeActionUnsupp)
	}
	if contract.Risk.Rank() > plans.MaxRunnableRisk.Rank() {
		return signing.Command{}, refuse(CodeRiskNotAllowed)
	}
	params := make(map[string]any, len(step.With))
	for name, v := range step.With {
		switch {
		case v.Ref == nil:
			params[name] = v.Literal
		default:
			val, ok := p.Inputs[v.Ref.Input]
			if !ok {
				return signing.Command{}, &Refusal{Code: CodePlanStale, Reasons: []string{string(plans.ReasonIntegrity)}}
			}
			params[name] = val
		}
	}
	digest, err := signing.ParamsDigestOf(params)
	if err != nil {
		return signing.Command{}, &Refusal{Code: CodePlanStale, Reasons: []string{string(plans.ReasonIntegrity)}}
	}
	nonce, err := signing.NewNonce()
	if err != nil {
		return signing.Command{}, err
	}
	exp := now.Add(s.cfg.TTL)
	if p.ExpiresAt.Before(exp) {
		exp = p.ExpiresAt.UTC().Truncate(time.Second)
	}
	timeout := int64(contract.Timeout / time.Second)
	if timeout < 1 {
		timeout = 1
	}
	return signing.Command{
		ProtocolVersion: signing.ProtocolVersion, CommandID: req.CommandID, StepID: step.ID, AgentID: &agentID, HostID: req.HostID,
		ActionID: step.Action, ActionVersion: int64(step.Version), Params: params, ParamsDigest: digest,
		PlanID: p.ID, PlanDigest: p.Digest, PolicyRevision: tg.PolicyRev, IssuedAt: now, ExpiresAt: exp, Nonce: nonce,
		ApprovalClass: signing.ApprovalD0, TimeoutSeconds: timeout,
	}, nil
}

// SignCancel signs a cancel for a journalled command. A cancel can be requested after the command expired (the
// agent may still be running it), and again after an earlier cancel expired; a repeat inside the validity of the
// previous one with the same reason returns the stored envelope.
func (s *Service) SignCancel(ctx context.Context, req CancelRequest) (Response, error) {
	if !plans.IsUUID(req.CommandID) {
		return Response{}, refuse(CodeInvalidRequest)
	}
	allowed := false
	for _, r := range AllowedCancelReasons {
		allowed = allowed || r == req.ReasonCode
	}
	if !allowed {
		return Response{}, refuse(CodeReasonNotAllowed)
	}
	var out Response
	err := s.st.InTx(ctx, func(tx Tx) error {
		now := s.now()
		j, found, err := tx.Journal(ctx, req.CommandID)
		if err != nil {
			return err
		}
		if !found {
			return refuse(CodeUnknownCommand)
		}
		if prev, ok, err := tx.LatestCancel(ctx, req.CommandID); err != nil {
			return err
		} else if ok && prev.ReasonCode == req.ReasonCode && now.Before(prev.ExpiresAt) {
			out = Response{Envelope: prev.Envelope, Signature: prev.Signature, KeyID: prev.KeyID, ExpiresAt: prev.ExpiresAt, Replay: true}
			return nil
		}
		orig, err := signing.ParseCommand(j.Envelope)
		if err != nil {
			return err
		}
		nonce, err := signing.NewNonce()
		if err != nil {
			return err
		}
		c := signing.Cancel{ProtocolVersion: signing.ProtocolVersion, CommandID: j.CommandID, HostID: j.HostID, AgentID: orig.AgentID,
			ReasonCode: req.ReasonCode, IssuedAt: now, ExpiresAt: now.Add(s.cfg.TTL), Nonce: nonce}
		signed, err := s.sig.SignCancel(c)
		if err != nil {
			return err
		}
		e := CancelEntry{CommandID: c.CommandID, HostID: c.HostID, ReasonCode: c.ReasonCode, Nonce: c.Nonce, Envelope: signed.Envelope,
			EnvelopeDigest: signing.Digest(signed.Envelope), Signature: signed.Signature, KeyID: signed.KeyID, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt}
		if err := tx.InsertCancel(ctx, e); err != nil {
			return err
		}
		out = Response{Envelope: signed.Envelope, Signature: signed.Signature, KeyID: signed.KeyID, ExpiresAt: c.ExpiresAt}
		return nil
	})
	if err != nil {
		return Response{}, err
	}
	return out, nil
}
