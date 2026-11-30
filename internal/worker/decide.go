package worker

import "time"

// The decision of the reconciler (NEXT-018b): given what the database says about one host run, its current step and that
// step's command, what must the worker do? It is a pure function so that every row of the tables in docs/dev/runs.md is a
// unit test. The store applies the answer in one transaction under the run, host-run and command row locks.

// CmdView is a command as the worker sees it (never the signed bytes).
type CmdView struct {
	ID              string
	Status          string
	Reason          string
	ExpiresAt       time.Time
	DeadlineAt      time.Time // zero until the agent reported `started`
	HasCancel       bool      // a signed cancel is stored
	CancelExpiresAt time.Time
}

// StepView is a step run with its command, if it has one.
type StepView struct {
	ID    string
	Index int
	State string
	Cmd   *CmdView
}

// HostView is a host run with its steps in order.
type HostView struct {
	ID          string
	State       string
	CurrentStep int
	StepCount   int
	Steps       []StepView
}

// CommandMove is a transition of a command that the worker owns (time-based and cancel-before-offer).
type CommandMove struct{ ID, From, To, Reason string }

// StepMove moves the current step along a path (each state is one UPDATE; the trigger allows ready -> running -> succeeded).
type StepMove struct {
	ID     string
	Path   []string
	Reason string // set on the last state
}

// Finish ends the host run; its unstarted steps become `cancelled` (reason host_run_<state>).
type Finish struct{ State, Reason string }

// Action is the decision for one host run. The zero value means "nothing to do".
type Action struct {
	Command *CommandMove
	Step    *StepMove
	Advance bool    // current_step + 1; the next step stays `pending` and the claim loop signs it (fence + 1)
	Finish  *Finish // the host run ends
	// SignCancel is the id of a command that needs a (new) signed cancel; it is done outside the transaction.
	SignCancel string
}

// Constants of the reconciler.
const (
	// DefaultGrace is added to a command's expires_at before it is declared expired (undelivered) or lost (acknowledged but
	// never started): the agent's clock skew is at most 30 s (signing.MaxSkew).
	DefaultGrace = 30 * time.Second
	// CancelRenewal is how long before a stored cancel expires a new one is signed.
	CancelRenewal = 20 * time.Second
	// Stable reasons.
	ReasonExpiredUndelivered = "command_expired_undelivered"
	ReasonResultMissing      = "result_missing"
	ReasonResultTimeout      = "result_timeout"
	ReasonRunCancelled       = "run_cancelled"
)

func terminalCommand(s string) bool {
	switch s {
	case "succeeded", "failed", "rejected", "expired", "cancelled", "unknown":
		return true
	}
	return false
}

// Decide is the reconciler's rule set. cancel says the run has a cancel request.
func Decide(h HostView, cancel bool, now time.Time, grace time.Duration) Action {
	var a Action
	if h.State == "queued" {
		if cancel {
			a.Finish = &Finish{State: "cancelled", Reason: ReasonRunCancelled}
		}
		return a
	}
	if h.State != "running" || h.CurrentStep < 0 || h.CurrentStep >= len(h.Steps) {
		return a
	}
	cur := h.Steps[h.CurrentStep]
	switch cur.State {
	case "pending", "signing":
		// No command was stored yet. Without a cancel this is the claim loop's work; with one the step never starts (a command
		// that the signer signed in the meantime was never stored, so it is never delivered).
		if cancel {
			a.Step = &StepMove{ID: cur.ID, Path: []string{"cancelled"}, Reason: ReasonRunCancelled}
			a.Finish = &Finish{State: "cancelled", Reason: ReasonRunCancelled}
		}
		return a
	case "ready", "running":
	default:
		return a
	}
	c := cur.Cmd
	if c == nil {
		return a
	}
	status, reason := c.Status, c.Reason
	move := func(to, why string) {
		a.Command = &CommandMove{ID: c.ID, From: status, To: to, Reason: why}
		status, reason = to, why
	}
	switch {
	case status == "ready" && cancel:
		move("cancelled", ReasonRunCancelled) // never offered, never will be
	case (status == "ready" || status == "offered") && c.ExpiresAt.Add(grace).Before(now):
		// D0: a command that was not acknowledged by its expiry is a failed step, not an unknown one.
		move("expired", ReasonExpiredUndelivered)
	case status == "acked" && c.ExpiresAt.Add(grace).Before(now):
		move("unknown", ReasonResultMissing)
	case status == "running" && !c.DeadlineAt.IsZero() && c.DeadlineAt.Before(now):
		move("unknown", ReasonResultTimeout)
	}
	if !terminalCommand(status) {
		if status == "running" && cur.State == "ready" {
			a.Step = &StepMove{ID: cur.ID, Path: []string{"running"}}
		}
		if cancel && status != "ready" && (!c.HasCancel || c.CancelExpiresAt.Before(now.Add(CancelRenewal))) {
			a.SignCancel = c.ID
		}
		return a
	}
	last := cur.Index == h.StepCount-1
	stepReason := reason
	switch status {
	case "succeeded":
		path := []string{"succeeded"}
		if cur.State == "ready" {
			path = []string{"running", "succeeded"}
		}
		a.Step = &StepMove{ID: cur.ID, Path: path}
		switch {
		case last:
			a.Finish = &Finish{State: "succeeded"}
		case cancel:
			a.Finish = &Finish{State: "cancelled", Reason: ReasonRunCancelled}
		default:
			a.Advance = true
		}
	case "cancelled":
		if stepReason == "" {
			stepReason = ReasonRunCancelled
		}
		a.Step = &StepMove{ID: cur.ID, Path: []string{"cancelled"}, Reason: stepReason}
		a.Finish = &Finish{State: "cancelled", Reason: stepReason}
	case "unknown":
		if stepReason == "" {
			stepReason = "agent_reported_unknown"
		}
		a.Step = &StepMove{ID: cur.ID, Path: []string{"unknown"}, Reason: stepReason}
		a.Finish = &Finish{State: "unknown", Reason: stepReason}
	default: // failed, rejected, expired
		if stepReason == "" {
			stepReason = "command_" + status
		}
		a.Step = &StepMove{ID: cur.ID, Path: []string{"failed"}, Reason: stepReason}
		a.Finish = &Finish{State: "failed", Reason: stepReason}
	}
	return a
}
