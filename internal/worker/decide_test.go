package worker

import (
	"testing"
	"time"
)

var t0 = time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)

// host builds a running host run of n steps whose current step is cur with the given states and command.
func host(n, cur int, stepState string, c *CmdView) HostView {
	h := HostView{ID: "h", State: "running", CurrentStep: cur, StepCount: n}
	for i := 0; i < n; i++ {
		sv := StepView{ID: "s" + string(rune('0'+i)), Index: i, State: "pending"}
		if i < cur {
			sv.State = "succeeded"
		}
		if i == cur {
			sv.State, sv.Cmd = stepState, c
		}
		h.Steps = append(h.Steps, sv)
	}
	return h
}

func cmd(status string) *CmdView {
	return &CmdView{ID: "c", Status: status, ExpiresAt: t0.Add(time.Minute), DeadlineAt: t0.Add(time.Hour)}
}

func TestDecideTable(t *testing.T) {
	t.Parallel()
	exp := cmd("offered")
	exp.ExpiresAt = t0.Add(-time.Hour)
	expReady := *exp
	expReady.Status = "ready"
	lostAck := *exp
	lostAck.Status = "acked"
	lateRun := cmd("running")
	lateRun.DeadlineAt = t0.Add(-time.Second)
	withReason := func(s, r string) *CmdView { c := cmd(s); c.Reason = r; return c }
	for _, tc := range []struct {
		name   string
		h      HostView
		cancel bool
		want   func(Action) string // "" = ok
	}{
		{"offered, valid: nothing", host(2, 0, "ready", cmd("offered")), false, func(a Action) string {
			if a != (Action{}) {
				return "expected no action"
			}
			return ""
		}},
		{"running command syncs the step", host(2, 0, "ready", cmd("running")), false, func(a Action) string {
			if a.Step == nil || a.Step.Path[0] != "running" || a.Finish != nil {
				return "step must go running"
			}
			return ""
		}},
		{"first step succeeded: advance, next not signed here", host(2, 0, "ready", cmd("succeeded")), false, func(a Action) string {
			if !a.Advance || a.Finish != nil || len(a.Step.Path) != 2 {
				return "advance with ready->running->succeeded"
			}
			return ""
		}},
		{"last step succeeded: host succeeded", host(2, 1, "running", cmd("succeeded")), false, func(a Action) string {
			if a.Advance || a.Finish == nil || a.Finish.State != "succeeded" {
				return "host succeeded"
			}
			return ""
		}},
		{"success after a cancel request: later steps are not started", host(2, 0, "running", cmd("succeeded")), true, func(a Action) string {
			if a.Advance || a.Finish == nil || a.Finish.State != "cancelled" {
				return "host cancelled"
			}
			return ""
		}},
		{"failed: stop on failure with the agent's code", host(3, 0, "running", withReason("failed", "action_error")), false, func(a Action) string {
			if a.Finish == nil || a.Finish.State != "failed" || a.Finish.Reason != "action_error" || a.Advance || a.Step.Path[0] != "failed" {
				return "failed/action_error"
			}
			return ""
		}},
		{"rejected: failed with the rejection code, no retry", host(2, 0, "ready", withReason("rejected", "replay")), false, func(a Action) string {
			if a.Finish == nil || a.Finish.State != "failed" || a.Finish.Reason != "replay" {
				return "failed/replay"
			}
			return ""
		}},
		{"agent unknown: host unknown, never success", host(2, 0, "running", withReason("unknown", "agent_restarted")), false, func(a Action) string {
			if a.Finish == nil || a.Finish.State != "unknown" || a.Advance {
				return "unknown"
			}
			return ""
		}},
		{"undelivered past expiry: failed, not unknown", host(1, 0, "ready", exp), false, func(a Action) string {
			if a.Command == nil || a.Command.To != "expired" || a.Command.Reason != ReasonExpiredUndelivered || a.Finish == nil {
				return "expire + finish"
			}
			if a.Step.Path[0] != "failed" || a.Finish.State != "failed" {
				return "step failed"
			}
			return ""
		}},
		{"ready past expiry", host(1, 0, "ready", &expReady), false, func(a Action) string {
			if a.Command == nil || a.Command.From != "ready" || a.Command.To != "expired" {
				return "ready expires"
			}
			return ""
		}},
		{"acked, never started, past expiry: unknown", host(1, 0, "ready", &lostAck), false, func(a Action) string {
			if a.Command == nil || a.Command.To != "unknown" || a.Finish == nil || a.Finish.State != "unknown" {
				return "unknown"
			}
			return ""
		}},
		{"running past its deadline: unknown", host(1, 0, "running", lateRun), false, func(a Action) string {
			if a.Command == nil || a.Command.To != "unknown" || a.Command.Reason != ReasonResultTimeout || a.Finish.State != "unknown" {
				return "result_timeout"
			}
			return ""
		}},
		{"cancel: ready command is cancelled and never offered", host(2, 0, "ready", cmd("ready")), true, func(a Action) string {
			if a.Command == nil || a.Command.To != "cancelled" || a.Finish == nil || a.Finish.State != "cancelled" {
				return "cancel ready"
			}
			return ""
		}},
		{"cancel: running command needs a signed cancel", host(2, 0, "running", cmd("running")), true, func(a Action) string {
			if a.SignCancel != "c" || a.Finish != nil || a.Command != nil {
				return "sign cancel, wait for the agent's result"
			}
			return ""
		}},
		{"cancel: a valid stored cancel is not signed again", host(1, 0, "running", &CmdView{ID: "c", Status: "running", ExpiresAt: t0.Add(time.Minute),
			DeadlineAt: t0.Add(time.Hour), HasCancel: true, CancelExpiresAt: t0.Add(time.Minute)}), true, func(a Action) string {
			if a.SignCancel != "" {
				return "no new cancel"
			}
			return ""
		}},
		{"cancel: an expiring stored cancel is renewed", host(1, 0, "running", &CmdView{ID: "c", Status: "acked", ExpiresAt: t0.Add(time.Minute),
			HasCancel: true, CancelExpiresAt: t0.Add(5 * time.Second)}), true, func(a Action) string {
			if a.SignCancel != "c" {
				return "renew"
			}
			return ""
		}},
		{"cancel: agent result cancelled", host(2, 0, "running", withReason("cancelled", "cancelled")), true, func(a Action) string {
			if a.Finish == nil || a.Finish.State != "cancelled" || a.Step.Path[0] != "cancelled" {
				return "cancelled"
			}
			return ""
		}},
		{"cancel: pending step is cancelled", host(2, 1, "pending", nil), true, func(a Action) string {
			if a.Finish == nil || a.Finish.State != "cancelled" || a.Step == nil {
				return "cancel pending"
			}
			return ""
		}},
		{"pending step without a cancel is the claim loop's", host(2, 1, "pending", nil), false, func(a Action) string {
			if a != (Action{}) {
				return "nothing"
			}
			return ""
		}},
		{"queued host run with a cancel", HostView{ID: "h", State: "queued", StepCount: 1, Steps: []StepView{{ID: "s", State: "pending"}}}, true, func(a Action) string {
			if a.Finish == nil || a.Finish.State != "cancelled" {
				return "cancel queued"
			}
			return ""
		}},
	} {
		if msg := tc.want(Decide(tc.h, tc.cancel, t0, DefaultGrace)); msg != "" {
			t.Errorf("%s: %s", tc.name, msg)
		}
	}
}

func TestGraceKeepsACommandInsideTheAgentsSkew(t *testing.T) {
	t.Parallel()
	c := cmd("offered")
	c.ExpiresAt = t0.Add(-10 * time.Second) // expired 10 s ago, within the 30 s grace
	if a := Decide(host(1, 0, "ready", c), false, t0, DefaultGrace); a.Command != nil {
		t.Fatal("declared expired inside the grace")
	}
}
