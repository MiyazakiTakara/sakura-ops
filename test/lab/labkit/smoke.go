package labkit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// SmokeResult is what one smoke run measured.
type SmokeResult struct {
	Slug     string
	RunID    string
	Hosts    int
	Duration time.Duration
}

// Smoke is the lab's minimal end-to-end scenario through the public API only: the administrator publishes a custom two-step
// simulator task, the lab operator plans it for the lab hosts that run real agent processes and starts a run, and the run must
// reach "succeeded" on every host with both steps and both commands succeeded.
func (l *Lab) Smoke(ctx context.Context, out io.Writer, bound time.Duration) (SmokeResult, error) {
	res := SmokeResult{Slug: "lab-smoke-" + strings.ToLower(UUID()[:8])}
	nodes, err := l.Nodes("agents")
	if err != nil {
		return res, err
	}
	if len(nodes) == 0 {
		return res, errors.New("the lab has no real agents (up -agents N with N >= 1)")
	}
	admin, err := l.AdminClient(ctx)
	if err != nil {
		return res, err
	}
	op, err := l.OperatorClient(ctx)
	if err != nil {
		return res, err
	}
	if err := l.WaitOnline(ctx, admin, nodes, 30*time.Second); err != nil {
		return res, err
	}
	fmt.Fprintf(out, "publish %s (two steps)\n", res.Slug)
	if err := admin.Publish(ctx, TwoStepDoc(res.Slug)); err != nil {
		return res, err
	}
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.HostID
	}
	planID, r, err := op.CreatePlan(ctx, res.Slug, ids)
	if err != nil {
		return res, err
	}
	if planID == "" {
		return res, fmt.Errorf("plan refused: %s", r)
	}
	start := time.Now()
	if res.RunID, r, err = op.StartRun(ctx, planID); err != nil {
		return res, err
	}
	if res.RunID == "" {
		return res, fmt.Errorf("run refused: %s", r)
	}
	v, err := op.WaitRun(ctx, res.RunID, bound)
	res.Duration = time.Since(start)
	if err != nil {
		return res, err
	}
	if v.State != "succeeded" {
		return res, fmt.Errorf("run %s ended %s: %+v", v.ID, v.State, v.HostRuns)
	}
	if len(v.HostRuns) != len(nodes) {
		return res, fmt.Errorf("run has %d host runs, want %d", len(v.HostRuns), len(nodes))
	}
	for _, h := range v.HostRuns {
		if h.State != "succeeded" || len(h.Steps) != 2 {
			return res, fmt.Errorf("host run %s: %s with %d steps", h.HostID, h.State, len(h.Steps))
		}
		for _, s := range h.Steps {
			if s.State != "succeeded" || s.Command == nil || s.Command.Status != "succeeded" {
				return res, fmt.Errorf("host run %s step %s: %s", h.HostID, s.StepID, s.State)
			}
		}
	}
	res.Hosts = len(nodes)
	fmt.Fprintf(out, "run %s succeeded on %d host(s), 2 steps each, in %s\n", res.RunID, res.Hosts, res.Duration.Round(time.Millisecond))
	return res, nil
}
