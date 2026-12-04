package labkit

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TwoStepDoc is a custom task (Sakura Task v1) of two plain simulator.echo steps.
func TwoStepDoc(slug string) string {
	return fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":%q,"version":1,"name":"Lab two-step echo"},`+
		`"steps":[{"id":"one","action":"sakura.simulator.echo","version":1,"with":{"message":"first"}},`+
		`{"id":"two","action":"sakura.simulator.echo","version":1,"with":{"message":"second"}}]}`, slug)
}

// Publish imports the task document as a draft and publishes it (needs a fresh password confirmation; this calls Reauth).
func (c *Client) Publish(ctx context.Context, doc string) error {
	if err := c.Reauth(ctx); err != nil {
		return err
	}
	r, err := c.Must(ctx, "POST", "/api/v1/task-drafts", map[string]string{"format": "json", "source": doc}, 201)
	if err != nil {
		return err
	}
	var d struct {
		ID string `json:"id"`
	}
	if err := r.JSON(&d); err != nil || d.ID == "" {
		return errors.New("draft: no id")
	}
	etag := r.Header.Get("ETag")
	res, err := c.Do(ctx, "POST", "/api/v1/task-drafts/"+d.ID+"/publish", nil, "If-Match", etag)
	if err != nil {
		return err
	}
	if res.Code != 201 {
		return fmt.Errorf("publish: %s", res)
	}
	return nil
}

// CreatePlan plans slug@1 for the hosts and returns the plan id (the raw answer when it is refused).
func (c *Client) CreatePlan(ctx context.Context, slug string, hostIDs []string) (string, Resp, error) {
	return c.CreatePlanVersion(ctx, slug, 1, hostIDs)
}

// CreatePlanVersion is CreatePlan for an explicit task version (linux-resources runs as version 2, NEXT-030).
func (c *Client) CreatePlanVersion(ctx context.Context, slug string, version int, hostIDs []string) (string, Resp, error) {
	r, err := c.Do(ctx, "POST", "/api/v1/plans", map[string]any{"task_slug": slug, "task_version": version, "targets": map[string]any{"host_ids": hostIDs}})
	if err != nil || r.Code != 201 {
		return "", r, err
	}
	var p struct {
		ID string `json:"id"`
	}
	err = r.JSON(&p)
	return p.ID, r, err
}

// StartRun queues a run of the plan (Idempotency-Key fresh) and returns its id.
func (c *Client) StartRun(ctx context.Context, planID string) (string, Resp, error) {
	r, err := c.Do(ctx, "POST", "/api/v1/plans/"+planID+"/runs", nil, "Idempotency-Key", "lab-"+UUID())
	if err != nil || r.Code != 201 {
		return "", r, err
	}
	var run struct {
		ID string `json:"id"`
	}
	err = r.JSON(&run)
	return run.ID, r, err
}

// RunView is the part of GET /runs/{id} the lab reads.
type RunView struct {
	ID        string        `json:"id"`
	State     string        `json:"state"`
	HostRuns  []HostRunView `json:"host_runs"`
	StartedAt string        `json:"started_at"`
}

// StepResultView is the typed result of a step (NEXT-022). Outputs are strings, float64 (JSON numbers) or bools.
type StepResultView struct {
	Outcome     string         `json:"outcome"`
	Effect      string         `json:"effect"`
	Code        string         `json:"code"`
	Rejected    string         `json:"rejected"`
	ObservedAt  string         `json:"observed_at"`
	ReceivedAt  string         `json:"received_at"`
	Outputs     map[string]any `json:"outputs"`
	HubMeasured *struct {
		OfferToAckMs *int64 `json:"offer_to_ack_ms"`
	} `json:"hub_measured"`
}

// HostRunView is one host run.
type HostRunView struct {
	HostID string `json:"host_id"`
	State  string `json:"state"`
	Reason string `json:"reason"`
	Steps  []struct {
		StepID  string `json:"step_id"`
		State   string `json:"state"`
		Reason  string `json:"reason"`
		Command *struct {
			ID     string `json:"command_id"`
			Status string `json:"status"`
			Reason string `json:"reason"`
		} `json:"command"`
		Result *StepResultView `json:"result"`
	} `json:"steps"`
}

// IsTerminalRun reports whether the run state is final.
func IsTerminalRun(s string) bool {
	switch s {
	case "succeeded", "failed", "partial", "cancelled":
		return true
	}
	return false
}

// GetRun reads the run.
func (c *Client) GetRun(ctx context.Context, id string) (RunView, error) {
	var v RunView
	r, err := c.Must(ctx, "GET", "/api/v1/runs/"+id, nil, 200)
	if err != nil {
		return v, err
	}
	return v, r.JSON(&v)
}

// WaitRun polls until the run is terminal or the bound passes; it returns the last view either way.
func (c *Client) WaitRun(ctx context.Context, id string, bound time.Duration) (RunView, error) {
	deadline := time.Now().Add(bound)
	var v RunView
	for {
		var err error
		if v, err = c.GetRun(ctx, id); err != nil {
			return v, err
		}
		if IsTerminalRun(v.State) {
			return v, nil
		}
		if time.Now().After(deadline) {
			return v, fmt.Errorf("run %s still %s after %s", id, v.State, bound)
		}
		select {
		case <-ctx.Done():
			return v, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// Connection is what the hub's API says about the gateway connection of the host's active (or newest) identity.
type Connection struct {
	Status          string
	Epoch           int64
	LastCloseReason string
	AgentID         string
	IdentityState   string
}

// AgentConnection reads GET /hosts/{id}/agent and returns the newest identity's view.
func (c *Client) AgentConnection(ctx context.Context, hostID string) (Connection, error) {
	var out Connection
	r, err := c.Must(ctx, "GET", "/api/v1/hosts/"+hostID+"/agent", nil, 200)
	if err != nil {
		return out, err
	}
	var v struct {
		Identities []struct {
			Identity struct {
				AgentID string `json:"agent_id"`
				State   string `json:"state"`
			} `json:"identity"`
			Connection *struct {
				Status          string `json:"status"`
				Epoch           int64  `json:"epoch"`
				LastCloseReason string `json:"last_close_reason"`
			} `json:"connection"`
		} `json:"identities"`
	}
	if err := r.JSON(&v); err != nil {
		return out, err
	}
	if len(v.Identities) == 0 {
		return out, errors.New("no identity")
	}
	i := v.Identities[0]
	out.AgentID, out.IdentityState = i.Identity.AgentID, i.Identity.State
	if i.Connection != nil {
		out.Status, out.Epoch, out.LastCloseReason = i.Connection.Status, i.Connection.Epoch, i.Connection.LastCloseReason
	}
	return out, nil
}

// WaitConnection polls until pred holds for the host's connection.
func (c *Client) WaitConnection(ctx context.Context, hostID string, bound time.Duration, pred func(Connection) bool) (Connection, error) {
	deadline := time.Now().Add(bound)
	var cn Connection
	for {
		var err error
		if cn, err = c.AgentConnection(ctx, hostID); err == nil && pred(cn) {
			return cn, nil
		}
		if time.Now().After(deadline) {
			return cn, fmt.Errorf("host %s: connection %q (epoch %d) did not reach the wanted state in %s", hostID, cn.Status, cn.Epoch, bound)
		}
		select {
		case <-ctx.Done():
			return cn, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Online is a predicate for WaitConnection.
func Online(c Connection) bool { return c.Status == "online" }

// WaitOnline waits until every node's connection is online.
func (l *Lab) WaitOnline(ctx context.Context, admin *Client, nodes []Node, bound time.Duration) error {
	var missing []string
	deadline := time.Now().Add(bound)
	for _, n := range nodes {
		left := time.Until(deadline)
		if left < time.Second {
			left = time.Second
		}
		if _, err := admin.WaitConnection(ctx, n.HostID, left, Online); err != nil {
			missing = append(missing, n.Alias)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("agents not online: %s", strings.Join(missing, ", "))
	}
	return nil
}
