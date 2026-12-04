// Package gwtest holds in-memory fakes of the gateway's two external dependencies for tests of the gateway, the agent
// transport and the end-to-end suites: FakeState is the reference model of agent_connections (the SQL implementation in
// internal/gateway/sqlstore is tested against a real PostgreSQL), FakeChecker answers like revocation.Checker from a table a
// test edits. Test support only: no production binary imports it.
package gwtest

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

// Row is the observable state of one agent.
type Row struct {
	Epoch       uint64
	Open        bool
	Frozen      bool
	Instance    string
	Boot        string
	CloseReason string
	RejectWhy   string
	Closes      []string
	Rejects     []string
	Heartbeats  int
	Opens       int
	FrozenWhy   string // duplicate_stream | key_conflict
	Key         string // key fingerprint of the current stream
	Probe       string // last probe outcome
	// ActionCapabilities is the set stored by the latest accepted Hello (nil until one); a later Hello replaces it (issue #97).
	ActionCapabilities []string

	nonce   [32]byte
	contact time.Time
}

// FakeState implements server.State in memory with the semantics of migration 00013 and internal/gateway/sqlstore.
type FakeState struct {
	mu   sync.Mutex
	rows map[string]*Row
}

var _ server.State = (*FakeState)(nil)

// NewState returns an empty FakeState.
func NewState() *FakeState { return &FakeState{rows: map[string]*Row{}} }

func (f *FakeState) row(id string) *Row {
	r := f.rows[id]
	if r == nil {
		r = &Row{}
		f.rows[id] = r
	}
	return r
}

// Open implements server.State.
func (f *FakeState) Open(_ context.Context, p server.OpenParams) (server.OpenResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.row(p.AgentID)
	if r.Epoch > 0 && r.nonce == p.NonceDigest {
		r.Rejects = append(r.Rejects, "nonce_reuse")
		r.RejectWhy = "nonce_reuse"
		return server.OpenResult{}, server.ErrNonceReused
	}
	live := r.Open && time.Since(r.contact) < p.OfflineAfter
	freeze := func(why string, err error) (server.OpenResult, error) {
		r.Frozen = true
		if r.FrozenWhy == "" {
			r.FrozenWhy = why
		}
		r.Rejects = append(r.Rejects, why)
		r.RejectWhy = why
		if p.Probe != nil {
			r.Probe = string(p.Probe.Outcome)
		}
		return server.OpenResult{}, err
	}
	probe := ""
	if live {
		switch {
		case r.Key == "" || r.Key != p.KeyFingerprint:
			return freeze("key_conflict", server.ErrKeyConflict)
		case r.Boot == p.BootID:
		case p.Probe == nil, p.Probe.Outcome == server.ProbeDead && (p.Probe.Epoch != r.Epoch || p.Probe.InstanceID != r.Instance):
			return server.OpenResult{}, &server.ProbeNeeded{Epoch: r.Epoch, InstanceID: r.Instance}
		case p.Probe.Outcome == server.ProbeDead:
			probe = string(server.ProbeDead)
		default:
			return freeze("duplicate_stream", server.ErrDuplicate)
		}
	}
	if probe != "" {
		r.Probe = probe
	}
	res := server.OpenResult{BootChanged: r.Boot != "" && r.Boot != p.BootID, TookOver: live}
	r.Epoch++
	r.Opens++
	r.ActionCapabilities = append([]string{}, p.ActionCapabilities...)
	r.Open, r.Instance, r.Boot, r.Key, r.nonce, r.contact = true, p.InstanceID, p.BootID, p.KeyFingerprint, p.NonceDigest, time.Now()
	res.Epoch, res.Frozen = r.Epoch, r.Frozen
	return res, nil
}

func owner(r *Row, epoch uint64, inst string) bool {
	return r != nil && r.Open && r.Epoch == epoch && r.Instance == inst
}

// Heartbeat implements server.State.
func (f *FakeState) Heartbeat(_ context.Context, id string, epoch uint64, inst string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.rows[id]
	if !owner(r, epoch, inst) {
		return false, server.ErrFenced
	}
	r.contact = time.Now()
	r.Heartbeats++
	return r.Frozen, nil
}

// Check implements server.State.
func (f *FakeState) Check(_ context.Context, id string, epoch uint64, inst string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.rows[id]
	if !owner(r, epoch, inst) {
		return false, server.ErrFenced
	}
	return r.Frozen, nil
}

// Close implements server.State.
func (f *FakeState) Close(_ context.Context, id string, epoch uint64, inst string, reason server.CloseReason) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.rows[id]
	if !owner(r, epoch, inst) {
		return server.ErrFenced
	}
	r.Open = false
	r.CloseReason = string(reason)
	r.Closes = append(r.Closes, string(reason))
	return nil
}

// Reject implements server.State.
func (f *FakeState) Reject(_ context.Context, id, _ string, reason server.RejectReason) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.row(id)
	r.RejectWhy = string(reason)
	r.Rejects = append(r.Rejects, string(reason))
	return nil
}

// Release implements server.State.
func (f *FakeState) Release(_ context.Context, inst string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.rows {
		if r.Open && r.Instance == inst {
			r.Open = false
			r.CloseReason = "gateway_shutdown"
			n++
		}
	}
	return n, nil
}

// Snapshot copies one agent's row (zero Row for an unknown agent).
func (f *FakeState) Snapshot(id string) Row {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.rows[id]
	if r == nil {
		return Row{}
	}
	c := *r
	c.Closes = append([]string(nil), r.Closes...)
	c.Rejects = append([]string(nil), r.Rejects...)
	return c
}

// ClearFreeze is what the hub's operator action does (here without the live-stream check, which the hub's store makes).
func (f *FakeState) ClearFreeze(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.row(id)
	r.Frozen, r.FrozenWhy = false, ""
}

// FakeChecker implements server.Checker from a table.
type FakeChecker struct {
	mu      sync.Mutex
	status  map[string]revocation.Status // by serial; absent = Good
	hostOf  map[string]string            // by agent id
	hostSt  string
	failing bool
	lookups int
}

var _ server.Checker = (*FakeChecker)(nil)

// NewChecker returns a checker where every certificate is Good and the host state is active; hosts maps agent id to host id.
func NewChecker(hosts map[string]string) *FakeChecker {
	h := map[string]string{}
	for k, v := range hosts {
		h[k] = v
	}
	return &FakeChecker{status: map[string]revocation.Status{}, hostOf: h, hostSt: "active"}
}

// Set changes the verdict for a certificate serial.
func (c *FakeChecker) Set(serial string, s revocation.Status) {
	c.mu.Lock()
	c.status[serial] = s
	c.mu.Unlock()
}

// SetHost changes the host id the registry reports for an agent (a certificate that names another host than the registry).
func (c *FakeChecker) SetHost(agentID, hostID string) {
	c.mu.Lock()
	c.hostOf[agentID] = hostID
	c.mu.Unlock()
}

// Fail makes every lookup return an error (a registry outage).
func (c *FakeChecker) Fail(v bool) { c.mu.Lock(); c.failing = v; c.mu.Unlock() }

// SetHostState changes the host state reported for every agent.
func (c *FakeChecker) SetHostState(s string) { c.mu.Lock(); c.hostSt = s; c.mu.Unlock() }

// Lookups is the number of lookups so far.
func (c *FakeChecker) Lookups() int { c.mu.Lock(); defer c.mu.Unlock(); return c.lookups }

// Lookup implements server.Checker.
func (c *FakeChecker) Lookup(_ context.Context, _, serial, agentID string) (revocation.Result, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lookups++
	if c.failing {
		return revocation.Result{}, errors.New("database down")
	}
	st, ok := c.status[serial]
	if !ok {
		st = revocation.Good
	}
	return revocation.Result{Status: st, AgentID: agentID, HostID: c.hostOf[agentID], HostState: c.hostSt}, nil
}
