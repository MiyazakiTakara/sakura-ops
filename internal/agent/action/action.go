// Package action is the agent's compiled-in action registry. An action is a typed Go implementation bound to the
// shared task.ActionContract (the same contract table the hub compiles tasks against). Nothing here runs a shell,
// starts a process or writes a file: the only implementation shipped in P06 is the simulator. Real adapters
// (NEXT-018, P10) are added here by the change that ships and tests them.
package action

import (
	"context"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Outputs is the typed result of an action: string, int64 or bool values named by the contract's outputs.
type Outputs map[string]any

// Impl executes one action. It must honour ctx (deadline and cancellation) and must not retain params.
type Impl interface {
	Run(ctx context.Context, params map[string]any, now time.Time) (Outputs, error)
}

// ImplFunc adapts a function to Impl.
type ImplFunc func(ctx context.Context, params map[string]any, now time.Time) (Outputs, error)

// Run implements Impl.
func (f ImplFunc) Run(ctx context.Context, params map[string]any, now time.Time) (Outputs, error) {
	return f(ctx, params, now)
}

// Entry binds a contract to an implementation and the adapter that provides it.
type Entry struct {
	Contract       task.ActionContract
	AdapterID      string // must be one of Contract.Adapters
	AdapterVersion string
	Impl           Impl
}

type key struct {
	id string
	v  int
}

// Registry is an immutable set of entries.
type Registry struct{ m map[key]Entry }

// New validates and copies entries.
func New(entries ...Entry) (Registry, error) {
	r := Registry{m: map[key]Entry{}}
	for _, e := range entries {
		if e.Impl == nil || e.AdapterVersion == "" {
			return Registry{}, fmt.Errorf("action %s: implementation and adapter version are required", e.Contract.ID)
		}
		ok := false
		for _, a := range e.Contract.Adapters {
			ok = ok || a == e.AdapterID
		}
		if !ok {
			return Registry{}, fmt.Errorf("action %s: adapter %q is not in the contract", e.Contract.ID, e.AdapterID)
		}
		if _, err := task.NewRegistry(e.Contract); err != nil {
			return Registry{}, err
		}
		k := key{e.Contract.ID, e.Contract.Version}
		if _, dup := r.m[k]; dup {
			return Registry{}, fmt.Errorf("action %s v%d registered twice", e.Contract.ID, e.Contract.Version)
		}
		r.m[k] = e
	}
	return r, nil
}

// Len is the number of registered actions.
func (r Registry) Len() int { return len(r.m) }

// Lookup returns the entry for the exact (id, version).
func (r Registry) Lookup(id string, version int64) (Entry, bool) {
	e, ok := r.m[key{id, int(version)}]
	return e, ok
}

// Default is the registry of this release: the simulator only. Its contract is looked up in the hub's builtin
// table (task.BuiltinRegistry), so the agent and the hub cannot disagree about the simulator's parameters.
func Default() Registry {
	c, ok := task.BuiltinRegistry().Lookup(task.SimulatorEchoID, 1)
	if !ok {
		panic("action: simulator contract missing from the builtin registry")
	}
	r, err := New(Entry{Contract: c, AdapterID: "simulator", AdapterVersion: "1", Impl: ImplFunc(simulatorEcho)})
	if err != nil {
		panic(err)
	}
	return r
}

// simulatorEcho returns its message and its length. It touches nothing outside the process.
func simulatorEcho(ctx context.Context, params map[string]any, now time.Time) (Outputs, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	msg, _ := params["message"].(string)
	return Outputs{
		"echo": msg, "count": int64(utf8.RuneCountInString(msg)),
		"status": "ok", "error_code": "", "changed": false,
		"observed_at": now.UTC().Format(signing.TimeFormat), "adapter_id": "simulator", "adapter_version": "1",
	}, nil
}
