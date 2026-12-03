package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/builtin"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/profiles"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// builtinSet syncs the builtin tasks and then the builtin profiles that pin them, in that order.
type builtinSet struct {
	cat  *catalog.Service
	prof *profiles.Service
}

func (b builtinSet) SyncBuiltins(ctx context.Context) (catalog.SyncResult, error) {
	res, err := b.cat.SyncBuiltins(ctx)
	if err != nil {
		return res, err
	}
	pr, err := b.prof.SyncBuiltins(ctx)
	res.Inserted += pr.Inserted
	res.Unchanged += pr.Unchanged
	return res, err
}

// permanentSyncError reports whether a sync failure needs a human.
func permanentSyncError(err error) bool { return catalog.Permanent(err) || profiles.Permanent(err) }

// newServices compiles the embedded builtin tasks and profiles and builds the catalog and
// profile services. A manifest that does not compile is a build defect: the hub refuses to start.
func newServices(st *store.Store, log *slog.Logger) (*catalog.Service, *profiles.Service, error) {
	simMode, err := simulatorMode()
	if err != nil {
		return nil, nil, fmt.Errorf("-simulator: %w", err)
	}
	comp, err := task.NewCompiler(task.BuiltinRegistry())
	if err != nil {
		return nil, nil, fmt.Errorf("task compiler: %w", err)
	}
	docs, err := builtin.Docs()
	if err != nil {
		return nil, nil, err
	}
	m := make(map[string][]byte, len(docs))
	for _, d := range docs {
		m[d.Name] = d.Source
	}
	defs, err := catalog.LoadBuiltins(comp, m)
	if err != nil {
		return nil, nil, fmt.Errorf("builtin tasks: %w", err)
	}
	pdocs, err := builtin.ProfileDocs()
	if err != nil {
		return nil, nil, err
	}
	pm := make(map[string][]byte, len(pdocs))
	for _, d := range pdocs {
		pm[d.Name] = d.Source
	}
	pdefs, err := profiles.LoadBuiltins(pm, defs)
	if err != nil {
		return nil, nil, fmt.Errorf("builtin profiles: %w", err)
	}
	return catalog.New(st, comp, catalog.Config{ReauthWindow: *reauthWindow, Builtins: defs, Simulator: simMode}, log),
		profiles.New(st, profiles.Config{Builtins: pdefs, Simulator: simMode}, log), nil
}

type builtinSyncer interface {
	SyncBuiltins(ctx context.Context) (catalog.SyncResult, error)
}

// syncBuiltinsOnce loads the builtin tasks when the database schema is the one this binary
// needs. done=false with a nil error means "not now" (database down or schema not current):
// the caller retries. A non-nil error needs a human (drift, a custom task on a builtin id, an
// integrity failure) and the hub must not run.
func syncBuiltinsOnce(ctx context.Context, syn builtinSyncer, schema func(context.Context) (int64, error), required int64, log *slog.Logger) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	v, err := schema(ctx)
	if err != nil || v != required {
		log.Warn("builtin tasks and profiles not loaded yet: database schema is not ready", "schema_version", v, "required_schema_version", required)
		return false, nil
	}
	res, err := syn.SyncBuiltins(ctx)
	switch {
	case err == nil:
		log.Info("builtin tasks and profiles loaded", "inserted", res.Inserted, "unchanged", res.Unchanged)
		return true, nil
	case permanentSyncError(err):
		return false, err
	default:
		log.Warn("builtin tasks and profiles not loaded yet", "err", store.Describe(err))
		return false, nil
	}
}

// startBuiltinSync runs the first attempt synchronously, before the hub listens, so that drift
// stops the start. When the database is not ready it keeps retrying in the background until it
// succeeds or ctx ends; a permanent failure found later is sent to fatal and stops the hub.
func startBuiltinSync(ctx context.Context, syn builtinSyncer, schema func(context.Context) (int64, error), required int64,
	log *slog.Logger, fatal chan<- error, retry time.Duration) error {
	done, err := syncBuiltinsOnce(ctx, syn, schema, required, log)
	if err != nil || done {
		return err
	}
	go func() {
		t := time.NewTicker(retry)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			done, err := syncBuiltinsOnce(ctx, syn, schema, required, log)
			if err != nil {
				fatal <- err
				return
			}
			if done {
				return
			}
		}
	}()
	return nil
}
