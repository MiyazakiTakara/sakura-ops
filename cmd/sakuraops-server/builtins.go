package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/builtin"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// newCatalog compiles the embedded builtin manifests and builds the catalog service. A manifest
// that does not compile is a build defect: the hub refuses to start.
func newCatalog(st *store.Store, log *slog.Logger) (*catalog.Service, error) {
	comp, err := task.NewCompiler(task.BuiltinRegistry())
	if err != nil {
		return nil, fmt.Errorf("task compiler: %w", err)
	}
	docs, err := builtin.Docs()
	if err != nil {
		return nil, err
	}
	m := make(map[string][]byte, len(docs))
	for _, d := range docs {
		m[d.Name] = d.Source
	}
	defs, err := catalog.LoadBuiltins(comp, m)
	if err != nil {
		return nil, fmt.Errorf("builtin tasks: %w", err)
	}
	return catalog.New(st, comp, catalog.Config{ReauthWindow: *reauthWindow, Builtins: defs}, log), nil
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
		log.Warn("builtin tasks not loaded yet: database schema is not ready", "schema_version", v, "required_schema_version", required)
		return false, nil
	}
	res, err := syn.SyncBuiltins(ctx)
	switch {
	case err == nil:
		log.Info("builtin tasks loaded", "inserted", res.Inserted, "unchanged", res.Unchanged)
		return true, nil
	case catalog.Permanent(err):
		return false, err
	default:
		log.Warn("builtin tasks not loaded yet", "err", store.Describe(err))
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
