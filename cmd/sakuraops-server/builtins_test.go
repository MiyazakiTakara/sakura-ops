package main

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/profiles"
)

type fakeSyncer struct {
	calls atomic.Int32
	errs  []error // consumed in order; the last one repeats
}

func (f *fakeSyncer) SyncBuiltins(context.Context) (catalog.SyncResult, error) {
	n := int(f.calls.Add(1)) - 1
	if n >= len(f.errs) {
		n = len(f.errs) - 1
	}
	return catalog.SyncResult{Inserted: 1}, f.errs[n]
}

func schemaAt(v int64, err error) func(context.Context) (int64, error) {
	return func(context.Context) (int64, error) { return v, err }
}

var quiet = slog.New(slog.DiscardHandler)

func TestDriftRefusesToStart(t *testing.T) {
	t.Parallel()
	drift := &catalog.BuiltinDriftError{Slug: "linux-facts", Version: 1, Stored: "sha256:a", Embedded: "sha256:b"}
	syn := &fakeSyncer{errs: []error{drift}}
	err := startBuiltinSync(context.Background(), syn, schemaAt(8, nil), 8, quiet, make(chan error, 1), time.Millisecond)
	var got *catalog.BuiltinDriftError
	if !errors.As(err, &got) {
		t.Fatalf("drift must stop the start, got %v", err)
	}
}

func TestSyncWaitsForSchemaThenSucceeds(t *testing.T) {
	t.Parallel()
	syn := &fakeSyncer{errs: []error{nil}}
	var v atomic.Int64
	v.Store(7)
	schema := func(context.Context) (int64, error) { return v.Load(), nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := startBuiltinSync(ctx, syn, schema, 8, quiet, make(chan error, 1), 5*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if syn.calls.Load() != 0 {
		t.Fatal("must not sync against an outdated schema")
	}
	v.Store(8)
	deadline := time.Now().Add(5 * time.Second)
	for syn.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if syn.calls.Load() == 0 {
		t.Fatal("sync never ran after the schema became current")
	}
}

func TestLaterPermanentFailureIsFatal(t *testing.T) {
	t.Parallel()
	syn := &fakeSyncer{errs: []error{errors.New("connection refused"), &catalog.BuiltinSlugTakenError{Slug: "agent-ping"}}}
	fatal := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := startBuiltinSync(ctx, syn, schemaAt(8, nil), 8, quiet, fatal, 5*time.Millisecond); err != nil {
		t.Fatalf("a transient failure must not stop the start: %v", err)
	}
	select {
	case err := <-fatal:
		var taken *catalog.BuiltinSlugTakenError
		if !errors.As(err, &taken) {
			t.Fatalf("fatal = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no fatal error reported")
	}
}

func TestProfileDriftRefusesToStart(t *testing.T) {
	t.Parallel()
	drift := &profiles.BuiltinDriftError{Slug: "linux-basic", Version: 1, Stored: "sha256:a", Embedded: "sha256:b"}
	syn := &fakeSyncer{errs: []error{drift}}
	err := startBuiltinSync(context.Background(), syn, schemaAt(9, nil), 9, quiet, make(chan error, 1), time.Millisecond)
	var got *profiles.BuiltinDriftError
	if !errors.As(err, &got) {
		t.Fatalf("profile drift must stop the start, got %v", err)
	}
}

func TestEmbeddedBuiltinsCompile(t *testing.T) {
	t.Parallel()
	// newServices needs a store only to hold it; compiling the manifests does not touch it.
	if _, _, err := newServices(nil, quiet); err != nil {
		t.Fatal(err)
	}
}
