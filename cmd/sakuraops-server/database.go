package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/db/migrations"
	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// databaseURLFile is optional: without it the hub runs without a database and
// /readyz answers 503 db_not_configured. The URL itself is never a flag value,
// only the path of a private file that holds it.
var databaseURLFile = flag.String("database-url-file", "",
	"file with the database URL for the DML-only sakuraops_app role (enables /readyz)")

// databaseOptions opens the pool when -database-url-file is set and returns the
// handler options plus a closer (fatal receives a problem found by the background builtin sync). The pool connects lazily, so an unreachable
// database does not stop the hub from starting; /readyz reports it instead.
func databaseOptions(ctx context.Context, path, listen string, log *slog.Logger, fatal chan<- error, x *extras) ([]httpserver.Option, func(), error) {
	if path == "" {
		return nil, func() {}, nil
	}
	st, warnings, err := store.OpenFromFile(ctx, path, store.Options{ApplicationName: "sakuraops-hub"})
	if err != nil {
		return nil, nil, fmt.Errorf("database: %w", err)
	}
	for _, w := range warnings {
		log.Warn(w)
	}
	if x != nil {
		if x.enroll, err = buildEnrollServer(st, log); err != nil {
			st.Close()
			return nil, nil, err
		}
	}
	required := migrations.LatestVersion()
	log.Info("database configured", "required_schema_version", required)
	cat, prof, err := newServices(st, log)
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	// Builtin tasks are loaded here, never in a request. Drift stops the start.
	if err := startBuiltinSync(ctx, builtinSet{cat: cat, prof: prof}, st.SchemaVersion, required, log, fatal, 15*time.Second); err != nil {
		st.Close()
		return nil, nil, fmt.Errorf("builtin tasks: %w", err)
	}
	ready := httpserver.DBReadiness{Store: st, Required: required, Log: log}
	opts := []httpserver.Option{httpserver.WithReadiness(ready)}
	if *publicOrigin == "" {
		log.Warn("local authentication is disabled: -public-origin is not set; /api/v1/auth/* answers 503")
		return opts, st.Close, nil
	}
	authOpts, err := authOptions(st, cat, prof, listen, log)
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	return append(opts, authOpts...), st.Close, nil
}
