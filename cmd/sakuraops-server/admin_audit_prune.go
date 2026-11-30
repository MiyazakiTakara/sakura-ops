package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// Retention bounds (docs/dev/audit.md). The database refuses younger rows anyway (migration 00016); these are the
// operator-facing defaults and a friendlier early refusal.
const (
	defaultAuditDays  = 400
	minAuditDays      = 90
	defaultDeniedDays = 30
	minDeniedDays     = 7
)

// pruneStore is what audit-prune needs; tests replace the opener.
type pruneStore interface {
	CurrentUser(ctx context.Context) (string, error)
	PruneAudit(ctx context.Context, cutoff, bucketCutoff, now time.Time, olderThanDays int, dryRun bool) (store.PruneResult, error)
}

// runAuditPrune implements `sakuraops-server admin audit-prune`: the only way audit rows are ever deleted. It needs the
// database URL of the MIGRATOR role (the application role has no DELETE), counts first (dry run by default) and, with
// -confirm, writes an `audit.prune` audit row and deletes in one transaction. No scheduler calls it.
func runAuditPrune(args []string, env adminEnv, open func(ctx context.Context, urlFile string) (pruneStore, func(), error), now func() time.Time) int {
	fs := flag.NewFlagSet("admin audit-prune", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	urlFile := fs.String("database-url-file", os.Getenv("SAKURAOPS_DATABASE_URL_FILE"), "file with the database URL of the sakuraops_migrator role")
	days := fs.Int("older-than", defaultAuditDays, "delete audit events older than this many days (minimum 90)")
	deniedDays := fs.Int("denied-older-than", defaultDeniedDays, "delete refused-request counters older than this many days (minimum 7)")
	confirm := fs.Bool("confirm", false, "really delete; without it only the counts are printed")
	timeout := fs.Duration("timeout", 5*time.Minute, "overall timeout")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *urlFile == "" {
		fmt.Fprintln(env.stderr, "-database-url-file is required")
		return exitUsage
	}
	if *days < minAuditDays {
		fmt.Fprintf(env.stderr, "refused: -older-than must be at least %d days\n", minAuditDays)
		return exitRefused
	}
	if *deniedDays < minDeniedDays {
		fmt.Fprintf(env.stderr, "refused: -denied-older-than must be at least %d days\n", minDeniedDays)
		return exitRefused
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	st, closeFn, err := open(ctx, *urlFile)
	if err != nil {
		fmt.Fprintln(env.stderr, "database URL rejected:", err)
		return exitRefused
	}
	defer closeFn()
	role, err := st.CurrentUser(ctx)
	if err != nil {
		fmt.Fprintln(env.stderr, "failed:", store.Describe(err))
		return exitFailure
	}
	if role != "sakuraops_migrator" {
		fmt.Fprintln(env.stderr, "refused: audit-prune runs only with the sakuraops_migrator database role (the application role cannot delete audit history)")
		return exitRefused
	}
	t := now().UTC()
	res, err := st.PruneAudit(ctx, t.AddDate(0, 0, -*days), t.AddDate(0, 0, -*deniedDays), t, *days, !*confirm)
	if err != nil {
		fmt.Fprintln(env.stderr, "failed:", store.Describe(err))
		return exitFailure
	}
	verb := "would delete"
	if *confirm {
		verb = "deleted"
	}
	fmt.Fprintf(env.stderr, "%s %d audit events before %s and %d refused-request counters before %s\n", verb,
		res.Events, res.Cutoff.Format(time.RFC3339), res.Buckets, res.BucketCutoff.Format(time.RFC3339))
	if !*confirm {
		fmt.Fprintln(env.stderr, "dry run: nothing was changed; add -confirm to delete")
	}
	return exitOK
}

func openPruneStore(ctx context.Context, urlFile string) (pruneStore, func(), error) {
	st, warnings, err := store.OpenFromFile(ctx, urlFile, store.Options{ApplicationName: "sakuraops-audit-prune", MaxConns: 2})
	if err != nil {
		return nil, nil, err
	}
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	return st, st.Close, nil
}
