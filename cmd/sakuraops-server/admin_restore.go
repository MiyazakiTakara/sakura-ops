package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// runRestoreAdmin is the break-glass for a lost last administrator: it enables an EXISTING
// user, gives it an active global admin grant, bumps its revision (all its sessions die)
// and writes an audit event `auth.break_glass`. It needs the database URL file of the
// application role, i.e. shell access to the host, and the username twice (-username and
// -confirm) so a typo cannot elevate the wrong account. It sets no password and never
// touches the action policy: Admin is not root and not SSH (docs/15).
func runRestoreAdmin(args []string, env adminEnv) int {
	fs := flag.NewFlagSet("admin restore-admin", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	urlFile := fs.String("database-url-file", os.Getenv("SAKURAOPS_DATABASE_URL_FILE"), "file with the database URL of the sakuraops_app role")
	username := fs.String("username", "", "existing user to restore as global administrator")
	confirm := fs.String("confirm", "", "the same username again")
	timeout := fs.Duration("timeout", time.Minute, "overall timeout")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *urlFile == "" || *username == "" {
		fmt.Fprintln(env.stderr, "-database-url-file and -username are required")
		return exitUsage
	}
	if *confirm == "" {
		fmt.Fprintln(env.stderr, "-confirm is required: repeat the username to confirm")
		return exitUsage
	}
	if *confirm != *username {
		fmt.Fprintln(env.stderr, "refused: -confirm must repeat -username exactly")
		return exitRefused
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	st, closeFn, err := env.openAdmin(ctx, *urlFile)
	if err != nil {
		fmt.Fprintln(env.stderr, "database URL rejected:", err)
		return exitRefused
	}
	defer closeFn()
	svc, err := admin.New(st, nil, admin.Config{}, nil)
	if err != nil {
		fmt.Fprintln(env.stderr, "failed:", err)
		return exitFailure
	}
	_, err = svc.RestoreAdmin(ctx, *username)
	var val *admin.ValidationError
	switch {
	case errors.As(err, &val), errors.Is(err, admin.ErrNotFound):
		fmt.Fprintln(env.stderr, "refused: no such user")
		return exitUsage
	case err != nil:
		fmt.Fprintln(env.stderr, "failed:", strings.TrimSpace(store.Describe(err)))
		return exitFailure
	}
	fmt.Fprintln(env.stderr, "administrator restored; all sessions of that user were revoked")
	return exitOK
}
