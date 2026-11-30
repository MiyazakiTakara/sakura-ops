package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/passwd"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// Exit codes of `sakuraops-server admin bootstrap`.
const (
	exitOK         = 0
	exitFailure    = 1 // database or hashing failure
	exitUsage      = 2
	exitRefused    = 3 // password input refused (no TTY, unsafe file, policy, mismatch) or URL file rejected
	exitUsersExist = 4
)

const maxPasswordFile = 1024

// adminEnv is what runAdmin needs from the process; tests replace it.
type adminEnv struct {
	stdin     *os.File
	stderr    io.Writer
	prompt    func(fd int) ([]byte, error) // reads one line without echo
	isTTY     func(fd int) bool
	openUser  func(ctx context.Context, urlFile string) (auth.Store, func(), error)
	openAdmin func(ctx context.Context, urlFile string) (admin.Store, func(), error)
	uid       int
}

func defaultAdminEnv() adminEnv {
	return adminEnv{
		stdin: os.Stdin, stderr: os.Stderr,
		prompt: term.ReadPassword,
		isTTY:  term.IsTerminal,
		uid:    os.Getuid(),
		openAdmin: func(ctx context.Context, urlFile string) (admin.Store, func(), error) {
			st, warnings, err := store.OpenFromFile(ctx, urlFile, store.Options{ApplicationName: "sakuraops-admin"})
			if err != nil {
				return nil, nil, err
			}
			for _, w := range warnings {
				fmt.Fprintln(os.Stderr, "warning:", w)
			}
			return st, st.Close, nil
		},
		openUser: func(ctx context.Context, urlFile string) (auth.Store, func(), error) {
			st, warnings, err := store.OpenFromFile(ctx, urlFile, store.Options{ApplicationName: "sakuraops-admin"})
			if err != nil {
				return nil, nil, err
			}
			for _, w := range warnings {
				fmt.Fprintln(os.Stderr, "warning:", w)
			}
			return st, st.Close, nil
		},
	}
}

// runAdmin implements `sakuraops-server admin <command>`: "bootstrap" and "restore-admin".
func runAdmin(args []string, env adminEnv) int {
	if len(args) > 0 && args[0] == "restore-admin" {
		return runRestoreAdmin(args[1:], env)
	}
	if len(args) > 0 && args[0] == "audit-prune" {
		return runAuditPrune(args[1:], env, openPruneStore, time.Now)
	}
	if len(args) == 0 || args[0] != "bootstrap" {
		fmt.Fprintln(env.stderr, "usage: sakuraops-server admin bootstrap -database-url-file PATH -username NAME [-password-file PATH]")
		fmt.Fprintln(env.stderr, "       sakuraops-server admin restore-admin -database-url-file PATH -username NAME -confirm NAME [-password-file PATH | -set-password]")
		fmt.Fprintln(env.stderr, "       sakuraops-server admin audit-prune -database-url-file PATH [-older-than DAYS] [-denied-older-than DAYS] [-confirm]  (migrator role)")
		return exitUsage
	}
	fs := flag.NewFlagSet("admin bootstrap", flag.ContinueOnError)
	fs.SetOutput(env.stderr)
	urlFile := fs.String("database-url-file", os.Getenv("SAKURAOPS_DATABASE_URL_FILE"), "file with the database URL of the sakuraops_app role")
	username := fs.String("username", "", "name of the first administrator")
	pwFile := fs.String("password-file", "", "0600 file with the password (CI and lab only; the default is a TTY prompt)")
	timeout := fs.Duration("timeout", time.Minute, "overall timeout")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *urlFile == "" || *username == "" {
		fmt.Fprintln(env.stderr, "-database-url-file and -username are required")
		return exitUsage
	}
	if _, ok := auth.NormalizeUsername(*username); !ok {
		fmt.Fprintln(env.stderr, "username must be 1-64 ASCII letters, digits, '.', '_' or '-' and start with a letter or digit")
		return exitUsage
	}

	pw, err := obtainPassword(*pwFile, env)
	if err != nil {
		fmt.Fprintln(env.stderr, "refused:", err)
		return exitRefused
	}
	defer wipe(pw)
	if err := passwd.CheckPolicy(string(pw), *username); err != nil {
		fmt.Fprintln(env.stderr, "refused:", err)
		return exitRefused
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	st, closeFn, err := env.openUser(ctx, *urlFile)
	if err != nil {
		fmt.Fprintln(env.stderr, "database URL rejected:", err)
		return exitRefused
	}
	defer closeFn()
	hasher, err := passwd.NewHasher(passwd.DefaultParams(), 1)
	if err != nil {
		fmt.Fprintln(env.stderr, "failed:", err)
		return exitFailure
	}
	svc, err := auth.New(st, hasher, auth.Config{}, slog.New(slog.NewTextHandler(env.stderr, nil)))
	if err != nil {
		fmt.Fprintln(env.stderr, "failed:", err)
		return exitFailure
	}
	_, err = svc.Bootstrap(ctx, *username, string(pw))
	switch {
	case errors.Is(err, auth.ErrUsersExist):
		fmt.Fprintln(env.stderr, "refused: users already exist; bootstrap only creates the very first user")
		return exitUsersExist
	case err != nil:
		fmt.Fprintln(env.stderr, "failed:", store.Describe(err))
		return exitFailure
	}
	fmt.Fprintln(env.stderr, "administrator created")
	return exitOK
}

// obtainPassword reads the password from -password-file when given, otherwise twice
// from the terminal. It never looks at argv or the environment for the secret.
func obtainPassword(file string, env adminEnv) ([]byte, error) {
	if file != "" {
		return readPasswordFile(file, env.uid)
	}
	fd := int(env.stdin.Fd())
	if !env.isTTY(fd) {
		return nil, errors.New("standard input is not a terminal; run it interactively or pass -password-file")
	}
	fmt.Fprint(env.stderr, "Password: ")
	p1, err := env.prompt(fd)
	fmt.Fprintln(env.stderr)
	if err != nil {
		return nil, errors.New("could not read the password")
	}
	fmt.Fprint(env.stderr, "Repeat password: ")
	p2, err := env.prompt(fd)
	fmt.Fprintln(env.stderr)
	if err != nil {
		wipe(p1)
		return nil, errors.New("could not read the password")
	}
	defer wipe(p2)
	if subtle.ConstantTimeCompare(p1, p2) != 1 {
		wipe(p1)
		return nil, errors.New("the two entries differ")
	}
	return p1, nil
}

// readPasswordFile applies the same discipline as the database URL file, stricter:
// regular file, opened without following a final symlink, mode with no group or
// other bits (0600 or tighter), owned by the invoking user, small. One trailing
// newline is removed.
func readPasswordFile(path string, uid int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open the password file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, errors.New("cannot stat the password file")
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("password file is not a regular file")
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("password file permissions are too open (mode %04o, need 0600)", st.Mode().Perm())
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); !ok || int(sys.Uid) != uid {
		return nil, errors.New("password file is not owned by the invoking user")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxPasswordFile+1))
	if err != nil {
		return nil, errors.New("cannot read the password file")
	}
	if len(b) > maxPasswordFile {
		wipe(b)
		return nil, errors.New("password file is too large")
	}
	b = bytes.TrimSuffix(b, []byte("\n"))
	b = bytes.TrimSuffix(b, []byte("\r"))
	if len(b) == 0 {
		return nil, errors.New("password file is empty")
	}
	return b, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
