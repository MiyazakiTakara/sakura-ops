// Command sakuraops-worker is the run worker of SakuraOps (NEXT-018a): a separate binary, a separate process and a separate
// database role (sakuraops_worker) from the hub. It starts queued runs, claims host runs with a lease and a fence, rechecks the
// plan per host, asks the signer (Unix socket) for the first command of each host and stores it ready for delivery. It
// delivers nothing and holds no key. See docs/dev/runs.md.
//
//	sakuraops-worker run -database-url-file PATH -signer-socket PATH -instance-id ID [-concurrency 4] [-lease 30s] [-poll 2s]
//
// run refuses to start (exit 3) when the database role is not sakuraops_worker, the DSN file is looser than dsnfile allows, the
// signer socket is not an absolute path, or the process runs as root. SIGTERM/SIGINT stop it gracefully: claims in progress are
// released, not abandoned.
//
// Exit codes: 0 success; 1 runtime failure; 2 usage; 3 configuration error.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker"
	"github.com/MiyazakiTakara/sakura-ops/internal/worker/sqlstore"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 2
	exitConfig = 3

	workerRole = "sakuraops_worker"
	channel    = "sakuraops_work"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:\n  sakuraops-worker run -database-url-file PATH -signer-socket PATH -instance-id ID [-concurrency N] [-lease D] [-poll D]")
}

func run(args []string, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "run":
		return serve(args[1:], stderr)
	case "-h", "-help", "--help", "help":
		usage(stderr)
		return exitOK
	}
	fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	usage(stderr)
	return exitUsage
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	urlFile := fs.String("database-url-file", "", "file with the DSN of the sakuraops_worker role")
	socket := fs.String("signer-socket", "", "absolute path of the signer's Unix socket")
	instance := fs.String("instance-id", "", "name of this worker instance (the lease owner), 1-64 characters")
	conc := fs.Int("concurrency", worker.DefaultConcurrency, "host runs processed at the same time")
	lease := fs.Duration("lease", worker.DefaultLease, "claim lease (5s..10m)")
	poll := fs.Duration("poll", worker.DefaultPoll, "polling interval; LISTEN/NOTIFY only shortens it")
	simFlag := fs.String("simulator", "off", "off or lab: whether the test simulator may be signed (default off; the hub, signer and gateway must agree)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *urlFile == "" || *socket == "" || *instance == "" {
		usage(stderr)
		return exitUsage
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	simMode, err := task.ParseSimulatorMode(*simFlag)
	if err != nil {
		fmt.Fprintln(stderr, "run: -simulator:", err)
		return exitUsage
	}
	if os.Geteuid() == 0 {
		fmt.Fprintln(stderr, "run: refusing to run as root")
		return exitConfig
	}
	if !filepath.IsAbs(*socket) {
		fmt.Fprintln(stderr, "run: -signer-socket must be an absolute path")
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, warns, err := store.OpenFromFile(ctx, *urlFile, store.Options{ApplicationName: "sakuraops-worker", MaxConns: int32(*conc) + 3})
	if err != nil {
		fmt.Fprintln(stderr, "run: database URL:", err)
		return exitConfig
	}
	defer st.Close()
	for _, w := range warns {
		log.Warn(w)
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	user, err := st.CurrentUser(pctx)
	cancel()
	if err != nil {
		fmt.Fprintln(stderr, "run: database unavailable:", store.Describe(err))
		return exitFail
	}
	if user != workerRole {
		fmt.Fprintf(stderr, "run: the database role must be %s (refusing to run as another role)\n", workerRole)
		return exitConfig
	}
	w, err := worker.New(sqlstore.New(st, sqlstore.WithSimulator(simMode)), signerclient.Client{Socket: *socket}, worker.Config{Simulator: simMode, InstanceID: *instance, Concurrency: *conc, Lease: *lease, Poll: *poll, Logger: log})
	if err != nil {
		fmt.Fprintln(stderr, "run:", err)
		return exitConfig
	}
	go func() {
		_ = st.Listen(ctx, channel, w.Wake, func(err error) { log.Warn("listen failed, polling continues", "err", store.Describe(err)) })
	}()
	log.Info("worker started", "instance", *instance, "concurrency", *conc, "lease", lease.String(), "poll", poll.String(), "simulator", string(simMode))
	err = w.Run(ctx)
	s := w.Stats()
	log.Info("worker stopped", "runs_started", s.RunsStarted, "claimed", s.Claimed, "signed", s.Signed, "stale", s.Stale, "refused", s.Refused,
		"retried", s.Retried, "fence_lost", s.FenceLost, "errors", s.Errors)
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "run:", err)
		return exitFail
	}
	return exitOK
}
