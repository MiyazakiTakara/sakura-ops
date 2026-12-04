// Command sakuraops-gateway is the SakuraOps agent gateway (NEXT-017b): the gRPC endpoint that agents connect to over mutual
// TLS 1.3. It is a separate binary, a separate process and a separate database role (sakuraops_gateway) from the hub, the signer and
// the issuer. See docs/dev/gateway.md.
//
//	sakuraops-gateway version
//	sakuraops-gateway init-tls -out-dir DIR -name NAME[,NAME...] [-valid-days N]      (lab: server CA + certificate, CA key discarded)
//	sakuraops-gateway serve -listen ADDR -tls-cert F -tls-key F -client-ca F -database-url-file F -instance-id ID
//	                        [-issuer-socket PATH] [-heartbeat-interval 30s] [-recheck-interval 5s] [-probe-timeout 3s] [-max-streams N] [-max-connection-age 24h]
//
// serve refuses to start (exit 3) when it runs as root, when the server key is group- or world-accessible or not owned by the
// current user, when the server certificate is not valid or does not match its key, when the agent CA bundle is not a clean
// bundle of 1-4 agent CAs, when the database role is not sakuraops_gateway, or when the schema does not have migration 00013.
// It listens on one TCP address (a dedicated port: TLS is terminated by this process, never by a proxy), requires a client
// certificate verified against the pinned agent CAs and the registry, and speaks TLS 1.3 with ALPN h2 only.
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
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
	"github.com/MiyazakiTakara/sakura-ops/internal/buildinfo"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/servertls"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 2
	exitConfig = 3

	gatewayRole    = "sakuraops_gateway"
	deliverChannel = "sakuraops_deliver" // NOTIFY from the worker when a command is ready or a cancel is stored
	maxCABundle    = 4 * 8 << 10
)

func main() {
	syscall.Umask(0o077)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Geteuid))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:\n  sakuraops-gateway version\n"+
		"  sakuraops-gateway init-tls -out-dir DIR -name NAME[,NAME...] [-valid-days N]\n"+
		"  sakuraops-gateway serve -listen ADDR -tls-cert FILE -tls-key FILE -client-ca FILE -database-url-file FILE -instance-id ID\n"+
		"                          [-heartbeat-interval D] [-recheck-interval D] [-probe-timeout D] [-max-streams N] [-max-connection-age D]")
}

func run(args []string, stdout, stderr io.Writer, euid func() int) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "version":
		i := buildinfo.Get()
		fmt.Fprintf(stdout, "sakuraops-gateway %s commit=%s %s\n", i.Version, i.Commit, i.GoVersion)
		return exitOK
	case "init-tls":
		return initTLS(args[1:], stdout, stderr)
	case "serve":
		return serve(args[1:], stderr, euid)
	case "-h", "-help", "--help", "help":
		usage(stderr)
		return exitOK
	}
	fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	usage(stderr)
	return exitUsage
}

func initTLS(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init-tls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("out-dir", "", "directory for server-ca.crt, server.crt and server.key (created 0700 when absent)")
	names := fs.String("name", "", "comma-separated DNS names or IP addresses of the gateway (the agent verifies one of them)")
	days := fs.Int("valid-days", int(servertls.DefaultValidity/(24*time.Hour)), "validity in days (1..90)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" || *names == "" || *days < 1 || *days > int(servertls.MaxValidity/(24*time.Hour)) {
		usage(stderr)
		return exitUsage
	}
	if err := servertls.Generate(*dir, strings.Split(*names, ","), time.Duration(*days)*24*time.Hour, time.Now()); err != nil {
		fmt.Fprintln(stderr, "init-tls:", err)
		return exitConfig
	}
	fmt.Fprintf(stdout, "wrote %s/%s (pin it in the agent configuration), %s and %s (0600); the CA private key was discarded\n", *dir, servertls.CAFile, servertls.CertFile, servertls.KeyFile)
	return exitOK
}

func serve(args []string, stderr io.Writer, euid func() int) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "", "TCP address of the agent endpoint (a dedicated port, for example 127.0.0.1:8443)")
	certFile := fs.String("tls-cert", "", "server certificate (PEM)")
	keyFile := fs.String("tls-key", "", "server private key (PEM, 0600, owned by this user)")
	caFile := fs.String("client-ca", "", "pinned agent CA bundle (PEM, the issuer's ca.crt)")
	urlFile := fs.String("database-url-file", "", "file with the DSN of the sakuraops_gateway role")
	instance := fs.String("instance-id", "", "stable unique id of this gateway instance ([a-z0-9][a-z0-9._-]{0,63})")
	simFlag := fs.String("simulator", "off", "off or lab: whether a simulator command may be offered to an agent (default off; the hub, worker and signer must agree)")
	issuerSocket := fs.String("issuer-socket", "", "optional absolute path of the issuer's Unix socket: enables certificate renewal over the agent's mTLS session (NEXT-027). The gateway's uid must be one of the issuer's -renew-uid; without this flag AgentHub.Renew is Unimplemented")
	hb := fs.Duration("heartbeat-interval", server.DefaultHeartbeatInterval, "heartbeat interval advertised to agents (1s..45s); offline after three intervals")
	recheck := fs.Duration("recheck-interval", server.DefaultRecheckInterval, "how often every open stream's certificate is looked up again (1s..30s): the upper bound of the revocation latency")
	probe := fs.Duration("probe-timeout", server.DefaultProbeTimeout, "how long an older stream of the same key has to answer a liveness probe before it is closed and fenced (100ms..10s)")
	maxStreams := fs.Int("max-streams", server.DefaultMaxStreams, "maximum simultaneous streams")
	maxAge := fs.Duration("max-connection-age", server.DefaultMaxConnectionAge, "a connection is closed after this long so the agent re-handshakes (at most 24h)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *listen == "" || *certFile == "" || *keyFile == "" || *caFile == "" || *urlFile == "" || *instance == "" {
		usage(stderr)
		return exitUsage
	}
	simMode, err := task.ParseSimulatorMode(*simFlag)
	if err != nil {
		fmt.Fprintln(stderr, "serve: -simulator:", err)
		return exitUsage
	}
	if euid() == 0 {
		fmt.Fprintln(stderr, "serve: refusing to run as root")
		return exitConfig
	}
	if *hb < time.Second || *hb > 45*time.Second || *recheck < server.MinOperatorRecheckInterval || *recheck > server.MaxRecheckInterval || *probe < server.MinProbeTimeout || *probe > server.MaxProbeTimeout || *maxStreams < 1 || *maxAge <= 0 || *maxAge > server.MaxMaxConnectionAge {
		fmt.Fprintln(stderr, "serve: a timing or limit is out of range (heartbeat 1s..45s, recheck 1s..30s, probe timeout 100ms..10s, streams >= 1, connection age 0<d<=24h)")
		return exitUsage
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))

	cert, leaf, err := servertls.Load(*certFile, *keyFile, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	cb, err := secretfile.ReadPublic(*caFile, maxCABundle)
	if err != nil {
		fmt.Fprintln(stderr, "serve: agent CA bundle:", err)
		return exitConfig
	}
	roots, err := agentident.ParseRootsPEM(cb)
	if err != nil {
		fmt.Fprintln(stderr, "serve: agent CA bundle:", err)
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, warns, err := store.OpenFromFile(ctx, *urlFile, store.Options{ApplicationName: "sakuraops-gateway", MaxConns: 16})
	if err != nil {
		fmt.Fprintln(stderr, "serve: database URL:", err)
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
		fmt.Fprintln(stderr, "serve: database unavailable:", store.Describe(err))
		return exitFail
	}
	if user != gatewayRole {
		fmt.Fprintf(stderr, "serve: the database role must be %s (refusing to run as another role)\n", gatewayRole)
		return exitConfig
	}
	checker, err := revocation.New(st, revocation.Options{}) // no cache: every lookup reads the registry
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	var renewer server.Renewer
	if *issuerSocket != "" {
		if !filepath.IsAbs(*issuerSocket) {
			fmt.Fprintln(stderr, "serve: -issuer-socket must be an absolute path")
			return exitUsage
		}
		renewer = issuerRenewer{c: issuerwire.Client{Socket: *issuerSocket}}
	}
	srv, err := server.New(server.Config{Renewer: renewer, Roots: roots, Checker: checker, State: sqlstore.New(st), Commands: sqlstore.NewCommands(st, sqlstore.WithSimulator(simMode)), ServerCert: cert, InstanceID: *instance, Logger: log,
		HeartbeatInterval: *hb, OfflineAfter: 3 * *hb, RecheckInterval: *recheck, ProbeTimeout: *probe, MaxStreams: *maxStreams, MaxConnectionAge: *maxAge})
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	// Streams a previous run of this instance id left open are closed first; the call also proves that migration 00013 and the
	// role's grants are in place (it updates agent_connections).
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	n, err := srv.ReleaseStale(rctx)
	cancel()
	if err != nil {
		fmt.Fprintln(stderr, "serve: the connection table is not usable (is migration 00013 applied and the role granted?):", store.Describe(err))
		return exitConfig
	}
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	log.Info("gateway listening", "addr", lis.Addr().String(), "instance_id", *instance, "agent_issuers", len(roots.IssuerKeyIDs()), "server_cert_not_after", leaf.NotAfter.UTC().Format(time.RFC3339),
		"heartbeat_interval", hb.String(), "offline_after", (3 * *hb).String(), "recheck_interval", recheck.String(), "probe_timeout", probe.String(), "max_streams", *maxStreams, "released_stale", n)
	// A new ready command or a cancel wakes every stream of this process; polling (2 s) is the source of truth.
	go func() {
		_ = st.Listen(ctx, deliverChannel, srv.WakeDelivery, func(err error) { log.Warn("listen failed, polling continues", "err", store.Describe(err)) })
	}()
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(lis) }()
	select {
	case <-ctx.Done():
		log.Info("shutting down")
		srv.Shutdown(10 * time.Second)
		return exitOK
	case err := <-errc:
		if err != nil && !errors.Is(err, net.ErrClosed) {
			fmt.Fprintln(stderr, "serve:", err)
			srv.Shutdown(time.Second)
			return exitFail
		}
		return exitOK
	}
}
