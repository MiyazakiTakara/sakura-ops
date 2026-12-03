// Command sakuraops-enroll is the agent-facing enrollment process of SakuraOps (issue #99): a separate binary, a separate process and a
// separate database role (sakuraops_enroll) from the hub. It serves the unauthenticated enrollment listener and nothing else: the claim,
// status and certificate routes (internal/enrollhttp), with their TLS, limits and per-source slot caps. It asks the issuer process over
// its Unix socket for the certificate of an approved enrollment. It holds no CA key, no signing key, no session, no browser API and
// no administrator function: invites, approval, revocation and the audit views stay in the hub. See docs/dev/enrollment.md
// ("The enrollment process").
//
//	sakuraops-enroll version
//	sakuraops-enroll serve -listen ADDR -tls-cert-file F -tls-key-file F -database-url-file F -issuer-socket PATH
//
// serve refuses to start (exit 3) when it runs as root, when the TLS key is not a 0600 (or stricter) regular file owned by the current
// user, when the certificate and key do not form a pair, when the DSN file is looser than dsnfile allows, when the issuer socket is not an
// absolute path, or when the database role is not sakuraops_enroll (it will not run as the hub's role). The issuer accepts only the
// uids on its own -allowed-uid list, so this process's uid has to be on it (docs/dev/issuer.md).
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
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/buildinfo"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollhttp"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 2
	exitConfig = 3

	enrollRole = "sakuraops_enroll"
)

func main() {
	syscall.Umask(0o077)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Geteuid))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:\n  sakuraops-enroll version\n"+
		"  sakuraops-enroll serve -listen ADDR -tls-cert-file FILE -tls-key-file FILE -database-url-file FILE -issuer-socket PATH")
}

func run(args []string, stdout, stderr io.Writer, euid func() int) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "version":
		i := buildinfo.Get()
		fmt.Fprintf(stdout, "sakuraops-enroll %s commit=%s %s\n", i.Version, i.Commit, i.GoVersion)
		return exitOK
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

func serve(args []string, stderr io.Writer, euid func() int) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "", "address of the HTTPS enrollment listener")
	certFile := fs.String("tls-cert-file", "", "server certificate chain (PEM) of the listener")
	keyFile := fs.String("tls-key-file", "", "private key (PEM, mode 0600, owned by this user) of the listener")
	urlFile := fs.String("database-url-file", "", "file with the DSN of the sakuraops_enroll role (and no other role)")
	socket := fs.String("issuer-socket", "", "absolute path of the issuer's Unix socket")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *listen == "" || *certFile == "" || *keyFile == "" || *urlFile == "" || *socket == "" {
		usage(stderr)
		return exitUsage
	}
	if euid() == 0 {
		fmt.Fprintln(stderr, "serve: refusing to run as root")
		return exitConfig
	}
	if !filepath.IsAbs(*socket) {
		fmt.Fprintln(stderr, "serve: -issuer-socket must be an absolute path")
		return exitConfig
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	cfg, err := enrollhttp.TLSConfig(*certFile, *keyFile)
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, warns, err := store.OpenFromFile(ctx, *urlFile, store.Options{ApplicationName: "sakuraops-enroll", MaxConns: 8})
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
	if user != enrollRole {
		fmt.Fprintf(stderr, "serve: the database role must be %s (refusing to run as another role)\n", enrollRole)
		return exitConfig
	}
	svc, err := enrollment.NewAgent(st, enrollment.AgentConfig{Issuer: issuerAdapter{c: issuerwire.Client{Socket: *socket}}}, log)
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	srv := enrollhttp.NewServer(*listen, enrollhttp.New(svc, enrollhttp.Options{Log: log}), cfg)
	errc := make(chan error, 1)
	go func() {
		log.Info("enrollment listener (HTTPS, agent-facing)", "addr", *listen)
		errc <- srv.ListenAndServeTLS("", "")
	}()
	select {
	case err := <-errc:
		fmt.Fprintln(stderr, "serve: enrollment listener:", err)
		return exitFail
	case <-ctx.Done():
	}
	log.Info("shutting down")
	sctx, scancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer scancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "serve:", err)
		return exitFail
	}
	return exitOK
}

// issuerAdapter maps the issuer socket client to the enrollment package's Issuer.
type issuerAdapter struct{ c issuerwire.Client }

func (a issuerAdapter) Issue(ctx context.Context, agentID, csrPEM string) (enrollment.IssuedCert, error) {
	r, err := a.c.Issue(ctx, agentID, csrPEM)
	if err != nil {
		var ref *issuerwire.Refusal
		if errors.As(err, &ref) {
			return enrollment.IssuedCert{}, &enrollment.IssuerRefusal{Code: ref.Code}
		}
		return enrollment.IssuedCert{}, err
	}
	return enrollment.IssuedCert{CertPEM: r.CertPEM, ChainPEM: r.ChainPEM, Serial: r.Serial, IssuerKeyID: r.IssuerKeyID}, nil
}

func (a issuerAdapter) Info(ctx context.Context) (string, string, error) { return a.c.Info(ctx) }
