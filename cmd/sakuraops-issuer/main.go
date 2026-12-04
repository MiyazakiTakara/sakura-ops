// Command sakuraops-issuer is the certificate issuer of SakuraOps (NEXT-017a): the only holder of the lab agent CA
// private key. It is a separate binary, a separate process and a separate database role (sakuraops_issuer) from the hub, the
// gateway and the signer. See docs/dev/issuer.md.
//
//	sakuraops-issuer init-ca -out-dir DIR [-name NAME] [-valid-days N]
//	sakuraops-issuer serve   -ca-dir DIR -database-url-file PATH -socket PATH -allowed-uid N[,M] [-direct-uid N[,M]] [-renew-uid N[,M]] [-validity 168h] [-envs lab[,prod]]
//	sakuraops-issuer request -socket PATH -agent-id UUID -csr FILE -out CERTFILE     (client of the socket: lab helper)
//	sakuraops-issuer info    -socket PATH                                             (client of the socket)
//
// init-ca writes ca.key (0600) and ca.crt (0644) into DIR, never overwrites, and prints only the issuer key id (the SHA-256
// fingerprint of the CA public key). serve refuses to start (exit 3) when the CA key is group- or world-accessible, is not
// owned by the current user, is not a P-256 key belonging to the certificate, when the database role is not
// sakuraops_issuer, when -allowed-uid is missing, or when the socket directory is world-writable. It listens on a Unix domain
// socket only (mode 0660) and checks the peer uid (SO_PEERCRED) of every connection. By default it certifies hosts of the
// lab environment only. request and info are clients: they go through the socket and all its checks, they do not touch the CA
// key or the database.
//
// Exit codes: 0 success; 1 runtime failure or refusal; 2 usage; 3 configuration error (CA, URL file, socket).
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
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer/cakey"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 2
	exitConfig = 3

	issuerRole = "sakuraops_issuer"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "init-ca":
		return initCA(args[1:], stdout, stderr)
	case "serve":
		return serve(args[1:], stderr)
	case "request":
		return request(args[1:], stdout, stderr)
	case "info":
		return info(args[1:], stdout, stderr)
	case "-h", "-help", "--help", "help":
		usage(stderr)
		return exitOK
	}
	fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	usage(stderr)
	return exitUsage
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:\n  sakuraops-issuer init-ca -out-dir DIR [-name NAME] [-valid-days N]\n"+
		"  sakuraops-issuer serve -ca-dir DIR -database-url-file PATH -socket PATH -allowed-uid N[,M] [-validity D] [-envs lab[,prod]]\n"+
		"  sakuraops-issuer request -socket PATH -agent-id UUID -csr FILE -out CERTFILE\n"+
		"  sakuraops-issuer info -socket PATH")
}

func initCA(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init-ca", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("out-dir", "", "absolute directory for ca.key and ca.crt (created 0700 when absent)")
	name := fs.String("name", "SakuraOps lab agent CA", "CA common name (printable ASCII, 1-64)")
	days := fs.Int("valid-days", int(cakey.DefaultCAValidity/(24*time.Hour)), "CA certificate validity in days (1..3650)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *dir == "" {
		usage(stderr)
		return exitUsage
	}
	cert, id, err := cakey.Init(*dir, *name, time.Duration(*days)*24*time.Hour, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "init-ca:", err)
		return exitConfig
	}
	fmt.Fprintf(stdout, "issuer_key_id=%s\nnot_after=%s\n", id, cert.NotAfter.UTC().Format(time.RFC3339))
	return exitOK
}

func parseUIDs(s string) ([]uint32, error) {
	var out []uint32
	for _, part := range strings.Split(s, ",") {
		n, err := strconv.ParseUint(strings.TrimSpace(part), 10, 32)
		if err != nil {
			return nil, errors.New("-allowed-uid must be a comma-separated list of numeric uids")
		}
		out = append(out, uint32(n))
	}
	return out, nil
}

func serve(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	caDir := fs.String("ca-dir", "", "directory with ca.key (0600, owned by this user) and ca.crt")
	urlFile := fs.String("database-url-file", "", "file with the DSN of the sakuraops_issuer role")
	socket := fs.String("socket", "", "absolute path of the Unix domain socket")
	uids := fs.String("allowed-uid", "", "comma-separated peer uids allowed to connect (required)")
	validity := fs.Duration("validity", agentident.DefaultValidity, "certificate validity (1h..720h)")
	envs := fs.String("envs", "lab", "comma-separated host environments the issuer certifies (lab, prod)")
	direct := fs.String("direct-uid", "", "optional comma-separated subset of -allowed-uid that may have a certificate issued WITHOUT an approved enrollment (the lab helper); every other peer, the enrollment process included, gets one only for the key of an approved enrollment attempt, once")
	renew := fs.String("renew-uid", "", "optional comma-separated subset of -allowed-uid that may RENEW certificates (the gateway, NEXT-027) and do nothing else: a renewal is bound to the serial of the certificate the agent presented, to its key and its identity. Must not overlap -direct-uid and must not be the enrollment process")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *caDir == "" || *urlFile == "" || *socket == "" || *uids == "" {
		usage(stderr)
		return exitUsage
	}
	allowed, err := parseUIDs(*uids)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	var directUIDs []uint32
	if *direct != "" {
		if directUIDs, err = parseUIDs(*direct); err != nil {
			fmt.Fprintln(stderr, "-direct-uid must be a comma-separated list of numeric uids")
			return exitUsage
		}
		for _, d := range directUIDs {
			if !slices.Contains(allowed, d) {
				fmt.Fprintln(stderr, "-direct-uid must be a subset of -allowed-uid")
				return exitUsage
			}
		}
	}
	var renewUIDs []uint32
	if *renew != "" {
		if renewUIDs, err = parseUIDs(*renew); err != nil {
			fmt.Fprintln(stderr, "-renew-uid must be a comma-separated list of numeric uids")
			return exitUsage
		}
		for _, d := range renewUIDs {
			if !slices.Contains(allowed, d) {
				fmt.Fprintln(stderr, "-renew-uid must be a subset of -allowed-uid")
				return exitUsage
			}
			if slices.Contains(directUIDs, d) {
				fmt.Fprintln(stderr, "-renew-uid must not overlap -direct-uid")
				return exitUsage
			}
		}
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))

	ca, err := cakey.Load(*caDir, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, warns, err := store.OpenFromFile(ctx, *urlFile, store.Options{ApplicationName: "sakuraops-issuer", MaxConns: 4})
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
	if user != issuerRole {
		fmt.Fprintf(stderr, "serve: the database role must be %s (refusing to run as another role)\n", issuerRole)
		return exitConfig
	}
	svc, err := issuer.New(ca, sqlstore.New(st), issuer.Config{Validity: *validity, AllowedEnvs: strings.Split(*envs, ","), DirectUIDs: directUIDs, RenewUIDs: renewUIDs})
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	srv, err := issuer.NewServer(svc, issuer.ServerConfig{Socket: *socket, AllowedUIDs: allowed, Logger: log})
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	if err := srv.Listen(); err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	log.Info("issuer listening", "socket", *socket, "issuer_key_id", ca.IssuerKeyID(), "allowed_uids", len(allowed), "validity", validity.String(), "envs", *envs)
	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitFail
	}
	return exitOK
}

func request(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", "", "issuer socket")
	agentID := fs.String("agent-id", "", "agent identity UUID")
	csrPath := fs.String("csr", "", "PEM certificate request file")
	out := fs.String("out", "", "path of the certificate file to create (0644, never overwritten)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *socket == "" || *agentID == "" || *csrPath == "" || *out == "" {
		usage(stderr)
		return exitUsage
	}
	csr, err := secretfile.ReadPublic(*csrPath, issuerwire.MaxCSRPEM)
	if err != nil {
		fmt.Fprintln(stderr, "request:", err)
		return exitUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := issuerwire.Client{Socket: *socket}.Issue(ctx, *agentID, string(csr))
	if err != nil {
		var ref *issuerwire.Refusal
		if errors.As(err, &ref) {
			fmt.Fprintln(stderr, "request: refused:", ref.Code)
		} else {
			fmt.Fprintln(stderr, "request:", err)
		}
		return exitFail
	}
	if err := secretfile.WriteNew(*out, []byte(res.CertPEM), 0o644); err != nil {
		fmt.Fprintln(stderr, "request:", err)
		return exitConfig
	}
	fmt.Fprintf(stdout, "serial=%s\nissuer_key_id=%s\nnot_before=%s\nnot_after=%s\n", res.Serial, res.IssuerKeyID, res.NotBefore.UTC().Format(time.RFC3339), res.NotAfter.UTC().Format(time.RFC3339))
	return exitOK
}

func info(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(stderr)
	socket := fs.String("socket", "", "issuer socket")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *socket == "" {
		usage(stderr)
		return exitUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pemText, id, err := issuerwire.Client{Socket: *socket}.Info(ctx)
	if err != nil {
		fmt.Fprintln(stderr, "info:", err)
		return exitFail
	}
	fmt.Fprintf(stdout, "issuer_key_id=%s\n%s", id, pemText)
	return exitOK
}
