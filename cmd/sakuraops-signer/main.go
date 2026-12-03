// Command sakuraops-signer is the signer process of SakuraOps (NEXT-015b): the only holder of the Ed25519
// private key that signs agent commands. It is a separate binary, a separate process and a separate database
// role from the hub. See docs/dev/signing.md.
//
//	sakuraops-signer keygen -out PATH
//	sakuraops-signer pubkey -key PATH
//	sakuraops-signer serve  -key PATH -database-url-file PATH -socket PATH -allowed-uid N[,M] [-ttl 120s]
//
// keygen writes a PKCS#8 PEM private key (0600, never overwrites) and prints only the key id and public key.
// serve refuses to start when the key file is readable by group or others or is not owned by the current user,
// when the database role is not sakuraops_signer, or when the socket directory is world-writable. It listens on
// a Unix domain socket only (mode 0660) and checks the peer uid (SO_PEERCRED) of every connection.
//
// Exit codes: 0 success; 1 runtime failure; 2 usage; 3 configuration error (key, URL file, socket).
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signer"
	"github.com/MiyazakiTakara/sakura-ops/internal/signer/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing/signkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 2
	exitConfig = 3

	signerRole = "sakuraops_signer"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:], stdout, stderr)
	case "pubkey":
		return pubkey(args[1:], stdout, stderr)
	case "serve":
		return serve(args[1:], stderr)
	case "-h", "-help", "--help", "help":
		usage(stderr)
		return exitOK
	}
	fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	usage(stderr)
	return exitUsage
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:\n  sakuraops-signer keygen -out PATH\n  sakuraops-signer pubkey -key PATH\n"+
		"  sakuraops-signer serve -key PATH -database-url-file PATH -socket PATH -allowed-uid N[,M] [-ttl D]")
}

func printPublic(w io.Writer, pub ed25519.PublicKey) {
	fmt.Fprintf(w, "key_id=%s\npublic_key_hex=%s\n", signing.KeyID(pub), hex.EncodeToString(pub))
}

func keygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "path of the new private key file (must not exist)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *out == "" {
		usage(stderr)
		return exitUsage
	}
	pub, err := signkey.GenerateKeyFile(*out)
	if err != nil {
		fmt.Fprintln(stderr, "keygen:", err)
		return exitConfig
	}
	printPublic(stdout, pub)
	return exitOK
}

func pubkey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pubkey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", "", "private key file")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *keyPath == "" {
		usage(stderr)
		return exitUsage
	}
	priv, err := signkey.LoadKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintln(stderr, "pubkey:", err)
		return exitConfig
	}
	printPublic(stdout, priv.Public().(ed25519.PublicKey))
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
	keyPath := fs.String("key", "", "private key file (PKCS#8 PEM, mode 0600, owned by this user)")
	urlFile := fs.String("database-url-file", "", "file with the DSN of the sakuraops_signer role")
	socket := fs.String("socket", "", "absolute path of the Unix domain socket")
	uids := fs.String("allowed-uid", "", "comma-separated peer uids allowed to connect (required)")
	ttl := fs.Duration("ttl", signer.DefaultTTL, "validity of signed commands and cancels (1s..5m)")
	simFlag := fs.String("simulator", "off", "off or lab: whether the test simulator may be signed (default off; the hub, worker and gateway must agree)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *keyPath == "" || *urlFile == "" || *socket == "" || *uids == "" {
		usage(stderr)
		return exitUsage
	}
	simMode, err := task.ParseSimulatorMode(*simFlag)
	if err != nil {
		fmt.Fprintln(stderr, "serve: -simulator:", err)
		return exitUsage
	}
	allowed, err := parseUIDs(*uids)
	if err != nil {

		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))

	priv, err := signkey.LoadKeyFile(*keyPath)
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	sig, err := signkey.NewSigner(priv)
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, warns, err := store.OpenFromFile(ctx, *urlFile, store.Options{ApplicationName: "sakuraops-signer", MaxConns: 4})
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
	if user != signerRole {
		fmt.Fprintf(stderr, "serve: the database role must be %s (refusing to run as another role)\n", signerRole)
		return exitConfig
	}
	svc, err := signer.New(sig, sqlstore.New(st), signer.Config{TTL: *ttl, Simulator: simMode})
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	srv, err := signer.NewServer(svc, signer.ServerConfig{Socket: *socket, AllowedUIDs: allowed, Logger: log})
	if err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	if err := srv.Listen(); err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitConfig
	}
	log.Info("signer listening", "socket", *socket, "key_id", sig.KeyID(), "allowed_uids", len(allowed))
	if err := srv.Serve(ctx); err != nil {
		fmt.Fprintln(stderr, "serve:", err)
		return exitFail
	}
	return exitOK
}
