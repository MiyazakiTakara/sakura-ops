// Command sakuraops-agent is the SakuraOps host agent (NEXT-016: the core, without a transport).
//
//	sakuraops-agent version
//	sakuraops-agent check       -config PATH
//	sakuraops-agent run         -config PATH
//	sakuraops-agent offer-file  -config PATH -envelope FILE -signature FILE   (lab test hook)
//	sakuraops-agent keygen-csr  -config PATH                                  (new key in the state dir, CSR on stdout)
//	sakuraops-agent enroll      -config PATH -controller URL -controller-ca FILE -invite-id ID [-token-file PATH]
//
// It refuses to run as root (uid or euid 0); there is no override. It sets umask 077, requires the state directory to be
// owned by the agent user, mode 0700 and not a symlink, and takes a lock on it. `run` starts the core and, when the
// configuration names a gateway, connects to it (outbound gRPC over TLS 1.3 with the agent's client certificate, NEXT-017b;
// the agent never listens); without a gateway it idles until SIGINT/SIGTERM. `offer-file` feeds one
// signed command (envelope and signature as files) to the core and prints the non-secret outcome; it exists for lab
// tests, grants no authority (the same verification applies) and fails while an agent holds the state directory.
//
// Exit codes: 0 success; 1 runtime failure; 2 usage; 3 configuration, permission or root refusal.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/config"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/core"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/agentkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
	"github.com/MiyazakiTakara/sakura-ops/internal/buildinfo"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 2
	exitConfig = 3
)

// env is what main injects and tests replace.
type env struct {
	euid, uid   func() int
	clockSynced func() bool
	now         func() time.Time // nil: time.Now
	stdout      io.Writer
	stderr      io.Writer
}

func main() {
	syscall.Umask(0o077)
	os.Exit(run(os.Args[1:], env{euid: os.Geteuid, uid: os.Getuid, clockSynced: kernelClockSynced, stdout: os.Stdout, stderr: os.Stderr}))
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: sakuraops-agent version | check -config PATH | run -config PATH | offer-file -config PATH -envelope FILE -signature FILE | keygen-csr -config PATH | enroll -config PATH -controller URL -controller-ca FILE -invite-id ID [-token-file PATH]")
}

func run(args []string, e env) int {
	if len(args) == 0 {
		usage(e.stderr)
		return exitUsage
	}
	switch args[0] {
	case "version":
		i := buildinfo.Get()
		fmt.Fprintf(e.stdout, "sakuraops-agent %s commit=%s %s\n", i.Version, i.Commit, i.GoVersion)
		return exitOK
	case "check", "run", "offer-file", "keygen-csr", "enroll":
	default:
		usage(e.stderr)
		return exitUsage
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	cfgPath := fs.String("config", "", "path of the agent configuration (JSON)")
	envPath := fs.String("envelope", "", "offer-file: canonical envelope bytes")
	sigPath := fs.String("signature", "", "offer-file: raw 64-byte signature")
	var ef enrollFlags
	if args[0] == "enroll" {
		ef.register(fs)
	}
	if err := fs.Parse(args[1:]); err != nil || *cfgPath == "" || fs.NArg() != 0 {
		usage(e.stderr)
		return exitUsage
	}
	// Root is refused before anything is read or created.
	if err := config.RefuseRoot(e.euid, e.uid); err != nil {
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitConfig
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitConfig
	}
	if err := config.CheckStateDir(cfg.StateDir, e.euid()); err != nil {
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitConfig
	}
	if args[0] == "enroll" {
		return enrollCmd(cfg, *cfgPath, ef, e)
	}
	if args[0] == "keygen-csr" {
		return keygenCSR(cfg, e)
	}
	now := time.Now
	if e.now != nil {
		now = e.now
	}
	// A configured certificate must be this agent's: chain to the pinned CA, the profile, agent_id and host_id of the
	// configuration, the key in the state directory. Anything else refuses the start (also for check).
	ident, err := config.LoadIdentity(cfg, now())
	if err != nil {
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitConfig
	}
	if args[0] == "check" {
		return check(cfg, ident, e)
	}
	proto := &action.Protocol{} // fed by the transport, read by agent.version
	c, err := core.Open(cfg.StateDir, core.Config{
		Trust: cfg.Trust, HostID: cfg.HostID, AgentID: cfg.AgentID, Allow: cfg.Allow, Actions: action.DefaultWith(action.Options{Protocol: proto, Simulator: cfg.Simulator}),
		MaxConcurrent: cfg.MaxConcurrent, MaxSkew: time.Duration(cfg.MaxSkewSecs) * time.Second, ClockSynced: e.clockSynced,
	})
	if err != nil {
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitConfig
	}
	defer c.Close()
	if args[0] == "offer-file" {
		return offerFile(c, *envPath, *sigPath, e)
	}
	return serve(c, cfg, e, proto)
}

// check validates and prints a summary without secrets.
func check(cfg *config.Loaded, ident *config.Identity, e env) int {
	fmt.Fprintf(e.stdout, "config: ok\nstate_dir: %s (owner and mode 0700 verified)\nhost_id: %s\nenrolled: %t\n", cfg.StateDir, cfg.HostID, cfg.AgentID != "")
	for _, id := range cfg.Trust.KeyIDs() {
		fmt.Fprintf(e.stdout, "trusted_key: %s\n", id)
	}
	fmt.Fprintf(e.stdout, "simulator: %t\n", cfg.Simulator)
	for _, a := range cfg.Allow {
		fmt.Fprintf(e.stdout, "allow: %s@%d\n", a.ID, a.Version)
	}
	if g := cfg.Gateway; g != nil {
		fmt.Fprintf(e.stdout, "gateway: %s\ngateway_server_name: %s\ngateway_server_ca: %s\n", g.Address, g.ServerName, g.ServerCA)
		if _, err := transport.LoadServerCAs(g.ServerCA); err != nil {
			fmt.Fprintln(e.stderr, "sakuraops-agent: gateway server CA:", err)
			return exitConfig
		}
	} else {
		fmt.Fprintln(e.stdout, "gateway: none configured (the agent will not connect)")
	}
	fmt.Fprintf(e.stdout, "max_concurrent: %d\nmax_skew_seconds: %d\nclock_synchronised: %t\n", cfg.MaxConcurrent, cfg.MaxSkewSecs, e.clockSynced())
	if ident != nil {
		fmt.Fprintf(e.stdout, "identity: ok\ncert_serial: %s\ncert_issuer_key_id: %s\ncert_not_after: %s\n", ident.Serial, ident.IssuerKeyID, ident.NotAfter.Format(time.RFC3339))
	} else {
		fmt.Fprintln(e.stdout, "identity: no certificate configured (not enrolled)")
	}
	if cfg.AgentID == "" {
		fmt.Fprintln(e.stdout, "note: no agent_id configured; every command will be refused (not_enrolled)")
	}
	return exitOK
}

func serve(c *core.Core, cfg *config.Loaded, e env, proto *action.Protocol) int {
	log := slog.New(slog.NewTextHandler(e.stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if cfg.Gateway == nil {
		log.Info("agent core started without a gateway (no gateway configured: not enrolled or offline-only)", "enrolled", cfg.AgentID != "", "capabilities", len(c.Capabilities()))
	} else {
		bi := buildinfo.Get()
		cl, err := transport.FromConfig(cfg, c, bi.Version, bi.Commit, log, proto)
		if err != nil {
			fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
			return exitConfig
		}
		log.Info("agent started; connecting to the gateway (outbound only, no listener)", "gateway", cfg.Gateway.Address, "server_name", cfg.Gateway.ServerName, "boot_id", cl.BootID(), "capabilities", len(c.Capabilities()))
		go func() { _ = cl.Run(ctx) }()
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return exitOK
		case <-t.C:
			if err := c.Prune(); err != nil {
				log.Error("journal prune failed", "err", err)
			}
		}
	}
}

type offerOut struct {
	CommandID string       `json:"command_id,omitempty"`
	Status    string       `json:"status"`
	Code      string       `json:"code,omitempty"`
	State     string       `json:"state,omitempty"`
	Result    *core.Result `json:"result,omitempty"`
}

func offerFile(c *core.Core, envPath, sigPath string, e env) int {
	if envPath == "" || sigPath == "" {
		usage(e.stderr)
		return exitUsage
	}
	envelope, err1 := readBounded(envPath, 64<<10)
	sig, err2 := readBounded(sigPath, 128)
	if err := errors.Join(err1, err2); err != nil {
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitUsage
	}
	a := c.Offer(context.Background(), envelope, sig)
	if a.CommandID != "" {
		c.Wait(a.CommandID)
		if st, res, ok := c.Status(a.CommandID); ok && a.Status == core.AckAccepted {
			a.State, a.Result = st, res
		}
	}
	_ = json.NewEncoder(e.stdout).Encode(offerOut{CommandID: a.CommandID, Status: string(a.Status), Code: a.Code, State: string(a.State), Result: a.Result})
	if a.Status == core.AckRejected {
		return exitFail
	}
	return exitOK
}

func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: too large", path)
	}
	return b, nil
}

// keygenCSR creates the agent's private key in the state directory (ECDSA P-256, 0600, never overwritten) and prints the
// certificate request on stdout. The key never leaves the host; only the request (the public key and a proof of
// possession) is printed. It needs the agent_id of an identity the operator created for this host (docs/dev/issuer.md).
func keygenCSR(cfg *config.Loaded, e env) int {
	if cfg.AgentID == "" {
		fmt.Fprintln(e.stderr, "sakuraops-agent: keygen-csr needs agent_id in the configuration (create the agent identity first)")
		return exitConfig
	}
	priv, err := agentkey.Generate(cfg.KeyPath())
	if err != nil {
		if errors.Is(err, secretfile.ErrExist) {
			fmt.Fprintf(e.stderr, "sakuraops-agent: %s already exists: refusing to overwrite a key (remove it deliberately to start over)\n", cfg.KeyPath())
		} else {
			fmt.Fprintln(e.stderr, "sakuraops-agent: keygen-csr:", err)
		}
		return exitConfig
	}
	csr, err := agentkey.CSR(priv, cfg.AgentID)
	if err != nil {
		fmt.Fprintln(e.stderr, "sakuraops-agent: keygen-csr:", err)
		return exitFail
	}
	fmt.Fprintf(e.stderr, "key written to %s (mode 0600); it never leaves this host. Send only the request below to the issuer.\n", cfg.KeyPath())
	_, _ = e.stdout.Write(csr)
	return exitOK
}
