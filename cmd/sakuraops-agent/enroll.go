package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/config"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/enroll"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/enrolltoken"
)

// Exit codes of enroll beyond the common ones: 4 TLS or controller error, 6 invite rejected, closed or already used.
const (
	exitNetwork = 4
	exitClosed  = 6
)

type enrollFlags struct {
	controller, controllerCA, inviteID, tokenFile string
	gwAddr, gwName, gwCA                          string
}

func (f *enrollFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.controller, "controller", "", "enroll: https://host[:port] of the enrollment listener")
	fs.StringVar(&f.controllerCA, "controller-ca", "", "enroll: file with the CA certificate the controller's TLS certificate must chain to (pinned; no system roots, no insecure mode)")
	fs.StringVar(&f.inviteID, "invite-id", "", "enroll: the invite id shown by the administrator")
	fs.StringVar(&f.tokenFile, "token-file", "", "enroll: file (mode 0600, owned by this user, not a symlink) holding the one-time token; without it the token is asked on the terminal without echo. Never an argument or an environment variable")
	fs.StringVar(&f.gwAddr, "gateway-address", "", "enroll: host:port of the agent gateway to write into the configuration")
	fs.StringVar(&f.gwName, "gateway-server-name", "", "enroll: name the gateway certificate must carry")
	fs.StringVar(&f.gwCA, "gateway-ca", "", "enroll: absolute path of the pinned gateway server CA file")
}

// enrollCmd generates the key here, claims the invite, prints the fingerprint, waits for approval and stores the certificate and the
// configuration. The private key never leaves this host.
func enrollCmd(cfg *config.Loaded, cfgPath string, f enrollFlags, e env) int {
	if f.controller == "" || f.controllerCA == "" || f.inviteID == "" {
		usage(e.stderr)
		return exitUsage
	}
	cl, err := enroll.NewClient(f.controller, f.controllerCA)
	if err != nil {
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitConfig
	}
	o := enroll.Options{Cfg: cfg, ConfigPath: cfgPath, Client: cl, InviteID: f.inviteID, Out: e.stdout, Now: e.now}
	if f.tokenFile != "" {
		o.Token = func() (string, error) { return enrolltoken.FromFile(f.tokenFile) }
	} else {
		o.Token = func() (string, error) { return enrolltoken.Prompt(int(os.Stdin.Fd()), os.Stderr) }
	}
	if f.gwAddr != "" || f.gwName != "" || f.gwCA != "" {
		o.Gateway = &config.Gateway{Address: f.gwAddr, ServerName: f.gwName, ServerCA: f.gwCA}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = enroll.Run(ctx, o)
	var ae *enroll.APIError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, enroll.ErrAlreadyEnrol):
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitConfig
	case errors.Is(err, enroll.ErrClosed):
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitClosed
	case errors.As(err, &ae) && (ae.Status == 401 || ae.Status == 409 || ae.Status == 410):
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err, "(the invite is not valid or was already used; ask the administrator for a new one)")
		return exitClosed
	default:
		fmt.Fprintln(e.stderr, "sakuraops-agent:", err)
		return exitNetwork
	}
}
