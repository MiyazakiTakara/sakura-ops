// Command sakuraops-probe is the container health probe of the lab Compose deployment (docs/dev/lab-deploy.md). The runtime images
// are distroless (no shell, no curl), so a Compose healthcheck needs a program of its own. It makes one bounded check and exits 0
// (healthy) or 1 (not healthy). It reads no secret, writes nothing and prints one short line to stderr on failure.
//
//	sakuraops-probe http URL            GET URL (http only, no redirects), healthy on status 200
//	sakuraops-probe tcp ADDR            a TCP connection to ADDR (host:port) succeeds
//	sakuraops-probe socket PATH         PATH exists and is a Unix socket (the listener of a process that only serves a socket)
//	sakuraops-probe signer-info PATH    asks the signer on its socket for its public key (an end-to-end check of the worker's path
//	                                    to the signer: socket permission, peer uid, process alive)
//	sakuraops-probe issuer-info PATH    asks the issuer on its socket for its CA certificate (an end-to-end check of the enrollment
//	                                    process's path to the issuer: socket group, peer uid allow-list, process alive; no certificate is issued)
//	sakuraops-probe issuer-renew-op PATH | issuer-issue-op PATH
//	                                    healthy when the issuer ADMITS that operation from this uid (a refusal of the content, never op_not_allowed;
//	                                    ephemeral key and random identity, nothing can be certified): the gateway may renew and not issue (NEXT-027)
//	sakuraops-probe process PATH        PID 1 of this container runs the executable PATH
//
// Exit codes: 0 healthy; 1 not healthy; 2 usage.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
)

const timeout = 3 * time.Second

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprintln(stderr, "usage: sakuraops-probe http URL | tcp ADDR | socket PATH | signer-info PATH | issuer-info PATH | process PATH")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var err error
	switch args[0] {
	case "http":
		err = probeHTTP(ctx, args[1])
	case "tcp":
		err = probeTCP(ctx, args[1])
	case "socket":
		err = probeSocket(args[1])
	case "signer-info":
		err = probeSigner(ctx, args[1])
	case "issuer-info":
		err = probeIssuer(ctx, args[1])
	case "issuer-renew-op":
		err = probeIssuerOp(ctx, "renew", args[1])
	case "issuer-issue-op":
		err = probeIssuerOp(ctx, "issue", args[1])
	case "process":
		err = probeProcess(args[1], "/proc/1/exe")
	default:
		fmt.Fprintf(stderr, "unknown check %q\n", args[0])
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "unhealthy:", err)
		return 1
	}
	return 0
}

func probeHTTP(ctx context.Context, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return errors.New("an http URL is required")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func probeTCP(ctx context.Context, addr string) error {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("invalid address: %w", err)
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

func probeSocket(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("an absolute path is required")
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSocket == 0 {
		return errors.New("not a socket")
	}
	return nil
}

func probeSigner(ctx context.Context, path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("an absolute path is required")
	}
	_, _, err := signerclient.Client{Socket: path}.Info(ctx)
	return err
}

func probeIssuer(ctx context.Context, path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("an absolute path is required")
	}
	_, _, err := issuerwire.Client{Socket: path}.Info(ctx)
	return err
}

// probeProcess compares the executable of PID 1 (exe is the link to read, a parameter for tests) with want.
func probeProcess(want, exe string) error {
	got, err := os.Readlink(exe)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("pid 1 runs %q", got)
	}
	return nil
}
