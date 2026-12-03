// Command sakuraops-front is the TLS front of the LAB Compose deployment for the browser UI and API (docs/dev/lab-deploy.md, part B of
// #105). It terminates HTTPS and forwards to the hub over a private network. It is deliberately small:
//
//   - HTTPS only (TLS 1.2 minimum with ECDHE + AES-GCM or ChaCha20-Poly1305 suites only, TLS 1.3 preferred, ALPN h2 and http/1.1). There is no
//     plain HTTP listener and no redirect.
//
//   - It forwards NO client-supplied identity: Forwarded, X-Forwarded-*, X-Real-IP and every other forwarding or client-address header from the
//     client are deleted. It adds exactly one header of its own, X-SakuraOps-Client-IP, set once from the actual TCP peer (any inbound copy is
//     deleted first). The hub honours that header only from this front's fixed address (its -trusted-proxy), and from nobody else.
//
//   - Requests whose Host is not the configured public host are refused (421); the hub itself enforces the Origin of every mutation.
//
//   - Upgrade requests (WebSocket) are refused: the hub has no such endpoint yet.
//
//   - It limits attempts per client address on the login, reauth and password endpoints and answers 429 itself (limiter.go). With the hub's
//     trusted-proxy setting the hub already keeps a throttle bucket per real client; this limiter is defence in depth (and what protects a hub
//     whose -trusted-proxy is misconfigured, where every client would otherwise share the front's address).
//
//   - It adds Strict-Transport-Security to every response and removes Server and X-Powered-By. The hub's own security headers pass through.
//
//   - It is NOT used for the agent gateway: agent mTLS is never terminated by a proxy (docs/dev/gateway.md); the gateway publishes its
//     own port, which is already plain L4.
//
//     sakuraops-front -listen ADDR -upstream http://hub:8080 -public-host HOST[:PORT] -tls-cert FILE -tls-key FILE
//
// It refuses to run as root, with a key that is group/world accessible or not owned by the current user, or with a certificate that is
// not a valid serverAuth leaf matching its key (internal/gateway/servertls.Load). Exit codes: 0 stopped; 1 runtime failure; 2 usage;
// 3 configuration error.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/servertls"
)

const (
	exitOK     = 0
	exitFail   = 1
	exitUsage  = 2
	exitConfig = 3

	hsts        = "max-age=31536000"
	maxBodySize = 8 << 20
	defMaxConns = 512
)

func main() { os.Exit(run(os.Args[1:], os.Stderr, os.Geteuid)) }

func run(args []string, stderr io.Writer, euid func() int) int {
	fs := flag.NewFlagSet("sakuraops-front", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "", "HTTPS listen address (host:port)")
	upstream := fs.String("upstream", "", "hub base URL, http://host:port")
	publicHost := fs.String("public-host", "", "the only Host header value accepted (host or host:port, as the browser sends it)")
	certFile := fs.String("tls-cert", "", "server certificate chain (PEM)")
	keyFile := fs.String("tls-key", "", "server private key (PEM, 0600 or 0400, owned by this user)")
	maxConns := fs.Int("max-conns", defMaxConns, "maximum simultaneous connections (a slow client can hold one for at most the read timeout)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *listen == "" || *upstream == "" || *publicHost == "" || *certFile == "" || *keyFile == "" || *maxConns < 1 {
		fmt.Fprintln(stderr, "usage: sakuraops-front -listen ADDR -upstream URL -public-host HOST[:PORT] -tls-cert FILE -tls-key FILE")
		return exitUsage
	}
	if euid() == 0 {
		fmt.Fprintln(stderr, "refusing to run as root")
		return exitConfig
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	up, err := parseUpstream(*upstream)
	if err != nil {
		fmt.Fprintln(stderr, "upstream:", err)
		return exitConfig
	}
	if err := validPublicHost(*publicHost); err != nil {
		fmt.Fprintln(stderr, "public-host:", err)
		return exitConfig
	}
	cert, leaf, err := servertls.Load(*certFile, *keyFile, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "tls:", err)
		return exitConfig
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := newServer(*listen, newHandler(up, *publicHost, log, newLimiter(defaultLimiter(), time.Now)), tlsConfig(cert))
	tcp, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "listen:", err)
		return exitConfig
	}
	lis := limitListener(tcp, *maxConns)
	log.Info("front listening (HTTPS only)", "addr", lis.Addr().String(), "public_host", *publicHost, "upstream", up.Host, "cert_not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(lis, "", "") }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		return exitOK
	case err := <-errc:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(stderr, "serve:", err)
			return exitFail
		}
		return exitOK
	}
}

func parseUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("must look like http://host:port")
	}
	return u, nil
}

func validPublicHost(h string) error {
	if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, "/@ ?#") {
		return errors.New("must be a lower-case host or host:port")
	}
	return nil
}

func tlsConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// TLS 1.2: forward-secret AEAD suites only (no CBC, no SHA-1, no static RSA). TLS 1.3 suites are fixed by the library and all AEAD.
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}
}

func newServer(addr string, h http.Handler, cfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		TLSConfig:         cfg,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		// No WriteTimeout: live event streams (SSE) are long lived and end when the hub or the client ends them.
		IdleTimeout:    60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
}

// forwardingHeaders are never passed on: the hub does not trust them and the front does not vouch for the client. The list also holds the
// non-standard client-address headers and the request-rewriting overrides some stacks honour.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server", "X-Forwarded",
	"X-Real-Ip", "Via", "True-Client-Ip", "Cf-Connecting-Ip", "X-Client-Ip", "Client-Ip", "X-Cluster-Client-Ip", "Fastly-Client-Ip",
	"X-Sakuraops-Client-Ip", "X-Original-Url", "X-Rewrite-Url", "X-Http-Method-Override", "X-Method-Override", "X-Http-Method"}

// limitedPaths are the endpoints that check a password; they are limited per client address.
var limitedPaths = map[string]bool{"/api/v1/auth/login": true, "/api/v1/auth/reauth": true, "/api/v1/auth/password": true}
