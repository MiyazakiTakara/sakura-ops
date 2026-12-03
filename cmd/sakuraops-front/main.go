// Command sakuraops-front is the TLS front of the LAB Compose deployment for the browser UI and API (docs/dev/lab-deploy.md, part B of
// #105). It terminates HTTPS and forwards to the hub over a private network. It is deliberately small:
//
//   - HTTPS only (TLS 1.2 minimum, Go's default AEAD suites, ALPN h2 and http/1.1). There is no plain HTTP listener and no redirect.
//
//   - It forwards NOTHING about the client: the hub trusts no forwarding header (docs/dev/auth.md), so Forwarded, X-Forwarded-* and
//     X-Real-IP from the client are deleted and none is added. The hub sees the front's address as the peer.
//
//   - Requests whose Host is not the configured public host are refused (421); the hub itself enforces the Origin of every mutation.
//
//   - Upgrade requests (WebSocket) are refused: the hub has no such endpoint yet.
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
	"net/http/httputil"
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
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || *listen == "" || *upstream == "" || *publicHost == "" || *certFile == "" || *keyFile == "" {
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
	srv := newServer(*listen, newHandler(up, *publicHost, log), tlsConfig(cert))
	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "listen:", err)
		return exitConfig
	}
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
		MinVersion:   tls.VersionTLS12,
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

// forwardingHeaders are never passed on: the hub does not trust them and the front does not vouch for the client.
var forwardingHeaders = []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Server", "X-Real-Ip", "Via", "True-Client-Ip", "Cf-Connecting-Ip"}

func newHandler(up *url.URL, publicHost string, log *slog.Logger) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(up)
			r.Out.Host = r.In.Host
			for _, h := range forwardingHeaders {
				r.Out.Header.Del(h)
			}
		},
		FlushInterval: -1, // stream as the hub writes (SSE)
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ResponseHeaderTimeout: 60 * time.Second,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
			DisableCompression:    true,
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Server")
			resp.Header.Del("X-Powered-By")
			resp.Header.Set("Strict-Transport-Security", hsts)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Warn("upstream error", "path_class", "redacted")
			w.Header().Set("Strict-Transport-Security", hsts)
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", hsts)
		if strings.ToLower(r.Host) != publicHost {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		if r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
			http.Error(w, "upgrade is not supported", http.StatusNotImplemented)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
		rp.ServeHTTP(w, r)
	})
}
