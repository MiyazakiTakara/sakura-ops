// Command sakuraops-server is the SakuraOps hub (P01 skeleton: health and the
// embedded web UI only).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
	"github.com/MiyazakiTakara/sakura-ops/internal/webui"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "admin" {
		os.Exit(runAdmin(os.Args[2:], defaultAdminEnv()))
	}
	listen := flag.String("listen", "127.0.0.1:8080", "address to listen on")
	healthcheck := flag.Bool("healthcheck", false, "probe http://<listen>/healthz and exit 0 (healthy) or 1")
	flag.Parse()

	if *healthcheck {
		ctx, cancel := context.WithTimeout(context.Background(), healthcheckTimeout)
		defer cancel()
		if err := probeHealth(ctx, *listen); err != nil {
			fmt.Fprintln(os.Stderr, "healthcheck failed:", err)
			os.Exit(1)
		}
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	if err := run(*listen, log); err != nil {
		log.Error("server failed", "err", err)
		os.Exit(1)
	}
}

func run(addr string, log *slog.Logger) error {
	if err := validateAuthFlags(addr); err != nil {
		return err
	}
	proxy, err := httpserver.ParseTrustedProxy(*trustedProxy)
	if err != nil {
		return fmt.Errorf("-trusted-proxy: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 3)
	var x extras
	dbOpts, closeDB, err := databaseOptions(ctx, *databaseURLFile, addr, log, errc, &x)
	if err != nil {
		return err
	}
	defer closeDB()

	dbOpts = append(dbOpts, httpserver.WithTrustedProxy(proxy, log))
	if proxy.IsValid() {
		log.Info("trusted proxy configured: its client address header is honoured from this peer only", "peer", proxy.String(), "header", httpserver.ClientIPHeader)
	}
	srv := newHTTPServer(addr, dbOpts)
	if x.enroll != nil {
		serveEnroll(x.enroll, log, errc)
		defer shutdownEnroll(x.enroll)
	}

	go func() {
		log.Info("listening", "addr", addr)
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// newHTTPServer builds the server. Long-lived live streams (run events) must not delay Shutdown, but request contexts must NOT be
// cancelled for that (a POST or a login in the middle of its transaction has to finish): the streams get their own signal,
// closed by RegisterOnShutdown, and end with closed:shutdown. See docs/dev/runs.md "Live events".
func newHTTPServer(addr string, opts []httpserver.Option) *http.Server {
	return newHTTPServerWith(addr, func(o ...httpserver.Option) http.Handler { return httpserver.New(webui.FS(), o...) }, opts)
}

func newHTTPServerWith(addr string, build func(...httpserver.Option) http.Handler, opts []httpserver.Option) *http.Server {
	stop := make(chan struct{})
	var once sync.Once
	srv := &http.Server{
		Addr:              addr,
		Handler:           build(append(append([]httpserver.Option(nil), opts...), httpserver.WithShutdownSignal(stop))...),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	srv.RegisterOnShutdown(func() { once.Do(func() { close(stop) }) })
	return srv
}

const healthcheckTimeout = 3 * time.Second

// probeHealth GETs /healthz on the address the server listens on. It exists so
// the distroless runtime image needs no curl or shell. Wildcard and empty hosts
// are probed through loopback.
func probeHealth(ctx context.Context, listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	url := "http://" + net.JoinHostPort(host, port) + "/healthz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	// No redirects: /healthz answering anything but 200 is unhealthy.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}
