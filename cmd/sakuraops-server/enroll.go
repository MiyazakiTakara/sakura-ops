package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollhttp"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

var (
	enrollListen = flag.String("enroll-listen", "", "address of the separate agent-facing enrollment listener (HTTPS); empty disables agent enrollment (needs -database-url-file, -issuer-socket and the two TLS files)")
	enrollCert   = flag.String("enroll-tls-cert-file", "", "server certificate (PEM) of the enrollment listener")
	enrollKey    = flag.String("enroll-tls-key-file", "", "private key (PEM, mode 0600, owned by the hub user) of the enrollment listener")
	issuerSocket = flag.String("issuer-socket", "", "Unix socket of the issuer process; the hub asks it for certificates of approved enrollments (the hub holds no CA key)")
)

// extras are the hub parts that are not handler options.
type extras struct {
	enroll *http.Server
}

// buildEnrollServer constructs the enrollment listener when it is configured. All-or-nothing: a partial configuration is an error.
func buildEnrollServer(st *store.Store, log *slog.Logger) (*http.Server, error) {
	set := 0
	for _, v := range []string{*enrollListen, *enrollCert, *enrollKey, *issuerSocket} {
		if v != "" {
			set++
		}
	}
	if set == 0 {
		return nil, nil
	}
	if set != 4 {
		return nil, errors.New("enrollment needs -enroll-listen, -enroll-tls-cert-file, -enroll-tls-key-file and -issuer-socket together")
	}
	cfg, err := enrollhttp.TLSConfig(*enrollCert, *enrollKey)
	if err != nil {
		return nil, err
	}
	svc, err := enrollment.NewAgent(st, enrollment.AgentConfig{Issuer: issuerAdapter{c: issuerwire.Client{Socket: *issuerSocket}}}, log)
	if err != nil {
		return nil, err
	}
	return enrollhttp.NewServer(*enrollListen, enrollhttp.New(svc, enrollhttp.Options{Log: log}), cfg), nil
}

func serveEnroll(srv *http.Server, log *slog.Logger, errc chan<- error) {
	go func() {
		log.Info("enrollment listener (HTTPS, agent-facing)", "addr", srv.Addr)
		errc <- fmt.Errorf("enrollment listener: %w", srv.ListenAndServeTLS("", ""))
	}()
}

func shutdownEnroll(srv *http.Server) {
	if srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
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
