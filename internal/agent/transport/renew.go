package transport

import (
	"context"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

// Renewal is the agent's certificate renewal (NEXT-027). The agent keeps its key: it signs a new certificate request with it and the gateway
// relays the request, over a new mutual-TLS connection that presents the agent's current certificate, to the issuer, which binds it to the serial of the certificate the agent
// presented. The new certificate is verified and installed atomically; the stream in use keeps its old certificate until that expires or the
// connection ends, and the next connection presents the new one.
type Renewal struct {
	// CSR returns a PEM certificate request made with the agent's current key.
	CSR func() ([]byte, error)
	// Install verifies the new certificate (pinned CA bundle, profile, this agent and host, this key, valid now) and replaces the certificate file
	// atomically. A failure leaves the old certificate in place.
	Install func(certPEM []byte, now time.Time) error
	// Check is how often the agent looks at its certificate (default 10 minutes, with jitter).
	Check time.Duration
}

const (
	defaultRenewCheck = 10 * time.Minute
	renewCallTimeout  = 20 * time.Second
	// The agent asks once two thirds of the certificate's life are over. The issuer refuses before one half.
	renewDueNum, renewDueDen = 2, 3
)

// ErrRenewalNotDue is returned by RenewOnce when the certificate is not old enough.
var ErrRenewalNotDue = errors.New("transport: the certificate is not due for renewal")

// RenewalRefused is the gateway's or the issuer's refusal, with the stable code.
type RenewalRefused struct{ Code string }

func (r *RenewalRefused) Error() string { return "renewal refused: " + r.Code }

// Due reports whether a certificate valid from notBefore to notAfter is due for renewal at now.
func Due(notBefore, notAfter, now time.Time) bool {
	total := notAfter.Sub(notBefore)
	return total > 0 && now.Sub(notBefore)*renewDueDen >= total*renewDueNum
}

// RenewOnce renews the certificate when it is due (force skips that test; the gateway and issuer still decide). It returns nil after the new
// certificate was installed.
func (c *Client) RenewOnce(ctx context.Context, force bool) error {
	if c.cfg.Renewal == nil {
		return errors.New("transport: renewal is not configured")
	}
	now := c.now()
	cert, ident, err := c.cfg.Credentials(now)
	if err != nil {
		return fmt.Errorf("renewal: current certificate: %w", err)
	}
	if !force && !Due(ident.NotBefore, ident.NotAfter, now) {
		return ErrRenewalNotDue
	}
	csr, err := c.cfg.Renewal.CSR()
	if err != nil {
		return fmt.Errorf("renewal: request: %w", err)
	}
	cc, err := c.dial(cert)
	if err != nil {
		return err
	}
	defer cc.Close()
	cctx, cancel := context.WithTimeout(ctx, renewCallTimeout)
	defer cancel()
	rep, err := pb.NewAgentHubClient(cc).Renew(cctx, &pb.RenewRequest{CsrPem: csr})
	if err != nil {
		if st, ok := status.FromError(err); ok && st.Code() == codes.Unimplemented {
			return &RenewalRefused{Code: "renewal_unsupported"} // an older gateway, or one without an issuer socket
		}
		return fmt.Errorf("renewal: %s", errText(err))
	}
	if !rep.GetOk() {
		code := rep.GetCode()
		if len(code) > 64 {
			code = code[:64]
		}
		return &RenewalRefused{Code: code}
	}
	if err := c.cfg.Renewal.Install(rep.GetCertificatePem(), c.now()); err != nil {
		return fmt.Errorf("renewal: the new certificate was refused locally (the old one is kept): %w", err)
	}
	return nil
}

func (c *Client) renewLoop(ctx context.Context) {
	check := c.cfg.Renewal.Check
	if check <= 0 {
		check = defaultRenewCheck
	}
	sl := c.cfg.Sleep
	if sl == nil {
		sl = sleep
	}
	wait := time.Duration(mrand.Int64N(int64(30 * time.Second))) // not in lock step with the connect storm after a restart
	retry := time.Minute
	for {
		sl(ctx, wait)
		if ctx.Err() != nil {
			return
		}
		err := c.RenewOnce(ctx, false)
		var ref *RenewalRefused
		switch {
		case err == nil:
			c.log.Info("certificate renewed; the next connection presents the new one")
			retry, wait = time.Minute, check
		case errors.Is(err, ErrRenewalNotDue):
			wait = check
		case errors.As(err, &ref) && ref.Code == "renewal_too_early":
			wait = check
		case errors.As(err, &ref) && ref.Code == "renewal_not_extending":
			// The CA ends too soon (or the validity was lowered): retrying cannot help until the operator acts; look again at the normal interval.
			c.log.Warn("certificate renewal would not extend the certificate (the CA expires too soon or the validity is too short); not retrying quickly", "retry_in", check.String())
			wait = check
		case errors.As(err, &ref) && ref.Code == "renewal_unsupported":
			// A gateway without an issuer socket (or an older one): nothing to retry quickly; look again at the normal interval.
			c.log.Warn("this gateway does not renew certificates; the certificate will expire unless renewal is enabled or the agent is enrolled again", "retry_in", check.String())
			wait = check
		default:
			c.log.Warn("certificate renewal failed; will retry", "err", errText(err), "retry_in", retry.String())
			wait = retry + time.Duration(mrand.Int64N(int64(retry/2)+1))
			if retry *= 2; retry > check {
				retry = check
			}
		}
		if wait < time.Second {
			wait = time.Second
		}
	}
}
