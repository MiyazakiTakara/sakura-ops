package server

import (
	"context"
	"errors"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

// Renewal limits (NEXT-027). The request is a CSR (a few hundred bytes); the issuer refuses anything over 8 KiB too.
const (
	maxRenewCSR = 8 << 10
	// minRenewGap is the shortest time between two renewal calls of one agent that reach the issuer. A healthy agent renews once in days;
	// a loop (or a stolen certificate hammering the endpoint) is answered with ResourceExhausted before the issuer or the registry see it.
	minRenewGap = 5 * time.Second
	// maxRenewInFlight bounds the calls to the issuer at once, across all agents.
	maxRenewInFlight = 8
)

// Renewed is what the issuer returns for a renewal.
type Renewed struct {
	CertPEM  []byte
	NotAfter time.Time
}

// RenewRefused is an issuer refusal carried by the renewer: Code is the stable code the agent receives.
type RenewRefused struct{ Code string }

func (r *RenewRefused) Error() string { return "renewal refused: " + r.Code }

// Renewer asks the issuer for a new certificate for the same key (cmd/sakuraops-gateway adapts the issuer socket client). The gateway has
// no CA key and no issuance code: it relays a CSR together with the serial of the certificate the agent PRESENTED, and the issuer decides.
type Renewer interface {
	Renew(ctx context.Context, agentID, csrPEM, certIssuerKeyID, certSerial string) (Renewed, error)
}

type renewState struct {
	mu   sync.Mutex
	last map[string]time.Time // agent id -> last attempt that passed the gap check
	sem  chan struct{}
}

func (s *Server) renewAllowed(agentID string) bool {
	s.renew.mu.Lock()
	defer s.renew.mu.Unlock()
	now := time.Now()
	if t, ok := s.renew.last[agentID]; ok && now.Sub(t) < minRenewGap {
		return false
	}
	if len(s.renew.last) > 8192 { // bounded memory: drop entries that no longer limit anything
		for k, t := range s.renew.last {
			if now.Sub(t) >= minRenewGap {
				delete(s.renew.last, k)
			}
		}
	}
	s.renew.last[agentID] = now
	return true
}

// Renew implements AgentHub.Renew: one unary call over the agent's mTLS connection.
//
// The caller is the certificate of the TLS handshake (peerIdentity re-verifies chain, profile and validity), looked up in the registry right
// now (a revoked, retired or unknown certificate is Unauthenticated, as at the handshake). Nothing in the request names an agent or a serial:
// the gateway passes the PRESENTED certificate's agent id, issuer key id and serial to the issuer, so a request can only ever renew the certificate
// its own connection proved.
func (h *hub) Renew(ctx context.Context, req *pb.RenewRequest) (*pb.RenewReply, error) {
	s := h.s
	if s.cfg.Renewer == nil {
		return nil, status.Error(codes.Unimplemented, "renewal is not enabled on this gateway")
	}
	id, err := s.peerIdentity(ctx)
	if err != nil {
		return nil, status.Error(codes.Unauthenticated, "certificate refused")
	}
	if n := len(req.GetCsrPem()); n == 0 || n > maxRenewCSR {
		return nil, status.Error(codes.InvalidArgument, "the certificate request is empty or too large")
	}
	lctx, cancel := context.WithTimeout(ctx, s.cfg.LookupTimeout)
	defer cancel()
	res, err := s.cfg.Checker.Lookup(lctx, id.IssuerKeyID, id.Serial, id.AgentID)
	if err != nil {
		return nil, status.Error(codes.Unavailable, "the registry is unavailable")
	}
	if !res.Allowed() || res.HostID != id.HostID {
		return nil, status.Error(codes.Unauthenticated, "certificate refused")
	}
	if !s.renewAllowed(id.AgentID) {
		return nil, status.Error(codes.ResourceExhausted, "renewal attempted too often")
	}
	select {
	case s.renew.sem <- struct{}{}:
		defer func() { <-s.renew.sem }()
	default:
		return nil, status.Error(codes.ResourceExhausted, "too many renewals in flight")
	}
	ictx, icancel := context.WithTimeout(ctx, 2*s.cfg.LookupTimeout)
	defer icancel()
	out, err := s.cfg.Renewer.Renew(ictx, id.AgentID, string(req.GetCsrPem()), id.IssuerKeyID, id.Serial)
	var refused *RenewRefused
	switch {
	case errors.As(err, &refused):
		s.stats.RenewalsRefused.Add(1)
		s.log.Info("renewal refused", "agent_id", id.AgentID, "serial", id.Serial, "code", refused.Code)
		return &pb.RenewReply{Code: refused.Code}, nil
	case err != nil:
		s.stats.RenewalsFailed.Add(1)
		s.log.Warn("renewal failed", "agent_id", id.AgentID, "serial", id.Serial, "err", err)
		return &pb.RenewReply{Code: "renewal_unavailable"}, nil
	}
	s.stats.Renewals.Add(1)
	s.log.Info("certificate renewed", "agent_id", id.AgentID, "old_serial", id.Serial, "not_after", out.NotAfter.Format(time.RFC3339))
	return &pb.RenewReply{Ok: true, CertificatePem: out.CertPEM, NotAfter: timestamppb.New(out.NotAfter)}, nil
}
