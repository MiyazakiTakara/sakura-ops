package main

import (
	"context"
	"errors"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// issuerRenewer adapts the issuer's socket client to server.Renewer (NEXT-027). The gateway holds no CA key and no issuance code; it is a
// registered renewal peer of the issuer (the issuer's -renew-uid), which means the issuer lets it do exactly one thing: renew the certificate
// an agent presented, with the key that certificate carries.
type issuerRenewer struct{ c issuerwire.Client }

func (r issuerRenewer) Renew(ctx context.Context, agentID, csrPEM, certIssuerKeyID, certSerial string) (server.Renewed, error) {
	out, err := r.c.Renew(ctx, agentID, csrPEM, certIssuerKeyID, certSerial)
	var ref *issuerwire.Refusal
	if errors.As(err, &ref) {
		return server.Renewed{}, &server.RenewRefused{Code: ref.Code}
	}
	if err != nil {
		return server.Renewed{}, err
	}
	return server.Renewed{CertPEM: []byte(out.CertPEM), NotAfter: out.NotAfter}, nil
}
