package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// probeIssuerOp asks whether the issuer ADMITS an operation from this process's uid (NEXT-027: the gateway may renew and nothing else, the
// enrollment process may issue and not renew). It sends the operation with an ephemeral key and a random identity, so it can never succeed in
// issuing or renewing anything; healthy means the issuer answered with a refusal other than op_not_allowed (it looked at the request), unhealthy
// means op_not_allowed or no reply at all (a uid that is not allowed is closed without a reply).
func probeIssuerOp(ctx context.Context, op, path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("an absolute path is required")
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		return err
	}
	csr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	id := "00000000-0000-4000-8000-000000000001"
	c := issuerwire.Client{Socket: path}
	switch op {
	case "renew":
		_, err = c.Renew(ctx, id, csr, "sha256:"+fmt.Sprintf("%064x", 1), fmt.Sprintf("%032x", 1))
	case "issue":
		_, err = c.Issue(ctx, id, csr)
	default:
		return errors.New("op must be renew or issue")
	}
	var ref *issuerwire.Refusal
	if errors.As(err, &ref) {
		if ref.Code == issuerwire.CodeOpNotAllowed {
			return errors.New("the issuer refuses this operation from this uid (op_not_allowed)")
		}
		return nil
	}
	if err == nil {
		return errors.New("the issuer certified an ephemeral key (unexpected)")
	}
	return err
}
