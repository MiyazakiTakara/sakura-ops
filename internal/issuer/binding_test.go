package issuer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// Issue #99 review F1: a bound caller (the enrollment process) gets a certificate only for the key of the approved enrollment attempt of the
// identity, once. A direct uid (the lab helper) is not bound.
func TestBoundCallerNeedsTheApprovedAttemptsKey(t *testing.T) {
	e := newEnv(t, Config{DirectUIDs: []uint32{}})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr := csrFor(t, k, &x509.CertificateRequest{})
	_, fp, err := ParseCSR(csr)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	issue := func(agent string) error { _, err := e.svc.Issue(ctx, 77, agent, csr); return err }

	if c := refusalCode(issue(agentA)); c != issuerwire.CodeNoApprovedEnrollment {
		t.Fatalf("no approved invite: %q", c)
	}
	e.st.binds = map[string]Binding{agentA: {KeyFingerprint: "sha256:" + strings.Repeat("0", 64)}}
	if c := refusalCode(issue(agentA)); c != issuerwire.CodeEnrollmentKeyMismatch {
		t.Fatalf("wrong fingerprint: %q", c)
	}
	e.st.binds[agentA] = Binding{KeyFingerprint: fp, Issued: true}
	if c := refusalCode(issue(agentA)); c != issuerwire.CodeEnrollmentIssued {
		t.Fatalf("already issued attempt: %q", c)
	}
	// An active identity without a pending attempt (agentB has no binding) is refused.
	if c := refusalCode(issue(agentB)); c != issuerwire.CodeNoApprovedEnrollment {
		t.Fatalf("active agent without an attempt: %q", c)
	}
	e.st.binds[agentA] = Binding{KeyFingerprint: fp}
	if err := issue(agentA); err != nil {
		t.Fatalf("the approved attempt's key must be certified: %v", err)
	}
	// A direct uid is not bound; another uid on the same service stays bound.
	d := newEnv(t, Config{DirectUIDs: []uint32{5}})
	if _, err := d.svc.Issue(ctx, 5, agentA, csr); err != nil {
		t.Fatalf("direct uid: %v", err)
	}
	if _, err := d.svc.Issue(ctx, 6, agentB, csr); refusalCode(err) != issuerwire.CodeNoApprovedEnrollment {
		t.Fatalf("another uid stays bound: %v", err)
	}
}
