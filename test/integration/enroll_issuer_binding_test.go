//go:build integration

package integration

import (
	"context"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// Issue #99 review F1: the issuer's only peer in the lab stack is the internet-facing enrollment process. In these tests the test process
// plays a COMPROMISED enrollment process: it talks to the real issuer socket with the enrollment uid and asks for certificates directly. The
// issuer (bound caller) must certify only the key of an approved enrollment attempt of that identity, once.
func TestIssuerBindsTheEnrollmentCallerToAnApprovedAttempt(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e, ctx := w.e, context.Background()
	other, _ := newCSR(t) // a key nobody claimed

	// An active identity with NO enrollment at all (an enrolled agent, or one made by the API): refused.
	hostActive := w.pendingHost("lab-bind-noinv")
	idn := e.identityOf(w.a, hostActive.Id)
	if _, err := w.ie.client.Issue(ctx, idn.AgentId, other); !refusedWith(err, issuerwire.CodeNoApprovedEnrollment) {
		t.Fatalf("an active identity without an approved invite: %v", err)
	}

	// A claimed but not yet approved enrollment has no identity yet; once approved, only the claimed key is certified.
	host := w.pendingHost("lab-bind-key")
	inv, tok := w.mustInvite(host.Id)
	ag := newFakeAgent(t)
	att := w.mustClaim(inv.Id, tok, ag)
	w.reauth()
	if r := w.approve(inv.Id, ag.fp); r.code != 200 {
		t.Fatalf("approve: %d %s", r.code, r.body)
	}
	agentID := string(*w.get(inv.Id).AgentId)
	if _, err := w.ie.client.Issue(ctx, agentID, other); !refusedWith(err, issuerwire.CodeEnrollmentKeyMismatch) {
		t.Fatalf("another key for an approved enrollment: %v", err)
	}
	if n := e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates`); n != "0" {
		t.Fatalf("a refused request left %s certificates", n)
	}
	// Another identity (approved for another host) cannot be had with this attempt's key either.
	host2 := w.pendingHost("lab-bind-other")
	inv2, tok2 := w.mustInvite(host2.Id)
	ag2 := newFakeAgent(t)
	w.mustClaim(inv2.Id, tok2, ag2)
	w.reauth()
	if r := w.approve(inv2.Id, ag2.fp); r.code != 200 {
		t.Fatalf("approve 2: %d %s", r.code, r.body)
	}
	agent2 := string(*w.get(inv2.Id).AgentId)
	if _, err := w.ie.client.Issue(ctx, agent2, ag.csr); !refusedWith(err, issuerwire.CodeEnrollmentKeyMismatch) {
		t.Fatalf("the key of one enrollment for the identity of another: %v", err)
	}

	// The happy path, end to end, through the service.
	cert := w.mustFetch(att.AttemptId, att.AttemptCredential, ag)
	if cert.Serial == "" {
		t.Fatal("no certificate")
	}
	// The attempt now has a certificate: the same key again is refused as already issued (even though the invite is still approved).
	if _, err := w.ie.client.Issue(ctx, agentID, ag.csr); !refusedWith(err, issuerwire.CodeEnrollmentIssued) {
		t.Fatalf("a second issuance for the same attempt: %v", err)
	}
	// After activation the enrollment is over: an active agent with no pending attempt gets nothing.
	w.connect(agentID, host.Id)
	if s := w.state(inv.Id); s != "active" {
		t.Fatalf("state %s", s)
	}
	fresh, _ := newCSR(t)
	if _, err := w.ie.client.Issue(ctx, agentID, fresh); !refusedWith(err, issuerwire.CodeNoApprovedEnrollment) {
		t.Fatalf("an active agent without a pending attempt: %v", err)
	}
	if _, err := w.ie.client.Issue(ctx, agentID, ag.csr); !refusedWith(err, issuerwire.CodeNoApprovedEnrollment) {
		t.Fatalf("the activated attempt's key: %v", err)
	}
	if n := e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates`); n != "1" {
		t.Fatalf("certificates %s, want exactly the one delivered", n)
	}
}

// The issuer role reads exactly the five columns of the binding (migration 00028) and still writes no enrollment state.
func TestIssuerRoleHasOnlyTheBindingColumns(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	is := mustConnect(t, w.e.c.issuerDSN(w.e.db))
	ctx := context.Background()
	for _, q := range []string{
		`SELECT count(*) FROM sakuraops.enrollment_invites WHERE state = 'approved' AND agent_id IS NOT NULL`,
		`SELECT count(*) FROM sakuraops.enrollment_attempts a JOIN sakuraops.enrollment_invites i ON i.id = a.invite_id WHERE a.key_fingerprint <> '' AND a.cert_serial IS NULL`,
	} {
		if _, err := is.Exec(ctx, q); err != nil {
			t.Errorf("%s: %s", q, describe(err))
		}
	}
	for _, q := range []string{
		`SELECT token_hash FROM sakuraops.enrollment_invites`, `SELECT host_id FROM sakuraops.enrollment_invites`,
		`SELECT credential_hash FROM sakuraops.enrollment_attempts`, `SELECT csr_pem FROM sakuraops.enrollment_attempts`,
		`SELECT nonce_hash FROM sakuraops.enrollment_attempts`, `SELECT * FROM sakuraops.enrollment_invites`,
		`UPDATE sakuraops.enrollment_attempts SET cert_serial = repeat('0', 32)`, `UPDATE sakuraops.enrollment_invites SET state = 'revoked'`,
	} {
		if _, err := is.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("the issuer role: %s -> %s (want 42501)", q, pgCode(err))
		}
	}
}
