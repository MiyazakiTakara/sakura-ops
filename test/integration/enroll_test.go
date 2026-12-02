//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
)

func TestEnrollmentHappyPathEndToEnd(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-01")
	inv, tok, r := w.invite(host.Id, 0)
	if r.code != 201 || !enrollment.ValidToken(tok) || inv.State != "issued" {
		t.Fatalf("invite: %d %s", r.code, r.body)
	}
	if got := inv.ExpiresAt.Sub(inv.CreatedAt); got != enrollment.DefaultTTL {
		t.Fatalf("default expiry %v", got)
	}
	// The token is stored as a hash only and is in no later response.
	if n := w.e.count(`SELECT count(*) FROM sakuraops.enrollment_invites WHERE token_hash = sha256($1::bytea)`, []byte(tok)); n != 1 {
		t.Fatalf("hash not stored")
	}
	if strings.Contains(string(w.e.as(w.a, "GET", "/api/v1/enrollments/"+inv.Id, nil).body), tok) {
		t.Fatal("token returned by GET")
	}
	ag := newFakeAgent(t)
	att := w.mustClaim(inv.Id, tok, ag)
	if att.State != "pending_verification" || !enrollment.ValidCredential(att.AttemptCredential) {
		t.Fatalf("claim: %+v", att)
	}
	// The claim answer is declarative only: no certificate.
	got := w.get(inv.Id)
	if got.State != "pending_verification" || got.Attempt == nil || got.Attempt.KeyFingerprint != nil {
		t.Fatalf("the fingerprint must not be shown before approval: %+v", got)
	}
	// Not approved yet: no challenge, no certificate.
	if s := decode[apitypes.AttemptStatus](t, w.status(att.AttemptId, att.AttemptCredential)); s.State != "pending_verification" || s.Nonce != nil {
		t.Fatalf("%+v", s)
	}
	if r := w.fetch(att.AttemptId, att.AttemptCredential, "AAAA", "AAAA"); r.code != 409 || r.errCode() != "not_approved" {
		t.Fatalf("fetch before approval: %d %s", r.code, r.body)
	}
	w.reauth()
	if r := w.approve(inv.Id, agentident.FormatFingerprint(ag.fp)); r.code != 200 {
		t.Fatalf("approve: %d %s", r.code, r.body)
	}
	cert := w.mustFetch(att.AttemptId, att.AttemptCredential, ag)
	c := certOf(t, cert.CertificatePem)
	id, err := w.ie.roots.Verify(c, w.e.clock.Now())
	if err != nil || id.AgentID != cert.AgentId || id.HostID != host.Id || id.KeyFingerprint != ag.fp {
		t.Fatalf("certificate: %+v %v", id, err)
	}
	// Lost response: a new challenge returns the same certificate and issues nothing new.
	again := w.mustFetch(att.AttemptId, att.AttemptCredential, ag)
	if again.Serial != cert.Serial {
		t.Fatal("a repeat issued another certificate")
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.agent_certificates WHERE agent_id = $1`, cert.AgentId); n != 1 {
		t.Fatalf("%d certificates", n)
	}
	if g := w.get(inv.Id); g.State != "approved" || g.Attempt.KeyFingerprint == nil || *g.Attempt.KeyFingerprint != ag.fp || g.Attempt.CertificateSerial == nil {
		t.Fatalf("%+v", g)
	}
	// The host is still pending: a certificate is not an activation.
	if st, _, _, _ := w.e.hostRow(host.Id); st != "pending" {
		t.Fatalf("host %s", st)
	}
	// Activation only through the gateway's accepted stream.
	w.connect(cert.AgentId, host.Id)
	if g := w.get(inv.Id); g.State != "active" || g.ActivatedAt == nil {
		t.Fatalf("%+v", g)
	}
	if st, _, _, _ := w.e.hostRow(host.Id); st != "active" {
		t.Fatalf("host %s", st)
	}
	// Afterwards the attempt is closed: nothing more is handed out.
	n := w.challengeOrNone(att.AttemptId, att.AttemptCredential)
	if n != "" {
		t.Fatal("a challenge after activation")
	}
	if r := w.fetch(att.AttemptId, att.AttemptCredential, "AAAA", "AAAA"); r.code != 410 {
		t.Fatalf("fetch after activation: %d %s", r.code, r.body)
	}
	rows := w.e.audit("enrollment.create", "enrollment.claim", "enrollment.approve", "agent.identity_create", "agent.cert_issue", "enrollment.activate")
	for _, a := range []string{"enrollment.create", "enrollment.claim", "enrollment.approve", "agent.identity_create", "agent.cert_issue", "enrollment.activate"} {
		if !hasAudit(rows, a, "success", "ok") {
			t.Errorf("no audit row %s", a)
		}
	}
	w.assertNoSecretAnywhere(tok, att.AttemptCredential, ag.csr)
}

func (w *enrollWorld) challengeOrNone(attemptID, cred string) string {
	r := w.status(attemptID, cred)
	s := decode[apitypes.AttemptStatus](w.e.t, r)
	if s.Nonce != nil {
		return *s.Nonce
	}
	return ""
}

// assertNoSecretAnywhere: neither the tokens, the credential nor a request body is in any audit row or in the hub's log.
func (w *enrollWorld) assertNoSecretAnywhere(secrets ...string) {
	w.e.t.Helper()
	all := w.e.scalar(`SELECT coalesce(string_agg(action || code || client_addr || request_id || details::text, ' '), '') FROM sakuraops.audit_events`)
	logs := w.e.logs.String()
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if strings.Contains(all, s) {
			w.e.t.Errorf("a secret is in the audit trail")
		}
		if strings.Contains(logs, s) {
			w.e.t.Errorf("a secret is in the log")
		}
		if n := w.e.count(`SELECT count(*) FROM sakuraops.enrollment_invites WHERE state IS NOT NULL AND position($1 in token_hash::text) > 0`, s); n != 0 {
			w.e.t.Error("a secret is stored in clear")
		}
	}
}

func TestEnrollmentExpiredInviteCannotBeClaimedAndAFreshOneCan(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-exp")
	inv, tok, r := w.invite(host.Id, 60)
	if r.code != 201 {
		t.Fatal(r.code)
	}
	w.travel(61 * time.Second)
	if g := w.get(inv.Id); g.State != "expired" {
		t.Fatalf("derived state %s", g.State)
	}
	ag := newFakeAgent(t)
	if r := w.claim(inv.Id, tok, ag); r.code != 410 || r.errCode() != "invite_expired" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if s := w.state(inv.Id); s != "expired" {
		t.Fatalf("recorded state %s", s)
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.enrollment_attempts`); n != 0 {
		t.Fatal("an attempt exists for an expired invite")
	}
	// The expired invite no longer blocks the host.
	w.reauth()
	if _, _, r := w.invite(host.Id, 0); r.code != 201 {
		t.Fatalf("new invite: %d %s", r.code, r.body)
	}
	// An expired invite that nobody touched is closed lazily by the creation of the next one.
	if !hasAudit(w.e.audit("enrollment.expire"), "enrollment.expire", "success", "ok") {
		t.Fatal("no expiry audit row")
	}
	// ttl bounds.
	for _, ttl := range []int{1, 59, 3601, 100000} {
		h2 := w.pendingHost(fmt.Sprintf("lab-enr-ttl-%d", ttl))
		if _, _, r := w.invite(h2.Id, ttl); r.code != 422 {
			t.Errorf("ttl %d: %d %s", ttl, r.code, r.body)
		}
	}
	h3 := w.pendingHost("lab-enr-ttl-max")
	if inv, _, r := w.invite(h3.Id, 3600); r.code != 201 || inv.ExpiresAt.Sub(inv.CreatedAt) != time.Hour {
		t.Fatalf("max ttl: %d %s", r.code, r.body)
	}
}

func TestEnrollmentTokenReplayAndConcurrentClaims(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-race")
	inv, tok := w.mustInvite(host.Id)
	const n = 10
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ { // straight at the service: the transaction, not the HTTP slot cap, is what is under test
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ag := newFakeAgent(t)
			_, err := w.agent.Claim(context.Background(), enrollment.ClaimRequest{InviteID: inv.Id, Token: tok, CSRPEM: ag.csr, Source: "192.0.2.1"})
			var se *enrollment.StateError
			switch {
			case err == nil:
				codes[i] = 201
			case errors.As(err, &se):
				codes[i] = 409
			default:
				codes[i] = 500
			}
		}(i)
	}
	wg.Wait()
	won, consumed := 0, 0
	for _, c := range codes {
		switch c {
		case 201:
			won++
		case 409:
			consumed++
		default:
			t.Errorf("unexpected %d", c)
		}
	}
	if won != 1 || consumed != n-1 {
		t.Fatalf("claims: %v", codes)
	}
	if c := w.e.count(`SELECT count(*) FROM sakuraops.enrollment_attempts WHERE invite_id = $1`, inv.Id); c != 1 {
		t.Fatalf("%d attempts", c)
	}
	// Replay of the consumed token.
	if r := w.claim(inv.Id, tok, newFakeAgent(t)); r.code != 409 || r.errCode() != "invite_consumed" {
		t.Fatalf("replay: %d %s", r.code, r.body)
	}
	// A wrong token, an unknown invite and a malformed token are one answer.
	wrong := "enr_" + strings.Repeat("B", 43)
	r1 := w.claim(inv.Id, wrong, newFakeAgent(t))
	r2 := w.claim("00000000-0000-4000-8000-000000000009", wrong, newFakeAgent(t))
	r3 := w.claim(inv.Id, "garbage", newFakeAgent(t))
	for _, r := range []resp{r1, r2, r3} {
		if r.code != 401 || r.errCode() != "invalid_credential" {
			t.Fatalf("%d %s", r.code, r.body)
		}
	}
	if stripReq(r1.body) != stripReq(r2.body) || stripReq(r1.body) != stripReq(r3.body) {
		t.Fatal("the answers differ: an existence oracle")
	}
}

func TestEnrollmentBadRequestsConsumeNothing(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-csr")
	inv, tok := w.mustInvite(host.Id)
	rsaCSR, dnsCSR := rsaRequest(t), sanRequest(t)
	for name, c := range map[string]struct {
		csr  string
		code int
		want string
	}{
		"rsa":          {rsaCSR, 422, "csr_key_type"},
		"wrong SANs":   {dnsCSR, 422, "csr_not_minimal"},
		"garbage":      {"nope", 422, "csr_malformed"},
		"empty":        {"", 422, "csr_malformed"},
		"oversized":    {strings.Repeat("A", 9000), 422, "csr_malformed"},
		"huge payload": {strings.Repeat("A", 20000), 413, "payload_too_large"},
	} {
		r := w.post("/enroll/v1/enrollments/"+inv.Id+"/claim", tok, map[string]string{"csr_pem": c.csr})
		if r.code != c.code || r.errCode() != c.want {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if s := w.state(inv.Id); s != "issued" {
		t.Fatalf("a bad request consumed the invite: %s", s)
	}
	// A good request still works, and a key that already belongs to an attempt is refused without burning the new token.
	ag := newFakeAgent(t)
	w.mustClaim(inv.Id, tok, ag)
	h2 := w.pendingHost("lab-enr-csr2")
	inv2, tok2 := w.mustInvite(h2.Id)
	if r := w.claim(inv2.Id, tok2, ag); r.code != 409 || r.errCode() != "key_reused" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if s := w.state(inv2.Id); s != "issued" {
		t.Fatalf("key reuse consumed the invite: %s", s)
	}
	w.mustClaim(inv2.Id, tok2, newFakeAgent(t))
	// The wire bodies: unknown members, wrong types, content type, redirect-shaped paths.
	h3 := w.pendingHost("lab-enr-csr3")
	inv3, tok3 := w.mustInvite(h3.Id)
	for name, body := range map[string]string{"unknown": `{"csr_pem":"x","a":1}`, "array": `[]`, "number": `{"csr_pem":5}`, "trailing": `{"csr_pem":"x"}{}`} {
		if r := w.post("/enroll/v1/enrollments/"+inv3.Id+"/claim", tok3, body); r.code != 400 {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := w.post("/enroll/v1/enrollments/"+inv3.Id+"/claim", tok3, `{}`, [2]string{"Content-Type", "text/plain"}); r.code != 415 {
		t.Errorf("content type: %d", r.code)
	}
}

func TestEnrollmentFingerprintMismatchBlocksAndIsAudited(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-fp")
	inv, tok := w.mustInvite(host.Id)
	ag, other := newFakeAgent(t), newFakeAgent(t)
	att := w.mustClaim(inv.Id, tok, ag)
	// Not a fingerprint at all: refused before it counts.
	if r := w.approve(inv.Id, "abc"); r.code != 422 || r.errCode() != "invalid_request" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if r := w.approve(inv.Id, other.fp); r.code != 422 || r.errCode() != "fingerprint_mismatch" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if st := w.state(inv.Id); st != "pending_verification" {
		t.Fatal(st)
	}
	if g := w.get(inv.Id); g.Mismatches != 1 {
		t.Fatalf("%+v", g)
	}
	if !hasAudit(w.e.audit("enrollment.approve"), "enrollment.approve", "failure", "fingerprint_mismatch") {
		t.Fatal("the mismatch is not audited")
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.agent_identities`); n != 0 {
		t.Fatal("a mismatch created an identity")
	}
	// A prefix of the right fingerprint is not enough.
	if r := w.approve(inv.Id, ag.fp[:30]); r.code != 422 {
		t.Fatalf("prefix: %d", r.code)
	}
	if r := w.approve(inv.Id, other.fp); r.code != 422 {
		t.Fatalf("second mismatch: %d", r.code)
	}
	if r := w.approve(inv.Id, other.fp); r.code != 409 || r.errCode() != "enrollment_rejected" {
		t.Fatalf("third mismatch: %d %s", r.code, r.body)
	}
	if st := w.state(inv.Id); st != "rejected" {
		t.Fatal(st)
	}
	// Rejected is final: even the right fingerprint is refused now, and the agent sees a closed enrollment.
	if r := w.approve(inv.Id, ag.fp); r.code != 409 || r.errCode() != "invalid_state" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if r := w.status(att.AttemptId, att.AttemptCredential); decode[apitypes.AttemptStatus](t, r).State != "rejected" {
		t.Fatalf("%s", r.body)
	}
	if !hasAudit(w.e.audit("enrollment.reject"), "enrollment.reject", "success", "fingerprint_mismatch") {
		t.Fatal("no rejection audit row")
	}
	// The fingerprint the operator typed is not echoed into the audit trail.
	if all := w.e.scalar(`SELECT coalesce(string_agg(details::text, ' '), '') FROM sakuraops.audit_events`); strings.Contains(all, strings.TrimPrefix(other.fp, "sha256:")) {
		t.Fatal("a typed fingerprint is in the audit trail")
	}
}

func TestEnrollmentApprovalAfterTheAttemptExpired(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-late")
	inv, tok := w.mustInvite(host.Id)
	ag := newFakeAgent(t)
	att := w.mustClaim(inv.Id, tok, ag)
	w.travel(enrollment.AttemptTTL + time.Second)
	w.reauth()
	if r := w.approve(inv.Id, ag.fp); r.code != 409 || r.errCode() != "enrollment_expired" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if st := w.state(inv.Id); st != "expired" {
		t.Fatal(st)
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.agent_identities`); n != 0 {
		t.Fatal("an identity after expiry")
	}
	if r := w.status(att.AttemptId, att.AttemptCredential); r.code != 410 || r.errCode() != "attempt_expired" {
		t.Fatalf("status: %d %s", r.code, r.body)
	}
	if r := w.fetch(att.AttemptId, att.AttemptCredential, "AAAA", "AAAA"); r.code != 410 {
		t.Fatalf("fetch: %d", r.code)
	}
	// Approved but never fetched, then expired: the identity is revoked with it.
	h2 := w.pendingHost("lab-enr-late2")
	inv2, tok2 := w.mustInvite(h2.Id)
	ag2 := newFakeAgent(t)
	w.mustClaim(inv2.Id, tok2, ag2)
	if r := w.approve(inv2.Id, ag2.fp); r.code != 200 {
		t.Fatal(r.code)
	}
	w.travel(enrollment.AttemptTTL + time.Second)
	w.reauth()
	if _, _, r := w.invite(h2.Id, 0); r.code != 201 {
		t.Fatalf("a due approved invite must not block a new one: %d %s\n%s", r.code, r.body, w.e.logs.String())
	}
	if st := w.state(inv2.Id); st != "expired" {
		t.Fatal(st)
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active'`, h2.Id); n != 0 {
		t.Fatal("the identity of an expired approval stays active")
	}
}

func TestEnrollmentRevokeAndApproveRaceResolvesDeterministically(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	for round := 0; round < 6; round++ {
		host := w.pendingHost(fmt.Sprintf("lab-enr-rc-%d", round))
		inv, tok := w.mustInvite(host.Id)
		ag := newFakeAgent(t)
		att := w.mustClaim(inv.Id, tok, ag)
		var ar, rr resp
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); ar = w.approve(inv.Id, ag.fp) }()
		go func() { defer wg.Done(); rr = w.revoke(inv.Id) }()
		wg.Wait()
		final := w.state(inv.Id)
		active := w.e.count(`SELECT count(*) FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active'`, host.Id)
		switch {
		case ar.code == 200 && rr.code == 200: // approve first, then revoke
			if final != "revoked" || active != 0 {
				t.Fatalf("round %d: approve then revoke left %s with %d active identities", round, final, active)
			}
		case ar.code == 409 && rr.code == 200: // revoke first
			if final != "revoked" || active != 0 || ar.errCode() != "invalid_state" {
				t.Fatalf("round %d: revoke then approve: %s %d %s", round, final, active, ar.body)
			}
		default:
			t.Fatalf("round %d: approve %d %s / revoke %d %s", round, ar.code, ar.body, rr.code, rr.body)
		}
		// Whatever happened, no certificate can come out of it.
		n := w.challengeOrNone(att.AttemptId, att.AttemptCredential)
		if n != "" {
			t.Fatalf("round %d: a challenge for a revoked enrollment", round)
		}
		if r := w.fetch(att.AttemptId, att.AttemptCredential, "AAAA", "AAAA"); r.code != 410 {
			t.Fatalf("round %d: fetch %d", round, r.code)
		}
	}
}

func TestEnrollmentRevokeAfterApprovalRevokesTheIdentityAndStopsTheCertificate(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-rv")
	inv, tok := w.mustInvite(host.Id)
	ag := newFakeAgent(t)
	att := w.mustClaim(inv.Id, tok, ag)
	if r := w.approve(inv.Id, ag.fp); r.code != 200 {
		t.Fatal(r.code)
	}
	nonce := w.challenge(att.AttemptId, att.AttemptCredential)
	if r := w.revoke(inv.Id); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// The challenge taken before the revoke is worthless after it, and the issuer is never asked.
	if r := w.fetch(att.AttemptId, att.AttemptCredential, nonce, ag.sign(att.AttemptId, nonce, ag.key)); r.code != 410 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.agent_certificates`); n != 0 {
		t.Fatal("a certificate was issued for a revoked enrollment")
	}
	if !hasAudit(w.e.audit("enrollment.revoke"), "enrollment.revoke", "success", "ok") || !hasAudit(w.e.audit("agent.revoke"), "agent.revoke", "success", "ok") {
		t.Fatal("revocation not audited")
	}
	// A second revoke, and revoking a closed enrollment, is a conflict.
	if r := w.revoke(inv.Id); r.code != 409 {
		t.Fatalf("%d", r.code)
	}
}

func TestEnrollmentRevokingTheIdentityOrRetiringTheHostClosesTheEnrollment(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	h1, inv1, _, _, cert := w.fullEnroll("lab-enr-id")
	if r := w.e.revokeAgent(w.a, cert.AgentId, "key_compromise"); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if g := w.get(inv1.Id); g.State != "revoked" || g.ClosedReason == nil || *g.ClosedReason != "identity_revoked" {
		t.Fatalf("%+v", g)
	}
	_ = h1
	h2 := w.pendingHost("lab-enr-ret")
	inv2, _ := w.mustInvite(h2.Id)
	if r := w.e.as(w.a, "POST", "/api/v1/hosts/"+h2.Id+"/retire", map[string]string{"reason": "registered_in_error"}); r.code != 200 {
		t.Fatalf("retire: %d %s", r.code, r.body)
	}
	if g := w.get(inv2.Id); g.State != "revoked" || *g.ClosedReason != "host_retired" {
		t.Fatalf("%+v", g)
	}
}

func TestEnrollmentProofOfPossessionAndAttemptCredentialChecks(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	hA, hB := w.pendingHost("lab-enr-a"), w.pendingHost("lab-enr-b")
	invA, tokA := w.mustInvite(hA.Id)
	invB, tokB := w.mustInvite(hB.Id)
	agA, agB := newFakeAgent(t), newFakeAgent(t)
	attA, attB := w.mustClaim(invA.Id, tokA, agA), w.mustClaim(invB.Id, tokB, agB)
	for _, p := range []struct {
		inv apitypes.Enrollment
		ag  *fakeAgent
	}{{invA, agA}, {invB, agB}} {
		if r := w.approve(p.inv.Id, p.ag.fp); r.code != 200 {
			t.Fatal(r.code, string(r.body))
		}
	}
	// The credential of another host's attempt, and a credential of one attempt for the other's id: indistinguishable refusals.
	for name, r := range map[string]resp{
		"credential of another host":     w.status(attA.AttemptId, attB.AttemptCredential),
		"attempt of another host":        w.status(attB.AttemptId, attA.AttemptCredential),
		"unknown attempt":                w.status("00000000-0000-4000-8000-000000000009", attA.AttemptCredential),
		"an invite token as credential":  w.status(attA.AttemptId, tokA),
		"garbage":                        w.status(attA.AttemptId, "att_"+strings.Repeat("x", 43)),
		"a credential claim with a cred": w.post("/enroll/v1/enrollments/"+invB.Id+"/claim", attA.AttemptCredential, map[string]string{"csr_pem": newFakeAgent(t).csr}),
	} {
		if r.code != 401 || r.errCode() != "invalid_credential" {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	// Proof of possession with another key (a cloned VM that regenerated its key), for another attempt, with a spent or unknown nonce.
	n := w.challenge(attA.AttemptId, attA.AttemptCredential)
	clone := newFakeAgent(t)
	if r := w.fetch(attA.AttemptId, attA.AttemptCredential, n, agA.sign(attA.AttemptId, n, clone.key)); r.code != 401 || r.errCode() != "invalid_proof" {
		t.Fatalf("another key: %d %s", r.code, r.body)
	}
	if r := w.fetch(attA.AttemptId, attA.AttemptCredential, n, agA.sign(attB.AttemptId, n, agA.key)); r.code != 401 || r.errCode() != "invalid_proof" {
		t.Fatalf("another attempt: %d %s", r.code, r.body)
	}
	if r := w.fetch(attA.AttemptId, attA.AttemptCredential, n, "!!!"); r.code != 401 {
		t.Fatalf("malformed signature: %d", r.code)
	}
	other := w.challenge(attB.AttemptId, attB.AttemptCredential)
	if r := w.fetch(attA.AttemptId, attA.AttemptCredential, other, agA.sign(attA.AttemptId, other, agA.key)); r.code != 401 {
		t.Fatalf("a nonce that was issued for another attempt: %d", r.code)
	}
	good := w.challenge(attA.AttemptId, attA.AttemptCredential) // replaces n
	if r := w.fetch(attA.AttemptId, attA.AttemptCredential, n, agA.sign(attA.AttemptId, n, agA.key)); r.code != 401 {
		t.Fatalf("a replaced challenge: %d", r.code)
	}
	sig := agA.sign(attA.AttemptId, good, agA.key)
	if r := w.fetch(attA.AttemptId, attA.AttemptCredential, good, sig); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// Replay of the same signed challenge.
	if r := w.fetch(attA.AttemptId, attA.AttemptCredential, good, sig); r.code != 401 {
		t.Fatalf("replay: %d", r.code)
	}
	// An expired challenge.
	exp := w.challenge(attB.AttemptId, attB.AttemptCredential)
	w.travel(enrollment.NonceTTL + time.Second)
	if r := w.fetch(attB.AttemptId, attB.AttemptCredential, exp, agB.sign(attB.AttemptId, exp, agB.key)); r.code != 401 {
		t.Fatalf("expired challenge: %d", r.code)
	}
	// A cloned VM: the same token again, and its own key with the stolen credential.
	if r := w.claim(invA.Id, tokA, clone); r.code != 409 {
		t.Fatalf("clone claim: %d", r.code)
	}
	cn := w.challenge(attB.AttemptId, attB.AttemptCredential)
	if r := w.fetch(attB.AttemptId, attB.AttemptCredential, cn, clone.sign(attB.AttemptId, cn, clone.key)); r.code != 401 {
		t.Fatalf("clone with its own key: %d", r.code)
	}
	// Exactly one certificate was issued, for A.
	if n := w.e.count(`SELECT count(*) FROM sakuraops.agent_certificates`); n != 1 {
		t.Fatalf("%d certificates", n)
	}
}

func TestEnrollmentRateLimits(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{PerInvite: 5, PerAttempt: 4})
	host := w.pendingHost("lab-enr-rate")
	inv, _ := w.mustInvite(host.Id)
	wrong := "enr_" + strings.Repeat("C", 43)
	var last resp
	got429 := false
	for i := 0; i < 8; i++ {
		last = w.claim(inv.Id, wrong, newFakeAgent(t))
		if last.code == 429 {
			got429 = true
			break
		}
		if last.code != 401 {
			t.Fatalf("%d", last.code)
		}
	}
	if !got429 || last.errCode() != "rate_limited" || last.hdr.Get("Retry-After") == "" {
		t.Fatalf("no per-invite limit: %d %s", last.code, last.body)
	}
	// The limit is per invite: another invite is unaffected.
	h2 := w.pendingHost("lab-enr-rate2")
	inv2, tok2 := w.mustInvite(h2.Id)
	w.mustClaim(inv2.Id, tok2, newFakeAgent(t))
	ws := newEnrollWorld(t, enrollment.RateConfig{PerSource: 3})
	codes := []int{}
	for i := 0; i < 5; i++ {
		codes = append(codes, ws.status("00000000-0000-4000-8000-000000000009", "att_"+strings.Repeat("x", 43)).code)
	}
	if codes[0] != 401 || codes[4] != 429 {
		t.Fatalf("per-source: %v", codes)
	}
}

// F3: every delivery of a certificate is audited: the first one and each repeat after a lost response, with the source and the attempt.
func TestEnrollmentEveryCertificateDeliveryIsAudited(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	_, inv, ag, att, _ := w.fullEnroll("lab-enr-audit")
	w.mustFetch(att.AttemptId, att.AttemptCredential, ag) // a repeat
	w.mustFetch(att.AttemptId, att.AttemptCredential, ag) // and another
	rows := w.e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'enrollment.cert_fetch' AND result = 'success'
		AND details->>'attempt_id' = $1 AND details->>'enrollment_id' = $2 AND client_addr = '127.0.0.1'`, att.AttemptId, inv.Id)
	if rows != 3 {
		t.Fatalf("%d cert_fetch rows for 3 deliveries", rows)
	}
	if first := w.e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'enrollment.cert_fetch' AND details->>'delivery' = 'first'`); first != 1 {
		t.Fatalf("%d first deliveries", first)
	}
	if rep := w.e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'enrollment.cert_fetch' AND details->>'delivery' = 'repeat'`); rep != 2 {
		t.Fatalf("%d repeats", rep)
	}
	// The certificate issue itself stays one row.
	if n := w.e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'agent.cert_issue'`); n != 1 {
		t.Fatalf("%d agent.cert_issue rows", n)
	}
	w.assertNoSecretAnywhere(att.AttemptCredential)
}

// F5: the audit API shows which enrollment and attempt a row is about, and never the claimed key's fingerprint (before approval the
// operator must read it from the host's console; the audit trail must not be a second screen that shows it).
func TestAuditAPIShowsEnrollmentIdsAndNeverTheKeyFingerprint(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-audit-api")
	inv, tok := w.mustInvite(host.Id)
	ag := newFakeAgent(t)
	att := w.mustClaim(inv.Id, tok, ag)
	hexfp := strings.TrimPrefix(ag.fp, "sha256:")
	r := w.e.as(w.a, "GET", "/api/v1/audit?limit=200", nil)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	body := string(r.body)
	if !strings.Contains(body, "enrollment.claim") || !strings.Contains(body, inv.Id) {
		t.Fatalf("the claim row does not name the enrollment: %s", body)
	}
	if strings.Contains(body, hexfp) || strings.Contains(strings.ToLower(body), "fingerprint") {
		t.Fatalf("the claimed key's fingerprint reached /api/v1/audit before approval: %s", body)
	}
	// A mismatch row carries the counter; after approval the fingerprint is still not served by the audit API (the enrollment shows it).
	other := newFakeAgent(t)
	w.approve(inv.Id, other.fp)
	if r := w.e.as(w.a, "GET", "/api/v1/audit?limit=200", nil); !strings.Contains(string(r.body), `"mismatches":"1"`) {
		t.Fatalf("no mismatch counter in the audit API: %s", r.body)
	}
	if r := w.approve(inv.Id, ag.fp); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	w.mustFetch(att.AttemptId, att.AttemptCredential, ag)
	all := string(w.e.as(w.a, "GET", "/api/v1/audit?limit=200", nil).body)
	if strings.Contains(all, hexfp) {
		t.Fatal("the key fingerprint is served by the audit API after approval")
	}
	if !strings.Contains(all, att.AttemptId) {
		t.Fatalf("the cert_fetch row does not name the attempt: %s", all)
	}
}
