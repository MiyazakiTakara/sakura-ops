//go:build integration

package integration

import (
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer"
	issuersql "github.com/MiyazakiTakara/sakura-ops/internal/issuer/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// NEXT-027: certificate renewal, revocation of one certificate, de-enrolment and reinstall (docs/dev/cert-lifecycle.md), on the real database and
// the real issuer service. The renewal peer is a distinct uid in these tests (4001, the gateway's role); the enrollment process is another.

const gatewayUID uint32 = 4001

// renewer builds an issuer service on the real issuer database role whose clock is shifted by `shift` and whose only privileged peer is the
// renewal uid (no direct uid, bound otherwise): what the lab issuer gets with -renew-uid.
func (ie *issuerEnv) renewer(t *testing.T, shift time.Duration) *issuer.Service {
	t.Helper()
	svc, err := issuer.New(ie.ca, issuersql.New(openIssuer(t, ie.e.c, ie.e.db)), issuer.Config{
		DirectUIDs: []uint32{}, RenewUIDs: []uint32{gatewayUID}, Now: func() time.Time { return time.Now().Add(shift) }})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func issuerCode(err error) string {
	if r, ok := err.(*issuerwire.Refusal); ok {
		return r.Code
	}
	return ""
}

// enrolled runs a full enrollment (bound issuer: the enrollment path) and activates the host: an active host with one live certificate.
func (w *enrollWorld) enrolled(alias string) (apitypes.Host, *fakeAgent, apitypes.EnrollmentCertificate) {
	w.e.t.Helper()
	h, _, ag, _, cert := w.fullEnroll(alias)
	w.connect(cert.AgentId, h.Id)
	return h, ag, cert
}

// directIssue certifies a fresh key for agentID through a direct (lab helper) service: the enrollment world's own issuer is bound.
func (ie *issuerEnv) directIssue(t *testing.T, agentID string) issuer.Issued {
	t.Helper()
	svc, err := issuer.New(ie.ca, issuersql.New(openIssuer(t, ie.e.c, ie.e.db)), issuer.Config{DirectUIDs: []uint32{7}})
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := newCSR(t)
	got, err := svc.Issue(context.Background(), 7, agentID, csr)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRenewalOnTheRealDatabase(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e, ie := w.e, w.ie
	_, ag, cert := w.enrolled("lab-renew")
	ctx := context.Background()
	four := ie.renewer(t, 4*24*time.Hour) // the certificate is 7 days long: half of it has passed
	rows := func() string {
		return e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates WHERE agent_id = $1`, cert.AgentId)
	}

	// Too early with the real clock.
	if _, err := ie.renewer(t, 0).Renew(ctx, gatewayUID, cert.AgentId, ag.csr, cert.IssuerKeyId, cert.Serial); issuerCode(err) != issuerwire.CodeRenewalTooEarly {
		t.Fatalf("a young certificate must not renew: %v", err)
	}
	// The enrollment process (bound, the issuer's other peer) and the lab helper (direct) have no renewal power; the gateway has no issuance power.
	if _, err := ie.svc.Renew(ctx, uint32(os.Getuid()), cert.AgentId, ag.csr, cert.IssuerKeyId, cert.Serial); issuerCode(err) != issuerwire.CodeOpNotAllowed {
		t.Fatalf("the enrollment uid renewed: %v", err)
	}
	if _, err := four.Issue(ctx, gatewayUID, cert.AgentId, ag.csr); issuerCode(err) != issuerwire.CodeOpNotAllowed {
		t.Fatalf("the gateway uid issued: %v", err)
	}

	// Refusals that leave nothing behind: another agent's serial, an unknown serial, another key.
	other := ie.directIssue(t, w.e.identityOf(w.a, w.e.activeHost(w.a, "lab-other", "lab").Id).AgentId)
	if _, err := four.Renew(ctx, gatewayUID, cert.AgentId, ag.csr, other.IssuerKeyID, other.Serial); issuerCode(err) != issuerwire.CodeCertNotFound {
		t.Fatalf("another agent's serial: %v", err)
	}
	if _, err := four.Renew(ctx, gatewayUID, cert.AgentId, ag.csr, cert.IssuerKeyId, strings.Repeat("0", 32)); issuerCode(err) != issuerwire.CodeCertNotFound {
		t.Fatalf("unknown serial: %v", err)
	}
	csr2, _ := newCSR(t)
	if _, err := four.Renew(ctx, gatewayUID, cert.AgentId, csr2, cert.IssuerKeyId, cert.Serial); issuerCode(err) != issuerwire.CodeRenewalKeyMismatch {
		t.Fatalf("another key: %v", err)
	}
	if rows() != "1" {
		t.Fatalf("a refused renewal left %s certificates", rows())
	}

	// The renewal: same key, new serial, bound to its predecessor; the predecessor stays valid.
	n1, err := four.Renew(ctx, gatewayUID, cert.AgentId, ag.csr, cert.IssuerKeyId, cert.Serial)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if n1.Serial == cert.Serial || rows() != "2" {
		t.Fatalf("serial %s rows %s", n1.Serial, rows())
	}
	got := e.scalar(`SELECT renewed_from_serial || ',' || (key_fingerprint = $2)::text || ',' || (revoked_at IS NULL)::text FROM sakuraops.agent_certificates WHERE serial = $1`, n1.Serial, ag.fp)
	if got != cert.Serial+",true,true" {
		t.Fatalf("renewal row: %s", got)
	}
	if e.scalar(`SELECT (revoked_at IS NULL)::text FROM sakuraops.agent_certificates WHERE serial = $1`, cert.Serial) != "true" {
		t.Fatal("the renewal revoked its predecessor")
	}
	if e.scalar(`SELECT peer_uid::text FROM sakuraops.issuer_journal WHERE serial = $1`, n1.Serial) != "4001" {
		t.Fatal("the journal must record the renewal peer")
	}
	id, err := ie.roots.Verify(parseCert(t, n1.CertPEM), time.Now().Add(4*24*time.Hour))
	if err != nil || id.AgentID != cert.AgentId || id.KeyFingerprint != ag.fp {
		t.Fatalf("%+v %v", id, err)
	}
	// Idempotent: a lost reply is answered with the same certificate.
	again, err := four.Renew(ctx, gatewayUID, cert.AgentId, ag.csr, cert.IssuerKeyId, cert.Serial)
	if err != nil || again.Serial != n1.Serial || rows() != "2" {
		t.Fatalf("retry: %v %s rows %s", err, again.Serial, rows())
	}
	// The one-key-one-certificate rule still holds for every ISSUANCE, also after renewals exist.
	direct, err := issuer.New(ie.ca, issuersql.New(openIssuer(t, e.c, e.db)), issuer.Config{DirectUIDs: []uint32{7}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := direct.Issue(ctx, 7, cert.AgentId, ag.csr); issuerCode(err) != issuerwire.CodeKeyReused {
		t.Fatalf("the key of a renewed certificate must stay unusable for a new issuance: %v", err)
	}
	// A chain: the successor renews at its own half-life (8 days on this clock), and no earlier.
	if _, err := four.Renew(ctx, gatewayUID, cert.AgentId, ag.csr, n1.IssuerKeyID, n1.Serial); issuerCode(err) != issuerwire.CodeRenewalTooEarly {
		t.Fatalf("renewal must not be a loop: %v", err)
	}
	eight := ie.renewer(t, 8*24*time.Hour)
	n2, err := eight.Renew(ctx, gatewayUID, cert.AgentId, ag.csr, n1.IssuerKeyID, n1.Serial)
	if err != nil || n2.Serial == n1.Serial {
		t.Fatalf("second renewal: %v", err)
	}
	// An expired certificate cannot renew (the first one ended 7 days after issuance).
	if _, err := ie.renewer(t, 9*24*time.Hour).Renew(ctx, gatewayUID, cert.AgentId, ag.csr, cert.IssuerKeyId, cert.Serial); issuerCode(err) != issuerwire.CodeCertExpired {
		// cert has a successor: the idempotent answer applies only while the certificate is usable
		t.Fatalf("expired certificate: %v", err)
	}

	// The registry (what the gateway reads) knows the renewal as a good certificate of the same agent and host.
	chk, _ := revocation.New(openGateway(t, e.c, e.db), revocation.Options{})
	for _, s := range []string{cert.Serial, n1.Serial, n2.Serial} {
		res, err := chk.Lookup(ctx, cert.IssuerKeyId, s, cert.AgentId)
		if err != nil || res.Status != revocation.Good {
			t.Fatalf("lookup %s: %+v %v", s, res, err)
		}
	}
}

func parseCert(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	cc, err := agentident.ParseCertPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return cc
}

// The database itself refuses a renewal row that is not the direct successor of an unrevoked certificate of the same agent, host and key, whoever
// inserts it (the issuer role here), and the new columns are immutable.
func TestRenewalDatabaseGuards(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	_, ag, cert := w.enrolled("lab-guard")
	hOther := e.activeHost(w.a, "lab-guard-2", "lab")
	oid := e.identityOf(w.a, hOther.Id)
	oc := w.ie.directIssue(t, oid.AgentId)
	ctx := context.Background()
	iss, err := pgx.Connect(ctx, e.c.issuerDSN(e.db))
	if err != nil {
		t.Fatal(err)
	}
	defer iss.Close(ctx)
	// Copy the shape of the predecessor row with other values, as a forging issuer process would insert it.
	ins := func(label, agent, host, fp, fromIssuer, fromSerial string) error {
		_, err := iss.Exec(ctx, `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der, renewed_from_issuer_key_id, renewed_from_serial)
			SELECT issuer_key_id, $1, $2::uuid, $3::uuid, $4, not_before, not_after + interval '1 day', cert_der, $5, $6 FROM sakuraops.agent_certificates WHERE serial = $7`,
			label, agent, host, fp, fromIssuer, fromSerial, cert.Serial)
		return err
	}
	ser := func(c string) string { return strings.Repeat(c, 32) }
	// Another agent's certificate as the predecessor.
	if err := ins(ser("1"), oid.AgentId, hOther.Id, ag.fp, oc.IssuerKeyID, oc.Serial); pgCode(err) != "23514" || !strings.Contains(describe(err), "needs an unrevoked, unexpired predecessor") {
		t.Errorf("a renewal of another agent's key: %v", describe(err))
	}
	// Right agent, other key.
	if err := ins(ser("2"), cert.AgentId, cert.HostId, "sha256:"+strings.Repeat("a", 64), cert.IssuerKeyId, cert.Serial); pgCode(err) != "23514" {
		t.Errorf("a renewal with another key: %v", describe(err))
	}
	// Right agent, the predecessor of ANOTHER agent (agent mismatch the other way round).
	if err := ins(ser("3"), cert.AgentId, cert.HostId, ag.fp, oc.IssuerKeyID, oc.Serial); pgCode(err) != "23514" {
		t.Errorf("a renewal of a foreign predecessor: %v", describe(err))
	}
	// An unknown predecessor.
	if err := ins(ser("4"), cert.AgentId, cert.HostId, ag.fp, cert.IssuerKeyId, ser("9")); pgCode(err) != "23503" && pgCode(err) != "23514" {
		t.Errorf("an unknown predecessor: %v", describe(err))
	}
	// A valid renewal, then a second successor of the same certificate.
	if err := ins(ser("5"), cert.AgentId, cert.HostId, ag.fp, cert.IssuerKeyId, cert.Serial); err != nil {
		t.Fatalf("a valid renewal row: %v", describe(err))
	}
	if err := ins(ser("6"), cert.AgentId, cert.HostId, ag.fp, cert.IssuerKeyId, cert.Serial); pgCode(err) != "23505" {
		t.Errorf("a second successor: %v", describe(err))
	}
	// Review F5: the predecessor must be unexpired and the renewal must end later, whoever inserts it (the half-life rule is the issuer's policy).
	su0 := e.c.superConn(t, e.db)
	plain := func(serial, fp, nb, na string) {
		t.Helper()
		if _, err := su0.Exec(ctx, `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der)
			SELECT issuer_key_id, $1, agent_id, host_id, $2, `+nb+`, `+na+`, cert_der FROM sakuraops.agent_certificates WHERE serial = $3`, serial, fp, cert.Serial); err != nil {
			t.Fatalf("seed %s: %v", serial, describe(err))
		}
	}
	plain(ser("a"), "sha256:"+strings.Repeat("c", 64), "now() - interval '2 days'", "now() - interval '1 minute'")
	if _, err := iss.Exec(ctx, `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der, renewed_from_issuer_key_id, renewed_from_serial)
		SELECT issuer_key_id, $1, agent_id, host_id, key_fingerprint, now() - interval '1 minute', now() + interval '3 days', cert_der, issuer_key_id, serial FROM sakuraops.agent_certificates WHERE serial = $2`, ser("b"), ser("a")); pgCode(err) != "23514" {
		t.Errorf("a renewal of an EXPIRED predecessor: %v", describe(err))
	}
	plain(ser("c"), "sha256:"+strings.Repeat("d", 64), "now() - interval '1 hour'", "now() + interval '2 days'")
	if _, err := iss.Exec(ctx, `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der, renewed_from_issuer_key_id, renewed_from_serial)
		SELECT issuer_key_id, $1, agent_id, host_id, key_fingerprint, now() - interval '1 minute', not_after, cert_der, issuer_key_id, serial FROM sakuraops.agent_certificates WHERE serial = $2`, ser("e"), ser("c")); pgCode(err) != "23514" {
		t.Errorf("a renewal that does not end later: %v", describe(err))
	}
	if _, err := iss.Exec(ctx, `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der, renewed_from_issuer_key_id, renewed_from_serial)
		SELECT issuer_key_id, $1, agent_id, host_id, key_fingerprint, now() - interval '1 minute', not_after + interval '1 hour', cert_der, issuer_key_id, serial FROM sakuraops.agent_certificates WHERE serial = $2`, ser("f"), ser("c")); err != nil {
		t.Errorf("a renewal of an unexpired predecessor that ends later (any age: policy is the issuer's): %v", describe(err))
	}
	// The same key may not be issued twice WITHOUT a predecessor.
	if _, err := iss.Exec(ctx, `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der)
		SELECT issuer_key_id, $1, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der FROM sakuraops.agent_certificates WHERE serial = $2`, ser("7"), cert.Serial); pgCode(err) != "23505" {
		t.Errorf("a second plain issuance of one key: %v", describe(err))
	}
	// The predecessor link is immutable, also for the hub, which may only revoke.
	app := mustConnect(t, e.c.appDSN(e.db))
	defer app.Close(ctx)
	if _, err := app.Exec(ctx, `UPDATE sakuraops.agent_certificates SET revoked_at = now(), revoked_reason = 'other' WHERE serial = $1`, ser("5")); err != nil {
		t.Errorf("the hub may revoke a certificate: %v", describe(err))
	}
	if _, err := app.Exec(ctx, `UPDATE sakuraops.agent_certificates SET renewed_from_serial = NULL WHERE serial = $1`, ser("5")); pgCode(err) == "" {
		t.Error("the predecessor link was changed")
	}
	su := e.c.superConn(t, e.db)
	if _, err := su.Exec(ctx, `UPDATE sakuraops.agent_certificates SET renewed_from_serial = NULL, renewed_from_issuer_key_id = NULL WHERE serial = $1`, ser("5")); pgCode(err) != "23514" {
		t.Errorf("even the owner cannot rewrite the link: %v", describe(err))
	}
}

func (e *authEnv) revokeCert(s session, agentID, serial, reason string) resp {
	e.t.Helper()
	return e.as(s, "POST", "/api/v1/agents/"+agentID+"/certificates/"+serial+"/revoke", map[string]string{"reason": reason})
}

func TestRevokeOneCertificateRevokesItsRenewalsAndAudits(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e, ie := w.e, w.ie
	h, ag, cert := w.enrolled("lab-rc")
	ctx := context.Background()
	c1, err := ie.renewer(t, 4*24*time.Hour).Renew(ctx, gatewayUID, cert.AgentId, ag.csr, cert.IssuerKeyId, cert.Serial)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := ie.renewer(t, 8*24*time.Hour).Renew(ctx, gatewayUID, cert.AgentId, ag.csr, c1.IssuerKeyID, c1.Serial)
	if err != nil {
		t.Fatal(err)
	}
	before := e.policyRev(h.Id)
	chk, _ := revocation.New(openGateway(t, e.c, e.db), revocation.Options{})
	status := func(serial string) revocation.Status {
		res, err := chk.Lookup(ctx, cert.IssuerKeyId, serial, cert.AgentId)
		if err != nil {
			t.Fatal(err)
		}
		return res.Status
	}

	// Guards first: server-side authorization, reauthentication, vocabulary, shape. Nothing changes.
	e.give("bob", "operator", "allow", "")
	e.give("carol", "viewer", "allow", "")
	for _, s := range []session{e.mustLogin("bob", bobPW), e.mustLogin("carol", carolPW)} {
		if r := e.revokeCert(s, cert.AgentId, c1.Serial, "other"); r.code != 403 {
			t.Errorf("without enrollment.manage: %d", r.code)
		}
	}
	if r := e.do("POST", "/api/v1/agents/"+cert.AgentId+"/certificates/"+c1.Serial+"/revoke", map[string]string{"reason": "other"}); r.code != 401 && r.code != 403 {
		t.Errorf("anonymous: %d", r.code)
	}
	a := e.adminSession()
	for name, body := range map[string]any{"free text": map[string]string{"reason": "because"}, "empty": map[string]string{"reason": ""}, "unknown member": map[string]string{"reason": "other", "x": "y"}} {
		if r := e.as(a, "POST", "/api/v1/agents/"+cert.AgentId+"/certificates/"+c1.Serial+"/revoke", body); r.code != 422 && r.code != 400 {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	for name, path := range map[string]string{"unknown serial": cert.AgentId + "/certificates/" + strings.Repeat("0", 32), "malformed serial": cert.AgentId + "/certificates/XYZ",
		"unknown agent": "12345678-1234-4234-8234-123456789012/certificates/" + c1.Serial, "malformed agent": "nope/certificates/" + c1.Serial} {
		if r := e.as(a, "POST", "/api/v1/agents/"+path+"/revoke", map[string]string{"reason": "other"}); r.code != 404 {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	// A serial of another agent is as absent as an unknown one.
	oh := e.activeHost(a, "lab-rc-2", "lab")
	oid := e.identityOf(a, oh.Id)
	oc := ie.directIssue(t, oid.AgentId)
	if r := e.revokeCert(a, cert.AgentId, oc.Serial, "other"); r.code != 404 {
		t.Errorf("another agent's serial: %d %s", r.code, r.body)
	}
	e.advance(time.Hour)
	stale := e.mustLogin("alice", alicePW)
	if r := e.revokeCert(stale, cert.AgentId, c1.Serial, "other"); r.code != 403 || r.errCode() != "reauth_required" {
		t.Errorf("without reauth: %d %s", r.code, r.body)
	}
	if status(c1.Serial) != revocation.Good || e.policyRev(h.Id) != before {
		t.Fatal("a refused request changed something")
	}

	// The revocation takes the whole lineage of the key (ancestors and descendants: C, C1 and C2); the identity stays active (review F1).
	a = e.adminSession()
	r := e.revokeCert(a, cert.AgentId, c1.Serial, "key_compromise")
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	res := decode[apitypes.RevokeAgentCertificateResult](t, r)
	if res.CertificatesRevoked != 3 || res.Serial != c1.Serial || res.HostPolicyRev != int(before)+1 {
		t.Fatalf("%+v", res)
	}
	for _, s := range []string{cert.Serial, c1.Serial, c2.Serial} {
		if status(s) != revocation.CertRevoked {
			t.Fatalf("%s is not refused: %s", s, status(s))
		}
	}
	if e.scalar(`SELECT state FROM sakuraops.agent_identities WHERE id = $1`, cert.AgentId) != "active" {
		t.Fatal("revoking one certificate ended the identity")
	}
	if e.policyRev(h.Id) != before+1 {
		t.Fatal("policy_rev must move exactly once")
	}
	var found bool
	for _, row := range e.audit("agent.cert_revoke") {
		if row.Action == "agent.cert_revoke" && row.Result == "success" && hasAll(row.Details, cert.AgentId, h.Id, c1.Serial, "key_compromise", `"certificates_revoked": "3"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit row: %+v", e.audit("agent.cert_revoke"))
	}
	// A revoked certificate does not renew; its predecessor does not get the revoked successor back either.
	if _, err := ie.renewer(t, 8*24*time.Hour).Renew(ctx, gatewayUID, cert.AgentId, ag.csr, c1.IssuerKeyID, c1.Serial); issuerCode(err) != issuerwire.CodeCertRevoked {
		t.Fatalf("renewing a revoked certificate: %v", err)
	}
	if _, err := ie.renewer(t, 4*24*time.Hour).Renew(ctx, gatewayUID, cert.AgentId, ag.csr, cert.IssuerKeyId, cert.Serial); issuerCode(err) != issuerwire.CodeCertRevoked {
		t.Fatalf("the revoked successor must not be handed out: %v", err)
	}
	// Final: again is a conflict and audited as a failure.
	if r := e.revokeCert(a, cert.AgentId, c1.Serial, "other"); r.code != 409 || r.errCode() != "already_revoked" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if !hasAudit(e.audit("agent.cert_revoke"), "agent.cert_revoke", "failure", "already_revoked") {
		t.Fatal("the refused revoke was not audited")
	}
	// An identity that is revoked has no certificate left to revoke one by one.
	if r := e.revokeAgent(a, cert.AgentId, "decommissioned"); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if r := e.revokeCert(a, cert.AgentId, cert.Serial, "other"); r.code != 409 {
		t.Fatalf("after the identity was revoked: %d %s", r.code, r.body)
	}
	if status(cert.Serial) != revocation.CertRevoked && status(cert.Serial) != revocation.IdentityRevoked {
		t.Fatalf("the predecessor after the identity revoke: %s", status(cert.Serial))
	}
}

// De-enrolment (revoking the identity: certificates revoked, invite closed, host unchanged) and reinstall (a NEW invite, a NEW key, a NEW identity):
// nothing of the old identity is reused and the old certificates stay refused.
func TestDeEnrolThenReinstallGetsANewIdentityAndKeepsTheOldCertificatesRefused(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	h, ag1, cert1 := w.enrolled("lab-reinstall")
	oldInvite := e.scalar(`SELECT id::text FROM sakuraops.enrollment_invites WHERE host_id = $1`, h.Id)
	ctx := context.Background()
	chk, _ := revocation.New(openGateway(t, e.c, e.db), revocation.Options{})
	if res, _ := chk.Lookup(ctx, cert1.IssuerKeyId, cert1.Serial, cert1.AgentId); res.Status != revocation.Good {
		t.Fatalf("before: %+v", res)
	}

	// De-enrol.
	e.advance(time.Second)
	w.reauth()
	if r := e.revokeAgent(w.a, cert1.AgentId, "decommissioned"); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// The invite of an activated enrollment is consumed history (state active); one that was still open (approved) is closed by the cascade
	// (TestEnrollmentRevokingTheIdentityOrRetiringTheHostClosesTheEnrollment). Either way no invite is open and a new one can be issued.
	if g := w.get(oldInvite); g.State != "active" {
		t.Fatalf("the activated invite is history: %+v", g)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.enrollment_invites WHERE host_id = $1 AND state IN ('issued','claimed','pending_verification','approved')`, h.Id); n != 0 {
		t.Fatalf("%d open invites after the de-enrolment", n)
	}
	if st, _, _, _ := e.hostRow(h.Id); st != "active" {
		t.Fatalf("the host stays registered: %s", st)
	}
	if res, _ := chk.Lookup(ctx, cert1.IssuerKeyId, cert1.Serial, cert1.AgentId); res.Status == revocation.Good {
		t.Fatal("the old certificate is still accepted")
	}
	// The closed invite's token is dead, and the old key may not be claimed again on a new invite.
	inv2, tok2 := w.mustInvite(h.Id)
	if r := w.claim(inv2.Id, tok2, ag1); r.code/100 == 2 {
		t.Fatalf("the old key was accepted for a new enrollment: %d %s", r.code, r.body)
	}

	// Reinstall: a new key, through the same path.
	ag2 := newFakeAgent(t)
	att := w.mustClaim(inv2.Id, tok2, ag2)
	if r := w.approve(inv2.Id, ag2.fp); r.code != 200 {
		t.Fatalf("approve: %d %s", r.code, r.body)
	}
	cert2 := w.mustFetch(att.AttemptId, att.AttemptCredential, ag2)
	if cert2.AgentId == cert1.AgentId || cert2.Serial == cert1.Serial || cert2.HostId != cert1.HostId {
		t.Fatalf("old identity reused: %+v vs %+v", cert2, cert1)
	}
	c2 := certOf(t, cert2.CertificatePem)
	c1 := certOf(t, cert1.CertificatePem)
	if agentident.SPKIFingerprint(c2.RawSubjectPublicKeyInfo) == agentident.SPKIFingerprint(c1.RawSubjectPublicKeyInfo) {
		t.Fatal("the new certificate carries the old key")
	}
	w.connect(cert2.AgentId, h.Id)
	// Old identity retired, old certificate revoked; the new one is good.
	if e.scalar(`SELECT state FROM sakuraops.agent_identities WHERE id = $1`, cert1.AgentId) != "revoked" {
		t.Fatal("the old identity came back")
	}
	if res, _ := chk.Lookup(ctx, cert1.IssuerKeyId, cert1.Serial, cert1.AgentId); res.Status == revocation.Good {
		t.Fatal("the old certificate works again after the reinstall")
	}
	if res, _ := chk.Lookup(ctx, cert2.IssuerKeyId, cert2.Serial, cert2.AgentId); res.Status != revocation.Good {
		t.Fatalf("the new certificate: %+v", res)
	}
	// The old certificate presented under the NEW identity is not found: certificates do not move between identities.
	if res, _ := chk.Lookup(ctx, cert1.IssuerKeyId, cert1.Serial, cert2.AgentId); res.Status == revocation.Good {
		t.Fatal("the old certificate is accepted for the new identity")
	}
	// The old certificate cannot renew; neither can anything bound to the old identity.
	if _, err := w.ie.renewer(t, 4*24*time.Hour).Renew(ctx, gatewayUID, cert1.AgentId, ag1.csr, cert1.IssuerKeyId, cert1.Serial); issuerCode(err) != issuerwire.CodeCertRevoked {
		t.Fatalf("the old certificate renewed: %v", err)
	}
	// History: two identities, newest first, one active.
	ha := decode[apitypes.HostAgent](t, e.as(w.a, "GET", "/api/v1/hosts/"+h.Id+"/agent", nil))
	if len(ha.Identities) != 2 {
		t.Fatalf("%+v", ha)
	}
	act := 0
	for _, i := range ha.Identities {
		if i.Identity.State == "active" {
			act++
			if i.Identity.AgentId != cert2.AgentId {
				t.Fatal("the active identity is not the new one")
			}
		}
	}
	if act != 1 {
		t.Fatalf("%d active identities", act)
	}
}

// --- real processes: renewal over mTLS through the real gateway, issuer service on a socket, real agent --------------------------------

// newRenewSocket serves a second issuer socket whose only peer is the renewal peer (this process: the test uses one uid for every role).
func (ie *issuerEnv) newRenewSocket(t *testing.T) string {
	t.Helper()
	dir := shortDir(t)
	uid := uint32(os.Getuid())
	svc, err := issuer.New(ie.ca, issuersql.New(openIssuer(t, ie.e.c, ie.e.db)), issuer.Config{DirectUIDs: []uint32{}, RenewUIDs: []uint32{uid}})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "r.sock")
	srv, err := issuer.NewServer(svc, issuer.ServerConfig{Socket: sock, AllowedUIDs: []uint32{uid}})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return sock
}

// renewedWorld starts a real gateway (with the issuer's renewal socket) and a real agent whose first certificate is old enough to be renewed, and
// waits until the agent has renewed over its connection. The agent's LIVE stream still presents the first certificate.
func renewedWorld(t *testing.T) (w *gwWorld, files *agentFiles, cfg string, gw, ag *proc, newSerial string) {
	t.Helper()
	w = newGWWorld(t)
	// The agent's first certificate was issued 41 minutes ago with one hour of validity: past two thirds of its life, so the real agent renews.
	old, err := issuer.New(w.ie.ca, issuersql.New(openIssuer(t, w.e.c, w.e.db)), issuer.Config{Validity: time.Hour, DirectUIDs: []uint32{7},
		Now: func() time.Time { return time.Now().Add(-41 * time.Minute) }})
	if err != nil {
		t.Fatal(err)
	}
	w.issueVia = func(ctx context.Context, agentID, csr string) (issuerwire.Issued, error) {
		got, err := old.Issue(ctx, 7, agentID, csr)
		return issuerwire.Issued{CertPEM: string(got.CertPEM), ChainPEM: string(got.ChainPEM), Serial: got.Serial, IssuerKeyID: got.IssuerKeyID, NotBefore: got.NotBefore, NotAfter: got.NotAfter}, err
	}
	files, cfg = w.agentDir(t, nil)
	gw = w.startGateway(t, "-issuer-socket", w.ie.newRenewSocket(t))
	ag = w.startAgent(t, cfg)
	defer func() {
		if t.Failed() {
			t.Logf("gateway:\n%s\nagent:\n%s", gw.logs.String(), ag.logs.String())
		}
	}()
	w.waitConn(t, 30*time.Second, "online", status("online"))

	// The agent renews by itself (within its 30 s jitter), over a new mTLS connection presenting its current certificate: no enrollment path, no new key.
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(files.cert)
		if c, err := agentident.ParseCertPEM(b); err == nil {
			if id, err := agentident.CheckProfile(c); err == nil && id.Serial != files.serial {
				newSerial = id.Serial
				break
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	if newSerial == "" {
		t.Fatalf("the agent did not renew within 90 s\ngateway:\n%s\nagent:\n%s", gw.logs.String(), ag.logs.String())
	}
	if got := w.e.scalar(`SELECT renewed_from_serial || ',' || (revoked_at IS NULL)::text FROM sakuraops.agent_certificates WHERE serial = $1`, newSerial); got != files.serial+",true" {
		t.Fatalf("renewal row %s", got)
	}
	if w.e.scalar(`SELECT (revoked_at IS NULL)::text FROM sakuraops.agent_certificates WHERE serial = $1`, files.serial) != "true" {
		t.Fatal("the old certificate was revoked by the renewal")
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action IN ('enrollment.claim','agent.cert_issue')`); n != 0 {
		t.Fatalf("a renewal must not touch the enrollment path: %d", n)
	}
	if !strings.Contains(gw.logs.String(), "certificate renewed") {
		t.Fatalf("the gateway did not log the renewal\n%s", gw.logs.String())
	}
	return
}

func TestLabAgentRenewsItsCertificateOverTheGatewayAndRevocationDisconnects(t *testing.T) {
	w, files, cfg, gw, ag, newSerial := renewedWorld(t)
	_ = files
	// The stream in use survives (old certificate valid); a restarted agent presents the renewed one.
	ag.stop()
	ag = w.startAgent(t, cfg)
	w.waitConn(t, 30*time.Second, "online with the renewed certificate", func(c map[string]any) bool { return c["status"] == "online" })
	deadline := time.Now().Add(20 * time.Second)
	for w.e.scalar(`SELECT cert_serial FROM sakuraops.agent_connections WHERE agent_id = $1`, w.id.AgentId) != newSerial && time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
	}
	if got := w.e.scalar(`SELECT cert_serial FROM sakuraops.agent_connections WHERE agent_id = $1`, w.id.AgentId); got != newSerial {
		t.Fatalf("the connection uses %s, want the renewed %s", got, newSerial)
	}

	// Revoke the renewed certificate (only it): the gateway closes the live stream within the recheck window and refuses the agent afterwards.
	t0 := time.Now()
	if r := w.e.revokeCert(w.a, w.id.AgentId, newSerial, "key_compromise"); r.code != 200 {
		t.Fatalf("revoke: %d %s", r.code, r.body)
	}
	got := w.waitConn(t, 10*time.Second, "offline after the certificate revoke", status("offline"))
	took := time.Since(t0)
	if got["last_close_reason"] != "certificate_revoked" {
		t.Fatalf("close reason %v", got["last_close_reason"])
	}
	if took > 4*time.Second {
		t.Fatalf("the stream outlived the revocation by %s (recheck interval 1 s)", took)
	}
	t.Logf("NEXT-027: certificate revoked at the hub, live stream closed after %s (recheck 1 s)", took.Round(time.Millisecond))
	time.Sleep(3 * time.Second)
	if e := w.e.scalar(`SELECT epoch::text FROM sakuraops.agent_connections WHERE agent_id = $1`, w.id.AgentId); e != "2" {
		t.Fatalf("a revoked certificate was accepted again: epoch %s", e)
	}
	for _, logs := range []string{gw.logs.String(), ag.logs.String()} {
		if strings.Contains(logs, "PRIVATE") || strings.Contains(logs, w.e.c.gwPW) {
			t.Fatal("secret material in a log")
		}
	}
	ag.stop()
	gw.stop()
}

// NEXT-027 review F1: revoking the RENEWAL takes the whole lineage of the key, so a stream that still presents the ORIGINAL certificate is closed
// within the recheck window (a key thief holding the key and the old certificate gets nothing).
func TestLabRevokingARenewalClosesTheStreamPresentingTheOriginalCertificate(t *testing.T) {
	w, files, _, gw, ag, newSerial := renewedWorld(t)
	if got := w.e.scalar(`SELECT cert_serial FROM sakuraops.agent_connections WHERE agent_id = $1`, w.id.AgentId); got != files.serial {
		t.Fatalf("the live stream must still present the original certificate, got %s", got)
	}
	t0 := time.Now()
	if r := w.e.revokeCert(w.a, w.id.AgentId, newSerial, "key_compromise"); r.code != 200 {
		t.Fatalf("revoke: %d %s", r.code, r.body)
	}
	got := w.waitConn(t, 10*time.Second, "offline after revoking the renewal", status("offline"))
	if got["last_close_reason"] != "certificate_revoked" {
		t.Fatalf("close reason %v", got["last_close_reason"])
	}
	if took := time.Since(t0); took > 4*time.Second {
		t.Fatalf("the stream of the ancestor outlived the revocation by %s", took)
	}
	if w.e.scalar(`SELECT (revoked_at IS NOT NULL)::text FROM sakuraops.agent_certificates WHERE serial = $1`, files.serial) != "true" {
		t.Fatal("the ancestor was not revoked")
	}
	ag.stop()
	gw.stop()
}
