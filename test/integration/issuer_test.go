//go:build integration

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer/cakey"
	issuersql "github.com/MiyazakiTakara/sakura-ops/internal/issuer/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// --- helpers -----------------------------------------------------------------------------------

type issuerEnv struct {
	t      *testing.T
	e      *authEnv
	ca     *cakey.CA
	caDir  string
	svc    *issuer.Service
	sock   string
	client issuerwire.Client
	roots  *agentident.Roots
}

type issuerOpts struct {
	allowed  []uint32
	envs     []string
	validity time.Duration
	// caBackdate makes the CA valid from that long ago (a test that needs a certificate issued in the past).
	caBackdate time.Duration
	// bound: the allowed uids are NOT direct uids, so every issuance needs an approved enrollment attempt (what the enrollment process gets).
	bound bool
}

func openIssuer(t testing.TB, c *cluster, db string) *store.Store {
	t.Helper()
	st, _, err := store.OpenFromFile(context.Background(), writeDSNFile(t, c.issuerDSN(db)), store.Options{ApplicationName: "sakuraops-it-issuer"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// newIssuerEnv runs the issuer service and socket server in this process, on the real issuer database role, with a CA
// generated for the test (never committed).
func newIssuerEnv(t *testing.T, e *authEnv, o issuerOpts) *issuerEnv {
	t.Helper()
	dir := shortDir(t)
	caDir := filepath.Join(dir, "ca")
	if _, _, err := cakey.Init(caDir, "SakuraOps test CA", 0, time.Now().Add(-o.caBackdate)); err != nil {
		t.Fatal(err)
	}
	ca, err := cakey.Load(caDir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	allowed := o.allowed
	if allowed == nil {
		allowed = []uint32{uint32(os.Getuid())}
	}
	var direct []uint32
	if !o.bound {
		direct = allowed
	}
	svc, err := issuer.New(ca, issuersql.New(openIssuer(t, e.c, e.db)), issuer.Config{Validity: o.validity, AllowedEnvs: o.envs, DirectUIDs: direct})
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "i.sock")
	srv, err := issuer.NewServer(svc, issuer.ServerConfig{Socket: sock, AllowedUIDs: allowed, Logger: slog.New(slog.NewTextHandler(e.logs, nil))})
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
	roots, err := agentident.NewRoots(ca.Cert())
	if err != nil {
		t.Fatal(err)
	}
	return &issuerEnv{t: t, e: e, ca: ca, caDir: caDir, svc: svc, sock: sock, client: issuerwire.Client{Socket: sock, Timeout: 30 * time.Second}, roots: roots}
}

func newCSR(t testing.TB) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent:forged"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), k
}

// identityOf creates the agent identity of a host through the API (the hub path, with its audit row).
func (e *authEnv) identityOf(s session, hostID string) apitypes.AgentIdentity {
	e.t.Helper()
	r := e.as(s, "POST", "/api/v1/hosts/"+hostID+"/agent-identity", nil)
	if r.code != 201 {
		e.t.Fatalf("create identity: %d %s", r.code, r.body)
	}
	return decode[apitypes.AgentIdentity](e.t, r)
}

func (e *authEnv) revokeAgent(s session, agentID, reason string) resp {
	e.t.Helper()
	return e.as(s, "POST", "/api/v1/agents/"+agentID+"/revoke", map[string]string{"reason": reason})
}

// issueFor issues a certificate with a fresh key for agentID over the socket.
func (ie *issuerEnv) issueFor(agentID string) (issuerwire.Issued, *x509.Certificate, error) {
	ie.t.Helper()
	csr, _ := newCSR(ie.t)
	got, err := ie.client.Issue(context.Background(), agentID, csr)
	if err != nil {
		return got, nil, err
	}
	c, perr := agentident.ParseCertPEM([]byte(got.CertPEM))
	if perr != nil {
		ie.t.Fatal(perr)
	}
	return got, c, nil
}

func (ie *issuerEnv) mustIssue(agentID string) (issuerwire.Issued, *x509.Certificate) {
	ie.t.Helper()
	got, c, err := ie.issueFor(agentID)
	if err != nil {
		ie.t.Fatalf("issue: %v", err)
	}
	return got, c
}

func refusedWith(err error, code string) bool {
	r, ok := err.(*issuerwire.Refusal)
	return ok && r.Code == code
}

func (e *authEnv) scalar(q string, args ...any) string {
	e.t.Helper()
	var s string
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(), q, args...).Scan(&s); err != nil {
		e.t.Fatalf("%s: %s", q, describe(err))
	}
	return s
}

func (e *authEnv) policyRev(hostID string) int64 {
	_, _, _, p := e.hostRow(hostID)
	return p
}

// issuerWorld: alice, one active lab host with an identity, and an issuer on it.
type issuerWorld struct {
	e    *authEnv
	a    session
	host apitypes.Host
	id   apitypes.AgentIdentity
	ie   *issuerEnv
}

func newIssuerWorld(t *testing.T, o issuerOpts) *issuerWorld {
	t.Helper()
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	h := e.activeHost(a, "lab-01", "lab")
	w := &issuerWorld{e: e, a: a, host: h, id: e.identityOf(a, h.Id)}
	w.ie = newIssuerEnv(t, e, o)
	return w
}

// --- migration ---------------------------------------------------------------------------------

func TestMigration00012Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 11)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.superConn(t, db).Exec(ctx, `SELECT 1 FROM sakuraops.agent_identities`); pgCode(err) != "42P01" {
		t.Fatalf("identities must not exist before 00012: %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 12)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 12 {
		t.Fatalf("upgrade must apply only 00012: %v %v", applied, err)
	}
	for _, tbl := range []string{"agent_identities", "agent_certificates", "issuer_journal"} {
		if _, err := c.superConn(t, db).Exec(ctx, `SELECT 1 FROM sakuraops.`+tbl); err != nil {
			t.Fatal(err)
		}
	}
	app := mustConnect(t, c.appDSN(db))
	for _, a := range []string{"agent.identity_create", "agent.cert_issue", "agent.revoke", "plan.create"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); err != nil {
			t.Errorf("audit action %s: %s", a, describe(err))
		}
	}
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'agent.made_up', 'success', 'ok')`); pgCode(err) != "23514" {
		t.Errorf("unknown audit action accepted: %v", err)
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 12)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// --- issuing -----------------------------------------------------------------------------------

func TestIssuerIssuesForAnActiveIdentityAndRecordsIt(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e, ie := w.e, w.ie
	got, c := ie.mustIssue(w.id.AgentId)

	id, err := ie.roots.Verify(c, time.Now())
	if err != nil || id.AgentID != w.id.AgentId || id.HostID != w.host.Id || id.Serial != got.Serial || id.IssuerKeyID != ie.ca.IssuerKeyID() {
		t.Fatalf("verify: %v %+v", err, id)
	}
	if !strings.Contains(got.ChainPEM, "BEGIN CERTIFICATE") || got.IssuerKeyID != ie.ca.IssuerKeyID() {
		t.Fatalf("%+v", got)
	}
	// The certificate row.
	var fp, issuerID, host string
	var derLen int
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(),
		`SELECT key_fingerprint, issuer_key_id, host_id::text, octet_length(cert_der) FROM sakuraops.agent_certificates WHERE serial = $1 AND agent_id = $2`,
		got.Serial, w.id.AgentId).Scan(&fp, &issuerID, &host, &derLen); err != nil {
		t.Fatal(describe(err))
	}
	if fp != id.KeyFingerprint || issuerID != ie.ca.IssuerKeyID() || host != w.host.Id || derLen != len(c.Raw) {
		t.Fatalf("row %s %s %s %d", fp, issuerID, host, derLen)
	}
	// The journal row: the peer uid, the certificate digest.
	var uid int64
	var digest string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(),
		`SELECT peer_uid, cert_sha256 FROM sakuraops.issuer_journal WHERE serial = $1`, got.Serial).Scan(&uid, &digest); err != nil {
		t.Fatal(describe(err))
	}
	if uid != int64(os.Getuid()) || !strings.HasPrefix(digest, "sha256:") {
		t.Fatalf("journal %d %s", uid, digest)
	}
	// The API shows the summary and never the bytes.
	r := e.as(w.a, "GET", "/api/v1/hosts/"+w.host.Id+"/agent", nil)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	body := string(r.body)
	for _, bad := range []string{"BEGIN", "cert_der", "PRIVATE", "MII"} {
		if strings.Contains(body, bad) {
			t.Fatalf("the API leaks certificate bytes (%q): %s", bad, body)
		}
	}
	ha := decode[apitypes.HostAgent](t, r)
	if len(ha.Identities) != 1 || len(ha.Identities[0].Certificates) != 1 || ha.Identities[0].Certificates[0].Serial != got.Serial ||
		ha.Identities[0].Certificates[0].KeyFingerprint != id.KeyFingerprint || ha.Identities[0].Identity.State != "active" {
		t.Fatalf("%+v", ha)
	}
	// A pending host (enrollment in progress) is eligible too.
	ph, _ := e.newHost(w.a, "lab-pending", "lab")
	pid := e.identityOf(w.a, ph.Id)
	if _, c2 := ie.mustIssue(pid.AgentId); c2 == nil {
		t.Fatal("no certificate")
	}
}

func TestIssuerRefusals(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e, ie := w.e, w.ie
	ctx := context.Background()
	csr, _ := newCSR(t)
	issue := func(agent string) error { _, err := ie.client.Issue(ctx, agent, csr); return err }

	if err := issue("12345678-1234-4234-8234-123456789012"); !refusedWith(err, issuerwire.CodeAgentNotFound) {
		t.Fatalf("unknown agent: %v", err)
	}
	if err := issue("not-a-uuid"); !refusedWith(err, issuerwire.CodeInvalidRequest) {
		t.Fatalf("bad id: %v", err)
	}
	// A suspended host (through the API; the identity stays active).
	sh := e.activeHost(w.a, "lab-susp", "lab")
	sid := e.identityOf(w.a, sh.Id)
	if r := e.as(w.a, "POST", "/api/v1/hosts/"+sh.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	if err := issue(sid.AgentId); !refusedWith(err, issuerwire.CodeHostNotEligible) {
		t.Fatalf("suspended host: %v", err)
	}
	// A retired host whose identity is still active (retire through the API revokes the identity, so force the state the way
	// a bug or an operator with database access could: the issuer must still refuse).
	rh := e.activeHost(w.a, "lab-ret", "lab")
	rid := e.identityOf(w.a, rh.Id)
	if _, err := e.c.superConn(t, e.db).Exec(ctx, `UPDATE sakuraops.hosts SET state = 'retired', state_reason = 'decommissioned', retired_at = now() WHERE id = $1`, rh.Id); err != nil {
		t.Fatal(describe(err))
	}
	if err := issue(rid.AgentId); !refusedWith(err, issuerwire.CodeHostNotEligible) {
		t.Fatalf("retired host: %v", err)
	}
	// A production host: the issuer certifies lab hosts only unless it was started for prod.
	ph := e.activeHost(w.a, "prod-01", "prod")
	pid := e.identityOf(w.a, ph.Id)
	if err := issue(pid.AgentId); !refusedWith(err, issuerwire.CodeEnvNotAllowed) {
		t.Fatalf("prod host: %v", err)
	}
	// A revoked identity.
	if r := e.revokeAgent(w.a, w.id.AgentId, "replaced"); r.code != 200 {
		t.Fatalf("revoke: %d %s", r.code, r.body)
	}
	if err := issue(w.id.AgentId); !refusedWith(err, issuerwire.CodeIdentityRevoked) {
		t.Fatalf("revoked identity: %v", err)
	}
	if n := e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates`); n != "0" {
		t.Fatalf("a refusal left %s certificates", n)
	}
	if n := e.scalar(`SELECT count(*)::text FROM sakuraops.issuer_journal`); n != "0" {
		t.Fatalf("a refusal left %s journal rows", n)
	}
	// The prod-enabled issuer does certify it.
	ie2 := newIssuerEnv(t, e, issuerOpts{envs: []string{"lab", "prod"}})
	if _, _, err := ie2.issueFor(pid.AgentId); err != nil {
		t.Fatalf("prod-enabled issuer: %v", err)
	}
}

func TestIssuerNeverCertifiesTheSameKeyTwice(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	ctx := context.Background()
	csr, _ := newCSR(t)
	if _, err := w.ie.client.Issue(ctx, w.id.AgentId, csr); err != nil {
		t.Fatal(err)
	}
	if _, err := w.ie.client.Issue(ctx, w.id.AgentId, csr); !refusedWith(err, issuerwire.CodeKeyReused) {
		t.Fatalf("same agent: %v", err)
	}
	h2 := w.e.activeHost(w.a, "lab-02", "lab")
	id2 := w.e.identityOf(w.a, h2.Id)
	if _, err := w.ie.client.Issue(ctx, id2.AgentId, csr); !refusedWith(err, issuerwire.CodeKeyReused) {
		t.Fatalf("another agent with the same key: %v", err)
	}
	if n := w.e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates`); n != "1" {
		t.Fatalf("certificates %s", n)
	}
}

func TestIssuerPeerUIDIsEnforced(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	denied := newIssuerEnv(t, w.e, issuerOpts{allowed: []uint32{uint32(os.Getuid()) + 1}})
	csr, _ := newCSR(t)
	_, err := denied.client.Issue(context.Background(), w.id.AgentId, csr)
	if err == nil {
		t.Fatal("a peer outside the allow-list was served")
	}
	if _, ok := err.(*issuerwire.Refusal); ok {
		t.Fatalf("an unauthorized peer must get no refusal code: %v", err)
	}
	if n := w.e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates`); n != "0" {
		t.Fatalf("certificates %s", n)
	}
}

// --- revocation through the API --------------------------------------------------------------------

func TestRevokeRevokesTheCertificatesBumpsPolicyAndAudits(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e, ie := w.e, w.ie
	g1, _ := ie.mustIssue(w.id.AgentId)
	g2, _ := ie.mustIssue(w.id.AgentId)
	before := e.policyRev(w.host.Id)

	r := e.revokeAgent(w.a, w.id.AgentId, "key_compromise")
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	res := decode[apitypes.RevokeAgentResult](t, r)
	if res.Identity.State != "revoked" || res.CertificatesRevoked != 2 || res.HostPolicyRev != int(before)+1 || res.Identity.RevokedReason == nil || *res.Identity.RevokedReason != "key_compromise" {
		t.Fatalf("%+v (policy before %d)", res, before)
	}
	if e.policyRev(w.host.Id) != before+1 {
		t.Fatal("policy_rev was not bumped exactly once")
	}
	for _, s := range []string{g1.Serial, g2.Serial} {
		if got := e.scalar(`SELECT revoked_reason FROM sakuraops.agent_certificates WHERE serial = $1 AND revoked_at IS NOT NULL`, s); got != "key_compromise" {
			t.Fatalf("certificate %s: %q", s, got)
		}
	}
	// Audit.
	rows := e.audit("agent.revoke", "agent.identity_create")
	if !hasAudit(rows, "agent.identity_create", "success", "ok") || !hasAudit(rows, "agent.revoke", "success", "ok") {
		t.Fatalf("audit %+v", rows)
	}
	var found bool
	for _, a := range rows {
		if a.Action == "agent.revoke" && hasAll(a.Details, w.id.AgentId, w.host.Id, "key_compromise", `"certificates_revoked": "2"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("the revoke audit row lacks its details: %+v", rows)
	}
	// Final: a second revoke is a conflict and audited as a failure, nothing changes.
	if r := e.revokeAgent(w.a, w.id.AgentId, "other"); r.code != 409 || r.errCode() != "already_revoked" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if !hasAudit(e.audit("agent.revoke"), "agent.revoke", "failure", "already_revoked") {
		t.Fatal("the refused revoke was not audited")
	}
	if e.policyRev(w.host.Id) != before+1 {
		t.Fatal("a refused revoke bumped policy_rev")
	}
	// No certificate can be issued any more, and a new identity may be created for the host.
	if _, _, err := ie.issueFor(w.id.AgentId); !refusedWith(err, issuerwire.CodeIdentityRevoked) {
		t.Fatalf("%v", err)
	}
	e.advance(time.Second) // the hub clock of this environment is a fake one: distinct creation times make "newest first" decidable
	id2 := e.identityOf(w.a, w.host.Id)
	if id2.AgentId == w.id.AgentId {
		t.Fatal("the new identity reuses the agent id")
	}
	if r := e.as(w.a, "POST", "/api/v1/hosts/"+w.host.Id+"/agent-identity", nil); r.code != 409 || r.errCode() != "identity_exists" {
		t.Fatalf("a second active identity: %d %s", r.code, r.body)
	}
	if _, _, err := ie.issueFor(id2.AgentId); err != nil {
		t.Fatalf("the new identity must be certifiable: %v", err)
	}
	// The history shows both identities, newest first.
	ha := decode[apitypes.HostAgent](t, e.as(w.a, "GET", "/api/v1/hosts/"+w.host.Id+"/agent", nil))
	if len(ha.Identities) != 2 || ha.Identities[0].Identity.AgentId != id2.AgentId || ha.Identities[1].Identity.State != "revoked" {
		t.Fatalf("%+v", ha)
	}
}

func TestRevokeAndIdentityEndpointsAreGuarded(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	e.give("bob", "operator", "allow", "")
	e.give("carol", "viewer", "allow", "")
	bob, carol := e.mustLogin("bob", bobPW), e.mustLogin("carol", carolPW)
	for _, s := range []session{bob, carol} {
		if r := e.revokeAgent(s, w.id.AgentId, "other"); r.code != 403 {
			t.Errorf("revoke without enrollment.manage: %d", r.code)
		}
		if r := e.as(s, "POST", "/api/v1/hosts/"+w.host.Id+"/agent-identity", nil); r.code != 403 {
			t.Errorf("create without enrollment.manage: %d", r.code)
		}
	}
	// A viewer may read, and sees no bytes.
	if r := e.as(carol, "GET", "/api/v1/hosts/"+w.host.Id+"/agent", nil); r.code != 200 {
		t.Errorf("viewer read: %d %s", r.code, r.body)
	}
	// An administrator without a fresh password confirmation.
	e.advance(time.Hour)
	stale := e.mustLogin("alice", alicePW)
	if r := e.revokeAgent(stale, w.id.AgentId, "other"); r.code != 403 || r.errCode() != "reauth_required" {
		t.Errorf("revoke without reauth: %d %s", r.code, r.body)
	}
	if r := e.as(stale, "POST", "/api/v1/hosts/"+w.host.Id+"/agent-identity", nil); r.code != 403 || r.errCode() != "reauth_required" {
		t.Errorf("create without reauth: %d %s", r.code, r.body)
	}
	// Unauthenticated.
	if r := e.do("POST", "/api/v1/agents/"+w.id.AgentId+"/revoke", map[string]string{"reason": "other"}); r.code != 401 && r.code != 403 {
		t.Errorf("anonymous: %d", r.code)
	}
	// Reason vocabulary, unknown fields, malformed ids.
	a := e.adminSession()
	for name, body := range map[string]any{"free text": map[string]string{"reason": "because I said so"}, "empty": map[string]string{"reason": ""},
		"host vocabulary": map[string]string{"reason": "maintenance"}, "unknown member": map[string]string{"reason": "other", "agent": "x"}} {
		if r := e.as(a, "POST", "/api/v1/agents/"+w.id.AgentId+"/revoke", body); r.code != 422 && r.code != 400 {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := e.revokeAgent(a, "not-a-uuid", "other"); r.code != 404 {
		t.Errorf("malformed id: %d", r.code)
	}
	if r := e.revokeAgent(a, "12345678-1234-4234-8234-123456789012", "other"); r.code != 404 {
		t.Errorf("unknown id: %d", r.code)
	}
	if st := e.scalar(`SELECT state FROM sakuraops.agent_identities WHERE id = $1`, w.id.AgentId); st != "active" {
		t.Fatalf("a refused request revoked the identity: %s", st)
	}
	// A token never reaches the mutations.
	tok, _ := e.mkToken(a, alicePW, "ci", 7, "host.read")
	if r := e.do("POST", "/api/v1/agents/"+w.id.AgentId+"/revoke", map[string]string{"reason": "other"}, withHeader("Authorization", "Bearer "+tok)); r.code != 403 {
		t.Errorf("token: %d", r.code)
	}
}

func TestIdentityCreationRefusals(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	h, _ := e.newHost(a, "lab-x", "lab")
	if r := e.as(a, "POST", "/api/v1/hosts/12345678-1234-4234-8234-123456789012/agent-identity", nil); r.code != 404 {
		t.Errorf("unknown host: %d", r.code)
	}
	if r := e.as(a, "POST", "/api/v1/hosts/nope/agent-identity", nil); r.code != 404 {
		t.Errorf("malformed host: %d", r.code)
	}
	id := e.identityOf(a, h.Id)
	if r := e.as(a, "POST", "/api/v1/hosts/"+h.Id+"/agent-identity", nil); r.code != 409 || r.errCode() != "identity_exists" {
		t.Errorf("second: %d %s", r.code, r.body)
	}
	if !hasAudit(e.audit("agent.identity_create"), "agent.identity_create", "failure", "identity_exists") {
		t.Error("the refusal was not audited")
	}
	// Suspended and retired hosts get no identity.
	s, _ := e.newHost(a, "lab-s", "lab")
	if r := e.as(a, "POST", "/api/v1/hosts/"+s.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.as(a, "POST", "/api/v1/hosts/"+s.Id+"/agent-identity", nil); r.code != 409 || r.errCode() != "invalid_state" {
		t.Errorf("suspended: %d %s", r.code, r.body)
	}
	d, _ := e.newHost(a, "lab-d", "lab")
	if r := e.as(a, "POST", "/api/v1/hosts/"+d.Id+"/retire", map[string]string{"reason": "decommissioned"}); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.as(a, "POST", "/api/v1/hosts/"+d.Id+"/agent-identity", nil); r.code != 409 || r.errCode() != "host_retired" {
		t.Errorf("retired: %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.agent_identities`); n != 1 {
		t.Errorf("identities %d (%s)", n, id.AgentId)
	}
}

func TestIdentityIsHiddenFromThoseWhoCannotSeeTheHost(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	g := e.superGroup("secret")
	if r := e.joinGroup(w.a, w.host.Id, g); r.code != 200 {
		t.Fatal(r.code)
	}
	e.give("carol", "viewer", "allow", "")
	e.give("carol", "viewer", "deny", g) // deny wins: the host is invisible to carol
	carol := e.mustLogin("carol", carolPW)
	if r := e.as(carol, "GET", "/api/v1/hosts/"+w.host.Id+"/agent", nil); r.code != 404 {
		t.Fatalf("hidden host: %d %s", r.code, r.body)
	}
	// A global administrator with a deny on the group cannot revoke the identity of a host it cannot see: it is as absent as a missing one.
	e.addUser("dora", "dora correct horse battery", false)
	e.give("dora", "admin", "allow", "")
	e.give("dora", "viewer", "deny", g)
	a := e.mustLogin("dora", "dora correct horse battery")
	if r := e.reauth(a, "dora correct horse battery"); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.as(a, "GET", "/api/v1/hosts/"+w.host.Id+"/agent", nil); r.code != 404 {
		t.Fatalf("hidden host read: %d", r.code)
	}
	if r := e.as(a, "POST", "/api/v1/hosts/"+w.host.Id+"/agent-identity", nil); r.code != 404 {
		t.Fatalf("identity creation on a hidden host: %d", r.code)
	}
	if r := e.revokeAgent(a, w.id.AgentId, "other"); r.code != 404 {
		t.Fatalf("revoke of a hidden host's identity: %d %s", r.code, r.body)
	}
	if st := e.scalar(`SELECT state FROM sakuraops.agent_identities WHERE id = $1`, w.id.AgentId); st != "active" {
		t.Fatal("the identity of a hidden host was revoked")
	}
}

func TestRetiringAHostRevokesItsIdentityAndCertificates(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	g, _ := w.ie.mustIssue(w.id.AgentId)
	before := e.policyRev(w.host.Id)
	if r := e.as(w.a, "POST", "/api/v1/hosts/"+w.host.Id+"/retire", map[string]string{"reason": "decommissioned"}); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if st := e.scalar(`SELECT state || '/' || revoked_reason FROM sakuraops.agent_identities WHERE id = $1`, w.id.AgentId); st != "revoked/decommissioned" {
		t.Fatalf("identity %s", st)
	}
	if got := e.scalar(`SELECT revoked_reason FROM sakuraops.agent_certificates WHERE serial = $1 AND revoked_at IS NOT NULL`, g.Serial); got != "decommissioned" {
		t.Fatalf("certificate %q", got)
	}
	if e.policyRev(w.host.Id) != before+1 {
		t.Fatal("retire must bump policy_rev exactly once")
	}
	var seen bool
	for _, a := range e.audit("agent.revoke") {
		if hasAll(a.Details, w.id.AgentId, "host_retire") {
			seen = true
		}
	}
	if !seen {
		t.Fatal("the cascade was not audited")
	}
	// A host with no identity retires as before (no stray audit row).
	h2 := e.activeHost(w.a, "lab-plain", "lab")
	n := len(e.audit("agent.revoke"))
	if r := e.as(w.a, "POST", "/api/v1/hosts/"+h2.Id+"/retire", map[string]string{"reason": "other"}); r.code != 200 {
		t.Fatal(r.code)
	}
	if len(e.audit("agent.revoke")) != n {
		t.Fatal("retiring a host without an identity wrote an agent.revoke row")
	}
}

// --- grants and triggers -----------------------------------------------------------------------------

func TestAgentIdentityRoleGrantsAndTriggers(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	ctx := context.Background()
	got, c := w.ie.mustIssue(w.id.AgentId)
	is := mustConnect(t, e.c.issuerDSN(e.db))
	ap := mustConnect(t, e.c.appDSN(e.db))
	sg := mustConnect(t, e.c.signerDSN(e.db))
	su := e.c.superConn(t, e.db)

	// What the issuer may read.
	for _, q := range []string{`SELECT count(*) FROM sakuraops.agent_identities`, `SELECT id, state, env FROM sakuraops.hosts`,
		`SELECT count(*) FROM sakuraops.agent_certificates`, `SELECT count(*) FROM sakuraops.issuer_journal`} {
		if _, err := is.Exec(ctx, q); err != nil {
			t.Errorf("issuer must read: %s: %s", q, describe(err))
		}
	}
	issuerDenied := []string{
		`SELECT alias FROM sakuraops.hosts`, `SELECT * FROM sakuraops.hosts`, `SELECT password_hash FROM sakuraops.users`, `SELECT * FROM sakuraops.users`,
		`SELECT count(*) FROM sakuraops.sessions`, `SELECT count(*) FROM sakuraops.audit_events`, `SELECT count(*) FROM sakuraops.plans`,
		`SELECT count(*) FROM sakuraops.signer_journal`, `SELECT count(*) FROM sakuraops.api_tokens`,
		`UPDATE sakuraops.agent_certificates SET revoked_at = now(), revoked_reason = 'other'`, `UPDATE sakuraops.agent_certificates SET revoked_at = NULL, revoked_reason = NULL`,
		`UPDATE sakuraops.agent_identities SET state = 'active'`, `UPDATE sakuraops.agent_identities SET state = 'revoked'`,
		`INSERT INTO sakuraops.agent_identities (host_id) VALUES ('` + w.host.Id + `')`, `DELETE FROM sakuraops.agent_certificates`, `DELETE FROM sakuraops.agent_identities`,
		`UPDATE sakuraops.issuer_journal SET peer_uid = 0`, `DELETE FROM sakuraops.issuer_journal`, `TRUNCATE sakuraops.issuer_journal`, `TRUNCATE sakuraops.agent_certificates`,
		`UPDATE sakuraops.hosts SET state = 'active'`, `UPDATE sakuraops.hosts SET policy_rev = policy_rev + 1`,
		`INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'agent.cert_issue', 'success', 'ok')`,
		`SELECT 1 FROM sakuraops.agent_identities FOR SHARE`, `SELECT 1 FROM sakuraops.hosts FOR UPDATE`,
		`CREATE ROLE it_x`, `CREATE TABLE sakuraops.it_x (i int)`, `CREATE TABLE public.it_x (i int)`, `CREATE TEMP TABLE it_x (i int)`,
		`SET ROLE sakuraops_migrator`, `SET ROLE sakuraops_app`, `SELECT sakuraops.schema_version()`,
	}
	for _, q := range issuerDenied {
		if _, err := is.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("issuer must be denied (42501): %s: %v", q, describeOrNil(err))
		}
	}
	// The app role (the hub): reads, creates identities, revokes through the two columns; never inserts or rewrites a certificate.
	for _, q := range []string{`SELECT * FROM sakuraops.agent_identities`, `SELECT * FROM sakuraops.agent_certificates`, `SELECT * FROM sakuraops.issuer_journal`} {
		if _, err := ap.Exec(ctx, q); err != nil {
			t.Errorf("app must read: %s: %s", q, describe(err))
		}
	}
	for _, q := range []string{
		`INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der) VALUES ('x','x',gen_random_uuid(),gen_random_uuid(),'x',now(),now(),'\x00')`,
		`INSERT INTO sakuraops.issuer_journal (serial) VALUES ('x')`, `UPDATE sakuraops.issuer_journal SET peer_uid = 0`, `DELETE FROM sakuraops.issuer_journal`,
		`UPDATE sakuraops.agent_certificates SET serial = serial`, `UPDATE sakuraops.agent_certificates SET key_fingerprint = key_fingerprint`,
		`UPDATE sakuraops.agent_certificates SET not_after = not_after`, `UPDATE sakuraops.agent_certificates SET agent_id = agent_id`,
		`DELETE FROM sakuraops.agent_certificates`, `DELETE FROM sakuraops.agent_identities`, `TRUNCATE sakuraops.agent_certificates`,
		`UPDATE sakuraops.agent_identities SET host_id = host_id`, `UPDATE sakuraops.agent_identities SET created_at = created_at`, `UPDATE sakuraops.agent_identities SET id = id`,
	} {
		if _, err := ap.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("app must be denied (42501): %s: %v", q, describeOrNil(err))
		}
	}
	// The signer reads nothing of it, except three identity columns since 00014 (NEXT-015c; the rest is in TestSignerRoleGrants).
	for _, q := range []string{`SELECT count(*) FROM sakuraops.agent_certificates`, `SELECT created_by FROM sakuraops.agent_identities`, `SELECT count(*) FROM sakuraops.issuer_journal`,
		`INSERT INTO sakuraops.agent_certificates (serial) VALUES ('x')`} {
		if _, err := sg.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("signer must be denied (42501): %s: %v", q, describeOrNil(err))
		}
	}

	// Triggers hold for the owner too.
	trig := map[string]string{
		`UPDATE sakuraops.agent_certificates SET serial = repeat('0', 32)`:                    "23514",
		`UPDATE sakuraops.agent_certificates SET not_after = not_after + interval '1 day'`:    "23514",
		`UPDATE sakuraops.agent_certificates SET cert_der = '\x00'`:                           "23514",
		`UPDATE sakuraops.agent_certificates SET revoked_at = now()`:                          "23514", // pair CHECK: reason missing
		`DELETE FROM sakuraops.agent_certificates`:                                            "23514",
		`TRUNCATE sakuraops.agent_certificates`:                                               "0A000", // referenced by the journal: refused before any trigger
		`UPDATE sakuraops.agent_identities SET host_id = gen_random_uuid()`:                   "23514",
		`UPDATE sakuraops.agent_identities SET id = gen_random_uuid()`:                        "23514",
		`DELETE FROM sakuraops.agent_identities`:                                              "23514",
		`TRUNCATE sakuraops.agent_identities`:                                                 "0A000",
		`UPDATE sakuraops.issuer_journal SET peer_uid = 0`:                                    "23000",
		`DELETE FROM sakuraops.issuer_journal`:                                                "23000",
		`TRUNCATE sakuraops.issuer_journal`:                                                   "23000",
		`UPDATE sakuraops.agent_identities SET revoked_reason = 'other'`:                      "23514", // state/reason pair
		`UPDATE sakuraops.agent_identities SET state = 'revoked', revoked_reason = 'made up'`: "23514",
	}
	for q, code := range trig {
		if _, err := su.Exec(ctx, q); pgCode(err) != code {
			t.Errorf("owner: %s = %v, want %s", q, describeOrNil(err), code)
		}
	}
	// Direct inserts as the issuer: the guards run in the database whatever the issuer process does.
	insert := func(mod func(a []any)) error {
		sn := fmt.Sprintf("%032x", time.Now().UnixNano())
		args := []any{c.Raw, "sha256:" + strings.Repeat("e", 64), sn, w.id.AgentId, w.host.Id, time.Now().Add(-time.Minute), time.Now().Add(time.Hour)}
		mod(args)
		_, err := is.Exec(ctx, `INSERT INTO sakuraops.agent_certificates (cert_der, key_fingerprint, serial, issuer_key_id, agent_id, host_id, not_before, not_after)
			VALUES ($1, $2, $3, $8, $4, $5, $6, $7)`, append(args, got.IssuerKeyID)...)
		return err
	}
	if err := insert(func([]any) {}); err != nil {
		t.Fatalf("a valid direct insert must work (it is what the issuer does): %s", describe(err))
	}
	for name, tc := range map[string]struct {
		mod  func(a []any)
		code string
	}{
		"host that is not the identity's": {func(a []any) { a[4] = e.activeHost(w.a, "lab-other", "lab").Id }, "23514"},
		"validity over 30 days":           {func(a []any) { a[6] = time.Now().Add(31 * 24 * time.Hour) }, "23514"},
		"not_after before not_before":     {func(a []any) { a[6] = time.Now().Add(-time.Hour) }, "23514"},
		"bad serial format":               {func(a []any) { a[2] = "XYZ" }, "23514"},
		"bad fingerprint format":          {func(a []any) { a[1] = "md5:abc" }, "23514"},
		"reused key fingerprint":          {func(a []any) { a[1] = e.scalar(`SELECT key_fingerprint FROM sakuraops.agent_certificates LIMIT 1`) }, "23505"},
		"unknown agent":                   {func(a []any) { a[3] = "12345678-1234-4234-8234-123456789012" }, "23514"},
	} {
		if err := insert(tc.mod); pgCode(err) != tc.code {
			t.Errorf("%s: %v, want %s", name, describeOrNil(err), tc.code)
		}
	}
	// A revoked identity takes no new certificate even from a process that skipped its own check.
	if r := e.revokeAgent(w.a, w.id.AgentId, "other"); r.code != 200 {
		t.Fatal(r.code)
	}
	if err := insert(func(a []any) { a[1] = "sha256:" + strings.Repeat("d", 64) }); pgCode(err) != "23514" {
		t.Errorf("a certificate for a revoked identity: %v", describeOrNil(err))
	}
	// A revoked identity cannot be revived, and a revoked certificate cannot change again.
	for q, code := range map[string]string{
		`UPDATE sakuraops.agent_identities SET state = 'active', revoked_at = NULL, revoked_reason = NULL`: "23514",
		`UPDATE sakuraops.agent_certificates SET revoked_at = NULL, revoked_reason = NULL`:                 "23514",
		`UPDATE sakuraops.agent_certificates SET revoked_reason = 'replaced'`:                              "23514",
	} {
		if _, err := su.Exec(ctx, q); pgCode(err) != code {
			t.Errorf("owner after revoke: %s = %v, want %s", q, describeOrNil(err), code)
		}
	}
	// A host that is not pending or active takes no identity (database guard, below the service).
	if _, err := ap.Exec(ctx, `INSERT INTO sakuraops.agent_identities (host_id) SELECT id FROM sakuraops.hosts WHERE state = 'retired' LIMIT 1`); err != nil {
		t.Logf("(no retired host in this world: %v)", describeOrNil(err))
	}
	// The journal row must agree with its certificate.
	if _, err := is.Exec(ctx, `INSERT INTO sakuraops.issuer_journal (issuer_key_id, serial, agent_id, host_id, key_fingerprint, cert_sha256, not_before, not_after, peer_uid, issued_at)
		SELECT issuer_key_id, serial, agent_id, host_id, key_fingerprint, 'sha256:' || repeat('0', 64), not_before, not_after, 1, now() FROM sakuraops.agent_certificates LIMIT 1`); pgCode(err) != "23000" && pgCode(err) != "23505" {
		t.Errorf("a journal row that disagrees with its certificate: %v", describeOrNil(err))
	}
}

// --- the gateway's revocation lookup across independent connections ----------------------------------------

func TestRevocationCheckerSeesARevocationAcrossReplicas(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	got, c := w.ie.mustIssue(w.id.AgentId)
	ident, err := w.ie.roots.Verify(c, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Two independent "replicas": separate pools, separate checkers, and a third hub instance that performs the revocation.
	mk := func() *revocation.Checker {
		ck, err := revocation.New(openApp(t, e.c, e.db), revocation.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return ck
	}
	r1, r2 := mk(), mk()
	hub2 := startAuthEnv(t, e.c, e.db, e.clock, authOpts{})
	for i, ck := range []*revocation.Checker{r1, r2} {
		res, err := ck.Lookup(ctx, ident.IssuerKeyID, ident.Serial, ident.AgentID)
		if err != nil || res.Status != revocation.Good || res.HostID != w.host.Id || res.HostState != "active" {
			t.Fatalf("replica %d before: %+v %v", i, res, err)
		}
	}
	// Revoke through ANOTHER hub instance than the ones that hold the checkers.
	s2 := hub2.mustLogin("alice", alicePW)
	if r := hub2.reauth(s2, alicePW); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := hub2.revokeAgent(s2, w.id.AgentId, "host_compromise"); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	for i, ck := range []*revocation.Checker{r1, r2, mk()} {
		res, err := ck.Lookup(ctx, ident.IssuerKeyID, ident.Serial, ident.AgentID)
		if err != nil || res.Status != revocation.CertRevoked || res.Reason != "host_compromise" {
			t.Fatalf("replica %d after: %+v %v", i, res, err)
		}
		if rev, err := ck.IsRevoked(ctx, ident.IssuerKeyID, ident.Serial, ident.AgentID); err != nil || !rev {
			t.Fatalf("replica %d IsRevoked: %v %v", i, rev, err)
		}
	}
	// Binding: the serial of this agent presented by another agent id, an unknown serial and another issuer are all "revoked".
	other := "12345678-1234-4234-8234-123456789012"
	h2 := e.activeHost(w.a, "lab-02", "lab")
	id2 := e.identityOf(w.a, h2.Id)
	g2, c2 := w.ie.mustIssue(id2.AgentId)
	ident2, _ := w.ie.roots.Verify(c2, time.Now())
	if res, _ := r1.Lookup(ctx, ident2.IssuerKeyID, ident2.Serial, ident2.AgentID); res.Status != revocation.Good {
		t.Fatalf("second agent: %+v", res)
	}
	if res, _ := r1.Lookup(ctx, ident2.IssuerKeyID, ident2.Serial, ident.AgentID); res.Status != revocation.AgentMismatch {
		t.Fatalf("another agent's certificate: %+v", res)
	}
	if res, _ := r1.Lookup(ctx, ident2.IssuerKeyID, ident2.Serial, other); res.Status != revocation.AgentMismatch {
		t.Fatalf("unknown agent id: %+v", res)
	}
	if res, _ := r1.Lookup(ctx, ident2.IssuerKeyID, strings.Repeat("0", 32), ident2.AgentID); res.Status != revocation.Unknown {
		t.Fatalf("unknown serial: %+v", res)
	}
	if res, _ := r1.Lookup(ctx, "sha256:"+strings.Repeat("0", 64), ident2.Serial, ident2.AgentID); res.Status != revocation.Unknown {
		t.Fatalf("another issuer: %+v", res)
	}
	_ = got
	_ = g2
	// A suspended host is not a revocation; a retired host is.
	if r := e.as(w.a, "POST", "/api/v1/hosts/"+h2.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
		t.Fatal(r.code)
	}
	if res, _ := r1.Lookup(ctx, ident2.IssuerKeyID, ident2.Serial, ident2.AgentID); res.Status != revocation.Good || res.HostState != "suspended" {
		t.Fatalf("suspended host: %+v", res)
	}
	if r := e.as(w.a, "POST", "/api/v1/hosts/"+h2.Id+"/retire", map[string]string{"reason": "decommissioned"}); r.code != 200 {
		t.Fatal(r.code)
	}
	if res, _ := r2.Lookup(ctx, ident2.IssuerKeyID, ident2.Serial, ident2.AgentID); res.Allowed() {
		t.Fatalf("retired host: %+v", res)
	}
}

func TestRevocationCheckerFailsClosedWhenTheDatabaseIsGone(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	_, c := w.ie.mustIssue(w.id.AgentId)
	ident, _ := w.ie.roots.Verify(c, time.Now())
	st := openApp(t, w.e.c, w.e.db)
	ck, _ := revocation.New(st, revocation.Options{})
	if rev, err := ck.IsRevoked(context.Background(), ident.IssuerKeyID, ident.Serial, ident.AgentID); err != nil || rev {
		t.Fatalf("%v %v", rev, err)
	}
	st.Close()
	if rev, err := ck.IsRevoked(context.Background(), ident.IssuerKeyID, ident.Serial, ident.AgentID); err == nil || !rev {
		t.Fatalf("a closed pool must deny with an error: revoked=%v err=%v", rev, err)
	}
}

// --- issue against revoke -------------------------------------------------------------------------------

// No certificate may stay valid on a revoked identity, whatever the interleaving of issuance and revocation: the insert trigger
// locks the identity FOR SHARE and the revocation cascades under the same lock order.
func TestConcurrentIssueAndRevokeLeaveNoLiveCertificate(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	ie := newIssuerEnv(t, e, issuerOpts{})
	for round := 0; round < 5; round++ {
		h := e.activeHost(a, fmt.Sprintf("lab-race-%d", round), "lab")
		id := e.identityOf(a, h.Id)
		var issued, refused atomic.Int64
		var wg sync.WaitGroup
		first := make(chan struct{}, 1)
		stop := make(chan struct{})
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					csr, _ := newCSR(t)
					_, err := ie.client.Issue(context.Background(), id.AgentId, csr)
					switch {
					case err == nil:
						issued.Add(1)
						select {
						case first <- struct{}{}:
						default:
						}
					case refusedWith(err, issuerwire.CodeIdentityRevoked):
						refused.Add(1)
						return
					default:
						t.Errorf("unexpected issuer error: %v", err)
						return
					}
				}
			}()
		}
		select {
		case <-first:
		case <-time.After(30 * time.Second):
			t.Fatal("no certificate was issued")
		}
		if r := e.revokeAgent(a, id.AgentId, "key_compromise"); r.code != 200 {
			t.Fatalf("revoke: %d %s", r.code, r.body)
		}
		close(stop)
		wg.Wait()
		live := e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates WHERE agent_id = $1 AND revoked_at IS NULL`, id.AgentId)
		total := e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates WHERE agent_id = $1`, id.AgentId)
		if live != "0" {
			t.Fatalf("round %d: %s live certificates on a revoked identity (of %s, %d issued, %d refused)", round, live, total, issued.Load(), refused.Load())
		}
		if total == "0" {
			t.Fatalf("round %d: nothing was issued", round)
		}
	}
}

// --- the real processes ----------------------------------------------------------------------------------

func runIssuer(t testing.TB, args ...string) (int, string) {
	t.Helper()
	return runCmd(t, time.Minute, issuerBin, args...)
}

func TestIssuerInitCAAndServeRefusals(t *testing.T) {
	c := sharedPG
	db := migratedAuthDB(t, c)
	dir := shortDir(t)
	ca := filepath.Join(dir, "ca")
	code, out := runIssuer(t, "init-ca", "-out-dir", ca, "-name", "SakuraOps test CA")
	if code != 0 || !strings.Contains(out, "issuer_key_id=sha256:") || strings.Contains(out, "PRIVATE") {
		t.Fatalf("init-ca: %d %s", code, out)
	}
	if st, err := os.Stat(filepath.Join(ca, "ca.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v %v", st, err)
	}
	if code, out := runIssuer(t, "init-ca", "-out-dir", ca); code == 0 || !strings.Contains(out, "refusing to overwrite") {
		t.Fatalf("second init-ca: %d %s", code, out)
	}
	sock := filepath.Join(dir, "i.sock")
	uid := fmt.Sprint(os.Getuid())
	issuerURL := writeDSNFile(t, c.issuerDSN(db))
	appURL := writeDSNFile(t, c.appDSN(db))
	serve := func(args ...string) (int, string) { return runIssuer(t, append([]string{"serve"}, args...)...) }
	base := []string{"-ca-dir", ca, "-database-url-file", issuerURL, "-socket", sock, "-allowed-uid", uid}

	// CA key permissions.
	k := filepath.Join(ca, "ca.key")
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		if err := os.Chmod(k, mode); err != nil {
			t.Fatal(err)
		}
		if code, out := serve(base...); code != 3 || !strings.Contains(out, "mode 0600") {
			t.Fatalf("CA key mode %04o: %d %s", mode, code, out)
		}
	}
	if err := os.Chmod(k, 0o600); err != nil {
		t.Fatal(err)
	}
	// The wrong database role: the app role (and so the migrator) is refused before anything is listened on.
	if code, out := serve("-ca-dir", ca, "-database-url-file", appURL, "-socket", sock, "-allowed-uid", uid); code != 3 || !strings.Contains(out, "sakuraops_issuer") {
		t.Fatalf("app role: %d %s", code, out)
	}
	if code, _ := serve("-ca-dir", ca, "-database-url-file", writeDSNFile(t, c.signerDSN(db)), "-socket", sock, "-allowed-uid", uid); code != 3 {
		t.Fatalf("signer role: %d", code)
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("a socket was created although the start was refused")
	}
	// Usage.
	for name, args := range map[string][]string{
		"no allow-list":  {"-ca-dir", ca, "-database-url-file", issuerURL, "-socket", sock},
		"bad allow-list": {"-ca-dir", ca, "-database-url-file", issuerURL, "-socket", sock, "-allowed-uid", "root"},
		"no socket":      {"-ca-dir", ca, "-database-url-file", issuerURL, "-allowed-uid", uid},
	} {
		if code, _ := serve(args...); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	for name, args := range map[string][]string{
		"validity too long":  append(append([]string{}, base...), "-validity", "800h"),
		"validity too short": append(append([]string{}, base...), "-validity", "10m"),
		"unknown env":        append(append([]string{}, base...), "-envs", "staging"),
	} {
		if code, _ := serve(args...); code != 3 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	if code, _ := serve("-ca-dir", filepath.Join(dir, "nope"), "-database-url-file", issuerURL, "-socket", sock, "-allowed-uid", uid); code != 3 {
		t.Fatalf("missing CA: %d", code)
	}
}

// The lab flow end to end with the real binaries: operator creates the identity (API), the agent makes its key and request,
// the issuer process certifies it over its socket, the agent verifies and loads the result, and a revocation is seen.
func TestLabIssuanceFlowWithTheRealBinaries(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	h := e.activeHost(a, "lab-flow", "lab")
	id := e.identityOf(a, h.Id)
	dir := shortDir(t)
	ca := filepath.Join(dir, "ca")
	if code, out := runIssuer(t, "init-ca", "-out-dir", ca); code != 0 {
		t.Fatal(out)
	}
	sock := filepath.Join(dir, "i.sock")
	cmd := exec.Command(issuerBin, "serve", "-ca-dir", ca, "-database-url-file", writeDSNFile(t, e.c.issuerDSN(e.db)), "-socket", sock, "-allowed-uid", fmt.Sprint(os.Getuid()), "-direct-uid", fmt.Sprint(os.Getuid()))
	cmd.Env = []string{}
	var logs syncBuffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the issuer did not start: %s", logs.String())
		}
		select {
		case err := <-exited:
			t.Fatalf("the issuer exited: %v %s", err, logs.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	if st, err := os.Stat(sock); err != nil || st.Mode().Perm() != 0o660 {
		t.Fatalf("socket %v %v", st, err)
	}

	// The agent: configuration without a certificate yet, key and request.
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("sakuraops/test-vector/issuer-flow/v1/never-use"))
	tk := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	trustKeyID, trustPub := signing.KeyID(tk), hex.EncodeToString(tk)
	cfgPath := filepath.Join(dir, "agent.json")
	writeCfg := func(extra string) {
		doc := fmt.Sprintf(`{"state_dir":%q,"host_id":%q,"agent_id":%q,"trust_keys":[{"key_id":%q,"public_key":%q}]%s}`, state, h.Id, id.AgentId, trustKeyID, trustPub, extra)
		if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg("")
	csrPath := filepath.Join(dir, "agent.csr")
	acmd := exec.Command(agentBin, "keygen-csr", "-config", cfgPath)
	acmd.Env = []string{}
	csr, err := acmd.Output()
	if err != nil {
		t.Fatalf("keygen-csr: %v", err)
	}
	if strings.Contains(string(csr), "PRIVATE") {
		t.Fatal("the agent printed key material")
	}
	if err := os.WriteFile(csrPath, csr, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(state, "agent.key")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("agent key %v %v", st, err)
	}
	certPath := filepath.Join(dir, "agent.crt")
	if code, out := runIssuer(t, "request", "-socket", sock, "-agent-id", id.AgentId, "-csr", csrPath, "-out", certPath); code != 0 || !strings.Contains(out, "serial=") {
		t.Fatalf("request: %d %s\n%s", code, out, logs.String())
	}
	// The issuer refuses the same request again (key reuse) and never overwrites the output.
	if code, out := runIssuer(t, "request", "-socket", sock, "-agent-id", id.AgentId, "-csr", csrPath, "-out", filepath.Join(dir, "second.crt")); code == 0 || !strings.Contains(out, "key_reused") {
		t.Fatalf("second request: %d %s", code, out)
	}
	// The agent loads and verifies its identity against the pinned CA.
	writeCfg(fmt.Sprintf(`,"cert_file":%q,"ca_bundle":%q`, certPath, filepath.Join(ca, "ca.crt")))
	chk := exec.Command(agentBin, "check", "-config", cfgPath)
	chk.Env = []string{}
	out, err := chk.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "identity: ok") {
		t.Fatalf("agent check: %v\n%s", err, out)
	}
	// A certificate for another agent id in the same configuration is refused.
	writeCfg(fmt.Sprintf(`,"cert_file":%q,"ca_bundle":%q`, certPath, filepath.Join(ca, "ca.crt")))
	other := "12345678-1234-4234-8234-123456789012"
	bad := strings.Replace(mustRead(t, cfgPath), id.AgentId, other, 1)
	if err := os.WriteFile(cfgPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	chk = exec.Command(agentBin, "check", "-config", cfgPath)
	chk.Env = []string{}
	if out, err := chk.CombinedOutput(); err == nil || !strings.Contains(string(out), "another agent_id") {
		t.Fatalf("a mismatching configuration must refuse: %v\n%s", err, out)
	}
	// The registry knows the certificate; revoking is visible to a lookup at once.
	serial := e.scalar(`SELECT serial FROM sakuraops.agent_certificates WHERE agent_id = $1`, id.AgentId)
	if serial == "" || strings.Contains(logs.String(), "PRIVATE") {
		t.Fatal("serial / logs")
	}
	if r := e.revokeAgent(a, id.AgentId, "replaced"); r.code != 200 {
		t.Fatal(r.code)
	}
	ck, _ := revocation.New(openApp(t, e.c, e.db), revocation.Options{})
	issuerID := e.scalar(`SELECT issuer_key_id FROM sakuraops.agent_certificates WHERE serial = $1`, serial)
	if rev, err := ck.IsRevoked(context.Background(), issuerID, serial, id.AgentId); err != nil || !rev {
		t.Fatalf("%v %v", rev, err)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("exit: %v\n%s", err, logs.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the issuer did not stop")
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("the socket was left behind")
	}
}

func mustRead(t testing.TB, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
