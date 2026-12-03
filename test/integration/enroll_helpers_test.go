//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/agentkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollhttp"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// issuerAdapter is the enrollment process's adapter (cmd/sakuraops-enroll) over the real issuer socket client.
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

func openEnroll(t testing.TB, c *cluster, db string) *store.Store {
	t.Helper()
	st, _, err := store.OpenFromFile(context.Background(), writeDSNFile(t, c.enrollDSN(db)), store.Options{ApplicationName: "sakuraops-it-enroll"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// enrollWorld: one hub (administrator API), one real issuer on its socket and the separate enrollment listener, on one database.
type enrollWorld struct {
	e     *authEnv
	a     session
	ie    *issuerEnv
	agent *enrollment.AgentService
	h     http.Handler
	srv   *httptest.Server
}

func newEnrollWorld(t *testing.T, rate enrollment.RateConfig) *enrollWorld {
	t.Helper()
	e := newRBACEnv(t, authOpts{idle: 48 * time.Hour, abs: 72 * time.Hour, reauth: 15 * time.Minute})
	ie := newIssuerEnv(t, e, issuerOpts{bound: true}) // like the lab Compose issuer: the enrollment peer is bound to approved attempts
	if rate.PerSource == 0 {
		rate.PerSource = 100000
	}
	if rate.PerInvite == 0 {
		rate.PerInvite = 100000
	}
	if rate.PerAttempt == 0 {
		rate.PerAttempt = 100000
	}
	// The agent-facing service runs on the REAL enrollment role (sakuraops_enroll), as sakuraops-enroll does: every enrollment test is also a
	// proof that the role's grants suffice (migration 00027). Only the administrator side (e.st) uses the hub's role.
	svc, err := enrollment.NewAgent(openEnroll(t, e.c, e.db), enrollment.AgentConfig{Now: e.clock.Now, Issuer: issuerAdapter{ie.client}, Rate: rate}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := enrollhttp.New(svc, enrollhttp.Options{})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &enrollWorld{e: e, a: e.adminSession(), ie: ie, agent: svc, h: h, srv: srv}
}

// reauth confirms the administrator's password again (the clock moves in these tests).
func (w *enrollWorld) reauth() {
	w.e.t.Helper()
	if r := w.e.reauth(w.a, alicePW); r.code != 200 {
		w.e.t.Fatalf("reauth: %d %s", r.code, r.body)
	}
}

func (w *enrollWorld) pendingHost(alias string) apitypes.Host {
	h, _ := w.e.newHost(w.a, alias, "lab")
	return h
}

func (w *enrollWorld) invite(hostID string, ttlSeconds int) (apitypes.Enrollment, string, resp) {
	w.e.t.Helper()
	body := map[string]any{"host_id": hostID}
	if ttlSeconds > 0 {
		body["ttl_seconds"] = ttlSeconds
	}
	r := w.e.as(w.a, "POST", "/api/v1/enrollments", body)
	if r.code != 201 {
		return apitypes.Enrollment{}, "", r
	}
	c := decode[apitypes.EnrollmentCreated](w.e.t, r)
	return c.Enrollment, c.Token, r
}

func (w *enrollWorld) mustInvite(hostID string) (apitypes.Enrollment, string) {
	w.e.t.Helper()
	inv, tok, r := w.invite(hostID, 0)
	if r.code != 201 {
		w.e.t.Fatalf("invite: %d %s", r.code, r.body)
	}
	return inv, tok
}

func (w *enrollWorld) get(id string) apitypes.Enrollment {
	w.e.t.Helper()
	r := w.e.as(w.a, "GET", "/api/v1/enrollments/"+id, nil)
	if r.code != 200 {
		w.e.t.Fatalf("get: %d %s", r.code, r.body)
	}
	return decode[apitypes.Enrollment](w.e.t, r)
}

func (w *enrollWorld) approve(id, fp string) resp {
	return w.e.as(w.a, "POST", "/api/v1/enrollments/"+id+"/approve", map[string]string{"fingerprint": fp})
}

func (w *enrollWorld) revoke(id string) resp {
	return w.e.as(w.a, "POST", "/api/v1/enrollments/"+id+"/revoke", map[string]string{"reason": "registered_in_error"})
}

// post sends a request to the enrollment listener.
func (w *enrollWorld) post(path, secret string, body any, hdr ...[2]string) resp {
	w.e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest("POST", w.srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	for _, h := range hdr {
		req.Header.Set(h[0], h[1])
	}
	res, err := (&http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		w.e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return resp{code: res.StatusCode, hdr: res.Header, body: raw}
}

// fakeAgent is a host's side of the protocol: its own key, request and proof of possession. It uses the real wire format.
type fakeAgent struct {
	key *ecdsa.PrivateKey
	csr string
	fp  string
}

func newFakeAgent(t testing.TB) *fakeAgent {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := agentkey.EnrollCSR(k)
	if err != nil {
		t.Fatal(err)
	}
	info, err := agentident.ParseEnrollCSR(string(csr))
	if err != nil {
		t.Fatal(err)
	}
	return &fakeAgent{key: k, csr: string(csr), fp: info.Fingerprint}
}

func (w *enrollWorld) claim(inviteID, token string, ag *fakeAgent) resp {
	return w.post("/enroll/v1/enrollments/"+inviteID+"/claim", token, map[string]string{"csr_pem": ag.csr})
}

func (w *enrollWorld) mustClaim(inviteID, token string, ag *fakeAgent) apitypes.ClaimEnrollmentResponse {
	w.e.t.Helper()
	r := w.claim(inviteID, token, ag)
	if r.code != 201 {
		w.e.t.Fatalf("claim: %d %s", r.code, r.body)
	}
	return decode[apitypes.ClaimEnrollmentResponse](w.e.t, r)
}

func (w *enrollWorld) status(attemptID, cred string) resp {
	return w.post("/enroll/v1/attempts/"+attemptID+"/status", cred, struct{}{})
}

func (w *enrollWorld) challenge(attemptID, cred string) string {
	w.e.t.Helper()
	r := w.status(attemptID, cred)
	if r.code != 200 {
		w.e.t.Fatalf("status: %d %s", r.code, r.body)
	}
	s := decode[apitypes.AttemptStatus](w.e.t, r)
	if s.Nonce == nil {
		w.e.t.Fatalf("no challenge in state %s", s.State)
	}
	return *s.Nonce
}

func (ag *fakeAgent) sign(attemptID, nonceB64 string, key *ecdsa.PrivateKey) string {
	nonce, _ := base64.RawURLEncoding.DecodeString(nonceB64)
	h := sha256.Sum256(agentident.PoPMessage(attemptID, nonce, ag.fp))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, h[:])
	return base64.RawURLEncoding.EncodeToString(sig)
}

func (w *enrollWorld) fetch(attemptID, cred, nonce, sig string) resp {
	return w.post("/enroll/v1/attempts/"+attemptID+"/certificate", cred, map[string]string{"nonce": nonce, "signature": sig})
}

func (w *enrollWorld) mustFetch(attemptID, cred string, ag *fakeAgent) apitypes.EnrollmentCertificate {
	w.e.t.Helper()
	n := w.challenge(attemptID, cred)
	r := w.fetch(attemptID, cred, n, ag.sign(attemptID, n, ag.key))
	if r.code != 200 {
		w.e.t.Fatalf("fetch: %d %s", r.code, r.body)
	}
	return decode[apitypes.EnrollmentCertificate](w.e.t, r)
}

// connect plays the gateway: it records an accepted stream (epoch 1) for the agent, which is what activates an approved enrollment.
func (w *enrollWorld) connect(agentID, hostID string) {
	w.e.t.Helper()
	w.e.exec2(`INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES ($1, $2)`, agentID, hostID)
	w.e.exec2(`UPDATE sakuraops.agent_connections SET epoch = 1, state = 'connected', stream_open = true, gateway_instance_id = 'gw-test', connected_at = now(), last_heartbeat_at = now() WHERE agent_id = $1`, agentID)
}

// fullEnroll runs invite, claim, approval and fetch for a new pending host.
func (w *enrollWorld) fullEnroll(alias string) (host apitypes.Host, inv apitypes.Enrollment, ag *fakeAgent, att apitypes.ClaimEnrollmentResponse, cert apitypes.EnrollmentCertificate) {
	w.e.t.Helper()
	host = w.pendingHost(alias)
	var tok string
	inv, tok = w.mustInvite(host.Id)
	ag = newFakeAgent(w.e.t)
	att = w.mustClaim(inv.Id, tok, ag)
	if r := w.approve(inv.Id, ag.fp); r.code != 200 {
		w.e.t.Fatalf("approve: %d %s", r.code, r.body)
	}
	cert = w.mustFetch(att.AttemptId, att.AttemptCredential, ag)
	return
}

func certOf(t testing.TB, pemText string) *x509.Certificate {
	t.Helper()
	c, err := agentident.ParseCertPEM([]byte(pemText))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (w *enrollWorld) state(inviteID string) string {
	return w.e.scalar(`SELECT state FROM sakuraops.enrollment_invites WHERE id = $1`, inviteID)
}

func rsaRequest(t testing.TB) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func sanRequest(t testing.TB) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"other.example.test"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// shiftDB moves every enrollment timestamp back by d in the database (a test-only seam: the superuser turns the triggers off for
// this one statement batch). The database's own clock cannot be moved, and the triggers decide deadlines by it, so a test that
// needs "time has passed" ages the rows, not the clock.
func (w *enrollWorld) shiftDB(d time.Duration) {
	w.e.t.Helper()
	conn := w.e.c.superConn(w.e.t, w.e.db)
	ctx := context.Background()
	secs := d.Seconds()
	for _, q := range []string{
		`SET session_replication_role = replica`,
		`UPDATE sakuraops.enrollment_invites SET created_at = created_at - make_interval(secs => $1), expires_at = expires_at - make_interval(secs => $1),
			claimed_at = claimed_at - make_interval(secs => $1), pending_at = pending_at - make_interval(secs => $1), approved_at = approved_at - make_interval(secs => $1),
			closed_at = closed_at - make_interval(secs => $1), updated_at = updated_at - make_interval(secs => $1)`,
		`UPDATE sakuraops.enrollment_attempts SET created_at = created_at - make_interval(secs => $1), credential_expires_at = credential_expires_at - make_interval(secs => $1),
			nonce_expires_at = nonce_expires_at - make_interval(secs => $1), cert_issued_at = cert_issued_at - make_interval(secs => $1)`,
		`SET session_replication_role = DEFAULT`,
	} {
		if strings.Contains(q, "$1") {
			if _, err := conn.Exec(ctx, q, secs); err != nil {
				w.e.t.Fatal(describe(err))
			}
		} else if _, err := conn.Exec(ctx, q); err != nil {
			w.e.t.Fatal(describe(err))
		}
	}
}

// travel is "d has passed". Only the stored timestamps move (back); the application's test clock stays where it is, so every
// timestamp the application writes afterwards is on the same scale as the database's clock, which the triggers use for deadlines.
func (w *enrollWorld) travel(d time.Duration) {
	w.e.t.Helper()
	w.shiftDB(d)
}
