//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/servertls"
)

// Issue #99: the enrollment listener is its own PROCESS (cmd/sakuraops-enroll) on its own database role. These tests run the real
// binary with real TLS and the real clock, against the real issuer socket and the real administrator API, on one database.

// syncToWall moves the test clock of the administrator side to the wall clock: the process under test stamps rows with the wall clock and
// the guards order those stamps against the administrator's (created_at <= claimed_at <= approved_at).
func (c *fakeClock) syncToWall() {
	c.mu.Lock()
	c.t = time.Now().UTC().Truncate(time.Millisecond)
	c.mu.Unlock()
}

type enrollProc struct {
	*proc
	base   string
	caFile string // the listener's own CA: what an agent pins
	client *http.Client
	w      *enrollWorld
}

func (w *enrollWorld) enrollArgs(tlsDir, port, dsn, issuerSock string) []string {
	return []string{"serve", "-listen", "127.0.0.1:" + port, "-tls-cert-file", filepath.Join(tlsDir, servertls.CertFile), "-tls-key-file", filepath.Join(tlsDir, servertls.KeyFile),
		"-database-url-file", writeDSNFile(w.e.t, dsn), "-issuer-socket", issuerSock}
}

func (w *enrollWorld) startEnrollProcess(t *testing.T, issuerSock string) *enrollProc {
	t.Helper()
	dir := shortDir(t)
	if err := servertls.Generate(dir, []string{"127.0.0.1"}, servertls.DefaultValidity, time.Now()); err != nil {
		t.Fatal(err)
	}
	port := freePort(t)
	p := startProc(t, enrollBin, w.enrollArgs(dir, port, w.e.c.enrollDSN(w.e.db), issuerSock)...)
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(p.logs.String(), "enrollment listener") {
		select {
		case err := <-p.done:
			t.Fatalf("the enrollment process exited: %v\n%s", err, p.logs.String())
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("the enrollment process did not start\n%s", p.logs.String())
		}
	}
	ca, err := os.ReadFile(filepath.Join(dir, servertls.CAFile))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("bad CA")
	}
	return &enrollProc{proc: p, w: w, caFile: filepath.Join(dir, servertls.CAFile), base: "https://127.0.0.1:" + port, client: &http.Client{Timeout: 30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (p *enrollProc) post(path, secret string, body any) resp {
	p.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", p.base+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	res, err := p.client.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{code: res.StatusCode, hdr: res.Header, body: b}
}

// The whole flow through the separate process: invite (hub API), claim, attempt status, approval (hub API), challenge, certificate,
// activation by the gateway's accepted stream. The process's database connections are the enrollment role's, and nothing it logs holds a
// secret.
func TestEnrollProcessFullFlow(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	p := w.startEnrollProcess(t, w.ie.sock)

	e.clock.syncToWall()
	host := w.pendingHost("lab-enr-proc")
	inv, tok := w.mustInvite(host.Id)
	ag := newFakeAgent(t)

	// The listener serves its three routes over TLS and nothing else.
	if r := p.post("/api/v1/auth/login", "", map[string]string{}); r.code != 404 {
		t.Errorf("the browser API on the enrollment port: %d", r.code)
	}
	if r := p.post("/enroll/v1/enrollments/"+inv.Id+"/claim", "wrong-"+tok, map[string]string{"csr_pem": ag.csr}); r.code != 401 {
		t.Errorf("claim with a wrong token: %d %s", r.code, r.body)
	}
	if s := w.state(inv.Id); s != "issued" {
		t.Fatalf("a refused claim changed the invite: %s", s)
	}

	r := p.post("/enroll/v1/enrollments/"+inv.Id+"/claim", tok, map[string]string{"csr_pem": ag.csr})
	if r.code != 201 {
		t.Fatalf("claim: %d %s\n%s", r.code, r.body, p.logs.String())
	}
	att := decode[apitypes.ClaimEnrollmentResponse](t, r)
	if s := w.state(inv.Id); s != "pending_verification" {
		t.Fatalf("after the claim: %s", s)
	}
	if r := p.post("/enroll/v1/attempts/"+att.AttemptId+"/status", att.AttemptCredential, struct{}{}); r.code != 200 || strings.Contains(string(r.body), `"nonce"`) {
		t.Fatalf("status before approval: %d %s", r.code, r.body)
	}
	// Not approved: no certificate.
	if r := p.post("/enroll/v1/attempts/"+att.AttemptId+"/certificate", att.AttemptCredential, map[string]string{"nonce": "x", "signature": "y"}); r.code == 200 {
		t.Fatalf("a certificate before approval: %s", r.body)
	}

	e.clock.syncToWall()
	w.reauth()
	if r := w.approve(inv.Id, ag.fp); r.code != 200 {
		t.Fatalf("approve: %d %s", r.code, r.body)
	}
	r = p.post("/enroll/v1/attempts/"+att.AttemptId+"/status", att.AttemptCredential, struct{}{})
	if r.code != 200 {
		t.Fatalf("status: %d %s", r.code, r.body)
	}
	st := decode[apitypes.AttemptStatus](t, r)
	if st.Nonce == nil {
		t.Fatalf("no challenge: %s", r.body)
	}
	r = p.post("/enroll/v1/attempts/"+att.AttemptId+"/certificate", att.AttemptCredential, map[string]string{"nonce": *st.Nonce, "signature": ag.sign(att.AttemptId, *st.Nonce, ag.key)})
	if r.code != 200 {
		t.Fatalf("certificate: %d %s\n%s", r.code, r.body, p.logs.String())
	}
	cert := decode[apitypes.EnrollmentCertificate](t, r)
	leaf := certOf(t, cert.CertificatePem)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: w.ie.roots.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("the delivered certificate does not verify against the issuer's CA: %v", err)
	}
	if s := w.state(inv.Id); s != "approved" {
		t.Fatalf("after delivery: %s", s)
	}

	// Activation is the gateway's: its accepted stream, not the enrollment process, makes the enrollment active.
	gw := mustConnect(t, e.c.gatewayDSN(e.db))
	ctx := context.Background()
	if _, err := gw.Exec(ctx, `INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES ($1, $2)`, cert.AgentId, host.Id); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = 1, state = 'connected', stream_open = true, gateway_instance_id = 'gw-test', connected_at = now(), last_heartbeat_at = now() WHERE agent_id = $1`, cert.AgentId); err != nil {
		t.Fatal(describe(err))
	}
	if s := w.state(inv.Id); s != "active" {
		t.Fatalf("after the gateway's stream: %s", s)
	}
	// An active enrollment delivers nothing more.
	n := p.post("/enroll/v1/attempts/"+att.AttemptId+"/status", att.AttemptCredential, struct{}{})
	if n.code != 200 || !strings.Contains(string(n.body), `"active"`) || strings.Contains(string(n.body), `"nonce"`) {
		t.Errorf("status after activation: %d %s", n.code, n.body)
	}
	if f := p.post("/enroll/v1/attempts/"+att.AttemptId+"/certificate", att.AttemptCredential, map[string]string{"nonce": *st.Nonce, "signature": ag.sign(att.AttemptId, *st.Nonce, ag.key)}); f.code == 200 {
		t.Errorf("a certificate after activation: %s", f.body)
	}

	// Every connection of the process is the enrollment role's, and it audited what it did (and only that).
	su := e.c.superConn(t, e.db)
	rows, err := su.Query(ctx, `SELECT DISTINCT usename FROM pg_stat_activity WHERE application_name = 'sakuraops-enroll'`)
	if err != nil {
		t.Fatal(err)
	}
	var users []string
	for rows.Next() {
		var u string
		_ = rows.Scan(&u)
		users = append(users, u)
	}
	rows.Close()
	if len(users) != 1 || users[0] != "sakuraops_enroll" {
		t.Errorf("the enrollment process connects as %v, want only sakuraops_enroll", users)
	}
	for _, a := range []string{"enrollment.claim", "agent.cert_issue", "enrollment.cert_fetch"} {
		if c := e.scalar(`SELECT count(*)::text FROM sakuraops.audit_events WHERE action = $1 AND actor_user_id IS NULL AND details->>'host_id' = $2`, a, host.Id); c != "1" {
			t.Errorf("audit rows %s: %s, want 1 without an actor", a, c)
		}
	}
	for _, secret := range []string{tok, att.AttemptCredential, e.c.enPW, e.c.appPW, e.c.issuePW, e.c.migPW, e.c.signPW, e.c.gwPW, e.c.wkPW} {
		if strings.Contains(p.logs.String(), secret) {
			t.Error("the enrollment process logged a secret")
		}
	}
	p.stop()
}

// The process refuses to run as any other role: with the hub's, the issuer's or the gateway's DSN it exits 3 before it listens.
func TestEnrollProcessRefusesOtherRolesAndBadConfig(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	dir := shortDir(t)
	if err := servertls.Generate(dir, []string{"127.0.0.1"}, servertls.DefaultValidity, time.Now()); err != nil {
		t.Fatal(err)
	}
	for name, dsn := range map[string]string{"hub": e.c.appDSN(e.db), "issuer": e.c.issuerDSN(e.db), "gateway": e.c.gatewayDSN(e.db), "worker": e.c.workerDSN(e.db), "migrator": e.c.migratorDSN(e.db)} {
		code, out := runCmd(t, 30*time.Second, enrollBin, w.enrollArgs(dir, freePort(t), dsn, w.ie.sock)...)
		if code != 3 || !strings.Contains(out, "database role must be sakuraops_enroll") {
			t.Errorf("%s role: exit %d: %s", name, code, out)
		}
		for _, pw := range []string{e.c.appPW, e.c.issuePW, e.c.gwPW, e.c.wkPW, e.c.migPW, e.c.enPW} {
			if strings.Contains(out, pw) {
				t.Errorf("%s role: the refusal leaks a password", name)
			}
		}
	}
	base := w.enrollArgs(dir, freePort(t), e.c.enrollDSN(e.db), w.ie.sock)
	if code, _ := runCmd(t, 20*time.Second, enrollBin); code != 2 {
		t.Errorf("no arguments: exit %d, want 2", code)
	}
	if code, _ := runCmd(t, 20*time.Second, enrollBin, "serve", "-listen", "127.0.0.1:1"); code != 2 {
		t.Errorf("missing flags: exit %d, want 2", code)
	}
	rel := append([]string(nil), base...)
	for i, a := range rel {
		if a == "-issuer-socket" {
			rel[i+1] = "relative.sock"
		}
	}
	if code, out := runCmd(t, 20*time.Second, enrollBin, rel...); code != 3 || !strings.Contains(out, "absolute") {
		t.Errorf("relative issuer socket: exit %d: %s", code, out)
	}
	// A TLS key that others can read.
	if err := os.Chmod(filepath.Join(dir, servertls.KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _ := runCmd(t, 20*time.Second, enrollBin, base...); code != 3 {
		t.Errorf("group/world readable TLS key: exit %d, want 3", code)
	}
}

// The issuer admits only the uids on its own allow-list. With the enrollment process's uid NOT on it the claim still works (the claim
// needs no issuer), approval works, and the certificate is refused: 503 and no certificate row anywhere.
func TestEnrollProcessIsRefusedByTheIssuerForAnotherUID(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	denied := newIssuerEnv(t, e, issuerOpts{allowed: []uint32{uint32(os.Getuid()) + 1}})
	p := w.startEnrollProcess(t, denied.sock)

	e.clock.syncToWall()
	host := w.pendingHost("lab-enr-uid")
	inv, tok := w.mustInvite(host.Id)
	ag := newFakeAgent(t)
	r := p.post("/enroll/v1/enrollments/"+inv.Id+"/claim", tok, map[string]string{"csr_pem": ag.csr})
	if r.code != 201 {
		t.Fatalf("claim: %d %s", r.code, r.body)
	}
	att := decode[apitypes.ClaimEnrollmentResponse](t, r)
	e.clock.syncToWall()
	w.reauth()
	if r := w.approve(inv.Id, ag.fp); r.code != 200 {
		t.Fatalf("approve: %d %s", r.code, r.body)
	}
	st := decode[apitypes.AttemptStatus](t, p.post("/enroll/v1/attempts/"+att.AttemptId+"/status", att.AttemptCredential, struct{}{}))
	if st.Nonce == nil {
		t.Fatal("no challenge")
	}
	r = p.post("/enroll/v1/attempts/"+att.AttemptId+"/certificate", att.AttemptCredential, map[string]string{"nonce": *st.Nonce, "signature": ag.sign(att.AttemptId, *st.Nonce, ag.key)})
	if r.code != 503 {
		t.Fatalf("a peer outside the issuer's allow-list got an answer: %d %s", r.code, r.body)
	}
	if strings.Contains(string(r.body), "uid") || strings.Contains(string(r.body), "issuer") {
		t.Errorf("the host learns about the issuer: %s", r.body)
	}
	if n := e.scalar(`SELECT count(*)::text FROM sakuraops.agent_certificates`); n != "0" {
		t.Errorf("certificates after a refused peer: %s", n)
	}
	if s := w.state(inv.Id); s != "approved" {
		t.Errorf("state %s", s)
	}
	p.stop()
}

// The hub does not serve the enrollment listener any more: its flags are gone (the process refuses them) and its own listener answers
// no enrollment route.
func TestHubNoLongerServesTheEnrollmentListener(t *testing.T) {
	for _, flag := range []string{"-enroll-listen", "-enroll-tls-cert-file", "-enroll-tls-key-file", "-issuer-socket"} {
		code, out := runCmd(t, 20*time.Second, serverBin, flag, "127.0.0.1:0")
		if code == 0 || !strings.Contains(out, "flag provided but not defined") {
			t.Errorf("hub flag %s: exit %d: %s", flag, code, out)
		}
	}
	e := newAliceEnv(t, authOpts{})
	for _, path := range []string{"/enroll/v1/enrollments/00000000-0000-4000-8000-000000000000/claim", "/enroll/v1/attempts/00000000-0000-4000-8000-000000000000/status",
		"/enroll/v1/attempts/00000000-0000-4000-8000-000000000000/certificate"} {
		r := e.do("POST", path, map[string]string{"csr_pem": "x"})
		if r.code != 404 && r.code != 405 && r.code != 401 && r.code != 403 {
			t.Errorf("the hub answers %s with %d", path, r.code)
		}
		if r.code == 201 || r.code == 200 {
			t.Errorf("the hub served %s", path)
		}
	}
}
