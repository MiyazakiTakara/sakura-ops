//go:build integration

package integration

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/servertls"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/test/lab/labkit"
)

// NEXT-028 (issue #31): lab QA for onboarding. docs/dev/lab-qa-onboarding.md maps every scenario to its test; the tests here close the
// gaps of that matrix with REAL processes (gateway, agent, enrollment listener) and the real database. Nothing here loosens a check:
// each negative asserts that the refusal happens and that nothing was recorded as a connection, an identity or a certificate, and
// each one has a positive control on the same setup so the refusal is the check under test and nothing else.

// foreignServerTLS writes a second gateway server certificate chained to a CA the agent does not pin.
func foreignServerTLS(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(shortDir(t), "tls")
	if code, out := runCmd(t, 30*time.Second, gatewayBin, "init-tls", "-out-dir", dir, "-name", "gateway.lab.test,127.0.0.1"); code != 0 {
		t.Fatalf("init-tls: %d %s", code, out)
	}
	return dir
}

// acceptedStreams counts the identity's accepted streams (epoch >= 1 means the gateway accepted an mTLS stream at least once).
func acceptedStreams(w *gwWorld) int {
	return w.e.count(`SELECT count(*) FROM sakuraops.agent_connections WHERE agent_id = $1 AND epoch >= 1`, w.id.AgentId)
}

func stillRunning(t *testing.T, p *proc) {
	t.Helper()
	select {
	case err := <-p.done:
		p.done <- err
		t.Fatalf("the agent exited instead of retrying: %v\n%s", err, p.logs.String())
	default:
	}
}

// The agent pins the gateway CA. A gateway that presents a certificate with the right name from a different CA is not talked to: no
// stream, no epoch, and the agent keeps retrying (it neither exits nor falls back to an insecure mode). The positive control on the same
// port with the pinned certificate connects.
func TestLabQAAgentRefusesAGatewayFromADifferentCA(t *testing.T) {
	w := newGWWorld(t)
	_, cfg := w.agentDir(t, nil)
	foreign := foreignServerTLS(t)
	bad := w.startGateway(t, "-tls-cert", filepath.Join(foreign, "server.crt"), "-tls-key", filepath.Join(foreign, "server.key"))
	a := w.startAgent(t, cfg)
	if l := waitRefusedAttempt(t, a); !strings.Contains(l, "certificate signed by unknown authority") {
		t.Fatalf("the agent refused for another reason: %s", l)
	}
	stillRunning(t, a)
	if n := acceptedStreams(w); n != 0 {
		t.Fatalf("the agent opened a stream to a gateway it could not verify (%d)", n)
	}
	if got := w.connection(t); got != nil && got["status"] == "online" {
		t.Fatalf("online through a foreign CA: %v", got)
	}
	bad.stop()
	w.startGateway(t) // the pinned certificate, same port
	w.waitConn(t, 60*time.Second, "online with the pinned certificate", status("online"))
}

// The gateway only trusts the issuer's CA: a client certificate for the same agent and host from another CA is refused at the handshake
// and never reaches the database. The control is the issuer's certificate for the same identity.
func TestLabQAGatewayRefusesAnAgentCertificateFromAForeignCA(t *testing.T) {
	w := newGWWorld(t)
	trusted, trustedCA := w.ie, w.caFile
	w.ie = newIssuerEnv(t, w.e, issuerOpts{}) // another CA, same identity
	w.caFile = filepath.Join(w.ie.caDir, "ca.crt")
	foreignFiles, foreignCfg := w.agentDir(t, nil) // the agent pins ITS issuer's CA, so it starts; the gateway does not trust that CA
	w.ie, w.caFile = trusted, trustedCA
	goodFiles, goodCfg := w.agentDir(t, nil)
	// The agent's own check first: the foreign certificate against the CA the gateway trusts does not chain, and the agent refuses
	// to start (exit 3) before any connection.
	raw, err := os.ReadFile(goodCfg)
	if err != nil {
		t.Fatal(err)
	}
	mixed := filepath.Join(filepath.Dir(goodCfg), "mixed.json")
	if err := os.WriteFile(mixed, []byte(strings.ReplaceAll(string(raw), goodFiles.cert, foreignFiles.cert)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runCmd(t, 30*time.Second, agentBin, "run", "-config", mixed); code != 3 || !strings.Contains(out, "does not chain") {
		t.Fatalf("agent with a foreign certificate: exit %d %s", code, out)
	}
	w.startGateway(t)
	f := w.startAgent(t, foreignCfg)
	// With TLS 1.3 the client finishes its handshake before the server has verified the client certificate, so the refusal reaches the
	// agent either as the gateway's alert ("unknown certificate authority") or, depending on the race, as the connection being closed
	// under its first write (broken pipe, reset). All three are the gateway closing the connection at the handshake; which one shows is
	// not deterministic, so the test accepts exactly these and nothing else (a refusal of the server certificate, a dial error, or an
	// application-level error would not match). The gateway's log does not name the reason; the isolation of the CA check is the
	// control below (same identity, issuer's CA, connects).
	if l := waitRefusedAttempt(t, f); !strings.Contains(l, "unknown certificate authority") && !strings.Contains(l, "broken pipe") && !strings.Contains(l, "connection reset by peer") {
		t.Fatalf("the agent failed for a reason that is not the gateway closing the handshake: %s", l)
	}
	stillRunning(t, f)
	if n := acceptedStreams(w); n != 0 {
		t.Fatalf("a certificate of a foreign CA was accepted (%d)", n)
	}
	f.stop()
	w.startAgent(t, goodCfg)
	w.waitConn(t, 60*time.Second, "online with the issuer's certificate", status("online"))
}

// The agent is an outbound-only, non-root process: no listening, UDP or Unix socket and its only connection is the one to the gateway.
// Read from /proc for the REAL agent process with the checker the lab uses.
func TestLabQAAgentIsNonRootAndOpensNoListeningSocket(t *testing.T) {
	w := newGWWorld(t)
	_, cfg := w.agentDir(t, nil)
	w.startGateway(t)
	a := w.startAgent(t, cfg)
	w.waitConn(t, 60*time.Second, "online", status("online"))
	pid := a.cmd.Process.Pid
	if ru, eu, err := labkit.UIDs(pid); err != nil || ru == 0 || eu == 0 || ru != os.Getuid() {
		t.Fatalf("agent uids %d %d (%v): it must not run as root", ru, eu, err)
	}
	socks, err := labkit.Sockets(pid)
	if err != nil {
		t.Fatal(err)
	}
	established := 0
	for _, s := range socks {
		switch {
		case s.Proto == "unix", strings.HasPrefix(s.Proto, "udp"), s.State == "LISTEN":
			t.Errorf("the agent holds %s", s)
		case s.State == "ESTABLISHED" && s.Remote == "127.0.0.1:"+w.port:
			established++
		default:
			t.Errorf("unexpected socket of the agent: %s", s)
		}
	}
	if established == 0 {
		t.Fatalf("the agent is online but has no connection to the gateway: %v", socks)
	}
}

// An agent whose gateway is unreachable stays alive, never listens, and connects when the gateway appears without operator action.
func TestLabQAUnreachableGatewayIsRetriedWithoutListening(t *testing.T) {
	w := newGWWorld(t)
	_, cfg := w.agentDir(t, nil)
	a := w.startAgent(t, cfg) // nothing listens on the gateway port
	if l := waitRefusedAttempt(t, a); !strings.Contains(l, "connection refused") {
		t.Fatalf("unexpected reason: %s", l)
	}
	stillRunning(t, a)
	socks, err := labkit.Sockets(a.cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range socks {
		if s.State == "LISTEN" || s.Proto == "unix" || strings.HasPrefix(s.Proto, "udp") {
			t.Errorf("the agent opened %s while the gateway was down", s)
		}
	}
	if acceptedStreams(w) != 0 {
		t.Fatal("an accepted stream without a gateway")
	}
	w.startGateway(t)
	w.waitConn(t, 90*time.Second, "online once the gateway is up", status("online"))
}

// writeBaseAgentConfig writes what the installer provisions before `enroll`: the state directory, the host and a pinned signer key.
func writeBaseAgentConfig(t *testing.T, hostID string) (cfg, state string) {
	t.Helper()
	root := shortDir(t)
	state = filepath.Join(root, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg = filepath.Join(root, "agent.json")
	doc := fmt.Sprintf(`{"state_dir":%q,"host_id":%q,"trust_keys":[{"key_id":%q,"public_key":%q}]}`, state, hostID, signing.KeyID(pub), hex.EncodeToString(pub))
	if err := os.WriteFile(cfg, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, state
}

func writeToken(t *testing.T, tok string) string {
	t.Helper()
	p := filepath.Join(shortDir(t), "token")
	if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// `sakuraops-agent enroll` against (a) a listener whose certificate chains to a CA the agent does not pin and (b) a closed port. Both
// exit 4 (network or TLS), neither consumes the invite (the token never leaves the host), neither leaves a certificate or an attempt.
func TestLabQAEnrollRefusesAWrongControllerCAAndAnUnreachableController(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	p := w.startEnrollProcess(t, w.ie.sock)
	w.e.clock.syncToWall()
	host := w.pendingHost("lab-qa-ca")
	inv, tok := w.mustInvite(host.Id)
	tokenFile := writeToken(t, tok)
	cfg, state := writeBaseAgentConfig(t, host.Id)

	other := shortDir(t) // a CA that did not sign the listener's certificate
	if err := servertls.Generate(other, []string{"127.0.0.1"}, servertls.DefaultValidity, time.Now()); err != nil {
		t.Fatal(err)
	}
	enroll := func(controller, ca string) (int, string) {
		return runCmd(t, 60*time.Second, agentBin, "enroll", "-config", cfg, "-controller", controller, "-controller-ca", ca, "-invite-id", inv.Id, "-token-file", tokenFile)
	}
	code, out := enroll(p.base, filepath.Join(other, servertls.CAFile))
	if code != 4 {
		t.Fatalf("wrong CA: exit %d (want 4)\n%s", code, out)
	}
	code2, out2 := enroll("https://127.0.0.1:"+freePort(t), p.caFile)
	if code2 != 4 {
		t.Fatalf("unreachable controller: exit %d (want 4)\n%s", code2, out2)
	}
	if strings.Contains(out, tok) || strings.Contains(out2, tok) {
		t.Fatal("the token is in the agent's output")
	}
	if s := w.state(inv.Id); s != "issued" {
		t.Fatalf("a failed handshake consumed the invite: %s", s)
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.enrollment_attempts`); n != 0 {
		t.Fatalf("%d attempts after refused handshakes", n)
	}
	if _, err := os.Stat(filepath.Join(state, "agent.crt")); err == nil {
		t.Fatal("a certificate exists after a failed enrollment")
	}
}

// Positive control for the test above, and the stop path: with the pinned CA the invite is claimed, the agent waits for the
// administrator, and a revoke ends it (it does not wait forever on a closed enrollment).
func TestLabQAEnrollWithThePinnedCAClaimsAndStopsWhenRevoked(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	p := w.startEnrollProcess(t, w.ie.sock)
	w.e.clock.syncToWall()
	host := w.pendingHost("lab-qa-pin")
	inv, tok := w.mustInvite(host.Id)
	cfg, _ := writeBaseAgentConfig(t, host.Id)
	a := startProc(t, agentBin, "enroll", "-config", cfg, "-controller", p.base, "-controller-ca", p.caFile, "-invite-id", inv.Id, "-token-file", writeToken(t, tok))
	end := time.Now().Add(30 * time.Second)
	for w.state(inv.Id) != "pending_verification" {
		if time.Now().After(end) {
			t.Fatalf("not claimed\n%s", a.logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if strings.Contains(a.logs.String(), tok) {
		t.Fatal("the token is in the agent's output")
	}
	w.e.clock.syncToWall()
	w.reauth()
	if r := w.revoke(inv.Id); r.code != 200 {
		t.Fatalf("revoke: %d %s", r.code, r.body)
	}
	select {
	case <-a.done:
	case <-time.After(60 * time.Second):
		t.Fatalf("the agent kept waiting after the invite was revoked\n%s", a.logs.String())
	}
}

// Expired and replayed tokens against the REAL listener: typed refusals, no further attempt, no identity, no certificate. By design
// (docs/dev/enrollment.md, "Audit") a refusal of an unauthenticated caller writes no audit row (it would let an anonymous caller grow
// the table); what IS audited is the one successful claim and the expiry the system records. No token reaches the audit trail or the log.
func TestLabQAExpiredAndReplayedTokensAgainstTheRealListener(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	p := w.startEnrollProcess(t, w.ie.sock)
	w.e.clock.syncToWall()
	claim := func(id, tok string) resp {
		return p.post("/enroll/v1/enrollments/"+id+"/claim", tok, map[string]string{"csr_pem": newFakeAgent(t).csr})
	}

	hostA := w.pendingHost("lab-qa-exp")
	invA, tokA := w.mustInvite(hostA.Id)
	w.travel(16 * time.Minute) // past the 15 min default
	if r := claim(invA.Id, tokA); r.code != 410 || r.errCode() != "invite_expired" {
		t.Fatalf("expired: %d %s", r.code, r.body)
	}

	hostB := w.pendingHost("lab-qa-replay")
	invB, tokB := w.mustInvite(hostB.Id)
	if r := claim(invB.Id, tokB); r.code != 201 {
		t.Fatalf("first claim: %d %s", r.code, r.body)
	}
	auditRows := func() int {
		return w.e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action LIKE 'enrollment.%'`)
	}
	before := auditRows()
	for i := 0; i < 3; i++ {
		if r := claim(invB.Id, tokB); r.code != 409 || r.errCode() != "invite_consumed" {
			t.Fatalf("replay %d: %d %s", i, r.code, r.body)
		}
	}
	if r := claim(invB.Id, "enr_"+strings.Repeat("A", 43)); r.code != 401 || r.errCode() != "invalid_credential" {
		t.Fatalf("wrong token: %d %s", r.code, r.body)
	}
	if n := auditRows(); n != before {
		t.Fatalf("refused claims changed the enrollment audit rows (%d -> %d)", before, n)
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.enrollment_attempts`); n != 1 {
		t.Fatalf("%d attempts: refusals created state", n)
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.agent_identities`); n != 0 {
		t.Fatalf("%d identities without an approval", n)
	}
	if s := w.state(invA.Id); s != "expired" {
		t.Fatalf("expired invite state %s", s)
	}
	// What IS audited: exactly one successful claim (the first one on invite B, none for the expired invite) and, for the expired
	// invite, the expiry the system recorded.
	if n := w.e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'enrollment.claim'`); n != 1 {
		t.Fatalf("%d enrollment.claim rows, want exactly 1", n)
	}
	if n := w.e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'enrollment.expire' AND result = 'success'`); n != 1 {
		t.Fatalf("%d enrollment.expire rows, want exactly 1", n)
	}
	all := w.e.scalar(`SELECT coalesce(string_agg(coalesce(details::text, '') || ' ' || coalesce(code, ''), ' '), '') FROM sakuraops.audit_events`)
	for _, secret := range []string{tokA, tokB} {
		if strings.Contains(all, secret) || strings.Contains(p.logs.String(), secret) {
			t.Fatal("a token reached the audit trail or the listener's log")
		}
	}
}

// waitRefusedAttempt polls (bounded) until the agent has logged a failed connection attempt and returns that line, so a negative
// assertion that follows is made after a refused handshake was actually observed, not after an arbitrary time.
func waitRefusedAttempt(t *testing.T, p *proc) string {
	t.Helper()
	end := time.Now().Add(90 * time.Second)
	for time.Now().Before(end) {
		for _, l := range strings.Split(p.logs.String(), "\n") {
			if strings.Contains(l, "not connected; retrying") {
				t.Logf("observed: %s", l)
				return l
			}
		}
		select {
		case err := <-p.done:
			p.done <- err
			t.Fatalf("the agent exited instead of retrying: %v\n%s", err, p.logs.String())
		case <-time.After(100 * time.Millisecond):
		}
	}
	t.Fatalf("no refused attempt observed in 90 s\n%s", p.logs.String())
	return ""
}
