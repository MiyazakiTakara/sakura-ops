//go:build integration

package integration

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/signer"
	"github.com/MiyazakiTakara/sakura-ops/internal/signer/sqlstore"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing/signkey"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// --- helpers -----------------------------------------------------------------------------------

// multiStepDoc: step "one" is plain, "two" takes a param from the output of "one", "three" is conditional.
func multiStepDoc(slug string) string {
	return fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":%q,"version":1,"name":"Multi"},`+
		`"steps":[{"id":"one","action":"sakura.simulator.echo","version":1,"with":{"message":"first"}},`+
		`{"id":"two","action":"sakura.simulator.echo","version":1,"with":{"message":{"output":{"step":"one","field":"echo"}}}},`+
		`{"id":"three","action":"sakura.simulator.echo","version":1,"with":{"message":"third"},`+
		`"when":{"left":{"output":{"step":"one","field":"count"}},"op":"gt","right":0}}]}`, slug)
}

type signerEnv struct {
	t      *testing.T
	w      *planWorld
	svc    *signer.Service
	srv    *signer.Server
	sock   string
	client signerclient.Client
	pub    ed25519.PublicKey
	trust  signing.TrustSet
	st     *store.Store
	mu     sync.Mutex
	seen   map[string]bool // hosts whose identity this helper already looked at
	bare   map[string]bool // hosts that must stay without an identity
}

type signerOpts struct {
	allowed []uint32
	avail   func([]string) (bool, string)
	ttl     time.Duration
	// maxConns and timeout override the server's connection bound and request deadline (0 = the test default).
	maxConns int
	timeout  time.Duration
}

func openSigner(t testing.TB, c *cluster, db string) *store.Store {
	t.Helper()
	st, _, err := store.OpenFromFile(context.Background(), writeDSNFile(t, c.signerDSN(db)), store.Options{ApplicationName: "sakuraops-it-signer"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	return st
}

// shortDir is a private directory with a short path (a Unix socket path is limited to about 100 bytes).
func shortDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("", "sk")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func newSignerEnv(t *testing.T, w *planWorld, o signerOpts) *signerEnv {
	t.Helper()
	dir := shortDir(t)
	keyPath := filepath.Join(dir, "k.pem")
	if _, err := signkey.GenerateKeyFile(keyPath); err != nil {
		t.Fatal(err)
	}
	priv, err := signkey.LoadKeyFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signkey.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	st := openSigner(t, w.e.c, w.e.db)
	svc, err := signer.New(sig, sqlstore.New(st), signer.Config{Now: w.e.clock.Now, Availability: o.avail, TTL: o.ttl, Simulator: task.SimulatorLab})
	if err != nil {
		t.Fatal(err)
	}
	allowed := o.allowed
	if allowed == nil {
		allowed = []uint32{uint32(os.Getuid())}
	}
	sock := filepath.Join(dir, "s.sock")
	timeout := 10 * time.Second
	if o.timeout > 0 {
		timeout = o.timeout
	}
	srv, err := signer.NewServer(svc, signer.ServerConfig{Socket: sock, AllowedUIDs: allowed, RequestTimeout: timeout, MaxConns: o.maxConns,
		Logger: slog.New(slog.NewTextHandler(w.e.logs, nil))})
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
	pub := priv.Public().(ed25519.PublicKey)
	trust, err := signing.NewTrustSet(pub)
	if err != nil {
		t.Fatal(err)
	}
	s := &signerEnv{t: t, w: w, svc: svc, srv: srv, sock: sock, client: signerclient.Client{Socket: sock, Timeout: 20 * time.Second}, pub: pub, trust: trust, st: st,
		seen: map[string]bool{}, bare: map[string]bool{}}
	s.ensureAgent(w.host.Id)
	return s
}

// ensureAgent gives a host its agent identity the first time the helper sees it (the signer refuses a host without one), unless
// the test declared the host bare. A host that already has any identity row (active or revoked) is left alone, and a host the
// hub refuses an identity for (retired, suspended) stays without one: the signer's plan recheck comes first for those.
func (s *signerEnv) ensureAgent(host string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[host] || s.bare[host] {
		return
	}
	s.seen[host] = true
	if s.w.e.count(`SELECT count(*) FROM sakuraops.agent_identities WHERE host_id = $1`, host) == 0 {
		_ = s.w.e.as(s.w.a, "POST", "/api/v1/hosts/"+host+"/agent-identity", nil)
	}
}

// agentOf is the id of the host's active identity.
func (s *signerEnv) agentOf(host string) string {
	s.t.Helper()
	var id string
	if err := s.w.e.c.superConn(s.t, s.w.e.db).QueryRow(context.Background(), `SELECT id::text FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active'`, host).Scan(&id); err != nil {
		s.t.Fatal(err)
	}
	return id
}

func newCommandID(t testing.TB) string {
	t.Helper()
	id, err := newUUID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

func (s *signerEnv) sign(cmd, plan, host, step string) (signerclient.Signed, error) {
	s.ensureAgent(host)
	sg, err := s.client.SignCommand(context.Background(), cmd, plan, host, step)
	var r *signer.Refusal
	if errors.As(err, &r) && r.Code == signer.CodeInternal {
		s.t.Logf("signer log: %s", s.w.e.logs.String())
	}
	return sg, err
}

func refusal(t testing.TB, err error, code string) *signer.Refusal {
	t.Helper()
	var r *signer.Refusal
	if !errors.As(err, &r) || r.Code != code {
		t.Fatalf("want refusal %s, got %v", code, err)
	}
	return r
}

func (s *signerEnv) journalRows() int {
	return s.w.e.count(`SELECT count(*) FROM sakuraops.signer_journal`)
}

func (s *signerEnv) verify(sg signerclient.Signed) signing.Command {
	s.t.Helper()
	c, err := signing.VerifyCommand(sg.Envelope, sg.Signature, s.trust, s.w.e.clock.Now(), signing.Options{})
	if err != nil {
		s.t.Fatalf("verify: %v", err)
	}
	return c
}

// --- migration -------------------------------------------------------------------------------

func TestMigration00011Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 10)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.superConn(t, db).Exec(ctx, `SELECT 1 FROM sakuraops.signer_journal`); pgCode(err) != "42P01" {
		t.Fatalf("the journal must not exist before 00011: %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 11)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 11 {
		t.Fatalf("upgrade must apply only 00011: %v %v", applied, err)
	}
	for _, tbl := range []string{"signer_journal", "signer_cancels"} {
		if _, err := c.superConn(t, db).Exec(ctx, `SELECT 1 FROM sakuraops.`+tbl); err != nil {
			t.Fatal(err)
		}
	}
}

// --- sign and verify ---------------------------------------------------------------------------

func TestSignerSignsAndVerifies(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(map[string]any{"message": "hi there", "count": 7}), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{})

	// The info call returns exactly the public key the test holds.
	pub, kid, err := s.client.Info(context.Background())
	if err != nil || !bytes.Equal(pub, s.pub) || kid != signing.KeyID(s.pub) {
		t.Fatalf("info: %v", err)
	}

	cmdID := newCommandID(t)
	sg, err := s.sign(cmdID, p.Id, w.host.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	c := s.verify(sg)
	if c.CommandID != cmdID || c.PlanID != p.Id || c.PlanDigest != p.Digest || c.HostID != w.host.Id || c.StepID != "one" ||
		c.ActionID != "sakura.simulator.echo" || c.ActionVersion != 1 || c.ApprovalClass != "D0" || c.KeyID != kid {
		t.Fatalf("command %+v", c)
	}
	// Params come from the frozen, bound inputs: the input value the plan holds (not the default).
	if c.Params["message"] != "hi there" || len(c.Params) != 1 {
		t.Fatalf("params %v", c.Params)
	}
	if c.RunID != nil || c.AdapterID != nil || c.AdapterVersion != nil {
		t.Fatal("run and adapter are null until P07 and the host facts exist")
	}
	// The command is bound to the host's active agent identity, inside the signed bytes.
	if c.AgentID == nil || *c.AgentID != s.agentOf(w.host.Id) {
		t.Fatalf("agent_id %v, want %s", c.AgentID, s.agentOf(w.host.Id))
	}
	if _, err := signing.VerifyCommand(sg.Envelope, sg.Signature, s.trust, e.clock.Now(), signing.Options{ExpectAgentID: *c.AgentID, RequireAgentID: true}); err != nil {
		t.Fatalf("the agent's own options refuse it: %v", err)
	}
	if _, err := signing.VerifyCommand(sg.Envelope, sg.Signature, s.trust, e.clock.Now(), signing.Options{ExpectAgentID: newCommandID(t)}); signing.CodeOf(err) != signing.CodeWrongAgent {
		t.Fatalf("another agent accepted it: %v", err)
	}
	var policyRev int64
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT host_policy_rev FROM sakuraops.plan_targets WHERE plan_id = $1`, p.Id).Scan(&policyRev); err != nil {
		t.Fatal(err)
	}
	if c.PolicyRevision != policyRev || c.TimeoutSeconds != 10 {
		t.Fatalf("policy revision %d timeout %d", c.PolicyRevision, c.TimeoutSeconds)
	}
	if ttl := c.ExpiresAt.Sub(c.IssuedAt); ttl != signer.DefaultTTL || !c.IssuedAt.Equal(e.clock.Now().Truncate(time.Second)) {
		t.Fatalf("times %v %v", c.IssuedAt, c.ExpiresAt)
	}
	if len(c.Nonce) != 32 {
		t.Fatal("nonce")
	}
	// The envelope is journalled byte for byte.
	var envDB, sigDB []byte
	var digest string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT envelope, signature, envelope_digest FROM sakuraops.signer_journal WHERE command_id = $1`, cmdID).Scan(&envDB, &sigDB, &digest); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(envDB, sg.Envelope) || !bytes.Equal(sigDB, sg.Signature) || digest != signing.Digest(sg.Envelope) {
		t.Fatal("journal differs from the reply")
	}
	// A second signer key (an agent with another pinned key) cannot verify it.
	other, _, _ := ed25519.GenerateKey(nil)
	ots, _ := signing.NewTrustSet(other)
	if _, err := signing.VerifyCommand(sg.Envelope, sg.Signature, ots, e.clock.Now(), signing.Options{}); signing.CodeOf(err) != signing.CodeUnknownKey {
		t.Fatalf("other trust set: %v", err)
	}
	// Past the validity the library refuses it.
	if _, err := signing.VerifyCommand(sg.Envelope, sg.Signature, s.trust, c.ExpiresAt, signing.Options{}); signing.CodeOf(err) != signing.CodeExpired {
		t.Fatalf("at expiry: %v", err)
	}
	// The expiry never exceeds the plan's: a plan that ends sooner than the TTL caps the command.
	p2 := e.mustPlan(w.bob, map[string]any{"task_slug": "echo-plan", "task_version": 1, "inputs": inputs(nil), "targets": map[string]any{"host_ids": []string{w.host.Id}}, "ttl_seconds": 60})
	sg2, err := s.sign(newCommandID(t), p2.Id, w.host.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	c2 := s.verify(sg2)
	if got, want := c2.ExpiresAt, p2.ExpiresAt.UTC().Truncate(time.Second); !got.Equal(want) || c2.ExpiresAt.Sub(c2.IssuedAt) > 60*time.Second {
		t.Fatalf("expiry %v, plan expires %v", got, want)
	}
}

func TestSignerIdempotencyAndConflicts(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	other := e.activeHost(w.a, "lab-02", "lab")
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id, other.Id))
	s := newSignerEnv(t, w, signerOpts{})

	cmdID := newCommandID(t)
	first, err := s.sign(cmdID, p.Id, w.host.Id, "one")
	if err != nil || first.Replay {
		t.Fatalf("first: %v", err)
	}
	// The same command again: the same bytes, the same nonce, no new row.
	again, err := s.sign(cmdID, p.Id, w.host.Id, "one")
	if err != nil || !again.Replay || !bytes.Equal(again.Envelope, first.Envelope) || !bytes.Equal(again.Signature, first.Signature) {
		t.Fatalf("repeat: %v", err)
	}
	if n := s.journalRows(); n != 1 {
		t.Fatalf("rows: %d", n)
	}
	// The same id for another host of the same plan: a conflict, nothing signed.
	refusal(t, errOf(s.sign(cmdID, p.Id, other.Id, "one")), signer.CodeCommandConflict)
	// Another id for the same (plan, host, step): refused, a new attempt needs a new plan.
	refusal(t, errOf(s.sign(newCommandID(t), p.Id, w.host.Id, "one")), signer.CodeStepAlreadyDone)
	// The other host is its own command.
	if _, err := s.sign(newCommandID(t), p.Id, other.Id, "one"); err != nil {
		t.Fatal(err)
	}
	if n := s.journalRows(); n != 2 {
		t.Fatalf("rows: %d", n)
	}
	// After the validity the same id is refused as expired, whatever the plan says.
	e.advance(signer.DefaultTTL)
	refusal(t, errOf(s.sign(cmdID, p.Id, w.host.Id, "one")), signer.CodeExpired)
	if n := s.journalRows(); n != 2 {
		t.Fatalf("rows: %d", n)
	}
}

func errOf(_ signerclient.Signed, err error) error { return err }

func TestSignerRefusesStalePlans(t *testing.T) {
	type tc struct {
		name string
		want string
		do   func(w *planWorld, p apitypes.Plan)
	}
	cases := []tc{
		{"expired by the clock", "expired", func(w *planWorld, p apitypes.Plan) { w.e.advance(15 * time.Minute) }},
		{"cancelled", "cancelled", func(w *planWorld, p apitypes.Plan) {
			if r := w.e.as(w.bob, "POST", "/api/v1/plans/"+p.Id+"/cancel", nil); r.code != 200 {
				w.e.t.Fatalf("cancel: %d", r.code)
			}
		}},
		{"host suspended", "host_state_changed", func(w *planWorld, p apitypes.Plan) {
			w.e.reauth(w.a, alicePW)
			if r := w.e.as(w.a, "POST", "/api/v1/hosts/"+w.host.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
				w.e.t.Fatalf("suspend: %d %s", r.code, r.body)
			}
		}},
		{"creator lost run.plan", "actor_lost_permission", func(w *planWorld, p apitypes.Plan) {
			w.e.give("bob", "viewer", "allow", "")
			if _, err := w.e.c.superConn(w.e.t, w.e.db).Exec(context.Background(),
				`UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE role = 'operator' AND user_id = $1`, w.e.userID("bob")); err != nil {
				w.e.t.Fatal(err)
			}
		}},
		{"creator disabled", "actor_lost_permission", func(w *planWorld, p apitypes.Plan) {
			if _, err := w.e.c.superConn(w.e.t, w.e.db).Exec(context.Background(), `UPDATE sakuraops.users SET disabled = true WHERE username_norm = 'bob'`); err != nil {
				w.e.t.Fatal(err)
			}
		}},
		{"task retired", "task_retired", func(w *planWorld, p apitypes.Plan) {
			w.e.reauth(w.a, alicePW)
			if r := w.e.as(w.a, "POST", "/api/v1/tasks/echo-plan/retire", nil); r.code != 200 {
				w.e.t.Fatalf("retire task: %d %s", r.code, r.body)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newPlanWorld(t, authOpts{})
			p := w.e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
			s := newSignerEnv(t, w, signerOpts{})
			c.do(w, p)
			r := refusal(t, errOf(s.sign(newCommandID(t), p.Id, w.host.Id, "one")), signer.CodePlanStale)
			found := false
			for _, x := range r.Reasons {
				found = found || x == c.want
			}
			if !found {
				t.Fatalf("reasons %v, want %s", r.Reasons, c.want)
			}
			if n := s.journalRows(); n != 0 {
				t.Fatalf("a stale plan left %d journal rows", n)
			}
		})
	}
}

// A stale sibling host does not stop a command for a healthy host of the same plan; the stale one is refused.
func TestSignerChecksTheHostOfTheRequest(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	other := e.activeHost(w.a, "lab-02", "lab")
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id, other.Id))
	s := newSignerEnv(t, w, signerOpts{})
	e.reauth(w.a, alicePW)
	if r := e.as(w.a, "POST", "/api/v1/hosts/"+other.Id+"/suspend", map[string]string{"reason": "maintenance"}); r.code != 200 {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	if _, err := s.sign(newCommandID(t), p.Id, w.host.Id, "one"); err != nil {
		t.Fatalf("healthy host: %v", err)
	}
	refusal(t, errOf(s.sign(newCommandID(t), p.Id, other.Id, "one")), signer.CodePlanStale)
}

func TestSignerRefusesActionNoLongerAccepted(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	p := w.e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{avail: func([]string) (bool, string) { return false, "adapter_not_accepted" }})
	r := refusal(t, errOf(s.sign(newCommandID(t), p.Id, w.host.Id, "one")), signer.CodePlanStale)
	if len(r.Reasons) != 1 || r.Reasons[0] != "action_unavailable" {
		t.Fatalf("%v", r.Reasons)
	}
}

func TestSignerRefusesUnknownThings(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	outsider := e.activeHost(w.a, "lab-02", "lab")
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{})
	for name, tc := range map[string]struct {
		plan, host, step, code string
	}{
		"unknown plan":            {newCommandID(t), w.host.Id, "one", signer.CodePlanNotFound},
		"host outside the plan":   {p.Id, outsider.Id, "one", signer.CodeHostNotInPlan},
		"unknown host":            {p.Id, newCommandID(t), "one", signer.CodeHostNotInPlan},
		"unknown step":            {p.Id, w.host.Id, "missing", signer.CodeStepNotFound},
		"malformed plan id":       {"not-a-uuid", w.host.Id, "one", signer.CodeInvalidRequest},
		"upper-case host id":      {p.Id, strings.ToUpper(w.host.Id), "one", signer.CodeInvalidRequest},
		"step with illegal chars": {p.Id, w.host.Id, "One;rm", signer.CodeInvalidRequest},
		"empty step":              {p.Id, w.host.Id, "", signer.CodeInvalidRequest},
		"very long step":          {p.Id, w.host.Id, strings.Repeat("a", 200), signer.CodeInvalidRequest},
	} {
		if _, err := s.sign(newCommandID(t), tc.plan, tc.host, tc.step); err == nil {
			t.Errorf("%s: signed", name)
		} else if r := (*signer.Refusal)(nil); !errors.As(err, &r) || r.Code != tc.code {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
		}
	}
	if n := s.journalRows(); n != 0 {
		t.Fatalf("rows %d", n)
	}
	// A command id that is not a uuid.
	if _, err := s.client.SignCommand(context.Background(), "nope", p.Id, w.host.Id, "one"); err == nil {
		t.Fatal("signed with a malformed command id")
	}
}

func TestSignerRefusesRuntimeParams(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	e.mustPublish(w.a, multiStepDoc("multi"))
	p := e.mustPlan(w.bob, planBody("multi", map[string]any{}, w.host.Id))
	s := newSignerEnv(t, w, signerOpts{})
	// Step one has literal params only.
	sg, err := s.sign(newCommandID(t), p.Id, w.host.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	if c := s.verify(sg); c.Params["message"] != "first" {
		t.Fatalf("%v", c.Params)
	}
	// Step two reads the output of step one, step three has a condition: neither can be signed before a run exists.
	refusal(t, errOf(s.sign(newCommandID(t), p.Id, w.host.Id, "two")), signer.CodeRuntimeParams)
	refusal(t, errOf(s.sign(newCommandID(t), p.Id, w.host.Id, "three")), signer.CodeRuntimeParams)
	if n := s.journalRows(); n != 1 {
		t.Fatalf("rows %d", n)
	}
}

// --- cancel ------------------------------------------------------------------------------------

func TestSignerCancel(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{})
	ctx := context.Background()

	// Unknown command, unknown reason.
	if _, err := s.client.SignCancel(ctx, newCommandID(t), "operator_cancel"); err == nil {
		t.Fatal("cancelled an unknown command")
	} else {
		refusal(t, err, signer.CodeUnknownCommand)
	}
	cmdID := newCommandID(t)
	cmd, err := s.sign(cmdID, p.Id, w.host.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "because", "OPERATOR_CANCEL", "operator_cancel "} {
		if _, err := s.client.SignCancel(ctx, cmdID, bad); err == nil {
			t.Errorf("reason %q accepted", bad)
		}
	}
	cn, err := s.client.SignCancel(ctx, cmdID, "operator_cancel")
	if err != nil || cn.Replay {
		t.Fatal(err)
	}
	c, err := signing.VerifyCancel(cn.Envelope, cn.Signature, s.trust, e.clock.Now(), signing.Options{ExpectHostID: w.host.Id})
	if err != nil || c.CommandID != cmdID || c.ReasonCode != "operator_cancel" {
		t.Fatalf("verify cancel: %v", err)
	}
	if c.AgentID == nil || *c.AgentID != s.agentOf(w.host.Id) {
		t.Fatalf("the cancel is not bound to the journalled agent: %v", c.AgentID)
	}
	if _, err := signing.VerifyCancel(cn.Envelope, cn.Signature, s.trust, e.clock.Now(), signing.Options{ExpectAgentID: *c.AgentID, RequireAgentID: true}); err != nil {
		t.Fatalf("the agent's own options refuse the cancel: %v", err)
	}
	// Domain separation against the real signer: a cancel never verifies as a command, a command never as a cancel.
	if _, err := signing.VerifyCommand(cn.Envelope, cn.Signature, s.trust, e.clock.Now(), signing.Options{}); err == nil {
		t.Fatal("a cancel verified as a command")
	}
	if _, err := signing.VerifyCancel(cmd.Envelope, cmd.Signature, s.trust, e.clock.Now(), signing.Options{}); err == nil {
		t.Fatal("a command verified as a cancel")
	}
	if _, err := signing.VerifyCommand(cmd.Envelope, cn.Signature, s.trust, e.clock.Now(), signing.Options{}); signing.CodeOf(err) != signing.CodeBadSignature {
		t.Fatalf("cancel signature on a command: %v", err)
	}
	// Repeat: the same bytes while valid; a different reason is a new cancel; after expiry a new one again.
	rep, err := s.client.SignCancel(ctx, cmdID, "operator_cancel")
	if err != nil || !rep.Replay || !bytes.Equal(rep.Envelope, cn.Envelope) {
		t.Fatalf("repeat: %v", err)
	}
	other, err := s.client.SignCancel(ctx, cmdID, "plan_cancelled")
	if err != nil || other.Replay || bytes.Equal(other.Envelope, cn.Envelope) {
		t.Fatalf("other reason: %v", err)
	}
	// The command itself is long expired; the agent may still be running it, so a cancel is still signed.
	e.advance(10 * time.Minute)
	late, err := s.client.SignCancel(ctx, cmdID, "operator_cancel")
	if err != nil || late.Replay {
		t.Fatalf("late cancel: %v", err)
	}
	if _, err := signing.VerifyCancel(late.Envelope, late.Signature, s.trust, e.clock.Now(), signing.Options{}); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.signer_cancels WHERE command_id = $1`, cmdID); n != 3 {
		t.Fatalf("cancel rows %d", n)
	}
}

// --- the protocol is not an oracle --------------------------------------------------------------

func rawCall(t testing.TB, sock string, frame []byte) (signer.Reply, error) {
	t.Helper()
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(frame); err != nil {
		return signer.Reply{}, err
	}
	raw, err := signer.ReadFrame(conn)
	if err != nil {
		return signer.Reply{}, err
	}
	var r signer.Reply
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	return r, nil
}

func frame(body string) []byte {
	b := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(b, uint32(len(body)))
	copy(b[4:], body)
	return b
}

func TestSignerProtocolRefusesAnythingElse(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	p := w.e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{})
	cid := newCommandID(t)
	base := fmt.Sprintf(`"op":"sign_command","command_id":%q,"plan_id":%q,"host_id":%q,"step_id":"one"`, cid, p.Id, w.host.Id)
	for name, body := range map[string]string{
		"params from the caller":    `{` + base + `,"params":{"message":"owned"}}`,
		"an action from the caller": `{` + base + `,"action_id":"agent.upgrade"}`,
		"a time from the caller":    `{` + base + `,"issued_at":"2030-01-01T00:00:00Z"}`,
		"a nonce from the caller":   `{` + base + `,"nonce":"00000000000000000000000000000000"}`,
		"a key id":                  `{` + base + `,"key_id":"ed25519:00000000000000000000000000000000"}`,
		"duplicate key":             `{` + base + `,"step_id":"two"}`,
		"unknown op":                `{"op":"sign_anything"}`,
		"missing op":                `{"command_id":"` + cid + `"}`,
		"a number for the plan id":  `{"op":"sign_command","command_id":"` + cid + `","plan_id":1,"host_id":"x","step_id":"one"}`,
		"not json":                  `hello`,
		"an array":                  `[]`,
		"a missing member":          `{"op":"sign_command","command_id":"` + cid + `"}`,
		"cancel with a step":        `{"op":"sign_cancel","command_id":"` + cid + `","reason_code":"operator_cancel","step_id":"one"}`,
		"info with a member":        `{"op":"info","x":"y"}`,
	} {
		r, err := rawCall(t, s.sock, frame(body))
		if err != nil || r.OK || r.Code != signer.CodeInvalidRequest {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	if n := s.journalRows(); n != 0 {
		t.Fatalf("rows %d", n)
	}
	// Bad frames: zero length, too long (never allocated or read), truncated. The connection ends, nothing is signed.
	for name, raw := range map[string][]byte{
		"zero length": {0, 0, 0, 0},
		"too long":    {0, 2, 0, 0},
		"huge":        {0xff, 0xff, 0xff, 0xff},
	} {
		if r, err := rawCall(t, s.sock, raw); err != nil || r.OK || r.Code != signer.CodeInvalidRequest {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	conn, err := net.Dial("unix", s.sock)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte{0, 0, 0, 20, '{'}) // announces 20 bytes, sends one, then hangs up
	_ = conn.Close()
	// The signer is still healthy.
	if _, err := s.sign(newCommandID(t), p.Id, w.host.Id, "one"); err != nil {
		t.Fatal(err)
	}
}

// --- peer credentials and the socket -----------------------------------------------------------

func TestSignerPeerUIDAndSocket(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	p := w.e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))

	// The caller's uid is not in the allow-list: the connection is closed without a word, nothing is signed.
	denied := newSignerEnv(t, w, signerOpts{allowed: []uint32{uint32(os.Getuid()) + 1}})
	if _, err := denied.sign(newCommandID(t), p.Id, w.host.Id, "one"); err == nil {
		t.Fatal("a peer outside the allow-list was served")
	} else if r := (*signer.Refusal)(nil); errors.As(err, &r) {
		t.Fatalf("an unauthorized peer must get no refusal code, got %v", err)
	}
	if _, _, err := denied.client.Info(context.Background()); err == nil {
		t.Fatal("info served to an unauthorized peer")
	}
	if n := denied.journalRows(); n != 0 {
		t.Fatalf("rows %d", n)
	}

	ok := newSignerEnv(t, w, signerOpts{allowed: []uint32{uint32(os.Getuid()) + 1, uint32(os.Getuid())}})
	if _, err := ok.sign(newCommandID(t), p.Id, w.host.Id, "one"); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(ok.sock)
	if err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v %v", st, err)
	}

	// Listen refuses: a world-writable directory, a regular file in the way, a socket another process serves.
	svc := ok.svc
	dir := shortDir(t)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	srv, _ := signer.NewServer(svc, signer.ServerConfig{Socket: filepath.Join(dir, "s.sock"), AllowedUIDs: []uint32{1}})
	if err := srv.Listen(); err == nil {
		t.Fatal("listened in a world-writable directory")
	}
	dir2 := shortDir(t)
	if err := os.WriteFile(filepath.Join(dir2, "s.sock"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _ = signer.NewServer(svc, signer.ServerConfig{Socket: filepath.Join(dir2, "s.sock"), AllowedUIDs: []uint32{1}})
	if err := srv.Listen(); err == nil {
		t.Fatal("replaced a regular file")
	}
	srv, _ = signer.NewServer(svc, signer.ServerConfig{Socket: ok.sock, AllowedUIDs: []uint32{1}})
	if err := srv.Listen(); err == nil {
		t.Fatal("took over a live socket")
	}
	// An empty allow-list and a relative path are configuration errors.
	if _, err := signer.NewServer(svc, signer.ServerConfig{Socket: ok.sock}); err == nil {
		t.Fatal("empty allow-list accepted")
	}
	if _, err := signer.NewServer(svc, signer.ServerConfig{Socket: "rel.sock", AllowedUIDs: []uint32{1}}); err == nil {
		t.Fatal("relative socket path accepted")
	}
}

// --- concurrency -------------------------------------------------------------------------------

func TestSignerConcurrency(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	p := w.e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{})

	// The same command from many callers at once: one row, one envelope.
	cmdID := newCommandID(t)
	var wg sync.WaitGroup
	results := make([]signerclient.Signed, 12)
	errs := make([]error, 12)
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = s.sign(cmdID, p.Id, w.host.Id, "one")
		}()
	}
	wg.Wait()
	for i := range results {
		if errs[i] != nil {
			t.Fatalf("call %d: %v", i, errs[i])
		}
		if !bytes.Equal(results[i].Envelope, results[0].Envelope) || !bytes.Equal(results[i].Signature, results[0].Signature) {
			t.Fatal("concurrent repeats returned different envelopes")
		}
	}
	if n := s.journalRows(); n != 1 {
		t.Fatalf("rows %d", n)
	}

	// Different ids for one step at once: exactly one wins.
	p2 := w.e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	wins, lost := 0, 0
	var mu sync.Mutex
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.sign(newCommandID(t), p2.Id, w.host.Id, "one")
			mu.Lock()
			defer mu.Unlock()
			var r *signer.Refusal
			switch {
			case err == nil:
				wins++
			case errors.As(err, &r) && r.Code == signer.CodeStepAlreadyDone:
				lost++
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if wins != 1 || lost != 11 {
		t.Fatalf("wins %d lost %d", wins, lost)
	}
}

// --- database grants ---------------------------------------------------------------------------

func TestSignerRoleGrants(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{})
	cmdID := newCommandID(t)
	cmd, err := s.sign(cmdID, p.Id, w.host.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.client.SignCancel(ctx, cmdID, "operator_cancel"); err != nil { // a cancel row, so the row triggers have a row to refuse
		t.Fatal(err)
	}
	sg := mustConnect(t, e.c.signerDSN(e.db))
	ap := mustConnect(t, e.c.appDSN(e.db))
	su := e.c.superConn(t, e.db)

	// What the signer may read.
	for _, q := range []string{
		`SELECT count(*) FROM sakuraops.plans`, `SELECT count(*) FROM sakuraops.plan_targets`,
		`SELECT id, revision, disabled FROM sakuraops.users`, `SELECT id, env, state, policy_rev, profile_version_id FROM sakuraops.hosts`,
		`SELECT id, user_id, role, effect, group_id, created_at, revoked_at FROM sakuraops.user_role_grants`, `SELECT count(*) FROM sakuraops.signer_journal`,
		`SELECT id, task_id, version, digest, canonical, risk, actions FROM sakuraops.task_versions`, `SELECT id, slug, retired_at FROM sakuraops.tasks`,
		`SELECT host_id, group_id FROM sakuraops.host_group_members`, `SELECT id, revision FROM sakuraops.host_groups`,
		`SELECT id, host_id, state FROM sakuraops.agent_identities`,
	} {
		if _, err := sg.Exec(ctx, q); err != nil {
			t.Errorf("signer must read: %s: %s", q, describe(err))
		}
	}
	// What it must not read or write: 42501 insufficient_privilege.
	signerDenied := []string{
		`SELECT password_hash FROM sakuraops.users`, `SELECT * FROM sakuraops.users`, `SELECT count(*) FROM sakuraops.sessions`,
		`SELECT count(*) FROM sakuraops.api_tokens`, `SELECT alias FROM sakuraops.hosts`, `SELECT count(*) FROM sakuraops.audit_events`,
		`SELECT * FROM sakuraops.goose_db_version`, `SELECT count(*) FROM sakuraops.instance_settings`, `SELECT count(*) FROM sakuraops.profile_versions`,
		`UPDATE sakuraops.plans SET status = 'cancelled'`, `UPDATE sakuraops.hosts SET state = 'active'`, `UPDATE sakuraops.users SET disabled = false`,
		`UPDATE sakuraops.user_role_grants SET revoked_at = NULL`, `UPDATE sakuraops.tasks SET retired_at = now()`,
		`INSERT INTO sakuraops.hosts (alias, alias_norm) VALUES ('x', 'x')`, `INSERT INTO sakuraops.users (username, username_norm) VALUES ('x', 'x')`,
		`INSERT INTO sakuraops.plans (id) VALUES (gen_random_uuid())`,
		`INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'auth.login', 'success', 'ok')`,
		`UPDATE sakuraops.signer_journal SET key_id = key_id`, `DELETE FROM sakuraops.signer_journal`, `TRUNCATE sakuraops.signer_journal`,
		`UPDATE sakuraops.signer_cancels SET key_id = key_id`, `DELETE FROM sakuraops.signer_cancels`,
		`CREATE ROLE it_x`, `CREATE TABLE sakuraops.it_x (i int)`, `CREATE TABLE public.it_x (i int)`, `CREATE TEMP TABLE it_x (i int)`,
		`SET ROLE sakuraops_migrator`, `SET ROLE sakuraops_app`, `SELECT sakuraops.schema_version()`,
		`SELECT * FROM sakuraops.agent_identities`, `SELECT created_by FROM sakuraops.agent_identities`, `SELECT revoked_reason FROM sakuraops.agent_identities`,
		`SELECT count(*) FROM sakuraops.agent_certificates`, `SELECT count(*) FROM sakuraops.issuer_journal`, `SELECT count(*) FROM sakuraops.agent_connections`,
		`INSERT INTO sakuraops.agent_identities (host_id) VALUES (gen_random_uuid())`, `UPDATE sakuraops.agent_identities SET state = 'active'`,
		`UPDATE sakuraops.agent_identities SET state = 'revoked'`, `DELETE FROM sakuraops.agent_identities`, `TRUNCATE sakuraops.agent_identities`,
		`SELECT 1 FROM sakuraops.agent_identities FOR SHARE`,
		`SELECT 1 FROM sakuraops.plans FOR UPDATE`, `SELECT 1 FROM sakuraops.hosts FOR SHARE`,
	}
	for _, q := range signerDenied {
		if _, err := sg.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("signer must be denied (42501): %s: %v", q, describeOrNil(err))
		}
	}
	// The app role (the hub) neither reads nor writes the journal (since 00022, issue #91; TestHubCannotReadTheSignerJournal).
	for _, q := range []string{
		`SELECT envelope, signature FROM sakuraops.signer_journal`, `SELECT envelope, signature FROM sakuraops.signer_cancels`,
		`INSERT INTO sakuraops.signer_journal (command_id) VALUES (gen_random_uuid())`, `INSERT INTO sakuraops.signer_cancels (nonce) VALUES ('x')`,
		`UPDATE sakuraops.signer_journal SET key_id = key_id`, `DELETE FROM sakuraops.signer_journal`, `TRUNCATE sakuraops.signer_journal`,
	} {
		if _, err := ap.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("app must be denied (42501): %s: %v", q, describeOrNil(err))
		}
	}
	// Append only for every role, the owner included.
	if _, err := su.Exec(ctx, `TRUNCATE sakuraops.signer_journal`); err == nil { // refused by the foreign key of the cancels (and by the trigger)
		t.Error("the owner truncated the journal")
	}
	for _, q := range []string{`UPDATE sakuraops.signer_journal SET key_id = key_id`, `DELETE FROM sakuraops.signer_journal`,
		`UPDATE sakuraops.signer_cancels SET key_id = key_id`, `DELETE FROM sakuraops.signer_cancels`, `TRUNCATE sakuraops.signer_cancels`} {
		if _, err := su.Exec(ctx, q); pgCode(err) != "23000" {
			t.Errorf("owner must be refused by the trigger (23000): %s: %v", q, describeOrNil(err))
		}
	}
	// The insert trigger refuses rows that disagree with their envelope, and a host that is not a target.
	var env []byte = cmd.Envelope
	good := func(mod func(args []any)) error {
		args := []any{newCommandID(t), strings.Repeat("a", 32), p.Id, w.host.Id, "one2", env, signing.Digest(env), make([]byte, 64), signing.KeyID(s.pub), e.clock.Now(), e.clock.Now().Add(time.Minute)}
		mod(args)
		_, err := sg.Exec(ctx, `INSERT INTO sakuraops.signer_journal (command_id, nonce, plan_id, host_id, step_id, envelope, envelope_digest, signature, key_id, issued_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, args...)
		return err
	}
	for name, mod := range map[string]func([]any){
		"digest mismatch":      func(a []any) { a[6] = "sha256:" + strings.Repeat("0", 64) },
		"command id mismatch":  func(a []any) {},
		"ttl over 300 seconds": func(a []any) { a[10] = e.clock.Now().Add(time.Hour) },
	} {
		if err := good(mod); err == nil || (pgCode(err) != "23000" && pgCode(err) != "23514") {
			t.Errorf("%s: %v", name, describeOrNil(err))
		}
	}
	outsider := e.activeHost(w.a, "lab-02", "lab")
	if err := good(func(a []any) { a[3] = outsider.Id }); pgCode(err) != "23503" && pgCode(err) != "23000" {
		t.Errorf("a host outside the plan was journalled: %v", describeOrNil(err))
	}
	if n := s.journalRows(); n != 1 {
		t.Fatalf("rows %d", n)
	}
}

func describeOrNil(err error) string {
	if err == nil {
		return "no error"
	}
	return describe(err)
}

// --- processes: keygen, key file checks, the real binary ---------------------------------------------

func runSigner(t testing.TB, args ...string) (int, string) {
	t.Helper()
	return runCmd(t, time.Minute, signerBin, args...)
}

func TestSignerKeygenAndPubkey(t *testing.T) {
	dir := shortDir(t)
	key := filepath.Join(dir, "signing.pem")
	code, out := runSigner(t, "keygen", "-out", key)
	if code != 0 || !strings.Contains(out, "key_id=ed25519:") || !strings.Contains(out, "public_key_hex=") {
		t.Fatalf("keygen: %d %s", code, out)
	}
	if strings.Contains(out, "PRIVATE") {
		t.Fatal("keygen printed key material")
	}
	st, err := os.Stat(key)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	before, _ := os.ReadFile(key)
	if code, out := runSigner(t, "keygen", "-out", key); code == 0 || !strings.Contains(out, "refusing to overwrite") {
		t.Fatalf("overwrite: %d %s", code, out)
	}
	if after, _ := os.ReadFile(key); !bytes.Equal(before, after) {
		t.Fatal("the key was replaced")
	}
	code, out2 := runSigner(t, "pubkey", "-key", key)
	if code != 0 || out2 != out {
		t.Fatalf("pubkey differs from keygen: %d %q vs %q", code, out2, out)
	}
	// A key readable by others is refused everywhere it is read.
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _ := runSigner(t, "pubkey", "-key", key); code == 0 {
		t.Fatal("pubkey read a world-readable key")
	}
}

func TestSignerServeRefusals(t *testing.T) {
	c := sharedPG
	db := migratedAuthDB(t, c)
	dir := shortDir(t)
	key := filepath.Join(dir, "k.pem")
	if code, out := runSigner(t, "keygen", "-out", key); code != 0 {
		t.Fatal(out)
	}
	sock := filepath.Join(dir, "s.sock")
	uid := fmt.Sprint(os.Getuid())
	signerURL := writeDSNFile(t, c.signerDSN(db))
	appURL := writeDSNFile(t, c.appDSN(db))
	serve := func(args ...string) (int, string) {
		return runSigner(t, append([]string{"serve"}, args...)...)
	}

	// Key mode.
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := serve("-key", key, "-database-url-file", signerURL, "-socket", sock, "-allowed-uid", uid); code != 3 || !strings.Contains(out, "mode 0600") {
		t.Fatalf("world-readable key: %d %s", code, out)
	}
	if err := os.Chmod(key, 0o640); err != nil {
		t.Fatal(err)
	}
	if code, _ := serve("-key", key, "-database-url-file", signerURL, "-socket", sock, "-allowed-uid", uid); code != 3 {
		t.Fatalf("group-readable key: %d", code)
	}
	if err := os.Chmod(key, 0o600); err != nil {
		t.Fatal(err)
	}
	// Wrong database role: the app role (and so the migrator) is refused before anything is listened on.
	if code, out := serve("-key", key, "-database-url-file", appURL, "-socket", sock, "-allowed-uid", uid); code != 3 || !strings.Contains(out, "sakuraops_signer") {
		t.Fatalf("app role: %d %s", code, out)
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("a socket was created although the start was refused")
	}
	// Usage: allow-list missing or malformed, no socket flag.
	for name, args := range map[string][]string{
		"no allow-list":  {"-key", key, "-database-url-file", signerURL, "-socket", sock},
		"bad allow-list": {"-key", key, "-database-url-file", signerURL, "-socket", sock, "-allowed-uid", "root"},
		"no socket":      {"-key", key, "-database-url-file", signerURL, "-allowed-uid", uid},
	} {
		if code, _ := serve(args...); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	// A missing key file.
	if code, _ := serve("-key", filepath.Join(dir, "nope.pem"), "-database-url-file", signerURL, "-socket", sock, "-allowed-uid", uid); code != 3 {
		t.Fatalf("missing key: %d", code)
	}
}

// The real signer binary as its own process, the library as the client: two independent processes.
func TestSignerProcessEndToEnd(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	agent := e.identityOf(w.a, w.host.Id)
	dir := shortDir(t)
	key := filepath.Join(dir, "k.pem")
	code, out := runSigner(t, "keygen", "-out", key)
	if code != 0 {
		t.Fatal(out)
	}
	var pubHex string
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "public_key_hex="); ok {
			pubHex = v
		}
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != 32 {
		t.Fatalf("public key %q", pubHex)
	}
	sock := filepath.Join(dir, "s.sock")
	cmd := exec.Command(signerBin, "serve", "-key", key, "-database-url-file", writeDSNFile(t, e.c.signerDSN(e.db)),
		"-socket", sock, "-allowed-uid", fmt.Sprint(os.Getuid()), "-simulator", "lab")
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
			t.Fatalf("the signer did not start: %s", logs.String())
		}
		select {
		case err := <-exited:
			t.Fatalf("the signer exited: %v %s", err, logs.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	if st, err := os.Stat(sock); err != nil || st.Mode().Perm() != 0o660 {
		t.Fatalf("socket %v %v", st, err)
	}
	trust, _ := signing.NewTrustSet(ed25519.PublicKey(pub))
	cl := signerclient.Client{Socket: sock}
	cid := newCommandID(t)
	// The real clock of the process is not the fake clock of the hub: the plan (created at the fake clock, which
	// started at real time) is valid for both.
	sg, err := cl.SignCommand(context.Background(), cid, p.Id, w.host.Id, "one")
	if err != nil {
		t.Fatalf("%v\n%s", err, logs.String())
	}
	c, err := signing.VerifyCommand(sg.Envelope, sg.Signature, trust, time.Now(), signing.Options{ExpectHostID: w.host.Id, ExpectAgentID: agent.AgentId, RequireAgentID: true})
	if err != nil || c.PlanDigest != p.Digest {
		t.Fatalf("verify: %v", err)
	}
	if strings.Contains(logs.String(), "PRIVATE") || strings.Contains(logs.String(), string(sg.Signature)) {
		t.Fatal("the signer logged secret material")
	}
	// SIGTERM: a clean stop that removes the socket.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("exit: %v\n%s", err, logs.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the signer did not stop")
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("the socket was left behind")
	}
}

// --- agent identity binding (NEXT-015c) ----------------------------------------------------------

func TestSignerRefusesAHostWithoutAnActiveAgentIdentity(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	bare := e.activeHost(w.a, "lab-bare", "lab")
	gone := e.activeHost(w.a, "lab-gone", "lab")
	// The revoke happens before the plan: revoking bumps the host's policy revision, which would make an earlier plan stale
	// (plan_stale, host_policy_changed) before the identity is even looked at.
	gid := e.identityOf(w.a, gone.Id)
	if r := e.revokeAgent(w.a, gid.AgentId, "decommissioned"); r.code != 200 {
		t.Fatalf("revoke: %d %s", r.code, r.body)
	}
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id, bare.Id, gone.Id))
	s := newSignerEnv(t, w, signerOpts{})
	s.bare[bare.Id] = true
	s.seen[gone.Id] = true

	// No identity at all, and only a revoked identity: refused, nothing journalled, and the step stays signable later.
	refusal(t, errOf(s.sign(newCommandID(t), p.Id, bare.Id, "one")), signer.CodeAgentNotEnrolled)
	refusal(t, errOf(s.sign(newCommandID(t), p.Id, gone.Id, "one")), signer.CodeAgentNotEnrolled)
	if n := s.journalRows(); n != 0 {
		t.Fatalf("a refusal journalled %d rows", n)
	}
	// Enrolling afterwards (a new identity for the same host) makes the same step signable, bound to the NEW identity.
	fresh := e.identityOf(w.a, gone.Id)
	sg, err := s.sign(newCommandID(t), p.Id, gone.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	if c := s.verify(sg); c.AgentID == nil || *c.AgentID != fresh.AgentId || *c.AgentID == gid.AgentId {
		t.Fatalf("bound to %v, want the new identity %s", c.AgentID, fresh.AgentId)
	}
	// The healthy host in the same plan is unaffected.
	if _, err := s.sign(newCommandID(t), p.Id, w.host.Id, "one"); err != nil {
		t.Fatal(err)
	}
	if n := s.journalRows(); n != 2 {
		t.Fatalf("rows %d", n)
	}
}

func TestSignerRepeatAfterTheIdentityChangedIsRefused(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
	s := newSignerEnv(t, w, signerOpts{})
	old := s.agentOf(w.host.Id)
	cmdID := newCommandID(t)
	first, err := s.sign(cmdID, p.Id, w.host.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	// Journal contents: the stored envelope carries the agent id, byte for byte what was returned.
	var env []byte
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT envelope FROM sakuraops.signer_journal WHERE command_id = $1`, cmdID).Scan(&env); err != nil {
		t.Fatal(err)
	}
	stored, err := signing.ParseCommand(env)
	if err != nil || stored.AgentID == nil || *stored.AgentID != old || !bytes.Equal(env, first.Envelope) {
		t.Fatalf("journal agent %v: %v", stored.AgentID, err)
	}
	// Still active: the repeat is the same bytes.
	if again, err := s.sign(cmdID, p.Id, w.host.Id, "one"); err != nil || !again.Replay || !bytes.Equal(again.Envelope, first.Envelope) {
		t.Fatalf("repeat: %v", err)
	}
	// Revoked through the hub API: that bumps the host's policy revision, so the plan recheck refuses first.
	// (Revoking in the same transaction as the check, or any change of identity that leaves the revision alone, is what the
	// signer's own identity comparison is for: the revocation below is done in SQL, as the owner, without the bump.)
	if r := e.revokeAgent(w.a, old, "key_compromise"); r.code != 200 {
		t.Fatalf("revoke: %d %s", r.code, r.body)
	}
	if r := refusal(t, errOf(s.sign(cmdID, p.Id, w.host.Id, "one")), signer.CodePlanStale); len(r.Reasons) != 1 || r.Reasons[0] != "host_policy_changed" {
		t.Fatalf("reasons %v", r.Reasons)
	}
	if n := s.journalRows(); n != 1 {
		t.Fatalf("rows %d", n)
	}
	// Same, without the policy bump: a second world where only the identity row changes.
	w2 := newPlanWorld(t, authOpts{})
	e2 := w2.e
	p2 := e2.mustPlan(w2.bob, planBody("echo-plan", inputs(nil), w2.host.Id))
	s2 := newSignerEnv(t, w2, signerOpts{})
	old2 := s2.agentOf(w2.host.Id)
	cmd2 := newCommandID(t)
	_, err = s2.sign(cmd2, p2.Id, w2.host.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	su := e2.c.superConn(t, e2.db)
	if _, err := su.Exec(context.Background(), `UPDATE sakuraops.agent_identities SET state = 'revoked', revoked_at = now(), revoked_reason = 'replaced' WHERE id = $1`, old2); err != nil {
		t.Fatal(describe(err))
	}
	// Revoked and nobody replaced it: the repeat is refused, not served from the journal.
	refusal(t, errOf(s2.sign(cmd2, p2.Id, w2.host.Id, "one")), signer.CodeAgentChanged)
	// Replaced by a new identity: still refused (never re-signed under another identity with the same command id), and
	// the same step under a new command id stays refused (one command per step, ever).
	if _, err := su.Exec(context.Background(), `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1)`, w2.host.Id); err != nil {
		t.Fatal(describe(err))
	}
	refusal(t, errOf(s2.sign(cmd2, p2.Id, w2.host.Id, "one")), signer.CodeAgentChanged)
	refusal(t, errOf(s2.sign(newCommandID(t), p2.Id, w2.host.Id, "one")), signer.CodeStepAlreadyDone)
	if n := s2.journalRows(); n != 1 {
		t.Fatalf("rows %d", n)
	}
	// A cancel of the journalled command is still signed, and carries the journalled (old) agent id: it cannot be replayed
	// to another identity.
	cn, err := s.client.SignCancel(context.Background(), cmdID, "operator_cancel")
	if err != nil {
		t.Fatal(err)
	}
	cv, err := signing.VerifyCancel(cn.Envelope, cn.Signature, s.trust, e.clock.Now(), signing.Options{})
	if err != nil || cv.AgentID == nil || *cv.AgentID != old {
		t.Fatalf("cancel agent %v: %v", cv.AgentID, err)
	}
}

func TestSignerAgentLookupIsInTheSameSnapshotAsTheRecheck(t *testing.T) {
	// Two hosts, two identities: each command carries its own host's identity, never another's.
	w := newPlanWorld(t, authOpts{})
	e := w.e
	other := e.activeHost(w.a, "lab-02", "lab")
	p := e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id, other.Id))
	s := newSignerEnv(t, w, signerOpts{})
	a1, err := s.sign(newCommandID(t), p.Id, w.host.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	a2, err := s.sign(newCommandID(t), p.Id, other.Id, "one")
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := s.verify(a1), s.verify(a2)
	if *c1.AgentID != s.agentOf(w.host.Id) || *c2.AgentID != s.agentOf(other.Id) || *c1.AgentID == *c2.AgentID {
		t.Fatalf("agent ids %s %s", *c1.AgentID, *c2.AgentID)
	}
}

func TestMigration00014Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 13)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	sg := mustConnect(t, c.signerDSN(db))
	if _, err := sg.Exec(ctx, `SELECT id FROM sakuraops.agent_identities`); pgCode(err) != "42501" {
		t.Fatalf("the signer must not read identities before 00014: %v", describeOrNil(err))
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 14)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 14 {
		t.Fatalf("upgrade must apply only 00014: %v %v", applied, err)
	}
	if _, err := sg.Exec(ctx, `SELECT id, host_id, state FROM sakuraops.agent_identities`); err != nil {
		t.Fatalf("the signer must read identities after 00014: %s", describe(err))
	}
	if _, err := sg.Exec(ctx, `SELECT created_by FROM sakuraops.agent_identities`); pgCode(err) != "42501" {
		t.Fatalf("only three columns: %v", describeOrNil(err))
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 14)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// startSignerProcess runs the real sakuraops-signer binary against the test database as the signer role, on a private Unix
// socket that allows this process's own uid, and returns its client and public key.
func startSignerProcess(t *testing.T, e *authEnv) (signerclient.Client, ed25519.PublicKey, *syncBuffer) {
	t.Helper()
	return startSignerProcessArgs(t, e)
}

// startSignerProcessArgs starts the real signer with extra serve flags (for example -ttl 3s).
func startSignerProcessArgs(t *testing.T, e *authEnv, extra ...string) (signerclient.Client, ed25519.PublicKey, *syncBuffer) {
	t.Helper()
	dir := shortDir(t)
	key := filepath.Join(dir, "k.pem")
	code, out := runSigner(t, "keygen", "-out", key)
	if code != 0 {
		t.Fatal(out)
	}
	var pub []byte
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "public_key_hex="); ok {
			pub, _ = hex.DecodeString(v)
		}
	}
	if len(pub) != 32 {
		t.Fatalf("public key from keygen: %q", out)
	}
	sock := filepath.Join(dir, "s.sock")
	cmd := exec.Command(signerBin, "serve", "-key", key, "-database-url-file", writeDSNFile(t, e.c.signerDSN(e.db)), "-socket", sock, "-allowed-uid", fmt.Sprint(os.Getuid()), "-simulator", "lab")
	cmd.Args = append(cmd.Args, extra...)
	cmd.Env = []string{}
	logs := &syncBuffer{}
	cmd.Stdout, cmd.Stderr = logs, logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill(); <-exited })
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the signer did not start: %s", logs.String())
		}
		select {
		case err := <-exited:
			t.Fatalf("the signer exited: %v %s", err, logs.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
	return signerclient.Client{Socket: sock, Timeout: 20 * time.Second}, ed25519.PublicKey(pub), logs
}
