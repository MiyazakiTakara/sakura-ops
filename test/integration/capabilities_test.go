//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	gwsql "github.com/MiyazakiTakara/sakura-ops/internal/gateway/sqlstore"
)

// Issue #97: the action capabilities an agent reports in Hello are stored per agent identity (agent_connections, migration 00023) and
// planning refuses a target whose agent does not support an action@version of the task. docs/dev/capabilities.md.

// reportCaps simulates what the gateway stores after an accepted Hello (epoch + 1, the set replaced) for the host's active identity,
// creating the identity and the connection row when they do not exist. nil caps is not accepted here: use clearCaps. It returns the
// agent id. Only the owner role can do this; the gateway's own path is covered by TestGatewayStoresAndReplacesCapabilities.
func (e *authEnv) reportCaps(hostID string, caps ...string) string {
	e.t.Helper()
	if caps == nil {
		caps = []string{}
	}
	su, ctx := e.c.superConn(e.t, e.db), context.Background()
	var agent string
	err := su.QueryRow(ctx, `SELECT id::text FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active'`, hostID).Scan(&agent)
	if err != nil {
		if err := su.QueryRow(ctx, `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1) RETURNING id::text`, hostID).Scan(&agent); err != nil {
			e.t.Fatal(describe(err))
		}
	}
	for _, q := range []string{
		`INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES ($1, $2) ON CONFLICT (agent_id) DO NOTHING`,
	} {
		if _, err := su.Exec(ctx, q, agent, hostID); err != nil {
			e.t.Fatal(describe(err))
		}
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = $2::text[], capabilities_reported_at = now() WHERE agent_id = $1`, agent, caps); err != nil {
		e.t.Fatal(describe(err))
	}
	return agent
}

func (e *authEnv) countRows(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		e.t.Fatal(describe(err))
	}
	return n
}

func factsBody(hosts ...string) map[string]any {
	return map[string]any{"task_slug": "linux-facts", "task_version": 1, "targets": map[string]any{"host_ids": hosts}}
}

type refusalBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	HostID  string `json:"host_id"`
	Action  string `json:"action"`
}

func (r resp) refusal(t *testing.T) refusalBody {
	t.Helper()
	var b refusalBody
	if err := json.Unmarshal(r.body, &b); err != nil {
		t.Fatalf("%s", r.body)
	}
	return b
}

// --- migration ---------------------------------------------------------------------------------

// TestMigration00023Upgrade: a database at 00022 (with a host, an identity and a connection row that already has an epoch) upgrades by
// applying only 00023; the old row survives with "never reported" (NULL, NULL), the gateway may write exactly the two new columns, the hub
// may read but not write them, the set can change only with an epoch increase, malformed sets are refused, and a second up is a no-op.
func TestMigration00023Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 22)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `SELECT action_capabilities FROM sakuraops.agent_connections`); pgCode(err) != "42703" {
		t.Fatalf("the columns must not exist before 00023: %v", err)
	}
	var host, agent string
	if err := su.QueryRow(ctx, `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('Lab-Cap', 'lab-cap', 'lab', 'active') RETURNING id::text`).Scan(&host); err != nil {
		t.Fatal(describe(err))
	}
	if err := su.QueryRow(ctx, `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1) RETURNING id::text`, host).Scan(&agent); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES ($1, $2)`, agent, host); err != nil {
		t.Fatal(describe(err))
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 23)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 23 {
		t.Fatalf("the upgrade must apply only 00023: %v %v", applied, err)
	}
	var nulls bool
	if err := su.QueryRow(ctx, `SELECT action_capabilities IS NULL AND capabilities_reported_at IS NULL FROM sakuraops.agent_connections WHERE agent_id = $1`, agent).Scan(&nulls); err != nil || !nulls {
		t.Fatalf("an existing row must read as never reported: %v %v", nulls, err)
	}
	gw := mustConnect(t, c.gatewayDSN(db))
	defer gw.Close(ctx)
	app := mustConnect(t, c.appDSN(db))
	defer app.Close(ctx)

	cases := []struct {
		name string
		do   func() error
		want string // "" must succeed, otherwise the SQLSTATE
	}{
		{"hub reads the set", func() error {
			_, err := app.Exec(ctx, `SELECT action_capabilities, capabilities_reported_at FROM sakuraops.agent_connections`)
			return err
		}, ""},
		{"hub cannot write the set", func() error {
			_, err := app.Exec(ctx, `UPDATE sakuraops.agent_connections SET action_capabilities = '{a.b@1}', capabilities_reported_at = now()`)
			return err
		}, "42501"},
		{"hub cannot write the time", func() error {
			_, err := app.Exec(ctx, `UPDATE sakuraops.agent_connections SET capabilities_reported_at = now()`)
			return err
		}, "42501"},
		{"the set cannot change without an epoch increase", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET action_capabilities = '{a.b@1}', capabilities_reported_at = now()`)
			return err
		}, "23514"},
		{"the time cannot change without an epoch increase", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET capabilities_reported_at = now()`)
			return err
		}, "23514"},
		{"a set without a time", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = '{a.b@1}'`)
			return err
		}, "23514"},
		{"a time without a set", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, capabilities_reported_at = now()`)
			return err
		}, "23514"},
		{"a malformed entry", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = '{"linux.facts"}', capabilities_reported_at = now()`)
			return err
		}, "23514"},
		{"an entry with a comma", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = '{"a.b@1,c.d@1"}', capabilities_reported_at = now()`)
			return err
		}, "23514"},
		{"a NULL element", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = ARRAY[NULL]::text[], capabilities_reported_at = now()`)
			return err
		}, "23514"},
		{"a control character", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = ARRAY[E'a.b@1\n']::text[], capabilities_reported_at = now()`)
			return err
		}, "23514"},
		{"an action id longer than 128 characters", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, capabilities_reported_at = now(),
				action_capabilities = ARRAY[repeat('a', 64) || '.' || repeat('b', 65) || '@1']`)
			return err
		}, "23514"},
		{"an action id of exactly 128 characters", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, capabilities_reported_at = now(),
				action_capabilities = ARRAY[repeat('a', 64) || '.' || repeat('b', 63) || '@1']`)
			return err
		}, ""},
		{"more than 128 entries", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, capabilities_reported_at = now(),
				action_capabilities = (SELECT array_agg('a.b' || i || '@1') FROM generate_series(1, 129) i)`)
			return err
		}, "23514"},
		{"the gateway stores a good set with an epoch increase", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = '{agent.version@1,linux.facts@1}', capabilities_reported_at = now()`)
			return err
		}, ""},
		{"the gateway stores an empty set", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = '{}', capabilities_reported_at = now()`)
			return err
		}, ""},
		{"the gateway still cannot touch the binding", func() error {
			_, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET host_id = host_id`)
			return err
		}, "42501"},
	}
	// The gateway has INSERT on the table: a new row must not carry a set (it would be honoured by planning without any Hello).
	var host2, agent2 string
	if err := su.QueryRow(ctx, `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('Lab-Cap2', 'lab-cap2', 'lab', 'active') RETURNING id::text`).Scan(&host2); err != nil {
		t.Fatal(describe(err))
	}
	if err := su.QueryRow(ctx, `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1) RETURNING id::text`, host2).Scan(&agent2); err != nil {
		t.Fatal(describe(err))
	}
	for name, q := range map[string]string{
		"an insert with a set":              `INSERT INTO sakuraops.agent_connections (agent_id, host_id, action_capabilities, capabilities_reported_at) VALUES ($1, $2, '{linux.facts@1}', now())`,
		"an insert with an empty set":       `INSERT INTO sakuraops.agent_connections (agent_id, host_id, action_capabilities, capabilities_reported_at) VALUES ($1, $2, '{}', now())`,
		"an insert with only a time":        `INSERT INTO sakuraops.agent_connections (agent_id, host_id, capabilities_reported_at) VALUES ($1, $2, now())`,
	} {
		if _, err := gw.Exec(ctx, q, agent2, host2); pgCode(err) != "23514" {
			t.Errorf("gateway %s: %v, want 23514", name, err)
		}
	}
	if _, err := gw.Exec(ctx, `INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES ($1, $2)`, agent2, host2); err != nil {
		t.Errorf("a plain gateway insert must still work: %s", describe(err))
	}
	for _, c := range cases {
		if got := pgCode(c.do()); got != c.want {
			t.Errorf("%s: SQLSTATE %q, want %q", c.name, got, c.want)
		}
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 23)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// --- the gateway store ---------------------------------------------------------------------------

// TestGatewayStoresAndReplacesCapabilities: Open (the transaction that accepts a Hello) stores the validated set with the hub's clock;
// a later accepted Hello replaces it, also with an empty set; a refused Open (nonce reuse) changes nothing; a different agent's set
// is separate.
func TestGatewayStoresAndReplacesCapabilities(t *testing.T) {
	w := newIssuerWorld(t, issuerOpts{})
	e := w.e
	ctx := context.Background()
	st := gwsql.New(openGateway(t, e.c, e.db))
	su := e.c.superConn(t, e.db)
	read := func() (string, bool) {
		var set *string
		var at *time.Time
		if err := su.QueryRow(ctx, `SELECT array_to_string(action_capabilities, ','), capabilities_reported_at FROM sakuraops.agent_connections WHERE agent_id = $1`, w.id.AgentId).Scan(&set, &at); err != nil {
			t.Fatal(describe(err))
		}
		if (set == nil) != (at == nil) {
			t.Fatalf("set and time disagree: %v %v", set, at)
		}
		if set == nil {
			return "<null>", false
		}
		return *set, true
	}
	op := server.OpenParams{AgentID: w.id.AgentId, HostID: w.host.Id, InstanceID: "gw-a", IssuerKeyID: "sha256:" + hex64('a'), Serial: hex32('1'), KeyFingerprint: "sha256:" + hex64('c'),
		BootID: "boot-1", AgentVersion: "t", NonceDigest: nonce(1), ProtoMajor: 1, OfflineAfter: 90 * time.Second,
		ActionCapabilities: server.ActionCapabilities([]string{"action/linux.facts@1", "adapter/linux-common@1", "action/agent.version@1", "action/bad"})}
	if r, err := st.Open(ctx, op); err != nil || r.Epoch != 1 {
		t.Fatalf("open: %+v %v", r, err)
	}
	if got, _ := read(); got != "agent.version@1,linux.facts@1" {
		t.Fatalf("stored: %q", got)
	}
	// A reconnect (same boot id) takes over and replaces the set.
	op.NonceDigest, op.ActionCapabilities = nonce(2), []string{"agent.ping@1"}
	if r, err := st.Open(ctx, op); err != nil || r.Epoch != 2 {
		t.Fatalf("takeover: %+v %v", r, err)
	}
	if got, _ := read(); got != "agent.ping@1" {
		t.Fatalf("replaced: %q", got)
	}
	// The nonce of the previous Hello is refused and changes nothing.
	op.ActionCapabilities = []string{"linux.facts@1"}
	if _, err := st.Open(ctx, op); err == nil {
		t.Fatal("a reused nonce was accepted")
	}
	if got, _ := read(); got != "agent.ping@1" {
		t.Fatalf("a refused Hello changed the set: %q", got)
	}
	// An agent that supports nothing: stored as the empty set, which is not "never reported".
	op.NonceDigest, op.ActionCapabilities = nonce(3), nil
	if r, err := st.Open(ctx, op); err != nil || r.Epoch != 3 {
		t.Fatalf("empty: %+v %v", r, err)
	}
	if got, ok := read(); !ok || got != "" {
		t.Fatalf("empty set: %q %v", got, ok)
	}
}

// --- planning -----------------------------------------------------------------------------------

// TestPlanRefusesAnActionTheAgentDoesNotSupport is the headline of issue #97. Positive and negative in one story on the real
// availability table (linux.facts is a real action with an accepted adapter).
func TestPlanRefusesAnActionTheAgentDoesNotSupport(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	plansBefore := func() int { return e.countRows(`SELECT count(*) FROM sakuraops.plans`) }

	// 1. The agent reported a set without linux.facts@1: refused, with the stable code, the host and the action.
	e.reportCaps(w.host.Id, "agent.version@1")
	r := e.postPlan(w.bob, factsBody(w.host.Id))
	if r.code != 424 || r.errCode() != "capability_missing" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if b := r.refusal(t); b.HostID != w.host.Id || b.Action != "linux.facts@1" || !strings.Contains(b.Message, "linux.facts@1") {
		t.Fatalf("%+v", b)
	}
	if plansBefore() != 0 {
		t.Fatal("a refused plan was stored")
	}
	// The refusal is audited with its code (and nothing about the set).
	if n := e.countRows(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'plan.create' AND result = 'failure' AND code = 'capability_missing'`); n != 1 {
		t.Fatalf("audit rows: %d", n)
	}

	// 2. Another version of the same action does not count.
	e.reportCaps(w.host.Id, "linux.facts@2")
	if r := e.postPlan(w.bob, factsBody(w.host.Id)); r.code != 424 || r.errCode() != "capability_missing" {
		t.Fatalf("other version: %d %s", r.code, r.body)
	}

	// 3. A later Hello that adds the action replaces the set: the same request now succeeds.
	e.reportCaps(w.host.Id, "agent.version@1", "linux.facts@1")
	p := e.mustPlan(w.bob, factsBody(w.host.Id))
	if len(p.Targets) != 1 || plansBefore() != 1 {
		t.Fatalf("%+v", p)
	}

	// 4. A still later Hello that drops it (the operator removed it from the allow-list): refused again; the earlier plan stays.
	e.reportCaps(w.host.Id)
	if r := e.postPlan(w.bob, factsBody(w.host.Id)); r.code != 424 || r.errCode() != "capability_missing" {
		t.Fatalf("empty set: %d %s", r.code, r.body)
	}
	if plansBefore() != 1 {
		t.Fatal("the refused request stored a plan")
	}
}

// Never reported is refused fail-closed with its own code, for every way a host can lack a set: no identity, an identity that never
// connected, a connection row from before this feature (NULL set), and a replaced identity (nothing carries over from the revoked one).
func TestPlanRefusesAnUnknownCapabilitySet(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	su := e.c.superConn(t, e.db)
	ctx := context.Background()
	refused := func(name, host string) {
		t.Helper()
		r := e.postPlan(w.bob, factsBody(host))
		if r.code != 424 || r.errCode() != "capability_unknown" {
			t.Fatalf("%s: %d %s", name, r.code, r.body)
		}
		if b := r.refusal(t); b.HostID != host || b.Action != "linux.facts@1" {
			t.Fatalf("%s: %+v", name, b)
		}
	}
	refused("no identity", w.host.Id)

	// An identity that never connected.
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1)`, w.host.Id); err != nil {
		t.Fatal(describe(err))
	}
	refused("identity without a connection row", w.host.Id)

	// A connection row that never stored a set (the state after upgrading from 00022).
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.agent_connections (agent_id, host_id) SELECT id, host_id FROM sakuraops.agent_identities WHERE host_id = $1`, w.host.Id); err != nil {
		t.Fatal(describe(err))
	}
	refused("NULL set", w.host.Id)

	// A set reported by an identity that was revoked does not carry over to the identity that replaces it.
	if _, err := su.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = epoch + 1, action_capabilities = '{linux.facts@1}', capabilities_reported_at = now() WHERE host_id = $1`, w.host.Id); err != nil {
		t.Fatal(describe(err))
	}
	e.mustPlan(w.bob, factsBody(w.host.Id)) // the reported set is honoured
	if _, err := su.Exec(ctx, `UPDATE sakuraops.agent_identities SET state = 'revoked', revoked_at = now(), revoked_reason = 'replaced' WHERE host_id = $1 AND state = 'active'`, w.host.Id); err != nil {
		t.Fatal(describe(err))
	}
	refused("revoked identity only", w.host.Id)
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1)`, w.host.Id); err != nil {
		t.Fatal(describe(err))
	}
	refused("replacement identity, nothing reported yet", w.host.Id)
}

// The simulator is a lab-only test double: with no set reported it is not refused (the lab and test hosts that run it have no agent
// identity); once a set is reported it is enforced for the simulator too. A real action beside it is never excused.
func TestPlanSimulatorCapabilityRules(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id)) // never reported: allowed
	e.reportCaps(w.host.Id, "linux.facts@1")
	if r := e.postPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id)); r.code != 424 || r.errCode() != "capability_missing" || r.refusal(t).Action != "sakura.simulator.echo@1" {
		t.Fatalf("reported set without the simulator: %d %s", r.code, r.body)
	}
	e.reportCaps(w.host.Id, "linux.facts@1", "sakura.simulator.echo@1")
	e.mustPlan(w.bob, planBody("echo-plan", inputs(nil), w.host.Id))
}

// One target without support refuses the whole request, names that host, and stores nothing; the order of the host ids does not matter.
func TestPlanRefusesTheWholeRequestForOneUnsupportedTarget(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	other := e.activeHost(w.a, "lab-02", "lab")
	e.reportCaps(w.host.Id, "linux.facts@1")
	e.reportCaps(other.Id, "agent.version@1")
	for _, hosts := range [][]string{{w.host.Id, other.Id}, {other.Id, w.host.Id}} {
		r := e.postPlan(w.bob, factsBody(hosts...))
		if r.code != 424 || r.errCode() != "capability_missing" || r.refusal(t).HostID != other.Id {
			t.Fatalf("%d %s", r.code, r.body)
		}
	}
	if n := e.countRows(`SELECT count(*) FROM sakuraops.plans`); n != 0 {
		t.Fatalf("%d plans stored", n)
	}
	e.reportCaps(other.Id, "linux.facts@1")
	if p := e.mustPlan(w.bob, factsBody(w.host.Id, other.Id)); len(p.Targets) != 2 {
		t.Fatalf("%+v", p)
	}
}

// The capability refusal reveals nothing to someone who may not plan: authorisation (404 unreadable, 403 no run.plan) comes first, and
// the earlier host rules (profile) are named before the capability.
func TestCapabilityRefusalIsNotAnOracle(t *testing.T) {
	w := newPlanWorld(t, authOpts{})
	e := w.e
	e.reportCaps(w.host.Id) // reported nothing: any real action would be capability_missing for an authorised planner
	if r := e.postPlan(w.ca, factsBody(w.host.Id)); r.code != 403 || r.errCode() != "forbidden" {
		t.Fatalf("viewer: %d %s", r.code, r.body)
	}
	if r := e.postPlan(w.bob, factsBody("00000000-0000-4000-8000-0000000000aa")); r.code != 404 {
		t.Fatalf("unknown host: %d %s", r.code, r.body)
	}
	bare := e.activeHost(w.a, "bare-01", "lab")
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.hosts SET profile_version_id = NULL, policy_rev = policy_rev + 1 WHERE id = $1`, bare.Id); err != nil {
		t.Fatal(err)
	}
	e.reportCaps(bare.Id)
	if r := e.postPlan(w.bob, factsBody(bare.Id)); r.code != 422 || r.errCode() != "host_without_profile" {
		t.Fatalf("profile rule first: %d %s", r.code, r.body)
	}
}
