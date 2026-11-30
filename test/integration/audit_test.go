//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
)

type auditPage struct {
	Items []struct {
		Seq        int64             `json:"seq"`
		OccurredAt time.Time         `json:"occurred_at"`
		Action     string            `json:"action"`
		Result     string            `json:"result"`
		Code       string            `json:"code"`
		ClientNet  string            `json:"client_net"`
		RequestID  string            `json:"request_id"`
		Details    map[string]string `json:"details"`
		Actor      *struct {
			ID       string `json:"id"`
			Username string `json:"username"`
		} `json:"actor"`
	} `json:"items"`
	NextCursor string `json:"next_cursor"`
}

type deniedPage struct {
	Items []struct {
		Kind      string `json:"kind"`
		Code      string `json:"code"`
		Count     int64  `json:"count"`
		ClientNet string `json:"client_net"`
		RouteKey  string `json:"route_key"`
		Actor     *struct {
			Username string `json:"username"`
		} `json:"actor"`
	} `json:"items"`
	NextCursor string `json:"next_cursor"`
}

func (e *authEnv) bucketRows(where string, args ...any) int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM sakuraops.audit_denied_buckets WHERE `+where, args...)
}

func (e *authEnv) bucketSum(where string, args ...any) int {
	e.t.Helper()
	return e.count(`SELECT COALESCE(sum(count), 0) FROM sakuraops.audit_denied_buckets WHERE `+where, args...)
}

// A viewer that keeps pressing a forbidden button costs a handful of rows and an exact count.
func TestDeniedSpamIsBoundedAndExact(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	bob := e.mustLogin("bob", bobLogin)
	const n = 10000
	for i := 0; i < n; i++ {
		if r := e.as(bob, "POST", "/api/v1/hosts", map[string]any{"alias": "nope", "env": "lab"}); r.code != 403 {
			t.Fatalf("request %d: %d %s", i, r.code, r.body)
		}
	}
	bobID := e.userID("bob")
	if got := e.bucketSum(`actor_user_id = $1 AND kind = 'denial' AND code = 'no_grant'`, bobID); got != n {
		t.Fatalf("counted %d refusals, want exactly %d", got, n)
	}
	if rows := e.bucketRows(`actor_user_id = $1`, bobID); rows > 3 {
		t.Fatalf("%d bucket rows for one route in (at most) two minutes", rows)
	}
	if got := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'authz.denied'`); got != 0 {
		t.Fatalf("routine refusals must not be individual rows: %d", got)
	}

	// Many distinct routes in one hour: capped at 30 buckets, the rest counted in ONE suppressed row, still exact.
	carol := e.userID("carol")
	at := e.clock.Now()
	const m = 500
	for i := 0; i < m; i++ {
		perm := "perm_" + strings.Repeat(string(rune('a'+i%26)), 1+i/26%8) + string(rune('a'+i/208))
		ev := auth.AuditEvent{OccurredAt: at.Add(time.Duration(i) * time.Second), ActorUserID: carol, Action: "authz.denied", Result: auth.ResultFailure, Code: "no_grant",
			ClientAddr: "198.51.100.7", RequestID: "rid", Details: map[string]string{"permission": perm, "method": "POST"}}
		if err := e.st.RecordAudit(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.bucketSum(`actor_user_id = $1`, carol); got != m {
		t.Fatalf("carol counted %d, want exactly %d", got, m)
	}
	if rows := e.bucketRows(`actor_user_id = $1 AND kind = 'denial'`, carol); rows > 60 { // 30 per hour, the window may span two hours
		t.Fatalf("%d denial buckets", rows)
	}
	if e.bucketRows(`actor_user_id = $1 AND kind = 'suppressed'`, carol) < 1 {
		t.Fatal("no suppressed row")
	}
}

func TestAnonymousDenialsAreBounded(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	at := e.clock.Now()
	const n = 600
	for i := 0; i < n; i++ {
		ev := auth.AuditEvent{OccurredAt: at, Action: "auth.login", Result: auth.ResultFailure, Code: "login_throttled",
			ClientAddr: fmt.Sprintf("10.%d.%d.9", i/200, i%200), RequestID: "rid"}
		if err := e.st.RecordAudit(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.bucketSum(`actor_user_id IS NULL`); got != n {
		t.Fatalf("counted %d, want exactly %d", got, n)
	}
	if rows := e.bucketRows(`actor_user_id IS NULL`); rows > 201 {
		t.Fatalf("%d anonymous rows (global cap 200 + one overflow)", rows)
	}
	if e.bucketRows(`subject = 'n:*' AND kind = 'suppressed'`) != 1 {
		t.Fatal("no global overflow row")
	}
	// The address is stored as its network, never in full.
	if e.bucketRows(`client_net LIKE '%.9'`) != 0 || e.bucketRows(`client_net = '10.0.0.0/24'`) != 1 {
		t.Fatal("client_net must be the /24")
	}
}

func TestThrottledLoginIsCountedNotListed(t *testing.T) {
	e := newRBACEnv(t, authOpts{throttle: auth.ThrottleConfig{UserThreshold: 3, AddrThreshold: 100, Base: time.Hour, Max: time.Hour, Decay: time.Hour}})
	throttled := 0
	for i := 0; i < 40; i++ {
		r, _ := e.login("mallory", "wrong password number "+fmt.Sprint(i))
		if r.code == 429 {
			throttled++
		}
	}
	if throttled < 30 {
		t.Fatalf("only %d throttled", throttled)
	}
	if got := e.bucketSum(`code = 'login_throttled'`); got != throttled {
		t.Fatalf("counted %d, want %d", got, throttled)
	}
	if got := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE code = 'login_throttled'`); got != 0 {
		t.Fatalf("throttled attempts listed: %d", got)
	}
}

func TestForensicDenialsStayIndividualUpToTheCap(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	bob := e.userID("bob")
	at := e.clock.Now()
	for i := 0; i < 100; i++ {
		ev := auth.AuditEvent{OccurredAt: at.Add(time.Duration(i) * time.Second), ActorUserID: bob, Action: "authz.denied", Result: auth.ResultFailure, Code: "explicit_deny",
			ClientAddr: "198.51.100.7", RequestID: "rid", Details: map[string]string{"permission": "host.read", "method": "POST"}}
		if err := e.st.RecordAudit(context.Background(), ev); err != nil {
			t.Fatal(err)
		}
	}
	if got := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'authz.denied' AND code = 'explicit_deny'`); got != 60 {
		t.Fatalf("individual rows = %d, want the cap 60", got)
	}
	if got := e.bucketSum(`actor_user_id = $1 AND code = 'explicit_deny'`, bob); got != 40 {
		t.Fatalf("overflow counted = %d, want 40", got)
	}
	// Reauth failures and failed logins stay individual (they are throttled by the login throttle, not bucketed).
	if r := e.reauth(e.mustLogin("bob", bobLogin), "wrong wrong wrong wrong"); r.code != 403 {
		t.Fatalf("reauth: %d", r.code)
	}
	if got := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'auth.reauth' AND result = 'failure'`); got != 1 {
		t.Fatalf("reauth failure rows: %d", got)
	}
}

func TestAuditReadAPIAccessAndRedaction(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	su := e.c.superConn(t, e.db)
	ctx := context.Background()
	aliceID := e.userID("alice")
	const hostID = "11111111-2222-4333-8444-555555555555"
	// A row with everything a careless writer might have put in: only the typed fields may come out.
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, actor_user_id, action, result, code, client_addr, request_id, details)
		VALUES (now(), $1, 'host.update', 'success', 'ok', '203.0.113.77', 'req-redact-1',
		jsonb_build_object('host_id', $2::text, 'permission', 'host.read', 'password', 'hunter2-not-real', 'token', 'sot_abcdef', 'csrf', 'xyz',
		                   'description', 'free text from an operator', 'reason', 'Bearer abc', 'to', 'sot_leak', 'fields', 'alias,env'))`, aliceID, hostID); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, client_addr, request_id)
		VALUES (now(), 'auth.login', 'failure', 'invalid_credentials', '2001:db8:1234:5678::9', 'req-v6')`); err != nil {
		t.Fatal(err)
	}
	a := e.adminSession()

	// Access: anonymous 401, no grant 403, viewer 403, admin 200; tokens are refused.
	for _, p := range []string{"/api/v1/audit", "/api/v1/audit/denied"} {
		if r := e.do("GET", p, nil); r.code != 401 {
			t.Errorf("anonymous %s: %d", p, r.code)
		}
		if r := e.as(e.mustLogin("carol", carolPW), "GET", p, nil); r.code != 403 {
			t.Errorf("carol %s: %d", p, r.code)
		}
		if r := e.as(e.mustLogin("bob", bobLogin), "GET", p, nil); r.code != 403 {
			t.Errorf("viewer %s: %d", p, r.code)
		}
		if r := e.do("GET", p, nil, withHeader("Authorization", "Bearer sot_notatoken")); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("bearer %s: %d %s", p, r.code, r.body)
		}
	}
	// A group-scoped admin is not a global admin.
	g := e.superGroup("web")
	e.give("carol", "admin", "allow", g)
	if r := e.as(e.mustLogin("carol", carolPW), "GET", "/api/v1/audit", nil); r.code != 403 {
		t.Errorf("group admin: %d", r.code)
	}

	r := e.as(a, "GET", "/api/v1/audit?host_id="+hostID, nil)
	if r.code != 200 {
		t.Fatalf("list: %d %s", r.code, r.body)
	}
	body := string(r.body)
	for _, leak := range []string{"203.0.113.77", "hunter2", "sot_", "csrf", "free text", "Bearer", "client_addr", "password"} {
		if strings.Contains(body, leak) {
			t.Errorf("response leaks %q: %s", leak, body)
		}
	}
	p := decode[auditPage](t, r)
	if len(p.Items) != 1 || p.Items[0].ClientNet != "203.0.113.0/24" || p.Items[0].RequestID != "req-redact-1" || p.Items[0].Actor == nil || p.Items[0].Actor.Username != "alice" {
		t.Fatalf("item: %+v", p.Items)
	}
	if d := p.Items[0].Details; len(d) != 3 || d["host_id"] != hostID || d["permission"] != "host.read" || d["fields"] != "alias,env" {
		t.Fatalf("details must be allow-listed fields only: %v", d)
	}
	if p := decode[auditPage](t, e.as(a, "GET", "/api/v1/audit?action=auth.login&result=failure", nil)); len(p.Items) != 1 || p.Items[0].ClientNet != "2001:db8:1234::/48" {
		t.Fatalf("ipv6 net: %+v", p.Items)
	}

	// Malformed filters are 400, never an empty list or a 500.
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "cursor=%%%", "cursor=AAAA", "action=host.%25", "action=HOST", "result=maybe", "actor_id=nope",
		"host_id=1", "since=yesterday", "since=2030-01-01T00:00:00Z&until=2020-01-01T00:00:00Z"} {
		if r := e.as(a, "GET", "/api/v1/audit?"+q, nil); r.code != 400 {
			t.Errorf("query %q: %d %s", q, r.code, r.body)
		}
	}
}

func TestAuditPaginationIsStableUnderConcurrentInserts(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	su := e.c.superConn(t, e.db)
	ctx := context.Background()
	base := time.Now().UTC().Add(-time.Hour)
	// 25 rows, several with identical timestamps (the seq tie-break decides).
	for i := 0; i < 25; i++ {
		if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, request_id) VALUES ($1, 'settings.update', 'success', 'ok', $2)`,
			base.Add(time.Duration(i/3)*time.Second), fmt.Sprintf("seed-%02d", i)); err != nil {
			t.Fatal(err)
		}
	}
	a := e.adminSession()
	q := "/api/v1/audit?action=settings.&limit=7"
	first := decode[auditPage](t, e.as(a, "GET", q, nil))
	if len(first.Items) != 7 || first.NextCursor == "" {
		t.Fatalf("first page: %d %q", len(first.Items), first.NextCursor)
	}
	// Concurrent writers: newer rows, and a late writer with an OLD timestamp but a new seq.
	for i := 0; i < 10; i++ {
		if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, request_id) VALUES (now(), 'settings.update', 'success', 'ok', $1)`, fmt.Sprintf("late-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	var order []string
	collect := func(p auditPage) {
		for _, it := range p.Items {
			if seen[it.RequestID] {
				t.Errorf("row %s returned twice", it.RequestID)
			}
			seen[it.RequestID] = true
			order = append(order, it.RequestID)
		}
	}
	collect(first)
	next := first.NextCursor
	for next != "" {
		p := decode[auditPage](t, e.as(a, "GET", q+"&cursor="+url.QueryEscape(next), nil))
		collect(p)
		next = p.NextCursor
	}
	for i := 0; i < 25; i++ {
		id := fmt.Sprintf("seed-%02d", i)
		if !seen[id] {
			t.Errorf("row %s skipped", id)
		}
	}
	for i := 0; i < 10; i++ {
		if seen[fmt.Sprintf("late-%d", i)] {
			t.Errorf("a row inserted after the first page appeared in a later page of the same walk")
		}
	}
	// A filter that matches nothing is an empty page, not an error.
	if p := decode[auditPage](t, e.as(a, "GET", "/api/v1/audit?action=agent.&since=2000-01-01T00:00:00Z&until=2000-01-02T00:00:00Z", nil)); len(p.Items) != 0 || p.NextCursor != "" {
		t.Fatalf("empty: %+v", p)
	}
}

func TestDeniedBucketsAPI(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	bob := e.mustLogin("bob", bobLogin)
	for i := 0; i < 3; i++ {
		e.as(bob, "POST", "/api/v1/hosts", map[string]any{"alias": "nope", "env": "lab"})
	}
	a := e.adminSession()
	p := decode[deniedPage](t, e.as(a, "GET", "/api/v1/audit/denied?actor_id="+e.userID("bob"), nil))
	if len(p.Items) != 1 || p.Items[0].Count != 3 || p.Items[0].Code != "no_grant" || p.Items[0].Kind != "denial" || p.Items[0].RouteKey != "enrollment.manage" || p.Items[0].Actor.Username != "bob" {
		t.Fatalf("buckets: %+v", p.Items)
	}
}

// The application role can count (UPDATE the counters) but never rewrite or delete history; the database refuses early deletes
// for every role; only the migrator prunes.
func TestAuditGuards(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	ctx := context.Background()
	su := e.c.superConn(t, e.db)
	app := mustConnect(t, e.c.appDSN(e.db))
	mig := mustConnect(t, e.c.migratorDSN(e.db))
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now() - interval '10 days', 'auth.login', 'success', 'ok'),
		(now() - interval '500 days', 'auth.login', 'success', 'ok')`); err != nil {
		t.Fatal(err)
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_denied_buckets (subject, client_net, kind, action, code, bucket_start, count, first_at, last_at)
		VALUES ('n:10.0.0.0/24', '10.0.0.0/24', 'denial', 'auth.login', 'login_throttled', now() - interval '3 days', 2, now(), now()),
		       ('n:10.0.1.0/24', '10.0.1.0/24', 'denial', 'auth.login', 'login_throttled', now() - interval '40 days', 2, now(), now())`); err != nil {
		t.Fatal(err)
	}
	for name, sql := range map[string]string{
		"app delete audit":    `DELETE FROM sakuraops.audit_events`,
		"app update audit":    `UPDATE sakuraops.audit_events SET code = 'x'`,
		"app delete buckets":  `DELETE FROM sakuraops.audit_denied_buckets`,
		"app update subject":  `UPDATE sakuraops.audit_denied_buckets SET subject = 'n:x'`,
		"app truncate":        `TRUNCATE sakuraops.audit_denied_buckets`,
		"app update new rows": `UPDATE sakuraops.audit_denied_buckets SET kind = 'suppressed'`,
	} {
		if _, err := app.Exec(ctx, sql); pgCode(err) != "42501" {
			t.Errorf("%s: want 42501, got %v", name, describeOrNil(err))
		}
	}
	// Counters move up only (the grant allows the column; the trigger refuses a decrease).
	if _, err := app.Exec(ctx, `UPDATE sakuraops.audit_denied_buckets SET count = count + 1`); err != nil {
		t.Errorf("count up: %s", describe(err))
	}
	if _, err := app.Exec(ctx, `UPDATE sakuraops.audit_denied_buckets SET count = 1`); pgCode(err) != "23514" {
		t.Errorf("count down: %v", describeOrNil(err))
	}
	// Retention is a database fact, also for the owner and for a superuser.
	for who, conn := range map[string]struct{ c *pgx.Conn }{"migrator": {mig}, "superuser": {su}} {
		if _, err := conn.c.Exec(ctx, `DELETE FROM sakuraops.audit_events WHERE occurred_at > now() - interval '60 days'`); pgCode(err) != "23514" {
			t.Errorf("%s early delete: %v", who, describeOrNil(err))
		}
		if _, err := conn.c.Exec(ctx, `DELETE FROM sakuraops.audit_denied_buckets WHERE bucket_start > now() - interval '5 days'`); pgCode(err) != "23514" {
			t.Errorf("%s early bucket delete: %v", who, describeOrNil(err))
		}
		if _, err := conn.c.Exec(ctx, `TRUNCATE sakuraops.audit_events`); pgCode(err) != "42501" {
			t.Errorf("%s truncate: %v", who, describeOrNil(err))
		}
	}
	// The action vocabulary: the union with the run actions of 00015 and audit.prune is accepted, a made-up one is not.
	for _, a := range []string{"run.create", "run.cancel", "audit.prune", "agent.freeze_clear", "plan.create"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); err != nil {
			t.Errorf("action %s: %s", a, describe(err))
		}
	}
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'audit.made_up', 'success', 'ok')`); pgCode(err) != "23514" {
		t.Errorf("made-up action: %v", describeOrNil(err))
	}
}

func TestMigration00016Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 14)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now() - interval '1000 days', 'auth.login', 'success', 'ok')`); err != nil {
		t.Fatal(err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 16)).Up(ctx)
	if err != nil || len(applied) == 0 || applied[len(applied)-1].Version != 16 {
		t.Fatalf("upgrade: %v %v", applied, err)
	}
	var n int
	if err := su.QueryRow(ctx, `SELECT count(*) FROM sakuraops.audit_events`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("history kept: %d %v", n, err)
	}
}

func TestAuditPruneCommand(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	c, db := e.c, e.db
	ctx := context.Background()
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, request_id) VALUES
		(now() - interval '900 days', 'auth.login', 'success', 'ok', 'old-1'), (now() - interval '450 days', 'auth.login', 'success', 'ok', 'old-2'),
		(now() - interval '399 days', 'auth.login', 'success', 'ok', 'keep-1'), (now() - interval '100 days', 'auth.login', 'success', 'ok', 'keep-2')`); err != nil {
		t.Fatal(err)
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_denied_buckets (subject, client_net, kind, action, code, bucket_start, count, first_at, last_at) VALUES
		('n:10.0.0.0/24', '10.0.0.0/24', 'denial', 'auth.login', 'login_throttled', now() - interval '45 days', 5, now(), now()),
		('n:10.0.1.0/24', '10.0.1.0/24', 'denial', 'auth.login', 'login_throttled', now() - interval '10 days', 5, now(), now())`); err != nil {
		t.Fatal(err)
	}
	migFile := writeDSNFile(t, c.migratorDSN(db))
	appFile := writeDSNFile(t, c.appDSN(db))
	run := func(file string, args ...string) (int, string) {
		return runCmd(t, time.Minute, serverBin, append([]string{"admin", "audit-prune", "-database-url-file", file}, args...)...)
	}
	count := func(q string) int { return e.count(q) }
	total := func() int {
		return count(`SELECT count(*) FROM sakuraops.audit_events WHERE request_id LIKE 'old-%' OR request_id LIKE 'keep-%'`)
	}

	// Refusals: the application role, too-short retention, unknown flags. Nothing changes.
	if code, out := run(appFile, "-confirm"); code != 3 || !strings.Contains(out, "migrator") {
		t.Errorf("app role: %d %s", code, out)
	}
	if code, _ := run(migFile, "-older-than", "30", "-confirm"); code != 3 {
		t.Errorf("30 days: %d", code)
	}
	if code, _ := run(migFile, "-denied-older-than", "1", "-confirm"); code != 3 {
		t.Errorf("1 day: %d", code)
	}
	// Dry run (no -confirm): counts, changes nothing, writes no audit row.
	if code, out := run(migFile); code != 0 || !strings.Contains(out, "would delete 2 audit events") || !strings.Contains(out, "1 refused-request counters") {
		t.Errorf("dry run: %d %s", code, out)
	}
	if total() != 4 || count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'audit.prune'`) != 0 {
		t.Fatal("a dry run changed something")
	}

	// A failing delete rolls back the audit.prune row too (one transaction).
	if _, err := su.Exec(ctx, `CREATE FUNCTION sakuraops.it_block() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'blocked' USING ERRCODE = 'check_violation'; END $$;
		CREATE TRIGGER zz_it_block BEFORE DELETE ON sakuraops.audit_denied_buckets FOR EACH ROW EXECUTE FUNCTION sakuraops.it_block()`); err != nil {
		t.Fatal(describe(err))
	}
	if code, _ := run(migFile, "-confirm"); code != 1 {
		t.Errorf("blocked prune: %d", code)
	}
	if total() != 4 || count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'audit.prune'`) != 0 {
		t.Fatal("a failed prune left a trace or deleted rows")
	}
	if _, err := su.Exec(ctx, `DROP TRIGGER zz_it_block ON sakuraops.audit_denied_buckets`); err != nil {
		t.Fatal(err)
	}

	if code, out := run(migFile, "-confirm"); code != 0 || !strings.Contains(out, "deleted 2 audit events") {
		t.Fatalf("prune: %d %s", code, out)
	}
	if got := count(`SELECT count(*) FROM sakuraops.audit_events WHERE request_id LIKE 'old-%'`); got != 0 {
		t.Errorf("old rows left: %d", got)
	}
	if got := count(`SELECT count(*) FROM sakuraops.audit_events WHERE request_id LIKE 'keep-%'`); got != 2 {
		t.Errorf("newer rows deleted: %d", got)
	}
	if got := e.bucketRows(`true`); got != 1 {
		t.Errorf("buckets left: %d", got)
	}
	var details string
	if err := su.QueryRow(ctx, `SELECT details::text FROM sakuraops.audit_events WHERE action = 'audit.prune' AND result = 'success'`).Scan(&details); err != nil {
		t.Fatalf("no audit.prune row: %v", err)
	}
	if !hasAll(details, `"count": "2"`, `"denied_count": "1"`, `"older_than_days": "400"`, `"cutoff"`) {
		t.Errorf("audit.prune details: %s", details)
	}
	// The prune row is visible through the read API.
	p := decode[auditPage](t, e.as(e.adminSession(), "GET", "/api/v1/audit?action=audit.", nil))
	if len(p.Items) != 1 || p.Items[0].Action != "audit.prune" || p.Items[0].Details["count"] != "2" {
		t.Errorf("api: %+v", p.Items)
	}
}

func permName(i int) string { return "perm_" + string(rune('a'+i/26)) + string(rune('a'+i%26)) }

func (e *authEnv) denyEvent(actor string, at time.Time, code, perm, addr string) {
	e.t.Helper()
	ev := auth.AuditEvent{OccurredAt: at, ActorUserID: actor, Action: "authz.denied", Result: auth.ResultFailure, Code: code,
		ClientAddr: addr, RequestID: "rid", Details: map[string]string{"permission": perm, "method": "POST"}}
	if actor == "" {
		ev = auth.AuditEvent{OccurredAt: at, Action: "auth.login", Result: auth.ResultFailure, Code: "login_throttled", ClientAddr: addr, RequestID: "rid"}
	}
	if err := e.st.RecordAudit(context.Background(), ev); err != nil {
		e.t.Fatal(err)
	}
}

// The forensic cap: exactly 60 individual rows per actor and hour, the overflow counted exactly, other actors unaffected,
// a later hour starts fresh (the clock is the event time).
func TestForensicCapOverflowIsCountedExactly(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	bob, carol := e.userID("bob"), e.userID("carol")
	base := e.clock.Now().UTC().Truncate(time.Hour)
	rows := func(actor string) int {
		return e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'authz.denied' AND code = 'explicit_deny' AND actor_user_id = $1`, actor)
	}
	counted := func(actor string) int {
		return e.bucketSum(`actor_user_id = $1 AND code = 'explicit_deny'`, actor)
	}
	for i := 0; i < 100; i++ {
		e.denyEvent(bob, base.Add(time.Duration(i)*time.Second), "explicit_deny", "host.read", "198.51.100.7")
	}
	if rows(bob) != 60 || counted(bob) != 40 {
		t.Fatalf("hour 1: %d individual, %d counted; want 60 and 40", rows(bob), counted(bob))
	}
	for i := 0; i < 30; i++ {
		e.denyEvent(carol, base.Add(time.Duration(i)*time.Second), "explicit_deny", "host.read", "198.51.100.8")
	}
	if rows(carol) != 30 || counted(carol) != 0 || rows(bob) != 60 {
		t.Fatalf("a second actor: carol %d rows %d counted, bob %d rows", rows(carol), counted(carol), rows(bob))
	}
	// Two hours later the window is empty again: 60 more individual rows, the rest counted.
	for i := 0; i < 70; i++ {
		e.denyEvent(bob, base.Add(2*time.Hour+time.Duration(i)*time.Second), "explicit_deny", "host.read", "198.51.100.7")
	}
	if rows(bob) != 120 || counted(bob) != 50 {
		t.Fatalf("hour 3: %d individual, %d counted; want 120 and 50", rows(bob), counted(bob))
	}
	if rows(bob)+counted(bob) != 170 {
		t.Fatal("every refusal must be accounted exactly once")
	}
}

// 30 distinct buckets per subject and hour, then one suppressed row that keeps counting; the next hour starts fresh.
func TestBucketCapPerSubjectIsExact(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	bob, carol := e.userID("bob"), e.userID("carol")
	base := e.clock.Now().UTC().Truncate(time.Hour)
	for i := 0; i < 100; i++ {
		e.denyEvent(bob, base.Add(time.Duration(i)*time.Second), "no_grant", permName(i), "198.51.100.7")
	}
	if n := e.bucketRows(`actor_user_id = $1 AND kind = 'denial'`, bob); n != 30 {
		t.Fatalf("denial buckets = %d, want the cap 30", n)
	}
	if n := e.bucketSum(`actor_user_id = $1 AND kind = 'suppressed'`, bob); n != 70 {
		t.Fatalf("suppressed count = %d, want 70", n)
	}
	if e.bucketRows(`actor_user_id = $1 AND kind = 'suppressed'`, bob) != 1 {
		t.Fatal("exactly one suppressed row per subject and hour")
	}
	// Another subject has its own budget.
	for i := 0; i < 5; i++ {
		e.denyEvent(carol, base.Add(time.Duration(i)*time.Second), "no_grant", permName(i), "198.51.100.8")
	}
	if e.bucketRows(`actor_user_id = $1 AND kind = 'denial'`, carol) != 5 || e.bucketRows(`actor_user_id = $1 AND kind = 'suppressed'`, carol) != 0 {
		t.Fatal("a second subject must not share the cap")
	}
	// Next hour: fresh budget.
	for i := 0; i < 40; i++ {
		e.denyEvent(bob, base.Add(time.Hour+time.Duration(i)*time.Second), "no_grant", permName(i), "198.51.100.7")
	}
	if n := e.bucketRows(`actor_user_id = $1 AND kind = 'denial'`, bob); n != 60 {
		t.Fatalf("after the next hour: %d denial buckets, want 60", n)
	}
	if n := e.bucketSum(`actor_user_id = $1`, bob); n != 140 {
		t.Fatalf("total counted = %d, want 140", n)
	}
}

// 200 distinct anonymous buckets per hour over all sources, then the global overflow row; exact totals.
func TestAnonymousGlobalCapIsExact(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	base := e.clock.Now().UTC().Truncate(time.Hour)
	for i := 0; i < 600; i++ {
		e.denyEvent("", base.Add(time.Duration(i)*time.Second), "login_throttled", "", fmt.Sprintf("10.%d.%d.9", i/200, i%200))
	}
	if n := e.bucketRows(`actor_user_id IS NULL AND kind = 'denial'`); n != 200 {
		t.Fatalf("anonymous denial buckets = %d, want the cap 200", n)
	}
	if n := e.bucketSum(`subject = 'n:*' AND kind = 'suppressed'`); n != 400 {
		t.Fatalf("global overflow count = %d, want 400", n)
	}
	if e.bucketSum(`actor_user_id IS NULL`) != 600 {
		t.Fatal("every anonymous refusal must be accounted")
	}
	// One source alone is capped at 30 per hour too (distinct minutes of one network).
	for i := 0; i < 50; i++ {
		e.denyEvent("", base.Add(2*time.Hour+time.Duration(i)*time.Minute), "login_throttled", "", "172.16.5.9")
	}
	if n := e.bucketRows(`subject = 'n:172.16.5.0/24' AND kind = 'denial'`); n != 30 {
		t.Fatalf("one network: %d buckets, want 30 in the hour", n)
	}
}
