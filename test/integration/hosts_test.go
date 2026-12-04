//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
)

func pgConstraint(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.ConstraintName
	}
	return ""
}

// --- helpers ---------------------------------------------------------------------------------

func etag(r resp) string { return r.hdr.Get("ETag") }
func ifMatch(tag string) reqOpt {
	return withHeader("If-Match", tag)
}

// newHost registers a host as the (already confirmed) administrator and returns it with its ETag.
func (e *authEnv) newHost(s session, alias, env string, tags ...string) (apitypes.Host, string) {
	e.t.Helper()
	body := map[string]any{"alias": alias, "env": env}
	if tags != nil {
		body["tags"] = tags
	}
	r := e.as(s, "POST", "/api/v1/hosts", body)
	if r.code != 201 {
		e.t.Fatalf("create %s: %d %s", alias, r.code, r.body)
	}
	return decode[apitypes.Host](e.t, r), etag(r)
}

func (e *authEnv) joinGroup(s session, host, group string) resp {
	e.t.Helper()
	return e.as(s, "PUT", "/api/v1/hosts/"+host+"/groups/"+group, nil)
}

func (e *authEnv) getHost(s session, id string) resp {
	e.t.Helper()
	return e.as(s, "GET", "/api/v1/hosts/"+id, nil)
}

func (e *authEnv) hostList(s session, query string) apitypes.HostPage {
	e.t.Helper()
	r := e.as(s, "GET", "/api/v1/hosts"+query, nil)
	if r.code != 200 {
		e.t.Fatalf("list %q: %d %s", query, r.code, r.body)
	}
	return decode[apitypes.HostPage](e.t, r)
}

func aliases(p apitypes.HostPage) []string {
	out := []string{}
	for _, h := range p.Items {
		out = append(out, h.Alias)
	}
	return out
}

// allAliases follows the cursors with the given page size.
func (e *authEnv) allAliases(s session, limit int, extra string) []string {
	e.t.Helper()
	var out []string
	cursor := ""
	for i := 0; i < 50; i++ {
		q := fmt.Sprintf("?limit=%d%s", limit, extra)
		if cursor != "" {
			q += "&cursor=" + url.QueryEscape(cursor)
		}
		p := e.hostList(s, q)
		out = append(out, aliases(p)...)
		if p.NextCursor == nil {
			return out
		}
		cursor = *p.NextCursor
	}
	e.t.Fatal("pagination did not end")
	return nil
}

func (e *authEnv) hostRow(id string) (state, env string, mrev, prev int64) {
	e.t.Helper()
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(),
		`SELECT state, env, metadata_rev, policy_rev FROM sakuraops.hosts WHERE id = $1`, id).Scan(&state, &env, &mrev, &prev); err != nil {
		e.t.Fatal(describe(err))
	}
	return
}

func (e *authEnv) groupRevision(id string) int64 {
	e.t.Helper()
	var n int64
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(), `SELECT revision FROM sakuraops.host_groups WHERE id = $1`, id).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func hostAuditCount(e *authEnv, action string) int {
	return e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = $1 AND result = 'success'`, action)
}

// --- migration ---------------------------------------------------------------------------------

func TestMigration00007UpgradeAndConstraints(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 6)).Up(ctx); err != nil || len(applied) != 6 {
		t.Fatalf("up to 6: %v %v", applied, err)
	}
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.host_groups (name, name_norm) VALUES ('Kept', 'kept')`); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := su.Exec(ctx, `SELECT 1 FROM sakuraops.hosts`); pgCode(err) != "42P01" {
		t.Fatalf("hosts must not exist before 00007: %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 7)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 7 {
		t.Fatalf("upgrade must apply only 00007: %v %v", applied, err)
	}
	if n := 0; su.QueryRow(ctx, `SELECT count(*) FROM sakuraops.host_groups WHERE name_norm = 'kept'`).Scan(&n) != nil || n != 1 {
		t.Fatalf("existing group lost: %d", n)
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.hosts (alias, alias_norm, env) VALUES ('Lab-Web-01', 'lab-web-01', 'lab')`); err != nil {
		t.Fatal(describe(err))
	}
	var hid string
	if err := su.QueryRow(ctx, `SELECT id::text FROM sakuraops.hosts`).Scan(&hid); err != nil {
		t.Fatal(err)
	}
	var state string
	var mrev, prev int64
	if err := su.QueryRow(ctx, `SELECT state, metadata_rev, policy_rev FROM sakuraops.hosts`).Scan(&state, &mrev, &prev); err != nil || state != "pending" || mrev != 1 || prev != 1 {
		t.Fatalf("defaults: %s %d %d %v", state, mrev, prev, err)
	}

	bad := map[string]string{
		"alias charset":    `INSERT INTO sakuraops.hosts (alias, alias_norm, env) VALUES ('bad_alias', 'bad_alias', 'lab')`,
		"alias leading -":  `INSERT INTO sakuraops.hosts (alias, alias_norm, env) VALUES ('-a', '-a', 'lab')`,
		"alias too long":   `INSERT INTO sakuraops.hosts (alias, alias_norm, env) VALUES (repeat('a', 64), repeat('a', 64), 'lab')`,
		"norm mismatch":    `INSERT INTO sakuraops.hosts (alias, alias_norm, env) VALUES ('Mixed', 'other', 'lab')`,
		"env":              `INSERT INTO sakuraops.hosts (alias, alias_norm, env) VALUES ('e1', 'e1', 'dev')`,
		"state":            `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('s1', 's1', 'lab', 'gone')`,
		"description ctl":  `INSERT INTO sakuraops.hosts (alias, alias_norm, env, description) VALUES ('d1', 'd1', 'lab', E'a\nb')`,
		"description c1":   `INSERT INTO sakuraops.hosts (alias, alias_norm, env, description) VALUES ('d2', 'd2', 'lab', E'a\u0085b')`,
		"description long": `INSERT INTO sakuraops.hosts (alias, alias_norm, env, description) VALUES ('d3', 'd3', 'lab', repeat('x', 501))`,
		"retired no time":  `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state, state_reason) VALUES ('r1', 'r1', 'lab', 'retired', 'other')`,
		"suspended no src": `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state, state_reason) VALUES ('r2', 'r2', 'lab', 'suspended', 'other')`,
		"reason vocab":     `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state, state_reason, suspended_from) VALUES ('r3', 'r3', 'lab', 'suspended', 'free text', 'pending')`,
		"reason on active": `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state_reason) VALUES ('r4', 'r4', 'lab', 'other')`,
		"tag charset":      `INSERT INTO sakuraops.host_tags (host_id, tag) VALUES ('` + hid + `', 'Upper')`,
		"tag too long":     `INSERT INTO sakuraops.host_tags (host_id, tag) VALUES ('` + hid + `', repeat('a', 33))`,
		"revision zero":    `UPDATE sakuraops.hosts SET metadata_rev = 0`,
		"audit action":     `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'host.made_up', 'success', 'x')`,
	}
	for name, q := range bad {
		if _, err := su.Exec(ctx, q); pgCode(err) != "23514" {
			t.Errorf("%s: constraint did not hold: %v", name, err)
		}
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.hosts (alias, alias_norm, env) VALUES ('LAB-WEB-01', 'lab-web-01', 'prod')`); pgCode(err) != "23505" {
		t.Errorf("alias_norm must be unique: %v", err)
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.host_group_members (host_id, group_id) SELECT $1, id FROM sakuraops.host_groups`, hid); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.host_group_members (host_id, group_id) SELECT $1, id FROM sakuraops.host_groups`, hid); pgCode(err) != "23505" {
		t.Errorf("membership primary key: %v", err)
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.host_group_members (host_id, group_id) VALUES ($1, gen_random_uuid())`, hid); pgCode(err) != "23503" {
		t.Errorf("membership foreign key: %v", err)
	}
	for _, a := range []string{"host.create", "host.update", "host.env_change", "host.retire", "host.suspend", "host.resume", "host.group_add", "host.group_remove"} {
		if _, err := su.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); err != nil {
			t.Errorf("audit action %s must be accepted: %s", a, describe(err))
		}
	}

	// Lifecycle guard (the trigger holds even for the superuser).
	if _, err := su.Exec(ctx, `UPDATE sakuraops.hosts SET state = 'suspended', suspended_from = 'pending', state_reason = 'maintenance'`); err != nil {
		t.Fatalf("pending to suspended: %s", describe(err))
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.hosts SET state = 'active', suspended_from = NULL, state_reason = NULL`); pgConstraint(err) != "hosts_state_transition" {
		t.Errorf("a suspended host may only return to where it came from: %v", err)
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.hosts SET policy_rev = 0`); pgCode(err) != "23514" {
		t.Errorf("policy_rev floor: %v", err)
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.hosts SET metadata_rev = 5, policy_rev = 5`); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.hosts SET metadata_rev = 4`); pgConstraint(err) != "hosts_revision_monotonic" {
		t.Errorf("revisions must not go back: %v", err)
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.hosts SET state = 'retired', suspended_from = NULL, state_reason = 'decommissioned', retired_at = now()`); err != nil {
		t.Fatalf("retire: %s", describe(err))
	}
	for name, q := range map[string]string{
		"resurrect": `UPDATE sakuraops.hosts SET state = 'pending', retired_at = NULL, state_reason = NULL`,
		"edit":      `UPDATE sakuraops.hosts SET description = 'late edit'`,
		"policy":    `UPDATE sakuraops.hosts SET policy_rev = policy_rev + 1`,
	} {
		if _, err := su.Exec(ctx, q); pgConstraint(err) != "hosts_retired_immutable" {
			t.Errorf("retired host, %s: %v", name, err)
		}
	}

	// The runtime role: no DELETE on hosts, no rewriting of provenance; labels may be removed.
	app := mustConnect(t, c.appDSN(db))
	for name, q := range map[string]string{
		"delete host":      `DELETE FROM sakuraops.hosts`,
		"rewrite id":       `UPDATE sakuraops.hosts SET id = gen_random_uuid()`,
		"rewrite creator":  `UPDATE sakuraops.hosts SET created_by = NULL`,
		"rewrite created":  `UPDATE sakuraops.hosts SET created_at = now()`,
		"update member":    `UPDATE sakuraops.host_group_members SET added_at = now()`,
		"update tags":      `UPDATE sakuraops.host_tags SET tag = 'x'`,
		"truncate hosts":   `TRUNCATE sakuraops.hosts CASCADE`,
		"create in schema": `CREATE TABLE sakuraops.evil (x int)`,
		"drop trigger":     `DROP TRIGGER hosts_guard ON sakuraops.hosts`,
		"disable trigger":  `ALTER TABLE sakuraops.hosts DISABLE TRIGGER hosts_guard`,
	} {
		if _, err := app.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("%s: want insufficient_privilege, got %v", name, err)
		}
	}
	if _, err := app.Exec(ctx, `DELETE FROM sakuraops.host_group_members`); err != nil {
		t.Errorf("app role must remove memberships: %s", describe(err))
	}
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.host_tags (host_id, tag) VALUES ($1, 'web')`, hid); err != nil {
		t.Errorf("app role must add tags: %s", describe(err))
	}
	if _, err := app.Exec(ctx, `DELETE FROM sakuraops.host_tags`); err != nil {
		t.Errorf("app role must remove tags: %s", describe(err))
	}
	if _, err := app.Exec(ctx, `UPDATE sakuraops.hosts SET description = 'x'`); pgConstraint(err) != "hosts_retired_immutable" {
		t.Errorf("the guard also holds for the application role: %v", err)
	}
}

// --- API: create, read, update ---------------------------------------------------------------

func TestHostCreateReadUpdateAndAudit(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()

	r := e.as(a, "POST", "/api/v1/hosts", map[string]any{"alias": "Lab-Web-01", "env": "lab", "description": "SECRET-DESC-MARKER front end", "tags": []string{"Web", "front", "web"}})
	if r.code != 201 {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	h := decode[apitypes.Host](t, r)
	if h.Alias != "Lab-Web-01" || h.State != apitypes.HostStatePending || h.Env != apitypes.Lab || h.MetadataRev != 1 || h.PolicyRev != 1 ||
		len(h.Groups) != 0 || strings.Join(h.Tags, ",") != "front,web" || h.RetiredAt != nil || h.StateReason != nil {
		t.Fatalf("created host: %+v", h)
	}
	if etag(r) != `"m1-p1"` || r.hdr.Get("Location") != "/api/v1/hosts/"+h.Id {
		t.Fatalf("headers: etag %q location %q", etag(r), r.hdr.Get("Location"))
	}
	if st, _, _, _ := e.hostRow(h.Id); st != "pending" {
		t.Fatalf("state: %s", st)
	}

	// Alias uniqueness is case-insensitive.
	for _, alias := range []string{"lab-web-01", "LAB-WEB-01"} {
		if r := e.as(a, "POST", "/api/v1/hosts", map[string]any{"alias": alias, "env": "prod"}); r.code != 409 || r.errCode() != "alias_taken" {
			t.Errorf("duplicate %s: %d %s", alias, r.code, r.body)
		}
	}

	// Validation: 422 with a field path, nothing created.
	long17 := make([]string, 17)
	for i := range long17 {
		long17[i] = fmt.Sprintf("t%d", i)
	}
	for name, c := range map[string]struct {
		body map[string]any
		path string
	}{
		"empty alias":     {map[string]any{"alias": "", "env": "lab"}, "alias"},
		"underscore":      {map[string]any{"alias": "lab_web", "env": "lab"}, "alias"},
		"space":           {map[string]any{"alias": "lab web", "env": "lab"}, "alias"},
		"non ascii":       {map[string]any{"alias": "łab", "env": "lab"}, "alias"},
		"long alias":      {map[string]any{"alias": strings.Repeat("a", 64), "env": "lab"}, "alias"},
		"leading dash":    {map[string]any{"alias": "-lab", "env": "lab"}, "alias"},
		"bad env":         {map[string]any{"alias": "ok-1", "env": "dev"}, "env"},
		"no env":          {map[string]any{"alias": "ok-2"}, "env"},
		"description ctl": {map[string]any{"alias": "ok-3", "env": "lab", "description": "a\u0007b"}, "description"},
		"description len": {map[string]any{"alias": "ok-4", "env": "lab", "description": strings.Repeat("x", 501)}, "description"},
		"17 tags":         {map[string]any{"alias": "ok-5", "env": "lab", "tags": long17}, "tags"},
		"bad tag":         {map[string]any{"alias": "ok-6", "env": "lab", "tags": []string{"has space"}}, "tags"},
		"empty tag":       {map[string]any{"alias": "ok-7", "env": "lab", "tags": []string{""}}, "tags"},
	} {
		r := e.as(a, "POST", "/api/v1/hosts", c.body)
		if r.code != 422 || r.errCode() != "invalid_request" || !strings.Contains(string(r.body), `"path":"`+c.path+`"`) {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	// Exactly 16 tags is fine.
	e.newHost(a, "sixteen", "lab", long17[:16]...)
	// Malformed bodies are 400, unknown fields too (no state or id can be smuggled in).
	for name, body := range map[string]string{
		"state field": `{"alias":"smuggle","env":"lab","state":"active"}`,
		"id field":    `{"alias":"smuggle","env":"lab","id":"00000000-0000-0000-0000-000000000001"}`,
		"not json":    `{`,
	} {
		if r := e.as(a, "POST", "/api/v1/hosts", body); r.code != 400 || r.errCode() != "bad_request" {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.hosts`); n != 2 {
		t.Fatalf("only the two valid hosts (lab-web-01, sixteen) may exist: %d", n)
	}

	// Read.
	g := e.getHost(a, h.Id)
	if g.code != 200 || etag(g) != `"m1-p1"` || decode[apitypes.Host](t, g).Alias != "Lab-Web-01" {
		t.Fatalf("get: %d %s", g.code, g.body)
	}

	// PATCH: If-Match is mandatory and exact.
	patch := map[string]any{"description": "front end, tier 1"}
	if r := e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, patch); r.code != 428 || r.errCode() != "precondition_required" {
		t.Fatalf("no If-Match: %d %s", r.code, r.body)
	}
	for _, bad := range []string{`*`, `W/"m1-p1"`, `m1-p1`, `"m1-p1", "m2-p1"`, `"mx-p1"`} {
		if r := e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, patch, ifMatch(bad)); r.code != 400 {
			t.Errorf("If-Match %q: %d %s", bad, r.code, r.body)
		}
	}
	if r := e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, patch, ifMatch(`"m1-p9"`)); r.code != 412 || r.errCode() != "precondition_failed" {
		t.Fatalf("stale: %d %s", r.code, r.body)
	}
	if r := e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, map[string]any{}, ifMatch(`"m1-p1"`)); r.code != 400 && r.code != 422 {
		t.Fatalf("empty patch: %d %s", r.code, r.body)
	}
	r = e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, patch, ifMatch(`"m1-p1"`))
	u := decode[apitypes.Host](t, r)
	if r.code != 200 || u.MetadataRev != 2 || u.PolicyRev != 1 || u.Description != "front end, tier 1" || etag(r) != `"m2-p1"` {
		t.Fatalf("patch: %d %s", r.code, r.body)
	}
	// The old tag is now stale.
	if r := e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, patch, ifMatch(`"m1-p1"`)); r.code != 412 {
		t.Fatalf("replay with the old tag: %d", r.code)
	}
	// A change that changes nothing writes nothing, not even an audit row.
	before := hostAuditCount(e, "host.update")
	r = e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, patch, ifMatch(`"m2-p1"`))
	if r.code != 200 || etag(r) != `"m2-p1"` || hostAuditCount(e, "host.update") != before {
		t.Fatalf("no-op patch: %d %s etag %s", r.code, r.body, etag(r))
	}
	// Tags replace the set (one revision step for alias + description + tags together).
	r = e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, map[string]any{"alias": "lab-web-1", "description": "", "tags": []string{"edge"}}, ifMatch(`"m2-p1"`))
	u = decode[apitypes.Host](t, r)
	if r.code != 200 || u.Alias != "lab-web-1" || u.MetadataRev != 3 || strings.Join(u.Tags, ",") != "edge" || u.Description != "" {
		t.Fatalf("multi patch: %d %s", r.code, r.body)
	}
	// Tags only: one step. Clearing tags with an empty list.
	r = e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, map[string]any{"tags": []string{}}, ifMatch(`"m3-p1"`))
	u = decode[apitypes.Host](t, r)
	if r.code != 200 || u.MetadataRev != 4 || len(u.Tags) != 0 || !strings.Contains(string(r.body), `"tags":[]`) {
		t.Fatalf("clear tags: %d %s", r.code, r.body)
	}
	// Invalid values in a patch change nothing; renaming onto another alias is a conflict.
	other, _ := e.newHost(a, "lab-db-01", "lab")
	for name, body := range map[string]map[string]any{
		"bad alias":  {"alias": "no good"},
		"dup alias":  {"alias": "LAB-DB-01"},
		"many tags":  {"tags": long17},
		"bad desc":   {"description": "x\ny"},
		"bad tagset": {"tags": []string{"ok", "Not Ok"}},
	} {
		r := e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, body, ifMatch(`"m4-p1"`))
		want, code := 422, "invalid_request"
		if name == "dup alias" {
			want, code = 409, "alias_taken"
		}
		if r.code != want || r.errCode() != code {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if _, _, m, _ := e.hostRow(h.Id); m != 4 {
		t.Fatalf("failed patches must not bump: %d", m)
	}
	_ = other

	// Audit: typed details only, never the description or tag text.
	var rows []auditRow
	for _, row := range e.audit("host.create", "host.update") {
		if row.Result == "success" {
			rows = append(rows, row)
		}
	}
	if !hasAudit(rows, "host.create", "success", "ok") || !hasAudit(rows, "host.update", "success", "ok") {
		t.Fatalf("audit: %+v", rows)
	}
	for _, row := range rows {
		if strings.Contains(row.Details, "SECRET-DESC-MARKER") || strings.Contains(row.Details, "front") || !strings.Contains(row.Details, `"host_id"`) {
			t.Errorf("audit details not typed or leaking: %s", row.Details)
		}
		if row.Actor != e.userID("alice") {
			t.Errorf("audit actor: %+v", row)
		}
	}
	if !hasAll(rows[0].Details, `"alias": "lab-web-01"`, `"env": "lab"`, `"tags": "2"`) {
		t.Errorf("create details: %s", rows[0].Details)
	}
}

// --- lifecycle --------------------------------------------------------------------------------

func TestHostLifecycleAndRetireIsTerminal(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	s := e.mustLogin("alice", alicePW) // not yet confirmed
	h, _ := e.newHost(s, "lab-app-01", "prod", "app")
	grp := e.superGroup("apps")
	url := "/api/v1/hosts/" + h.Id

	for _, op := range []string{"suspend", "retire", "resume"} {
		if r := e.as(s, "POST", url+"/"+op, map[string]string{"reason": "maintenance"}); r.code != 403 || r.errCode() != "reauth_required" {
			t.Errorf("%s without a fresh confirmation: %d %s", op, r.code, r.body)
		}
	}
	if r := e.as(s, "PUT", url+"/env", map[string]string{"env": "lab"}, ifMatch(`"m1-p1"`)); r.code != 403 || r.errCode() != "reauth_required" {
		t.Errorf("env without confirmation: %d", r.code)
	}
	if r := e.joinGroup(s, h.Id, grp); r.code != 403 || r.errCode() != "reauth_required" {
		t.Errorf("membership without confirmation: %d", r.code)
	}
	if st, env, _, p := e.hostRow(h.Id); st != "pending" || env != "prod" || p != 1 {
		t.Fatal("a refused call changed the host")
	}
	if r := e.reauth(s, alicePW); r.code != 200 {
		t.Fatal("reauth")
	}

	// Reason vocabulary.
	for name, body := range map[string]any{"missing": map[string]string{}, "free text": map[string]string{"reason": "my password is hunter2"}, "empty": map[string]string{"reason": ""}} {
		if r := e.as(s, "POST", url+"/suspend", body); r.code != 422 || r.errCode() != "invalid_request" {
			t.Errorf("suspend reason %s: %d %s", name, r.code, r.body)
		}
	}
	// Resume only from suspended.
	if r := e.as(s, "POST", url+"/resume", nil); r.code != 409 || r.errCode() != "invalid_state" {
		t.Fatalf("resume a pending host: %d %s", r.code, r.body)
	}
	r := e.as(s, "POST", url+"/suspend", map[string]string{"reason": "maintenance"})
	sh := decode[apitypes.Host](t, r)
	if r.code != 200 || sh.State != apitypes.HostStateSuspended || sh.StateReason == nil || *sh.StateReason != apitypes.HostReasonMaintenance || sh.PolicyRev != 2 || sh.MetadataRev != 1 || etag(r) != `"m1-p2"` {
		t.Fatalf("suspend: %d %s", r.code, r.body)
	}
	if r := e.as(s, "POST", url+"/suspend", map[string]string{"reason": "other"}); r.code != 409 || r.errCode() != "invalid_state" {
		t.Fatalf("suspend twice: %d %s", r.code, r.body)
	}
	// A suspended host can still be edited and re-grouped (it is not retired).
	if r := e.as(s, "PATCH", url, map[string]any{"description": "parked"}, ifMatch(`"m1-p2"`)); r.code != 200 {
		t.Fatalf("edit while suspended: %d %s", r.code, r.body)
	}
	r = e.as(s, "POST", url+"/resume", nil)
	rh := decode[apitypes.Host](t, r)
	if r.code != 200 || rh.State != apitypes.HostStatePending || rh.StateReason != nil || rh.PolicyRev != 3 {
		t.Fatalf("resume: %d %s", r.code, r.body)
	}
	// Environment: prod to lab needs the tag, reauth and a real change; same value is a no-op.
	if r := e.as(s, "PUT", url+"/env", map[string]string{"env": "lab"}); r.code != 428 {
		t.Fatalf("env without If-Match: %d", r.code)
	}
	if r := e.as(s, "PUT", url+"/env", map[string]string{"env": "lab"}, ifMatch(`"m1-p3"`)); r.code != 412 {
		t.Fatalf("env with a stale tag (metadata moved): %d %s", r.code, r.body)
	}
	if r := e.as(s, "PUT", url+"/env", map[string]string{"env": "staging"}, ifMatch(`"m2-p3"`)); r.code != 422 {
		t.Fatalf("env vocabulary: %d %s", r.code, r.body)
	}
	r = e.as(s, "PUT", url+"/env", map[string]string{"env": "lab"}, ifMatch(`"m2-p3"`))
	eh := decode[apitypes.Host](t, r)
	if r.code != 200 || eh.Env != apitypes.Lab || eh.PolicyRev != 4 || eh.MetadataRev != 2 {
		t.Fatalf("env change: %d %s", r.code, r.body)
	}
	if r := e.as(s, "PUT", url+"/env", map[string]string{"env": "lab"}, ifMatch(`"m2-p4"`)); r.code != 200 || etag(r) != `"m2-p4"` {
		t.Fatalf("same env: %d %s", r.code, r.body)
	}
	if n := hostAuditCount(e, "host.env_change"); n != 1 {
		t.Fatalf("env audit rows: %d", n)
	}

	// Retire: terminal.
	if r := e.as(s, "POST", url+"/retire", map[string]string{"reason": "nonsense"}); r.code != 422 {
		t.Fatalf("retire reason: %d", r.code)
	}
	if r := e.joinGroup(s, h.Id, grp); r.code != 200 {
		t.Fatalf("join before retire: %d %s", r.code, r.body)
	}
	r = e.as(s, "POST", url+"/retire", map[string]string{"reason": "decommissioned"})
	dead := decode[apitypes.Host](t, r)
	if r.code != 200 || dead.State != apitypes.HostStateRetired || dead.RetiredAt == nil || dead.StateReason == nil || *dead.StateReason != apitypes.HostReasonDecommissioned {
		t.Fatalf("retire: %d %s", r.code, r.body)
	}
	_, _, m0, p0 := e.hostRow(h.Id)
	tag := fmt.Sprintf(`"m%d-p%d"`, m0, p0)
	gr0 := e.groupRevision(grp)
	attempts := map[string]resp{
		"resume":       e.as(s, "POST", url+"/resume", nil),
		"suspend":      e.as(s, "POST", url+"/suspend", map[string]string{"reason": "other"}),
		"retire again": e.as(s, "POST", url+"/retire", map[string]string{"reason": "other"}),
		"patch":        e.as(s, "PATCH", url, map[string]any{"description": "zombie"}, ifMatch(tag)),
		"env":          e.as(s, "PUT", url+"/env", map[string]string{"env": "prod"}, ifMatch(tag)),
		"group add":    e.joinGroup(s, h.Id, e.superGroup("other")),
		"group remove": e.as(s, "DELETE", url+"/groups/"+grp, nil),
	}
	for name, r := range attempts {
		if r.code != 409 || r.errCode() != "host_retired" {
			t.Errorf("%s on a retired host: %d %s", name, r.code, r.body)
		}
	}
	if m, p := func() (int64, int64) { _, _, m, p := e.hostRow(h.Id); return m, p }(); m != m0 || p != p0 || e.groupRevision(grp) != gr0 {
		t.Fatalf("retired host changed: %d/%d, group rev %d -> %d", m, p, gr0, e.groupRevision(grp))
	}
	if st, _, _, _ := e.hostRow(h.Id); st != "retired" {
		t.Fatalf("state: %s", st)
	}
	// The alias stays taken, the card stays readable.
	if r := e.as(s, "POST", "/api/v1/hosts", map[string]any{"alias": "LAB-APP-01", "env": "lab"}); r.code != 409 || r.errCode() != "alias_taken" {
		t.Fatalf("alias of a retired host: %d %s", r.code, r.body)
	}
	if g := decode[apitypes.Host](t, e.getHost(s, h.Id)); g.State != apitypes.HostStateRetired || len(g.Groups) != 1 {
		t.Fatalf("retired card: %+v", g)
	}
	// Audit: each real change wrote one row with typed details; refusals wrote failure rows.
	for _, a := range []string{"host.suspend", "host.resume", "host.env_change", "host.retire", "host.group_add"} {
		if hostAuditCount(e, a) != 1 {
			t.Errorf("%s audit rows: %d", a, hostAuditCount(e, a))
		}
	}
	rows := e.audit("host.retire")
	if !hasAudit(rows, "host.retire", "failure", "host_retired") || !hasAudit(rows, "host.retire", "success", "ok") {
		t.Fatalf("retire audit: %+v", rows)
	}
	for _, row := range rows {
		if row.Result == "success" && !hasAll(row.Details, "decommissioned", "retired", `"from": "pending"`) {
			t.Fatalf("retire details: %s", row.Details)
		}
	}
}

// --- scope --------------------------------------------------------------------------------------

func TestHostVisibilityIsScopedInTheQuery(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g1, g2 := e.superGroup("web"), e.superGroup("db")
	h1, _ := e.newHost(a, "h1-web", "lab")
	h2, _ := e.newHost(a, "h2-db", "lab")
	h3, _ := e.newHost(a, "h3-none", "lab")
	h4, _ := e.newHost(a, "h4-both", "prod")
	for _, j := range [][2]string{{h1.Id, g1}, {h2.Id, g2}, {h4.Id, g1}, {h4.Id, g2}} {
		if r := e.joinGroup(a, j[0], j[1]); r.code != 200 {
			t.Fatalf("join: %d %s", r.code, r.body)
		}
	}
	e.give("bob", "operator", "allow", g1)
	e.give("carol", "viewer", "allow", "")
	b := e.mustLogin("bob", bobPW)
	c := e.mustLogin("carol", carolPW)

	// A group-scoped reader sees only the members of its group, in the list, in pages and on cards.
	if got := aliases(e.hostList(b, "")); strings.Join(got, ",") != "h1-web,h4-both" {
		t.Fatalf("bob list: %v", got)
	}
	if got := e.allAliases(b, 1, ""); strings.Join(got, ",") != "h1-web,h4-both" {
		t.Fatalf("bob pages of one: %v", got)
	}
	if p := e.hostList(b, "?limit=2"); p.NextCursor != nil {
		t.Fatal("no next page: hidden hosts must not produce a cursor")
	}
	if p := e.hostList(b, "?limit=1"); p.NextCursor == nil {
		t.Fatal("a second visible host needs a cursor")
	}
	both := decode[apitypes.Host](t, e.getHost(b, h4.Id))
	if len(both.Groups) != 1 || string(both.Groups[0].Id) != g1 || both.Groups[0].Name != "web" {
		t.Fatalf("bob must see only his own group on a host that is in two: %+v", both.Groups)
	}
	missing := e.getHost(b, uuid0)
	for name, id := range map[string]string{"other group": h2.Id, "no group": h3.Id} {
		r := e.getHost(b, id)
		if r.code != 404 || r.errCode() != "not_found" || !sameShape(r, missing) {
			t.Errorf("card of a hidden host (%s) must look like a missing one: %d %s", name, r.code, r.body)
		}
	}
	if r := e.getHost(b, "not-a-uuid"); r.code != 404 {
		t.Fatalf("malformed id: %d", r.code)
	}
	// Filters cannot reach around the scope.
	if got := aliases(e.hostList(b, "?group_id="+g2)); len(got) != 0 {
		t.Fatalf("filtering by an unreadable group leaked %v", got)
	}
	if got := aliases(e.hostList(b, "?q=h2")); len(got) != 0 {
		t.Fatalf("prefix search leaked %v", got)
	}
	if got := aliases(e.hostList(b, "?env=prod")); strings.Join(got, ",") != "h4-both" {
		t.Fatalf("env filter inside scope: %v", got)
	}
	if got := aliases(e.hostList(b, "?group_id="+g1)); strings.Join(got, ",") != "h1-web,h4-both" {
		t.Fatalf("group filter: %v", got)
	}

	// Global readers see everything, including a host in no group.
	if got := e.allAliases(c, 3, ""); strings.Join(got, ",") != "h1-web,h2-db,h3-none,h4-both" {
		t.Fatalf("carol: %v", got)
	}
	if got := decode[apitypes.Host](t, e.getHost(c, h4.Id)); len(got.Groups) != 2 {
		t.Fatalf("a global reader sees both groups: %+v", got.Groups)
	}

	// A bearer token is intersected with the user's grants: same filtered answers, no mutation.
	tok, _ := e.mkToken(b, bobPW, "ci", 7, "host.read")
	if r := e.cli(tok, "GET", "/api/v1/hosts", nil); r.code != 200 || strings.Join(aliases(decode[apitypes.HostPage](t, r)), ",") != "h1-web,h4-both" {
		t.Fatalf("token list: %d %s", r.code, r.body)
	}
	if r := e.cli(tok, "GET", "/api/v1/hosts/"+h2.Id, nil); r.code != 404 {
		t.Fatalf("token on a hidden host: %d", r.code)
	}
	if r := e.cli(tok, "GET", "/api/v1/hosts/"+h1.Id, nil); r.code != 200 {
		t.Fatalf("token card: %d", r.code)
	}
	noRead, _ := e.mkToken(b, bobPW, "run-only", 7, "run.plan")
	if r := e.cli(noRead, "GET", "/api/v1/hosts", nil); r.code != 403 {
		t.Fatalf("a token without host.read: %d %s", r.code, r.body)
	}

	// Deny wins: a deny of one group hides every host of that group even from a global reader.
	e.give("carol", "viewer", "deny", g1)
	c = e.mustLogin("carol", carolPW)
	if got := e.allAliases(c, 10, ""); strings.Join(got, ",") != "h2-db,h3-none" {
		t.Fatalf("carol with a deny on web: %v", got)
	}
	if r := e.getHost(c, h4.Id); r.code != 404 {
		t.Fatalf("a host in a denied group: %d", r.code)
	}
	if r := e.getHost(c, h1.Id); r.code != 404 {
		t.Fatalf("a host in a denied group: %d", r.code)
	}
	if got := aliases(e.hostList(c, "?group_id="+g1)); len(got) != 0 {
		t.Fatalf("filter by a denied group: %v", got)
	}
	// A global deny hides everything and the list gate answers 403 (nothing readable anywhere).
	e.give("carol", "viewer", "deny", "")
	c = e.mustLogin("carol", carolPW)
	if r := e.as(c, "GET", "/api/v1/hosts", nil); r.code != 403 {
		t.Fatalf("globally denied list: %d %s", r.code, r.body)
	}
	if r := e.getHost(c, h2.Id); r.code != 404 {
		t.Fatalf("globally denied card: %d", r.code)
	}

	// No role: forbidden on the list, not found on a card (nothing readable anywhere).
	d := e.mustLogin("alice", alicePW)
	_ = d
	e.addUser("erin", "erin correct horse battery", false)
	er := e.mustLogin("erin", "erin correct horse battery")
	if r := e.as(er, "GET", "/api/v1/hosts", nil); r.code != 403 {
		t.Fatalf("user without grants, list: %d", r.code)
	}
	if r := e.getHost(er, h1.Id); r.code != 404 {
		t.Fatalf("user without grants, card: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/hosts", nil); r.code != 401 {
		t.Fatalf("anonymous: %d", r.code)
	}
}

func TestAdminWithDenyCannotTouchAHiddenHost(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g1 := e.superGroup("secret")
	h, _ := e.newHost(a, "hidden-01", "lab")
	if r := e.joinGroup(a, h.Id, g1); r.code != 200 {
		t.Fatal(r.code)
	}
	// alice (global admin) additionally gets a deny of host.read on that group (the admin role itself cannot be denied).
	e.give("alice", "viewer", "deny", g1)
	a = e.adminSession()
	url := "/api/v1/hosts/" + h.Id
	missing := e.as(a, "PATCH", "/api/v1/hosts/"+uuid0, map[string]any{"description": "x"}, ifMatch(`"m1-p1"`))
	for name, r := range map[string]resp{
		"patch":   e.as(a, "PATCH", url, map[string]any{"description": "x"}, ifMatch(`"m1-p2"`)),
		"suspend": e.as(a, "POST", url+"/suspend", map[string]string{"reason": "other"}),
		"retire":  e.as(a, "POST", url+"/retire", map[string]string{"reason": "other"}),
		"env":     e.as(a, "PUT", url+"/env", map[string]string{"env": "prod"}, ifMatch(`"m1-p2"`)),
		"remove":  e.as(a, "DELETE", url+"/groups/"+g1, nil),
		"get":     e.getHost(a, h.Id),
	} {
		if r.code != 404 || !sameShape(r, e.getHost(a, uuid0)) {
			t.Errorf("%s on a host the actor may not read: %d %s", name, r.code, r.body)
		}
	}
	_ = missing
	if st, env, m, p := e.hostRow(h.Id); st != "pending" || env != "lab" || m != 1 || p != 2 {
		t.Fatalf("the hidden host changed: %s %s %d %d", st, env, m, p)
	}
}

// --- permissions ------------------------------------------------------------------------------------

func TestHostMutationsNeedTheRightPermission(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g := e.superGroup("ops")
	h, _ := e.newHost(a, "perm-01", "lab")
	e.give("bob", "viewer", "allow", "")
	e.give("carol", "admin", "allow", g) // a group-scoped admin: enrollment.manage and rbac.manage are global-only
	e.addUser("dora", "dora correct horse battery", false)
	e.give("dora", "operator", "allow", "")
	e.addUser("fred", "fred correct horse battery", false)
	e.give("fred", "approver", "allow", "")
	users := map[string]string{"bob": bobPW, "carol": carolPW, "dora": "dora correct horse battery", "fred": "fred correct horse battery"}
	url := "/api/v1/hosts/" + h.Id
	before := e.count(`SELECT (SELECT count(*) FROM sakuraops.hosts) + (SELECT count(*) FROM sakuraops.host_group_members) + (SELECT count(*) FROM sakuraops.host_tags)`)
	_, _, m0, p0 := e.hostRow(h.Id)
	for u, pw := range users {
		s := e.mustLogin(u, pw)
		if r := e.reauth(s, pw); r.code != 200 {
			t.Fatalf("reauth %s", u)
		}
		for name, r := range map[string]resp{
			"create":  e.as(s, "POST", "/api/v1/hosts", map[string]any{"alias": "nope-" + u, "env": "lab"}),
			"patch":   e.as(s, "PATCH", url, map[string]any{"description": "x"}, ifMatch(`"m1-p1"`)),
			"env":     e.as(s, "PUT", url+"/env", map[string]string{"env": "prod"}, ifMatch(`"m1-p1"`)),
			"suspend": e.as(s, "POST", url+"/suspend", map[string]string{"reason": "other"}),
			"resume":  e.as(s, "POST", url+"/resume", nil),
			"retire":  e.as(s, "POST", url+"/retire", map[string]string{"reason": "other"}),
			"join":    e.joinGroup(s, h.Id, g),
			"leave":   e.as(s, "DELETE", url+"/groups/"+g, nil),
		} {
			if r.code != 403 || r.errCode() != "forbidden" {
				t.Errorf("%s as %s: %d %s", name, u, r.code, r.body)
			}
		}
	}
	if after := e.count(`SELECT (SELECT count(*) FROM sakuraops.hosts) + (SELECT count(*) FROM sakuraops.host_group_members) + (SELECT count(*) FROM sakuraops.host_tags)`); after != before {
		t.Fatalf("a refused mutation changed state: %d -> %d", before, after)
	}
	if _, _, m, p := e.hostRow(h.Id); m != m0 || p != p0 {
		t.Fatal("revisions moved")
	}
	if n := e.denials(); n < 20 {
		t.Fatalf("refusals must be audited: %d", n)
	}
	// The administrator needs the second factor for each of the sensitive classes, separately:
	// enrollment.manage alone cannot change membership.
	e.addUser("gus", "gus correct horse battery", false)
	e.give("gus", "admin", "allow", "")
	// Admin has both global-only permissions, so build an enrollment-only case by denying nothing:
	// membership needs rbac.manage, covered by the matrix above. Confirm that gus can do both.
	gs := e.mustLogin("gus", "gus correct horse battery")
	e.reauth(gs, "gus correct horse battery")
	if r := e.joinGroup(gs, h.Id, g); r.code != 200 {
		t.Fatalf("admin join: %d %s", r.code, r.body)
	}
}

func TestHostCSRFOriginAndTokens(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	h, _ := e.newHost(a, "csrf-01", "lab")
	g := e.superGroup("g")
	url := "/api/v1/hosts/" + h.Id
	calls := []struct {
		method, path string
		body         any
		hdr          []reqOpt
	}{
		{"POST", "/api/v1/hosts", map[string]any{"alias": "x1", "env": "lab"}, nil},
		{"PATCH", url, map[string]any{"description": "x"}, []reqOpt{ifMatch(`"m1-p1"`)}},
		{"PUT", url + "/env", map[string]string{"env": "prod"}, []reqOpt{ifMatch(`"m1-p1"`)}},
		{"POST", url + "/suspend", map[string]string{"reason": "other"}, nil},
		{"POST", url + "/resume", nil, nil},
		{"POST", url + "/retire", map[string]string{"reason": "other"}, nil},
		{"PUT", url + "/groups/" + g, nil, nil},
		{"DELETE", url + "/groups/" + g, nil, nil},
	}
	for _, c := range calls {
		name := c.method + " " + c.path
		if r := e.as(a, c.method, c.path, c.body, append([]reqOpt{withHeader("X-CSRF-Token", "bad")}, c.hdr...)...); r.code != 403 || r.errCode() != "csrf_invalid" {
			t.Errorf("%s bad CSRF: %d %s", name, r.code, r.body)
		}
		if r := e.as(a, c.method, c.path, c.body, append([]reqOpt{withoutHeader("X-CSRF-Token")}, c.hdr...)...); r.code != 403 || r.errCode() != "csrf_invalid" {
			t.Errorf("%s no CSRF: %d %s", name, r.code, r.body)
		}
		if r := e.as(a, c.method, c.path, c.body, append([]reqOpt{withHeader("Origin", "https://evil.example.test")}, c.hdr...)...); r.code != 403 || r.errCode() != "origin_forbidden" {
			t.Errorf("%s foreign origin: %d %s", name, r.code, r.body)
		}
		if r := e.do(c.method, c.path, c.body, c.hdr...); r.code != 401 {
			t.Errorf("%s anonymous: %d", name, r.code)
		}
	}
	// A token, even one that holds host.read and belongs to the administrator, cannot mutate.
	tok, _ := e.mkToken(a, alicePW, "ci", 7, "host.read")
	for _, c := range calls {
		if r := e.cli(tok, c.method, c.path, c.body, c.hdr...); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("%s %s with a token: %d %s", c.method, c.path, r.code, r.body)
		}
	}
	if st, env, m, p := e.hostRow(h.Id); st != "pending" || env != "lab" || m != 1 || p != 1 {
		t.Fatal("a refused call changed the host")
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.hosts`); n != 1 {
		t.Fatalf("hosts: %d", n)
	}
	if r := e.as(a, "GET", "/api/v1/hosts", nil, withHeader("Origin", "https://evil.example.test")); r.code != 200 {
		t.Fatalf("reads need no origin proof beyond the session: %d", r.code)
	}
}

// --- membership -----------------------------------------------------------------------------------------

func TestHostMembershipBumpsRevisionsAndVisibility(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g1, g2 := e.superGroup("web"), e.superGroup("db")
	h, _ := e.newHost(a, "member-01", "lab")
	e.give("bob", "operator", "allow", g1)
	b := e.mustLogin("bob", bobPW)
	if r := e.getHost(b, h.Id); r.code != 404 {
		t.Fatalf("a host in no group is invisible to a group reader: %d", r.code)
	}
	gr1, gr2 := e.groupRevision(g1), e.groupRevision(g2)
	r := e.joinGroup(a, h.Id, g1)
	j := decode[apitypes.Host](t, r)
	if r.code != 200 || j.PolicyRev != 2 || j.MetadataRev != 1 || len(j.Groups) != 1 || e.groupRevision(g1) != gr1+1 || e.groupRevision(g2) != gr2 || etag(r) != `"m1-p2"` {
		t.Fatalf("join: %d %s (group rev %d)", r.code, r.body, e.groupRevision(g1))
	}
	if r := e.getHost(b, h.Id); r.code != 200 {
		t.Fatalf("the member is now visible to its group: %d", r.code)
	}
	// Idempotent: a second PUT changes nothing and writes nothing.
	if r := e.joinGroup(a, h.Id, g1); r.code != 200 || etag(r) != `"m1-p2"` || e.groupRevision(g1) != gr1+1 || hostAuditCount(e, "host.group_add") != 1 {
		t.Fatalf("repeat join: %d %s", r.code, r.body)
	}
	if r := e.joinGroup(a, h.Id, g2); r.code != 200 {
		t.Fatal(r.code)
	}
	if got := decode[apitypes.Host](t, e.getHost(b, h.Id)); len(got.Groups) != 1 {
		t.Fatalf("bob must not learn about the second group: %+v", got.Groups)
	}
	// Leave.
	r = e.as(a, "DELETE", "/api/v1/hosts/"+h.Id+"/groups/"+g1, nil)
	l := decode[apitypes.Host](t, r)
	if r.code != 200 || l.PolicyRev != 4 || e.groupRevision(g1) != gr1+2 || len(l.Groups) != 1 {
		t.Fatalf("leave: %d %s", r.code, r.body)
	}
	if r := e.getHost(b, h.Id); r.code != 404 {
		t.Fatalf("after leaving the host disappears for the group reader: %d", r.code)
	}
	// Not a member, unknown group, malformed ids.
	for name, r := range map[string]resp{
		"leave non-member": e.as(a, "DELETE", "/api/v1/hosts/"+h.Id+"/groups/"+g1, nil),
		"unknown group":    e.joinGroup(a, h.Id, uuid0),
		"bad group id":     e.joinGroup(a, h.Id, "nope"),
		"unknown host":     e.joinGroup(a, uuid0, g1),
		"bad host id":      e.joinGroup(a, "nope", g1),
		"upper-case id":    e.joinGroup(a, strings.ToUpper(h.Id), g1),
	} {
		if r.code != 404 || r.errCode() != "not_found" {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	rows := e.audit("host.group_add", "host.group_remove")
	if !hasAudit(rows, "host.group_remove", "success", "ok") || !hasAudit(rows, "host.group_add", "success", "ok") || !hasAudit(rows, "host.group_remove", "failure", "not_found") {
		t.Fatalf("audit: %+v", rows)
	}
	if !hasAll(rows[0].Details, `"host_id"`, `"group_id"`, `"group_revision"`, `"policy_rev"`) {
		t.Fatalf("details: %s", rows[0].Details)
	}
	// The policy_rev bump also changes the ETag, so a stale metadata edit is refused after a membership change.
	if r := e.as(a, "PATCH", "/api/v1/hosts/"+h.Id, map[string]any{"description": "x"}, ifMatch(`"m1-p2"`)); r.code != 412 {
		t.Fatalf("stale after membership change: %d", r.code)
	}
}

// --- list, filters, pagination ---------------------------------------------------------------------------

func TestHostListFiltersAndPagination(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g := e.superGroup("g")
	names := []string{"p-e", "P-b", "p-d", "p-a", "P-C", "q-z"}
	ids := map[string]string{}
	for _, n := range names {
		tags := []string{}
		if strings.HasPrefix(strings.ToLower(n), "p-") {
			tags = append(tags, "pool")
		}
		h, _ := e.newHost(a, n, map[bool]string{true: "prod", false: "lab"}[n == "p-d"], tags...)
		ids[n] = h.Id
	}
	if r := e.as(a, "POST", "/api/v1/hosts/"+ids["p-a"]+"/suspend", map[string]string{"reason": "other"}); r.code != 200 {
		t.Fatal(r.code, string(r.body))
	}
	if r := e.joinGroup(a, ids["P-b"], g); r.code != 200 {
		t.Fatal(r.code)
	}
	want := "p-a,P-b,P-C,p-d,p-e,q-z" // by lower-cased alias, display case preserved
	for _, limit := range []int{1, 2, 4, 200} {
		if got := e.allAliases(a, limit, ""); strings.Join(got, ",") != want {
			t.Errorf("limit %d: %v", limit, got)
		}
	}
	for q, w := range map[string]string{
		"?state=suspended":                    "p-a",
		"?state=pending":                      "P-b,P-C,p-d,p-e,q-z",
		"?state=retired":                      "",
		"?env=prod":                           "p-d",
		"?tag=pool":                           "p-a,P-b,P-C,p-d,p-e",
		"?tag=POOL":                           "p-a,P-b,P-C,p-d,p-e",
		"?tag=other":                          "",
		"?q=P-":                               "p-a,P-b,P-C,p-d,p-e",
		"?q=p-b":                              "P-b",
		"?q=zz":                               "",
		"?group_id=" + g:                      "P-b",
		"?env=lab&tag=pool&state=pending&q=p": "P-b,P-C,p-e",
	} {
		if got := strings.Join(aliases(e.hostList(a, q)), ","); got != w {
			t.Errorf("%s: %q, want %q", q, got, w)
		}
	}
	for _, q := range []string{"?state=bogus", "?env=dev", "?group_id=nope", "?group_id=" + strings.ToUpper(g), "?tag=Bad%20Tag", "?q=%25", "?q=a_b", "?q=-x", "?limit=0", "?limit=201", "?limit=x", "?cursor=@@@", "?cursor=" + url.QueryEscape("AAAA"), "?%zz"} {
		if r := e.as(a, "GET", "/api/v1/hosts"+q, nil); r.code != 400 {
			t.Errorf("%s: %d %s", q, r.code, r.body)
		}
	}
	if r := e.as(a, "GET", "/api/v1/hosts?cursor="+strings.Repeat("A", 300), nil); r.code != 400 || r.errCode() != "bad_cursor" {
		t.Errorf("long cursor: %d %s", r.code, r.body)
	}
	// Only GET and POST on the collection; the card has GET and PATCH.
	if r := e.as(a, "DELETE", "/api/v1/hosts/"+ids["q-z"], nil); r.code != 405 || r.hdr.Get("Allow") != "GET, PATCH" {
		t.Errorf("a host cannot be deleted: %d %q", r.code, r.hdr.Get("Allow"))
	}
	if r := e.as(a, "PUT", "/api/v1/hosts", map[string]string{}); r.code != 405 {
		t.Errorf("PUT collection: %d", r.code)
	}
}

// --- recheck, fail closed, concurrency --------------------------------------------------------------------

func TestHostMutationRecheckInTransaction(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	h, _ := e.newHost(a, "recheck-01", "lab")
	st := openApp(t, e.c, e.db)
	svc, err := hosts.New(st, hosts.Config{Now: e.clock.Now}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sess, err := e.svc.Authenticate(ctx, a.token)
	if err != nil {
		t.Fatal(err)
	}
	actor := admin.Actor{UserID: sess.UserID, SessionID: sess.ID, Revision: sess.Revision}
	var den *admin.DeniedError
	create := func(alias string) error { _, err := svc.Create(ctx, actor, alias, "", "lab", nil); return err }
	if err := create("rc-ok"); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	stale := actor
	stale.Revision--
	if _, err := svc.Create(ctx, stale, "rc-stale", "", "lab", nil); !asDenied(err, &den) || den.Decision.Code != "stale_revision" {
		t.Fatalf("stale revision: %v", err)
	}
	// Reauth-gated operations: the window passes between the middleware and the transaction.
	e.advance(6 * time.Minute)
	if _, err := svc.Suspend(ctx, actor, h.Id, "other"); err != admin.ErrReauthRequired {
		t.Fatalf("expired confirmation: %v", err)
	}
	if err := create("rc-no-reauth-needed"); err != nil {
		t.Fatalf("create needs no confirmation: %v", err)
	}
	// The grant vanishes without a revision change: the engine refuses.
	su := e.c.superConn(t, e.db)
	if _, err := su.Exec(ctx, `UPDATE sakuraops.user_role_grants SET revoked_at = now(), revoked_by = user_id WHERE role = 'admin'`); err != nil {
		t.Fatal(err)
	}
	if err := create("rc-revoked"); !asDenied(err, &den) || den.Decision.Code != "no_grant" {
		t.Fatalf("revoked grant: %v", err)
	}
	// Failure rows are written for policy refusals, with the fixed code and no request values.
	// stale_revision is forensic (an individual row); no_grant is a routine refusal (counted, not listed).
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'host.create' AND result = 'failure' AND code = 'stale_revision'`); n != 1 {
		t.Fatalf("failure audit rows: %d", n)
	}
	if n := e.count(`SELECT COALESCE(sum(count), 0) FROM sakuraops.audit_denied_buckets WHERE action = 'host.create' AND code = 'no_grant'`); n != 1 {
		t.Fatalf("counted refusals: %d", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE details::text LIKE '%rc-revoked%' OR details::text LIKE '%rc-stale%'`); n != 0 {
		t.Fatal("request values must not reach failure rows")
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.hosts WHERE alias_norm LIKE 'rc-%'`); n != 2 {
		t.Fatalf("only the entitled calls may create hosts: %d", n)
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.user_role_grants SET revoked_at = NULL, revoked_by = NULL WHERE role = 'admin'`); err != nil {
		t.Fatal(err)
	}
	// A revoked session and a disabled actor are refused as well.
	if _, err := su.Exec(ctx, `UPDATE sakuraops.sessions SET revoked_at = now(), revoke_reason = 'logout'`); err != nil {
		t.Fatal(err)
	}
	if err := create("rc-session"); !asDenied(err, &den) {
		t.Fatalf("revoked session: %v", err)
	}
	// Token-style actor without a session id cannot mutate.
	if _, err := svc.Create(ctx, admin.Actor{UserID: sess.UserID, Revision: sess.Revision}, "rc-nosession", "", "lab", nil); !asDenied(err, &den) {
		t.Fatalf("no session: %v", err)
	}
}

func TestHostAuditFailureFailsTheMutationClosed(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g := e.superGroup("g")
	h, _ := e.newHost(a, "audit-01", "lab")
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `REVOKE INSERT ON sakuraops.audit_events FROM sakuraops_app`); err != nil {
		t.Fatal(err)
	}
	url := "/api/v1/hosts/" + h.Id
	gr := e.groupRevision(g)
	for name, r := range map[string]resp{
		"create":  e.as(a, "POST", "/api/v1/hosts", map[string]any{"alias": "ghost-01", "env": "lab", "tags": []string{"x"}}),
		"patch":   e.as(a, "PATCH", url, map[string]any{"description": "x", "tags": []string{"y"}}, ifMatch(`"m1-p1"`)),
		"env":     e.as(a, "PUT", url+"/env", map[string]string{"env": "prod"}, ifMatch(`"m1-p1"`)),
		"suspend": e.as(a, "POST", url+"/suspend", map[string]string{"reason": "other"}),
		"retire":  e.as(a, "POST", url+"/retire", map[string]string{"reason": "other"}),
		"join":    e.joinGroup(a, h.Id, g),
	} {
		if r.code != 503 {
			t.Errorf("%s with a broken audit: %d %s", name, r.code, r.body)
		}
	}
	if st, env, m, p := e.hostRow(h.Id); st != "pending" || env != "lab" || m != 1 || p != 1 {
		t.Fatalf("a mutation committed without its audit row: %s %s %d %d", st, env, m, p)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.hosts WHERE alias_norm = 'ghost-01'`) + e.count(`SELECT count(*) FROM sakuraops.host_tags`) +
		e.count(`SELECT count(*) FROM sakuraops.host_group_members`); n != 0 || e.groupRevision(g) != gr {
		t.Fatal("partial writes survived the rollback")
	}
}

func TestHostConcurrentMutationsAreSerialised(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g := e.superGroup("g")
	run := func(n int, f func(i int) resp) map[int]int {
		var wg sync.WaitGroup
		var mu sync.Mutex
		codes := map[int]int{}
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				r := f(i)
				mu.Lock()
				codes[r.code]++
				mu.Unlock()
			}(i)
		}
		wg.Wait()
		return codes
	}
	// The same alias, different spelling: exactly one wins.
	codes := run(8, func(i int) resp {
		return e.as(a, "POST", "/api/v1/hosts", map[string]any{"alias": []string{"Race-1", "race-1", "RACE-1", "rAcE-1"}[i%4], "env": "lab"})
	})
	if codes[201] != 1 || codes[409] != 7 {
		t.Fatalf("concurrent create: %v", codes)
	}
	h := decode[apitypes.HostPage](t, e.as(a, "GET", "/api/v1/hosts", nil)).Items[0]
	url := "/api/v1/hosts/" + h.Id
	// The same If-Match: exactly one wins, the rest see 412.
	codes = run(8, func(i int) resp {
		return e.as(a, "PATCH", url, map[string]any{"description": fmt.Sprintf("writer %d", i)}, ifMatch(`"m1-p1"`))
	})
	if codes[200] != 1 || codes[412] != 7 {
		t.Fatalf("concurrent patch: %v", codes)
	}
	if _, _, m, _ := e.hostRow(h.Id); m != 2 {
		t.Fatalf("metadata_rev: %d", m)
	}
	// Racing joins of one pair: one change, one bump, one audit row.
	gr := e.groupRevision(g)
	codes = run(8, func(i int) resp { return e.joinGroup(a, h.Id, g) })
	if codes[200] != 8 || e.groupRevision(g) != gr+1 || hostAuditCount(e, "host.group_add") != 1 {
		t.Fatalf("concurrent join: %v rev %d audit %d", codes, e.groupRevision(g), hostAuditCount(e, "host.group_add"))
	}
	if _, _, _, p := e.hostRow(h.Id); p != 2 {
		t.Fatalf("policy_rev: %d", p)
	}
	// Racing lifecycle calls: one suspend, the rest refused; retire after wins and is final.
	codes = run(6, func(i int) resp { return e.as(a, "POST", url+"/suspend", map[string]string{"reason": "other"}) })
	if codes[200] != 1 || codes[409] != 5 {
		t.Fatalf("concurrent suspend: %v", codes)
	}
	codes = run(6, func(i int) resp {
		if i%2 == 0 {
			return e.as(a, "POST", url+"/retire", map[string]string{"reason": "other"})
		}
		return e.as(a, "POST", url+"/resume", nil)
	})
	st, _, _, _ := e.hostRow(h.Id)
	if codes[200] < 1 || (st != "retired" && st != "pending") {
		t.Fatalf("mixed lifecycle: %v state %s", codes, st)
	}
	if st == "retired" {
		if r := e.as(a, "POST", url+"/resume", nil); r.code != 409 {
			t.Fatalf("retired stays retired: %d", r.code)
		}
	}
	// The audit has exactly one success row per real policy change: policy_rev started at 1.
	_, _, _, p := e.hostRow(h.Id)
	var policyChanges int
	for _, act := range []string{"host.suspend", "host.resume", "host.retire", "host.group_add"} {
		policyChanges += hostAuditCount(e, act)
	}
	if int(p-1) != policyChanges {
		t.Fatalf("policy_rev %d but %d audited policy changes", p, policyChanges)
	}
}

func TestRouteTableHostsMutationsAreSessionOnly(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	var n int
	for _, rt := range httpserver.Routes(e.h) {
		if !strings.HasPrefix(rt.Pattern, "/api/v1/hosts") {
			continue
		}
		n++
		if rt.Mutating() && rt.Requirement.Token {
			t.Errorf("%s %s accepts tokens", rt.Method, rt.Pattern)
		}
		if !rt.Mutating() && !rt.Requirement.Token {
			t.Errorf("%s %s: reads are meant to be available to host.read tokens", rt.Method, rt.Pattern)
		}
	}
	if n != 16 { // NEXT-017a added POST .../agent-identity and GET .../agent; NEXT-022 added GET .../facts; NEXT-030 added GET .../resources
		t.Fatalf("host routes: %d", n)
	}
}
