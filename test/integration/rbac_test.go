//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
)

func TestMigration00003UpgradeKeepsAdmins(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 2)).Up(ctx); err != nil || len(applied) != 2 {
		t.Fatalf("up to 2: %v %v", applied, err)
	}
	su := c.superConn(t, db)
	for _, q := range []string{
		`INSERT INTO sakuraops.users (username, username_norm, is_admin) VALUES ('Alice', 'alice', true), ('bob', 'bob', false), ('Dora', 'dora', true)`,
	} {
		if _, err := su.Exec(ctx, q); err != nil {
			t.Fatal(describe(err))
		}
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 3)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 3 {
		t.Fatalf("upgrade must apply only 00003: %v %v", applied, err)
	}
	rows, err := su.Query(ctx, `SELECT u.username_norm, g.role, g.effect, g.group_id IS NULL FROM sakuraops.user_role_grants g JOIN sakuraops.users u ON u.id = g.user_id ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for rows.Next() {
		var n, r, e string
		var global bool
		if err := rows.Scan(&n, &r, &e, &global); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s/%s/%s/%v", n, r, e, global))
	}
	rows.Close()
	if strings.Join(got, ",") != "alice/admin/allow/true,dora/admin/allow/true" {
		t.Fatalf("migrated grants: %v", got)
	}
	var cols int
	if err := su.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_schema='sakuraops' AND table_name='users' AND column_name='is_admin'`).Scan(&cols); err != nil || cols != 0 {
		t.Fatalf("is_admin still exists: %d %v", cols, err)
	}
	var roles int
	if err := su.QueryRow(ctx, `SELECT count(*) FROM sakuraops.roles`).Scan(&roles); err != nil || roles != 5 {
		t.Fatalf("roles: %d %v", roles, err)
	}

	// Constraints and the runtime role's privileges.
	var gid string
	if err := su.QueryRow(ctx, `INSERT INTO sakuraops.host_groups (name, name_norm) VALUES ('Prod', 'prod') RETURNING id::text`).Scan(&gid); err != nil {
		t.Fatal(err)
	}
	checks := map[string]string{
		"unknown role":      `INSERT INTO sakuraops.user_role_grants (user_id, role) SELECT id, 'root' FROM sakuraops.users LIMIT 1`,
		"deny admin":        `INSERT INTO sakuraops.user_role_grants (user_id, role, effect, group_id) SELECT id, 'admin', 'deny', NULL FROM sakuraops.users LIMIT 1`,
		"duplicate active":  `INSERT INTO sakuraops.user_role_grants (user_id, role) SELECT id, 'admin' FROM sakuraops.users WHERE username_norm = 'alice'`,
		"bad group name":    `INSERT INTO sakuraops.host_groups (name, name_norm) VALUES ('bad name', 'bad name')`,
		"unknown audit act": `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'made.up', 'success', 'x')`,
		"huge audit detail": `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, details) VALUES (now(), 'role.grant', 'success', 'x', jsonb_build_object('a', repeat('x', 2000)))`,
	}
	for name, q := range checks {
		if _, err := su.Exec(ctx, q); pgCode(err) != "23514" && pgCode(err) != "23503" && pgCode(err) != "23505" {
			t.Errorf("%s: constraint did not hold: %v", name, err)
		}
	}
	app := mustConnect(t, c.appDSN(db))
	for name, q := range map[string]string{
		"delete grants":  `DELETE FROM sakuraops.user_role_grants`,
		"rewrite role":   `UPDATE sakuraops.user_role_grants SET role = 'viewer'`,
		"rewrite effect": `UPDATE sakuraops.user_role_grants SET effect = 'allow'`,
		"edit roles":     `UPDATE sakuraops.roles SET description = 'x'`,
		"insert roles":   `INSERT INTO sakuraops.roles (name, description) VALUES ('viewer', 'x')`,
		"rename group":   `UPDATE sakuraops.host_groups SET name = 'x'`,
		"delete group":   `DELETE FROM sakuraops.host_groups`,
		"rename user":    `UPDATE sakuraops.users SET username = 'x'`,
		"delete user":    `DELETE FROM sakuraops.users`,
	} {
		if _, err := app.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("%s: want insufficient_privilege, got %v", name, err)
		}
	}
	for name, q := range map[string]string{
		"bump group revision": `UPDATE sakuraops.host_groups SET revision = revision + 1`,
		"disable user":        `UPDATE sakuraops.users SET disabled = true, revision = revision + 1`,
		"revoke grant":        `UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE role = 'admin'`,
	} {
		if _, err := app.Exec(ctx, q); err != nil {
			t.Errorf("%s must be allowed: %s", name, describe(err))
		}
	}
}

func TestSessionShowsRolesAndPermissions(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	g := e.superGroup("web")
	e.give("bob", "operator", "allow", g)
	a := e.mustLogin("alice", alicePW)
	got := decode[apitypes.AuthSession](t, e.sessionGET(a))
	if !got.User.IsAdmin || len(got.User.Grants) != 1 || got.User.Grants[0].Role != "admin" || got.User.Grants[0].Scope.Type != "global" ||
		got.User.Grants[0].Scope.GroupId != nil || got.ReauthExpiresAt != nil {
		t.Fatalf("alice: %+v", got)
	}
	has := func(ps []apitypes.Permission, p string) bool {
		for _, x := range ps {
			if string(x) == p {
				return true
			}
		}
		return false
	}
	if !has(got.User.Permissions.Global, "rbac.manage") || has(got.User.Permissions.Global, "run.plan") {
		t.Fatalf("alice permissions: %v", got.User.Permissions.Global)
	}
	b := e.mustLogin("bob", bobPW)
	raw := e.sessionGET(b)
	if !hasAll(string(raw.body), `"global":[]`) || !hasAll(string(raw.body), `"is_admin":false`) {
		t.Fatalf("bob: %s", raw.body)
	}
	bob := decode[apitypes.AuthSession](t, raw)
	if len(bob.User.Permissions.Groups) != 1 || string(bob.User.Permissions.Groups[0].GroupId) != g ||
		!has(bob.User.Permissions.Groups[0].Permissions, "run.plan") || has(bob.User.Permissions.Groups[0].Permissions, "run.approve") {
		t.Fatalf("bob permissions: %+v", bob.User.Permissions)
	}
	carol := e.mustLogin("carol", carolPW)
	if !hasAll(string(e.sessionGET(carol).body), `"grants":[]`, `"groups":[]`) {
		t.Fatal("a user without roles must show empty arrays, not null")
	}
}

func TestReauthFlow(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	s := e.mustLogin("alice", alicePW)
	body := map[string]string{"username": "dave", "password": "dave correct horse battery"}
	if r := e.as(s, "POST", "/api/v1/users", body); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("no reauth yet: %d %s", r.code, r.body)
	}
	// Reads do not need it.
	if r := e.as(s, "GET", "/api/v1/users", nil); r.code != 200 {
		t.Fatalf("list without reauth: %d %s", r.code, r.body)
	}
	if r := e.reauth(s, "wrong wrong wrong wrong"); r.code != 403 || r.errCode() != "reauth_failed" {
		t.Fatalf("wrong password: %d %s", r.code, r.body)
	}
	if r := e.as(s, "POST", "/api/v1/users", body); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("a failed confirmation must not unlock: %d", r.code)
	}
	r := e.reauth(s, alicePW)
	if r.code != 200 || !hasAll(string(r.body), "reauth_expires_at") {
		t.Fatalf("reauth: %d %s", r.code, r.body)
	}
	if g := decode[apitypes.AuthSession](t, e.sessionGET(s)); g.ReauthExpiresAt == nil {
		t.Fatal("session must show the reauth deadline")
	}
	if r := e.as(s, "POST", "/api/v1/users", body); r.code != 201 {
		t.Fatalf("create after reauth: %d %s", r.code, r.body)
	}
	e.advance(4*time.Minute + 50*time.Second)
	if r := e.as(s, "POST", "/api/v1/users", map[string]string{"username": "erin", "password": "erin correct horse battery"}); r.code != 201 {
		t.Fatalf("still inside the window: %d %s", r.code, r.body)
	}
	e.advance(20 * time.Second)
	if r := e.as(s, "POST", "/api/v1/users", map[string]string{"username": "fred", "password": "fred correct horse battery"}); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("window must expire: %d %s", r.code, r.body)
	}
	if g := decode[apitypes.AuthSession](t, e.sessionGET(s)); g.ReauthExpiresAt != nil {
		t.Fatal("expired confirmation still shown")
	}
	// Reauth is bound to the session: another session of the same user is not unlocked.
	if r := e.reauth(s, alicePW); r.code != 200 {
		t.Fatal("reauth again")
	}
	s2 := e.mustLogin("alice", alicePW)
	if r := e.as(s2, "POST", "/api/v1/users", map[string]string{"username": "fred", "password": "fred correct horse battery"}); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("reauth leaked to another session: %d", r.code)
	}
	// Reauth needs a session, CSRF and origin like any mutation.
	if r := e.do("POST", "/api/v1/auth/reauth", map[string]string{"password": alicePW}); r.code != 401 {
		t.Fatalf("anonymous reauth: %d", r.code)
	}
	if r := e.as(s, "POST", "/api/v1/auth/reauth", map[string]string{"password": alicePW}, withHeader("X-CSRF-Token", "bad")); r.code != 403 || r.errCode() != "csrf_invalid" {
		t.Fatalf("reauth csrf: %d %s", r.code, r.body)
	}
	if r := e.as(s, "POST", "/api/v1/auth/reauth", map[string]string{"password": alicePW}, withHeader("Origin", "https://evil.example.test")); r.code != 403 || r.errCode() != "origin_forbidden" {
		t.Fatalf("reauth origin: %d %s", r.code, r.body)
	}
	// The reauth outcome is audited, never with a password.
	rows := e.audit("auth.reauth")
	if !hasAudit(rows, "auth.reauth", "failure", "invalid_credentials") || !hasAudit(rows, "auth.reauth", "success", "ok") {
		t.Fatalf("audit: %+v", rows)
	}
}

func TestReauthSharesTheThrottle(t *testing.T) {
	e := newRBACEnv(t, authOpts{throttle: auth.ThrottleConfig{UserThreshold: 3, AddrThreshold: 50, Base: time.Minute, Max: time.Hour, Decay: time.Hour}})
	s := e.mustLogin("alice", alicePW)
	for i := 0; i < 3; i++ {
		if r := e.reauth(s, "wrong wrong wrong wrong"); r.code != 403 {
			t.Fatalf("attempt %d: %d", i, r.code)
		}
	}
	r := e.reauth(s, alicePW)
	if r.code != 429 || r.hdr.Get("Retry-After") == "" || r.errCode() != "login_throttled" {
		t.Fatalf("stolen-session password guessing must be throttled, even with the right password: %d %s", r.code, r.body)
	}
}

func TestAdminAPIRequiresAdmin(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	g := e.superGroup("web")
	e.give("bob", "operator", "allow", "") // global operator
	e.give("carol", "admin", "allow", g)   // group-scoped admin: no global-only permission
	e.addUser("viewer", "viewer correct horse b", false)
	e.give("viewer", "viewer", "allow", "")
	uid := e.userID("bob")
	routes := []struct{ m, p string }{
		{"GET", "/api/v1/users"}, {"POST", "/api/v1/users"}, {"PATCH", "/api/v1/users/" + uid},
		{"POST", "/api/v1/users/" + uid + "/unlock"}, {"GET", "/api/v1/users/" + uid + "/grants"},
		{"POST", "/api/v1/users/" + uid + "/grants"}, {"DELETE", "/api/v1/users/" + uid + "/grants/" + uid}, {"POST", "/api/v1/groups"},
	}
	for _, who := range []struct{ name, pw string }{{"bob", bobPW}, {"carol", carolPW}, {"viewer", "viewer correct horse b"}} {
		s := e.mustLogin(who.name, who.pw)
		if who.name != "viewer" {
			s = e.mustLogin(who.name, who.pw)
		}
		e.reauth(s, who.pw) // even a fresh confirmation does not make a non-admin an admin
		for _, rt := range routes {
			if r := e.as(s, rt.m, rt.p, map[string]any{}); r.code != 403 || r.errCode() != "forbidden" {
				t.Errorf("%s %s %s: %d %s", who.name, rt.m, rt.p, r.code, r.body)
			}
		}
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.users`); n != 4 {
		t.Fatalf("a refused request created a user: %d", n)
	}
	// Anonymous: 401; missing CSRF: 403 csrf_invalid; every refusal of a mutation is audited as authz.denied.
	for _, rt := range routes {
		if r := e.do(rt.m, rt.p, nil); r.code != 401 {
			t.Errorf("anonymous %s %s: %d", rt.m, rt.p, r.code)
		}
	}
	a := e.adminSession()
	if r := e.do("POST", "/api/v1/users", map[string]string{"username": "x1", "password": "x1 correct horse battery"}, withToken(e.cookieName(), a.token)); r.code != 403 || r.errCode() != "csrf_invalid" {
		t.Fatalf("admin without csrf: %d %s", r.code, r.body)
	}
	if r := e.as(a, "POST", "/api/v1/users", map[string]string{"username": "x1", "password": "x1 correct horse battery"}, withHeader("Origin", "https://evil.example.test")); r.code != 403 || r.errCode() != "origin_forbidden" {
		t.Fatalf("admin cross-origin: %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT COALESCE(sum(count), 0) FROM sakuraops.audit_denied_buckets WHERE action = 'authz.denied' AND code = 'no_grant'`); n < 1 {
		t.Fatalf("denials are not counted: %d", n)
	}
}

func TestCreateUserAndLogin(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	const pw = "dave correct horse battery"
	r := e.as(a, "POST", "/api/v1/users", map[string]string{"username": "Dave", "password": pw})
	if r.code != 201 {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	u := decode[apitypes.User](t, r)
	if u.Username != "Dave" || u.Disabled || u.Revision != 1 || strings.Contains(credentialFree(r.body), "password") {
		t.Fatalf("user: %+v %s", u, r.body)
	}
	if r := e.as(a, "POST", "/api/v1/users", map[string]string{"username": "dave", "password": pw}); r.code != 409 || r.errCode() != "username_taken" {
		t.Fatalf("duplicate: %d %s", r.code, r.body)
	}
	for name, body := range map[string]map[string]string{
		"short password": {"username": "x2", "password": "short"},
		"bad username":   {"username": "no spaces", "password": pw},
		"empty username": {"username": "", "password": pw},
		"name as pw":     {"username": "samename12345", "password": "samename12345"},
	} {
		r := e.as(a, "POST", "/api/v1/users", body)
		if r.code != 422 || !hasAll(string(r.body), "field_errors") {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := e.as(a, "POST", "/api/v1/users", `{"username":"x3","password":"x3 correct horse battery","admin":true}`); r.code != 400 {
		t.Fatalf("unknown field: %d", r.code)
	}
	if r := e.as(a, "POST", "/api/v1/users", `{"username":"x3"`, withHeader("Content-Type", "text/plain")); r.code != 415 {
		t.Fatalf("content type: %d", r.code)
	}
	d := e.mustLogin("dave", pw)
	got := decode[apitypes.AuthSession](t, e.sessionGET(d))
	if got.User.IsAdmin || len(got.User.Grants) != 0 {
		t.Fatalf("a new user must have no role: %+v", got.User)
	}
	rows := e.audit("user.create")
	if len(rows) != 2 || rows[0].Result != "success" || rows[0].Target != u.Id || rows[0].Actor != e.userID("alice") ||
		!hasAudit(rows, "user.create", "failure", "username_taken") {
		t.Fatalf("audit: %+v", rows)
	}
	// The password appears nowhere: not in the audit rows, not in the log.
	su := e.c.superConn(t, e.db)
	var leaked int
	if err := su.QueryRow(context.Background(), `SELECT count(*) FROM sakuraops.audit_events WHERE (action, result, code, details::text, client_addr, request_id) :: text LIKE '%' || $1 || '%'`, pw).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("password in audit: %d %v", leaked, err)
	}
	if strings.Contains(e.logs.String(), pw) {
		t.Fatal("password in the log")
	}
}

func TestGrantRevokeInvalidatesSessions(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	bobID := e.userID("bob")
	b := e.mustLogin("bob", bobPW)
	if r := e.as(b, "GET", "/api/v1/users", nil); r.code != 403 {
		t.Fatalf("bob before: %d", r.code)
	}
	rev := e.revision("bob")
	r := e.as(a, "POST", "/api/v1/users/"+bobID+"/grants", map[string]any{"role": "admin", "scope": map[string]string{"type": "global"}})
	if r.code != 201 {
		t.Fatalf("grant: %d %s", r.code, r.body)
	}
	grant := decode[apitypes.RoleGrant](t, r)
	if e.revision("bob") != rev+1 {
		t.Fatal("grant must bump the user revision")
	}
	if g := e.sessionGET(b); g.code != 401 {
		t.Fatalf("old session must die with the revision: %d", g.code)
	}
	if r := e.as(a, "POST", "/api/v1/users/"+bobID+"/grants", map[string]any{"role": "admin", "scope": map[string]string{"type": "global"}}); r.code != 409 || r.errCode() != "grant_exists" {
		t.Fatalf("duplicate grant: %d %s", r.code, r.body)
	}
	b2 := e.mustLogin("bob", bobPW)
	e.reauth(b2, bobPW)
	if r := e.as(b2, "GET", "/api/v1/users", nil); r.code != 200 {
		t.Fatalf("bob as admin: %d %s", r.code, r.body)
	}
	if r := e.as(a, "GET", "/api/v1/users/"+bobID+"/grants", nil); r.code != 200 || !hasAll(string(r.body), grant.Id) {
		t.Fatalf("list grants: %d %s", r.code, r.body)
	}
	if r := e.as(a, "DELETE", "/api/v1/users/"+bobID+"/grants/"+grant.Id, nil); r.code != 204 {
		t.Fatalf("revoke: %d %s", r.code, r.body)
	}
	if g := e.as(b2, "GET", "/api/v1/users", nil); g.code != 401 {
		t.Fatalf("revoked admin keeps a session: %d", g.code)
	}
	if r := e.as(a, "DELETE", "/api/v1/users/"+bobID+"/grants/"+grant.Id, nil); r.code != 404 {
		t.Fatalf("revoking twice: %d", r.code)
	}
	// A grant of another user is not addressable through bob's path (no IDOR across users).
	aliceGrant := decode[apitypes.GrantList](t, e.as(a, "GET", "/api/v1/users/"+e.userID("alice")+"/grants", nil)).Items[0].Id
	if r := e.as(a, "DELETE", "/api/v1/users/"+bobID+"/grants/"+aliceGrant, nil); r.code != 404 {
		t.Fatalf("grant of another user: %d", r.code)
	}
	if e.count(`SELECT count(*) FROM sakuraops.user_role_grants WHERE revoked_at IS NULL`) != 1 {
		t.Fatal("grants changed unexpectedly")
	}
	// Validation.
	for name, body := range map[string]map[string]any{
		"unknown role":      {"role": "root", "scope": map[string]string{"type": "global"}},
		"group w/o id":      {"role": "viewer", "scope": map[string]string{"type": "group"}},
		"global with group": {"role": "viewer", "scope": map[string]string{"type": "global", "group_id": "00000000-0000-0000-0000-000000000001"}},
		"unknown group":     {"role": "viewer", "scope": map[string]string{"type": "group", "group_id": "00000000-0000-0000-0000-000000000001"}},
		"bad scope":         {"role": "viewer", "scope": map[string]string{"type": "planet"}},
		"deny admin":        {"role": "admin", "effect": "deny", "scope": map[string]string{"type": "global"}},
		"bad effect":        {"role": "viewer", "effect": "maybe", "scope": map[string]string{"type": "global"}},
	} {
		if r := e.as(a, "POST", "/api/v1/users/"+bobID+"/grants", body); r.code != 422 {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := e.as(a, "POST", "/api/v1/users/"+uuid0+"/grants", map[string]any{"role": "viewer", "scope": map[string]string{"type": "global"}}); r.code != 404 {
		t.Fatalf("unknown user: %d", r.code)
	}
	rows := e.audit("role.grant", "role.revoke")
	if !hasAudit(rows, "role.grant", "success", "ok") || !hasAudit(rows, "role.revoke", "success", "ok") ||
		!hasAudit(rows, "role.grant", "failure", "grant_exists") || !hasAudit(rows, "role.revoke", "failure", "not_found") {
		t.Fatalf("audit: %+v", rows)
	}
	for _, r := range rows {
		if r.Action == "role.grant" && r.Result == "success" && (!hasAll(r.Details, `"role": "admin"`, `"scope": "global"`, `"effect": "allow"`) || r.Target != bobID) {
			t.Fatalf("grant audit lacks role/scope/target: %+v", r)
		}
	}
}

const uuid0 = "00000000-0000-0000-0000-000000000009"

func TestDisableEnable(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	bobID := e.userID("bob")
	b := e.mustLogin("bob", bobPW)
	r := e.as(a, "PATCH", "/api/v1/users/"+bobID, map[string]bool{"disabled": true})
	if r.code != 200 || !decode[apitypes.User](t, r).Disabled {
		t.Fatalf("disable: %d %s", r.code, r.body)
	}
	if g := e.sessionGET(b); g.code != 401 {
		t.Fatalf("disabled user keeps session: %d", g.code)
	}
	if l, _ := e.login("bob", bobPW); l.code != 401 {
		t.Fatalf("disabled user logs in: %d", l.code)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.sessions WHERE user_id = $1 AND revoke_reason = 'admin'`, bobID); n != 1 {
		t.Fatalf("sessions not revoked on the server: %d", n)
	}
	rev := e.revision("bob")
	if r := e.as(a, "PATCH", "/api/v1/users/"+bobID, map[string]bool{"disabled": true}); r.code != 200 || e.revision("bob") != rev {
		t.Fatalf("disable is idempotent: %d", r.code)
	}
	if r := e.as(a, "PATCH", "/api/v1/users/"+bobID, map[string]bool{"disabled": false}); r.code != 200 {
		t.Fatalf("enable: %d %s", r.code, r.body)
	}
	if e.sessionGET(b).code != 401 {
		t.Fatal("an old session must not come back after re-enabling")
	}
	e.mustLogin("bob", bobPW)
	for _, id := range []string{uuid0, "not-a-uuid"} {
		if r := e.as(a, "PATCH", "/api/v1/users/"+id, map[string]bool{"disabled": true}); r.code != 404 {
			t.Fatalf("unknown user %s: %d", id, r.code)
		}
	}
	var ok []auditRow
	for _, r := range e.audit("user.disable", "user.enable") {
		if r.Result == "success" {
			ok = append(ok, r)
		}
	}
	if len(ok) != 2 || ok[0].Action != "user.disable" || ok[1].Action != "user.enable" {
		t.Fatalf("audit (an idempotent repeat must not add rows): %+v", ok)
	}
}

func TestLastAdminProtection(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	aliceID := e.userID("alice")
	if r := e.as(a, "PATCH", "/api/v1/users/"+aliceID, map[string]bool{"disabled": true}); r.code != 409 || r.errCode() != "last_admin" {
		t.Fatalf("disable the last admin: %d %s", r.code, r.body)
	}
	grants := decode[apitypes.GrantList](t, e.as(a, "GET", "/api/v1/users/"+aliceID+"/grants", nil))
	if r := e.as(a, "DELETE", "/api/v1/users/"+aliceID+"/grants/"+grants.Items[0].Id, nil); r.code != 409 || r.errCode() != "last_admin" {
		t.Fatalf("revoke the last admin grant: %d %s", r.code, r.body)
	}
	if e.sessionGET(a).code != 200 {
		t.Fatal("the refused change must not touch the session")
	}
	// A group-scoped admin does not count as a global administrator.
	g := e.superGroup("web")
	bobID := e.userID("bob")
	if r := e.as(a, "POST", "/api/v1/users/"+bobID+"/grants", map[string]any{"role": "admin", "scope": map[string]string{"type": "group", "group_id": g}}); r.code != 201 {
		t.Fatalf("group admin: %d %s", r.code, r.body)
	}
	if r := e.as(a, "PATCH", "/api/v1/users/"+aliceID, map[string]bool{"disabled": true}); r.code != 409 {
		t.Fatalf("group admin must not count: %d", r.code)
	}
	// With a second enabled global admin, either may step down, but never the last one.
	r := e.as(a, "POST", "/api/v1/users/"+bobID+"/grants", map[string]any{"role": "admin", "scope": map[string]string{"type": "global"}})
	if r.code != 201 {
		t.Fatal(r.code)
	}
	bobGrant := decode[apitypes.RoleGrant](t, r)
	if r := e.as(a, "PATCH", "/api/v1/users/"+bobID, map[string]bool{"disabled": true}); r.code != 200 {
		t.Fatalf("disable the non-last admin: %d %s", r.code, r.body)
	}
	if r := e.as(a, "PATCH", "/api/v1/users/"+aliceID, map[string]bool{"disabled": true}); r.code != 409 {
		t.Fatalf("a disabled admin must not count as a second one: %d", r.code)
	}
	if r := e.as(a, "PATCH", "/api/v1/users/"+bobID, map[string]bool{"disabled": false}); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.as(a, "DELETE", "/api/v1/users/"+bobID+"/grants/"+bobGrant.Id, nil); r.code != 204 {
		t.Fatalf("revoke a non-last admin grant: %d %s", r.code, r.body)
	}
	if !hasAudit(e.audit("user.disable", "role.revoke"), "user.disable", "failure", "last_admin") ||
		!hasAudit(e.audit("role.revoke"), "role.revoke", "failure", "last_admin") {
		t.Fatalf("refusals must be audited: %+v", e.audit("user.disable", "role.revoke"))
	}
}

func TestLastAdminHoldsUnderConcurrency(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "admin", "allow", "")
	sa, sb := e.adminSession(), e.mustLogin("bob", bobPW)
	e.reauth(sb, bobPW)
	grantOf := func(name string) string {
		return decode[apitypes.GrantList](t, e.as(sa, "GET", "/api/v1/users/"+e.userID(name)+"/grants", nil)).Items[0].Id
	}
	ga, gb := grantOf("alice"), grantOf("bob")
	var wg sync.WaitGroup
	codes := make([]int, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		codes[0] = e.as(sa, "DELETE", "/api/v1/users/"+e.userID("bob")+"/grants/"+gb, nil).code
	}()
	go func() {
		defer wg.Done()
		codes[1] = e.as(sb, "DELETE", "/api/v1/users/"+e.userID("alice")+"/grants/"+ga, nil).code
	}()
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == 204 {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("exactly one concurrent revoke may win, got %v", codes)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.user_role_grants g JOIN sakuraops.users u ON u.id = g.user_id WHERE g.role = 'admin' AND g.revoked_at IS NULL AND NOT u.disabled`); n != 1 {
		t.Fatalf("administrators left: %d", n)
	}
}

func TestSelfEscalationIsImpossible(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	g := e.superGroup("web")
	e.give("bob", "operator", "allow", g)
	b := e.mustLogin("bob", bobPW)
	e.reauth(b, bobPW)
	bobID := e.userID("bob")
	for _, body := range []map[string]any{
		{"role": "admin", "scope": map[string]string{"type": "global"}},
		{"role": "admin", "scope": map[string]string{"type": "group", "group_id": g}},
		{"role": "approver", "scope": map[string]string{"type": "group", "group_id": g}},
	} {
		if r := e.as(b, "POST", "/api/v1/users/"+bobID+"/grants", body); r.code != 403 {
			t.Fatalf("self grant %v: %d %s", body, r.code, r.body)
		}
	}
	if r := e.as(b, "PATCH", "/api/v1/users/"+bobID, map[string]bool{"disabled": false}); r.code != 403 {
		t.Fatalf("self patch: %d", r.code)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.user_role_grants WHERE user_id = $1 AND revoked_at IS NULL`, bobID); n != 1 {
		t.Fatalf("grants of bob: %d", n)
	}
}

// TestMutationRecheckInTransaction drives the administration service directly with
// an actor that passed the middleware's check but is no longer entitled, which is the
// window a concurrent change can open between the two checks (docs/15).
func TestMutationRecheckInTransaction(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	_ = a
	st := openApp(t, e.c, e.db)
	h, _ := newTestHasher(t)
	svc, err := admin.New(st, h, admin.Config{Now: e.clock.Now}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sess, err := e.svc.Authenticate(ctx, a.token)
	if err != nil {
		t.Fatal(err)
	}
	actor := admin.Actor{UserID: sess.UserID, SessionID: sess.ID, Revision: sess.Revision}
	create := func(name string) error {
		_, err := svc.CreateUser(ctx, actor, name, name+" correct horse battery", false)
		return err
	}
	if err := create("rc1"); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	var den *admin.DeniedError
	// 1. The revision moved on (a concurrent grant change): refused as stale.
	stale := actor
	stale.Revision--
	if _, err := svc.CreateUser(ctx, stale, "rc2", "rc2 correct horse battery", false); !asDenied(err, &den) || den.Decision.Code != "stale_revision" {
		t.Fatalf("stale revision: %v", err)
	}
	// 2. Reauth window passed since the middleware looked.
	e.advance(6 * time.Minute)
	if err := create("rc3"); err != admin.ErrReauthRequired {
		t.Fatalf("expired reauth: %v", err)
	}
	// 3. The grant vanished without a revision change (worst case): the engine still refuses.
	if r := e.reauth(a, alicePW); r.code != 200 {
		t.Fatalf("reauth: %d", r.code)
	}
	su := e.c.superConn(t, e.db)
	if _, err := su.Exec(ctx, `UPDATE sakuraops.user_role_grants SET revoked_at = now(), revoked_by = user_id WHERE role = 'admin'`); err != nil {
		t.Fatal(err)
	}
	if err := create("rc4"); !asDenied(err, &den) || den.Decision.Code != "no_grant" {
		t.Fatalf("revoked grant: %v", err)
	}
	// 4. Disabled actor, and 5. a revoked session.
	if _, err := su.Exec(ctx, `UPDATE sakuraops.user_role_grants SET revoked_at = NULL, revoked_by = NULL WHERE role = 'admin'`); err != nil {
		t.Fatal(err)
	}
	if err := create("rc5"); err != nil {
		t.Fatalf("restored: %v", err)
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.sessions SET revoked_at = now(), revoke_reason = 'logout'`); err != nil {
		t.Fatal(err)
	}
	if err := create("rc6"); !asDenied(err, &den) {
		t.Fatalf("revoked session: %v", err)
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.users SET disabled = true WHERE username_norm = 'alice'`); err != nil {
		t.Fatal(err)
	}
	if err := create("rc7"); !asDenied(err, &den) {
		t.Fatalf("disabled actor: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.users WHERE username_norm LIKE 'rc%'`); n != 2 {
		t.Fatalf("only the two entitled calls may create users, got %d", n)
	}
}

func asDenied(err error, out **admin.DeniedError) bool {
	d, ok := err.(*admin.DeniedError)
	if ok {
		*out = d
	}
	return ok
}

func TestAuditFailureFailsTheMutationClosed(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	su := e.c.superConn(t, e.db)
	if _, err := su.Exec(context.Background(), `REVOKE INSERT ON sakuraops.audit_events FROM sakuraops_app`); err != nil {
		t.Fatal(err)
	}
	bobID := e.userID("bob")
	rev := e.revision("bob")
	if r := e.as(a, "POST", "/api/v1/users/"+bobID+"/grants", map[string]any{"role": "viewer", "scope": map[string]string{"type": "global"}}); r.code != 503 {
		t.Fatalf("grant with a broken audit: %d %s", r.code, r.body)
	}
	if r := e.as(a, "POST", "/api/v1/users", map[string]string{"username": "ghost", "password": "ghost correct horse battery"}); r.code != 503 {
		t.Fatalf("create with a broken audit: %d", r.code)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.user_role_grants WHERE user_id = $1`, bobID); n != 0 || e.revision("bob") != rev {
		t.Fatal("a mutation committed without its audit row")
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.users WHERE username_norm = 'ghost'`); n != 0 {
		t.Fatal("user created without audit")
	}
}

func TestUnlockUser(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	for i := 0; i < 5; i++ {
		if l, _ := e.login("bob", "wrong wrong wrong wrong"); l.code != 401 {
			t.Fatalf("attempt %d: %d", i, l.code)
		}
	}
	if l, _ := e.login("bob", bobPW); l.code != 429 {
		t.Fatalf("expected the lock: %d", l.code)
	}
	// Unlocking needs admin and reauth.
	c := e.mustLogin("carol", carolPW)
	bobID := e.userID("bob")
	if r := e.as(c, "POST", "/api/v1/users/"+bobID+"/unlock", nil); r.code != 403 {
		t.Fatalf("non-admin unlock: %d", r.code)
	}
	a := e.mustLogin("alice", alicePW)
	if r := e.as(a, "POST", "/api/v1/users/"+bobID+"/unlock", nil); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("unlock without reauth: %d %s", r.code, r.body)
	}
	e.reauth(a, alicePW)
	if r := e.as(a, "POST", "/api/v1/users/"+bobID+"/unlock", nil); r.code != 204 {
		t.Fatalf("unlock: %d %s", r.code, r.body)
	}
	if l, _ := e.login("bob", bobPW); l.code != 200 {
		t.Fatalf("login after unlock: %d", l.code)
	}
	if r := e.as(a, "POST", "/api/v1/users/"+uuid0+"/unlock", nil); r.code != 404 {
		t.Fatalf("unknown user: %d", r.code)
	}
	rows := e.audit("auth.unlock")
	if len(rows) != 2 || rows[0].Target != bobID || rows[0].Result != "success" || rows[1].Code != "not_found" {
		t.Fatalf("audit: %+v", rows)
	}
}

func TestGroupVisibilityAndIDOR(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	var ids []string
	for _, n := range []string{"alpha", "bravo", "charlie", "delta", "echo"} {
		r := e.as(a, "POST", "/api/v1/groups", map[string]string{"name": n})
		if r.code != 201 {
			t.Fatalf("create group %s: %d %s", n, r.code, r.body)
		}
		ids = append(ids, decode[apitypes.HostGroup](t, r).Id)
	}
	if r := e.as(a, "POST", "/api/v1/groups", map[string]string{"name": "ALPHA"}); r.code != 409 || r.errCode() != "group_exists" {
		t.Fatalf("duplicate group: %d %s", r.code, r.body)
	}
	if r := e.as(a, "POST", "/api/v1/groups", map[string]string{"name": "bad name"}); r.code != 422 {
		t.Fatalf("bad group name: %d", r.code)
	}
	alpha, bravo, charlie, delta, echo := ids[0], ids[1], ids[2], ids[3], ids[4]
	// bob: viewer in alpha, operator in charlie and echo. carol: viewer everywhere except echo (deny wins).
	e.give("bob", "viewer", "allow", alpha)
	e.give("bob", "operator", "allow", charlie)
	e.give("bob", "operator", "allow", echo)
	e.give("carol", "viewer", "allow", "")
	e.give("carol", "viewer", "deny", echo)
	e.addUser("dora", "dora correct horse battery", false) // no roles at all
	e.addUser("approver", "approver correct horse b", false)
	e.give("approver", "remote_access", "allow", bravo) // ssh only: no host.read, so no visibility

	names := func(r resp) []string {
		var out []string
		for _, g := range decode[apitypes.GroupPage](t, r).Items {
			out = append(out, g.Name)
		}
		return out
	}
	b := e.mustLogin("bob", bobPW)
	if got := names(e.as(b, "GET", "/api/v1/groups", nil)); strings.Join(got, ",") != "alpha,charlie,echo" {
		t.Fatalf("bob sees %v", got)
	}
	c := e.mustLogin("carol", carolPW)
	if got := names(e.as(c, "GET", "/api/v1/groups", nil)); strings.Join(got, ",") != "alpha,bravo,charlie,delta" {
		t.Fatalf("carol sees %v", got)
	}
	if got := names(e.as(a, "GET", "/api/v1/groups", nil)); strings.Join(got, ",") != "alpha,bravo,charlie,delta,echo" {
		t.Fatalf("admin sees %v", got)
	}
	// No host.read anywhere: the list is forbidden (a decision about the caller, not about a host).
	for _, u := range []struct{ n, pw string }{{"dora", "dora correct horse battery"}, {"approver", "approver correct horse b"}} {
		s := e.mustLogin(u.n, u.pw)
		if r := e.as(s, "GET", "/api/v1/groups", nil); r.code != 403 {
			t.Fatalf("%s list: %d", u.n, r.code)
		}
	}
	// IDOR: a foreign group, a denied group, a missing group and a malformed id answer identically.
	missing := e.as(b, "GET", "/api/v1/groups/"+uuid0, nil)
	if missing.code != 404 || missing.errCode() != "not_found" {
		t.Fatalf("missing: %d %s", missing.code, missing.body)
	}
	for name, probe := range map[string]resp{
		"foreign (bob, bravo)": e.as(b, "GET", "/api/v1/groups/"+bravo, nil),
		"foreign (bob, delta)": e.as(b, "GET", "/api/v1/groups/"+delta, nil),
		"denied (carol, echo)": e.as(c, "GET", "/api/v1/groups/"+echo, nil),
		"malformed":            e.as(b, "GET", "/api/v1/groups/not-a-uuid", nil),
		"traversal":            e.as(b, "GET", "/api/v1/groups/..%2f"+bravo, nil),
		"no roles (dora)":      e.as(e.mustLogin("dora", "dora correct horse battery"), "GET", "/api/v1/groups/"+alpha, nil),
	} {
		if !sameShape(missing, probe) {
			t.Errorf("%s differs from a missing group: %d %s", name, probe.code, probe.body)
		}
	}
	if r := e.as(b, "GET", "/api/v1/groups/"+alpha, nil); r.code != 200 || decode[apitypes.HostGroup](t, r).Name != "alpha" {
		t.Fatalf("own group: %d %s", r.code, r.body)
	}
	if r := e.as(c, "GET", "/api/v1/groups/"+delta, nil); r.code != 200 {
		t.Fatalf("global viewer: %d", r.code)
	}
	// Names of foreign groups appear nowhere in what bob receives.
	if r := e.as(b, "GET", "/api/v1/groups", nil); strings.Contains(string(r.body), "bravo") || strings.Contains(string(r.body), bravo) {
		t.Fatalf("foreign group leaked: %s", r.body)
	}
	// Mutating a group is not possible with a group role, and the foreign id is not distinguishable by the status either.
	for _, id := range []string{bravo, alpha} {
		if r := e.as(b, "POST", "/api/v1/users/"+e.userID("bob")+"/grants", map[string]any{"role": "viewer", "scope": map[string]string{"type": "group", "group_id": id}}); r.code != 403 {
			t.Fatalf("group role holder grants: %d", r.code)
		}
	}

	// Paging happens after filtering: counts and cursors never involve foreign rows.
	var seen []string
	cursor := ""
	for pages := 0; pages < 5; pages++ {
		path := "/api/v1/groups?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		r := e.as(b, "GET", path, nil)
		p := decode[apitypes.GroupPage](t, r)
		if r.code != 200 || len(p.Items) == 0 || len(p.Items) > 2 {
			t.Fatalf("page %d: %d %s", pages, r.code, r.body)
		}
		for _, g := range p.Items {
			seen = append(seen, g.Name)
		}
		if p.NextCursor == nil {
			break
		}
		cursor = *p.NextCursor
	}
	if strings.Join(seen, ",") != "alpha,charlie,echo" || cursor == "" {
		t.Fatalf("paged %v", seen)
	}
	if r := e.as(b, "GET", "/api/v1/groups?limit=3", nil); strings.Contains(string(r.body), "next_cursor") {
		t.Fatalf("a full last page must not advertise a next page (it would reveal rows): %s", r.body)
	}
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "cursor=%%%", "cursor=" + strings.Repeat("A", 300), "cursor=" + "YWJj"} {
		if r := e.as(b, "GET", "/api/v1/groups?"+q, nil); r.code != 400 {
			t.Errorf("%s: %d", q, r.code)
		}
	}
	// A revoked or removed scope disappears with the revision bump.
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE group_id = $1`, alpha); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.users SET revision = revision + 1 WHERE username_norm = 'bob'`); err != nil {
		t.Fatal(err)
	}
	b2 := e.mustLogin("bob", bobPW)
	if got := names(e.as(b2, "GET", "/api/v1/groups", nil)); strings.Join(got, ",") != "charlie,echo" {
		t.Fatalf("after revoke bob sees %v", got)
	}
	if r := e.as(b2, "GET", "/api/v1/groups/"+alpha, nil); r.code != 404 {
		t.Fatalf("revoked group: %d", r.code)
	}
}

func TestUsersListPaging(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	for _, n := range []string{"dave", "erin", "frank"} {
		e.addUser(n, n+" correct horse battery", false)
	}
	var seen []string
	cursor := ""
	for i := 0; i < 10; i++ {
		path := "/api/v1/users?limit=2"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		p := decode[apitypes.UserPage](t, e.as(a, "GET", path, nil))
		for _, u := range p.Items {
			seen = append(seen, u.Username)
		}
		if p.NextCursor == nil {
			break
		}
		cursor = *p.NextCursor
	}
	if strings.Join(seen, ",") != "alice,bob,carol,dave,erin,frank" {
		t.Fatalf("paged users: %v", seen)
	}
	if r := e.as(a, "GET", "/api/v1/users", nil); strings.Contains(credentialFree(r.body), "password") || strings.Contains(string(r.body), "argon2") {
		t.Fatalf("user list exposes credentials: %s", r.body)
	}
}

func TestDenyGrantViaAPI(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g := e.superGroup("web")
	other := e.superGroup("db")
	bobID := e.userID("bob")
	for _, body := range []map[string]any{
		{"role": "viewer", "scope": map[string]string{"type": "global"}},
		{"role": "viewer", "effect": "deny", "scope": map[string]string{"type": "group", "group_id": g}},
	} {
		if r := e.as(a, "POST", "/api/v1/users/"+bobID+"/grants", body); r.code != 201 {
			t.Fatalf("grant: %d %s", r.code, r.body)
		}
	}
	b := e.mustLogin("bob", bobPW)
	if r := e.as(b, "GET", "/api/v1/groups/"+g, nil); r.code != 404 {
		t.Fatalf("denied group: %d", r.code)
	}
	if r := e.as(b, "GET", "/api/v1/groups/"+other, nil); r.code != 200 {
		t.Fatalf("other group: %d", r.code)
	}
}

func TestBreakGlassRestoreAdmin(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	urlFile := writeDSNFile(t, e.c.appDSN(e.db))
	su := e.c.superConn(t, e.db)
	// The last administrator is lost: disabled and stripped of the grant behind the application's back.
	for _, q := range []string{
		`UPDATE sakuraops.user_role_grants SET revoked_at = now()`,
		`UPDATE sakuraops.users SET disabled = true WHERE username_norm = 'alice'`,
	} {
		if _, err := su.Exec(context.Background(), q); err != nil {
			t.Fatal(err)
		}
	}
	if l, _ := e.login("alice", alicePW); l.code != 401 {
		t.Fatalf("locked-out admin: %d", l.code)
	}
	run := func(args ...string) (int, string) {
		return runCmd(t, time.Minute, serverBin, append([]string{"admin", "restore-admin", "-database-url-file", urlFile}, args...)...)
	}
	if code, out := run("-username", "alice"); code != 2 || !strings.Contains(out, "required") {
		t.Fatalf("no confirm: %d %s", code, out)
	}
	if code, out := run("-username", "alice", "-confirm", "alicia"); code != 3 || !strings.Contains(out, "confirm") {
		t.Fatalf("wrong confirm: %d %s", code, out)
	}
	if code, out := run("-username", "nobody", "-confirm", "nobody"); code != 2 || !strings.Contains(out, "no such user") {
		t.Fatalf("unknown: %d %s", code, out)
	}
	if e.count(`SELECT count(*) FROM sakuraops.users WHERE NOT disabled`) != 2 {
		t.Fatal("refused runs must change nothing")
	}
	if code, out := run("-username", "alice", "-confirm", "alice"); code != 0 {
		t.Fatalf("restore: %d %s", code, out)
	}
	a := e.adminSession()
	if r := e.as(a, "GET", "/api/v1/users", nil); r.code != 200 {
		t.Fatalf("restored admin: %d", r.code)
	}
	rows := e.audit("auth.break_glass")
	if len(rows) != 1 || rows[0].Result != "success" || rows[0].Code != "restore_admin" || rows[0].Target != e.userID("alice") || rows[0].Actor != "" {
		t.Fatalf("audit: %+v", rows)
	}
	// Break-glass restores the panel only: it grants no other role, so no run, approval or SSH.
	got := decode[apitypes.AuthSession](t, e.sessionGET(a))
	for _, p := range got.User.Permissions.Global {
		if p == "run.plan" || p == "run.approve" || p == "ssh.session" {
			t.Fatalf("break-glass granted %s", p)
		}
	}
	// Running it again does not duplicate the grant.
	if code, out := run("-username", "alice", "-confirm", "alice"); code != 0 {
		t.Fatalf("second restore: %d %s", code, out)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.user_role_grants WHERE role = 'admin' AND revoked_at IS NULL`); n != 1 {
		t.Fatalf("admin grants: %d", n)
	}
	if e.sessionGET(a).code != 401 {
		t.Fatal("restore must revoke existing sessions of the user")
	}
}

// TestEveryMutatingRouteIsGuarded enumerates the real route table. A route registered
// without an authorisation declaration cannot exist (registration panics), and every
// declared state-changing route must refuse callers that lack the permission, before
// any lookup of the object it names.
func TestEveryMutatingRouteIsGuarded(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	routes := httpserver.Routes(e.h)
	if len(routes) < 10 {
		t.Fatalf("route table not exposed: %d", len(routes))
	}
	g := e.superGroup("web")
	// One caller per role, each with the role granted globally, plus a group admin and a
	// caller with an explicit deny. None may use an rbac.manage route, even freshly re-confirmed.
	type caller struct{ name, role, scope, effect string }
	callers := []caller{
		{"viewer1", "viewer", "", "allow"}, {"operator1", "operator", "", "allow"}, {"approver1", "approver", "", "allow"},
		{"remote1", "remote_access", "", "allow"}, {"gadmin1", "admin", g, "allow"}, {"denied1", "viewer", g, "deny"}, {"nobody1", "", "", ""},
	}
	sessions := map[string]session{}
	for _, c := range callers {
		pw := c.name + " correct horse battery"
		e.addUser(c.name, pw, false)
		if c.role != "" {
			e.give(c.name, c.role, c.effect, c.scope)
		}
		sessions[c.name] = e.mustLogin(c.name, pw)
		e.reauth(sessions[c.name], pw)
	}
	before := e.count(`SELECT (SELECT count(*) FROM sakuraops.users) + (SELECT count(*) FROM sakuraops.user_role_grants) + (SELECT count(*) FROM sakuraops.host_groups)`)
	self := map[string]bool{}
	checked := 0
	for _, rt := range routes {
		if rt.Requirement.Kind == httpserver.KindNone {
			t.Errorf("%s %s has no authorisation declaration", rt.Method, rt.Pattern)
			continue
		}
		if !rt.Mutating() {
			continue
		}
		switch rt.Requirement.Kind {
		case httpserver.KindPublic:
			if rt.Pattern != "/api/v1/auth/login" {
				t.Errorf("unexpected public mutating route %s %s", rt.Method, rt.Pattern)
			}
		case httpserver.KindSelf:
			self[rt.Method+" "+rt.Pattern] = true // own session only; listed explicitly below
		case httpserver.KindPermission:
			path := strings.NewReplacer("{user_id}", uuid0, "{grant_id}", uuid0, "{group_id}", g).Replace(rt.Pattern)
			for _, c := range callers {
				r := e.as(sessions[c.name], rt.Method, path, map[string]any{})
				if r.code != 403 && r.code != 404 {
					t.Errorf("%s %s as %s (%s): %d %s", rt.Method, rt.Pattern, c.name, c.role, r.code, r.body)
				}
			}
			checked++
		}
	}
	if checked < 6 {
		t.Fatalf("only %d permission-guarded mutating routes were exercised", checked)
	}
	want := map[string]bool{"POST /api/v1/auth/logout": true, "POST /api/v1/auth/reauth": true,
		"POST /api/v1/auth/password": true, "POST /api/v1/tokens": true, "DELETE /api/v1/tokens/{token_id}": true}
	if fmt.Sprint(self) != fmt.Sprint(want) {
		t.Fatalf("self-service mutating routes changed, review each one: %v", self)
	}
	if after := e.count(`SELECT (SELECT count(*) FROM sakuraops.users) + (SELECT count(*) FROM sakuraops.user_role_grants) + (SELECT count(*) FROM sakuraops.host_groups)`); after != before {
		t.Fatalf("a refused request changed state: %d -> %d", before, after)
	}
	// An administrator without a fresh confirmation is stopped on every route that declares reauth.
	a := e.mustLogin("alice", alicePW)
	for _, rt := range routes {
		if rt.Requirement.Kind == httpserver.KindPermission && rt.Requirement.Reauth && rt.Mutating() {
			path := strings.NewReplacer("{user_id}", uuid0, "{grant_id}", uuid0, "{group_id}", g).Replace(rt.Pattern)
			if r := e.as(a, rt.Method, path, map[string]any{}); r.code != 403 || r.errCode() != "reauth_required" {
				t.Errorf("%s %s without reauth: %d %s", rt.Method, rt.Pattern, r.code, r.body)
			}
		}
	}
	// Methods that are not registered are 405 with Allow, not a silent fallthrough.
	if r := e.as(a, "PUT", "/api/v1/users", nil); r.code != 405 || r.hdr.Get("Allow") != "GET, POST" {
		t.Fatalf("unregistered method: %d %q", r.code, r.hdr.Get("Allow"))
	}
	if r := e.as(a, "DELETE", "/api/v1/groups/"+g, nil); r.code != 405 {
		t.Fatalf("delete group: %d", r.code)
	}
	_ = http.StatusOK
}
