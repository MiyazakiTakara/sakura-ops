//go:build integration

package integration

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
)

const (
	bobNewPW  = "bob brand new horse battery"
	tempPW    = "temporary staple correct battery"
	finalPW   = "final correct staple horse"
	bobPWbase = "bob correct horse battery"
)

// credentialFree removes the one legitimate field name that contains "password" (the temporary
// password flag, a boolean) so the "no credential in this body" guards stay strict about everything else.
func credentialFree(body []byte) string {
	return strings.ReplaceAll(string(body), "must_change_password", "")
}

func pwChange(current, next string) map[string]string {
	return map[string]string{"current_password": current, "new_password": next}
}

// newSession reads the rotated session (cookie and CSRF token) out of a successful change.
func (e *authEnv) rotated(t *testing.T, r resp) session {
	t.Helper()
	c := r.cookie(e.cookieName())
	if r.code != 200 || c == nil || c.Value == "" {
		t.Fatalf("no rotated session: %d %s", r.code, r.body)
	}
	out := decode[apitypes.AuthSession](t, r)
	return session{token: c.Value, csrf: out.CsrfToken}
}

func TestPasswordChangeSelfService(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	cur := e.mustLogin("bob", bobPWbase)
	other := e.mustLogin("bob", bobPWbase)
	tok, tokID := e.mkToken(cur, bobPWbase, "ci", 30, "host.read")
	if g := e.cli(tok, "GET", "/api/v1/groups", nil); g.code != 200 {
		t.Fatalf("token before: %d", g.code)
	}
	revBefore := e.revision("bob")
	url := "/api/v1/auth/password"

	// Guards that run before any password work.
	if r := e.do("POST", url, pwChange(bobPWbase, bobNewPW)); r.code != 401 {
		t.Fatalf("no session: %d", r.code)
	}
	if r := e.do("POST", url, pwChange(bobPWbase, bobNewPW), withToken(e.cookieName(), cur.token)); r.code != 403 || r.errCode() != "csrf_invalid" {
		t.Fatalf("no csrf token: %d %s", r.code, r.body)
	}
	if r := e.as(cur, "POST", url, pwChange(bobPWbase, bobNewPW), withHeader("Origin", "https://evil.example.test")); r.code != 403 || r.errCode() != "origin_forbidden" {
		t.Fatalf("foreign origin: %d %s", r.code, r.body)
	}
	if r := e.cli(tok, "POST", url, pwChange(bobPWbase, bobNewPW)); r.code != 403 || r.errCode() != "token_not_allowed" {
		t.Fatalf("an API token must not change a password: %d %s", r.code, r.body)
	}
	for name, body := range map[string]any{
		"unknown field": map[string]string{"current_password": bobPWbase, "new_password": bobNewPW, "x": "y"},
		"missing field": map[string]string{"new_password": bobNewPW},
		"empty current": map[string]string{"current_password": "", "new_password": bobNewPW},
		"not json":      "nope",
	} {
		if r := e.as(cur, "POST", url, body); r.code != 400 && r.code != 415 && r.code != 422 {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}

	// Policy failures are 422 with a field path, before the current password is even checked.
	for name, c := range map[string]struct{ cur, next, code string }{
		"too short":       {bobPWbase, "short pw", "password"},
		"same as current": {bobPWbase, bobPWbase, "same_as_current"},
		"the username":    {bobPWbase, "BOB", "password"},
	} {
		r := e.as(cur, "POST", url, pwChange(c.cur, c.next))
		if r.code != 422 || !strings.Contains(string(r.body), `"path":"new_password"`) || !strings.Contains(string(r.body), `"code":"`+c.code+`"`) {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if g := e.sessionGET(cur); g.code != 200 || e.revision("bob") != revBefore {
		t.Fatalf("a refused change altered the session or the user: %d", g.code)
	}

	// A wrong current password is a generic 403 (never 401, which would end the session in the SPA),
	// is counted in the login throttle and leaves everything as it was.
	r := e.as(cur, "POST", url, pwChange("not the current password", bobNewPW))
	if r.code != 403 || r.errCode() != "invalid_credentials" || strings.Contains(string(r.body), "bob") {
		t.Fatalf("wrong current: %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT COALESCE(max(failures), 0) FROM sakuraops.login_throttle WHERE scope = 'user'`); n != 1 {
		t.Fatalf("the wrong current password was not counted in the shared throttle: %d", n)
	}
	if g := e.sessionGET(cur); g.code != 200 {
		t.Fatalf("wrong current password ended the session: %d", g.code)
	}

	// Success: a rotated session, everything else retired.
	r = e.as(cur, "POST", url, pwChange(bobPWbase, bobNewPW))
	if r.code != 200 || r.hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("change: %d %s", r.code, r.body)
	}
	fresh := e.rotated(t, r)
	if fresh.token == cur.token || fresh.csrf == cur.csrf {
		t.Fatal("the session was not rotated")
	}
	if strings.Contains(string(r.body), bobNewPW) || strings.Contains(string(r.body), bobPWbase) {
		t.Fatal("the response echoes a password")
	}
	if ck := r.cookie(e.cookieName()); !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Fatalf("rotated cookie attributes: %+v", ck)
	}
	if g := e.sessionGET(cur); g.code != 401 {
		t.Fatalf("the old cookie of the changing session still works: %d", g.code)
	}
	if g := e.sessionGET(other); g.code != 401 {
		t.Fatalf("another session survived the password change: %d", g.code)
	}
	if g := e.sessionGET(fresh); g.code != 200 {
		t.Fatalf("the rotated session is not usable: %d", g.code)
	}
	if g := e.as(fresh, "GET", "/api/v1/tokens", nil); g.code != 200 || !strings.Contains(string(g.body), tokID) {
		t.Fatalf("token list after change: %d %s", g.code, g.body)
	}
	if g := e.cli(tok, "GET", "/api/v1/groups", nil); g.code != 401 {
		t.Fatalf("an API token survived the password change: %d", g.code)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.api_tokens WHERE revoke_reason = 'password' AND revoked_at IS NOT NULL`); n != 1 {
		t.Fatalf("token not retired: %d", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.sessions WHERE user_id = $1 AND revoked_at IS NULL`, e.userID("bob")); n != 1 {
		t.Fatalf("exactly the rotated session must stay active: %d", n)
	}
	if e.revision("bob") != revBefore+1 {
		t.Fatalf("revision %d, want %d", e.revision("bob"), revBefore+1)
	}
	if n := e.count(`SELECT COALESCE(max(failures), 0) FROM sakuraops.login_throttle WHERE scope = 'user'`); n != 0 {
		t.Fatalf("success must clear the user throttle: %d", n)
	}
	// The old password is dead, the new one works, and the stored hash is not the plaintext.
	if r, _ := e.login("bob", bobPWbase); r.code != 401 {
		t.Fatalf("old password still logs in: %d", r.code)
	}
	if r, _ := e.login("bob", bobNewPW); r.code != 200 {
		t.Fatalf("new password does not log in: %d", r.code)
	}
	// The rotated session can change it again (the current one is now bobNewPW).
	if r := e.as(fresh, "POST", url, pwChange(bobNewPW, bobNewPW)); r.code != 422 {
		t.Fatalf("same again: %d", r.code)
	}

	rows := e.audit("auth.password_change")
	if !hasAudit(rows, "auth.password_change", "success", "ok") || !hasAudit(rows, "auth.password_change", "failure", "invalid_credentials") ||
		!hasAudit(rows, "auth.password_change", "failure", "invalid_new_password") {
		t.Fatalf("audit rows: %+v", rows)
	}
	for _, row := range rows {
		if row.Actor != e.userID("bob") || row.Target != e.userID("bob") {
			t.Errorf("actor/target: %+v", row)
		}
		if strings.Contains(row.Details, "horse") || strings.Contains(row.Details, "password") && !strings.Contains(row.Details, "reason") {
			t.Errorf("details may hold a secret: %s", row.Details)
		}
	}
	for _, pw := range []string{bobPWbase, bobNewPW, "not the current password"} {
		if strings.Contains(e.logs.String(), pw) {
			t.Fatal("a password reached the logs")
		}
		if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE details::text LIKE '%' || $1 || '%' OR code LIKE '%' || $1 || '%'`, pw); n != 0 {
			t.Fatal("a password reached the audit trail")
		}
	}
}

func TestPasswordChangeSharesTheLoginThrottle(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	s := e.mustLogin("bob", bobPWbase)
	var last resp
	for i := 0; i < 5; i++ {
		last = e.as(s, "POST", "/api/v1/auth/password", pwChange("wrong wrong wrong", bobNewPW))
		if last.code != 403 {
			t.Fatalf("attempt %d: %d %s", i, last.code, last.body)
		}
	}
	// Locked: even the correct current password is refused, and nothing changed.
	last = e.as(s, "POST", "/api/v1/auth/password", pwChange(bobPWbase, bobNewPW))
	if last.code != 429 || last.errCode() != "login_throttled" || last.hdr.Get("Retry-After") == "" {
		t.Fatalf("throttle: %d %s", last.code, last.body)
	}
	if r, _ := e.login("bob", bobPWbase); r.code != 429 {
		t.Fatalf("login must share the lock: %d", r.code)
	}
	if g := e.sessionGET(s); g.code != 200 || e.revision("bob") != 1 {
		t.Fatalf("a throttled change altered state: %d", g.code)
	}
	// An administrator can unlock; the change then works.
	a := e.adminSession()
	if r := e.as(a, "POST", "/api/v1/users/"+e.userID("bob")+"/unlock", nil); r.code != 204 {
		t.Fatalf("unlock: %d %s", r.code, r.body)
	}
	if r := e.as(s, "POST", "/api/v1/auth/password", pwChange(bobPWbase, bobNewPW)); r.code != 200 {
		t.Fatalf("after unlock: %d %s", r.code, r.body)
	}
}

func TestPasswordChangeConcurrentOneWins(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	s := e.mustLogin("bob", bobPWbase)
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = e.as(s, "POST", "/api/v1/auth/password", pwChange(bobPWbase, bobNewPW+string(rune('a'+i)))).code
		}()
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		if c == 200 {
			ok++
		} else if c != 401 && c != 403 {
			t.Errorf("unexpected status %d in %v", c, codes)
		}
	}
	if ok != 1 {
		t.Fatalf("exactly one concurrent change may win: %v", codes)
	}
	if e.revision("bob") != 2 {
		t.Fatalf("revision %d", e.revision("bob"))
	}
}

func TestPasswordChangeFailsClosedWithoutAudit(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	s := e.mustLogin("bob", bobPWbase)
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `REVOKE INSERT ON sakuraops.audit_events FROM sakuraops_app`); err != nil {
		t.Fatal(err)
	}
	if r := e.as(s, "POST", "/api/v1/auth/password", pwChange(bobPWbase, bobNewPW)); r.code != 503 {
		t.Fatalf("change with a broken audit: %d %s", r.code, r.body)
	}
	if e.revision("bob") != 1 || e.sessionGET(s).code != 200 {
		t.Fatal("the password changed without its audit row")
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.sessions WHERE revoked_at IS NULL`); n != 1 {
		t.Fatalf("sessions were retired without the audit row: %d active", n)
	}
}

func TestAdminPasswordResetAndMustChange(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	bobSess := e.mustLogin("bob", bobPWbase)
	other := e.mustLogin("bob", bobPWbase)
	tok, _ := e.mkToken(bobSess, bobPWbase, "ci", 7, "host.read")
	carol := e.mustLogin("carol", carolPW)
	e.reauth(carol, carolPW)
	bobID, aliceID := e.userID("bob"), e.userID("alice")
	path := func(id string) string { return "/api/v1/users/" + id + "/password" }
	body := map[string]any{"new_password": tempPW}

	// Without confirmation, without the permission, with a token.
	a := e.mustLogin("alice", alicePW)
	if r := e.as(a, "POST", path(bobID), body); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("no reauth: %d %s", r.code, r.body)
	}
	if r := e.as(carol, "POST", path(bobID), body); r.code != 403 || r.errCode() != "forbidden" {
		t.Fatalf("non-admin: %d %s", r.code, r.body)
	}
	if r := e.cli(tok, "POST", path(bobID), body); r.code != 403 || r.errCode() != "token_not_allowed" {
		t.Fatalf("token: %d %s", r.code, r.body)
	}
	if r := e.as(bobSess, "POST", path(bobID), body); r.code != 403 {
		t.Fatalf("a viewer must not reset passwords, not even its own: %d", r.code)
	}
	if r := e.as(a, "POST", path(bobID), body, withoutHeader("X-CSRF-Token")); r.code != 403 || r.errCode() != "csrf_invalid" {
		t.Fatalf("csrf: %d", r.code)
	}
	e.reauth(a, alicePW)

	// Refusals after authorisation: self, unknown, policy.
	if r := e.as(a, "POST", path(aliceID), body); r.code != 422 || !strings.Contains(string(r.body), `"code":"self"`) {
		t.Fatalf("self-reset via the admin path: %d %s", r.code, r.body)
	}
	if r := e.as(a, "POST", path("00000000-0000-4000-8000-000000000000"), body); r.code != 404 {
		t.Fatalf("unknown: %d", r.code)
	}
	if r := e.as(a, "POST", path(bobID), map[string]any{"new_password": "short"}); r.code != 422 || !strings.Contains(string(r.body), "new_password") {
		t.Fatalf("policy: %d %s", r.code, r.body)
	}
	if r := e.as(a, "POST", path(bobID), map[string]any{"new_password": "bob"}); r.code != 422 {
		t.Fatalf("password equals the username: %d", r.code)
	}
	if e.revision("bob") != 2 { // 1 + the viewer grant
		t.Fatalf("refused resets bumped the revision: %d", e.revision("bob"))
	}
	if g := e.sessionGET(bobSess); g.code != 200 {
		t.Fatalf("refused resets ended bob's session: %d", g.code)
	}

	// The reset itself.
	r := e.as(a, "POST", path(bobID), body)
	if r.code != 200 || r.hdr.Get("Cache-Control") != "no-store" || strings.Contains(string(r.body), tempPW) {
		t.Fatalf("reset: %d %s", r.code, r.body)
	}
	if u := decode[apitypes.User](t, r); !u.MustChangePassword || u.Id != bobID {
		t.Fatalf("the temporary password is the default: %+v", u)
	}
	for name, s := range map[string]session{"first": bobSess, "second": other} {
		if g := e.sessionGET(s); g.code != 401 {
			t.Errorf("%s session of the target survived the reset: %d", name, g.code)
		}
	}
	if g := e.cli(tok, "GET", "/api/v1/groups", nil); g.code != 401 {
		t.Fatalf("the target's token survived the reset: %d", g.code)
	}
	if g := e.sessionGET(a); g.code != 200 {
		t.Fatalf("the administrator's own session must not be touched: %d", g.code)
	}
	if r, _ := e.login("bob", bobPWbase); r.code != 401 {
		t.Fatalf("old password: %d", r.code)
	}

	// Temporary password: the session exists but only reaches session, logout and the change.
	b := e.mustLogin("bob", tempPW)
	if g := e.sessionGET(b); g.code != 200 || !strings.Contains(string(g.body), `"must_change_password":true`) {
		t.Fatalf("session view: %d %s", g.code, g.body)
	}
	for _, c := range []struct{ m, p string }{{"GET", "/api/v1/tokens"}, {"GET", "/api/v1/groups"}, {"POST", "/api/v1/auth/reauth"}, {"GET", "/api/v1/users"}} {
		var body any
		if c.m == "POST" {
			body = map[string]string{"password": tempPW}
		}
		if r := e.as(b, c.m, c.p, body); r.code != 403 || r.errCode() != "password_change_required" {
			t.Errorf("%s %s with a temporary password: %d %s", c.m, c.p, r.code, r.body)
		}
	}
	if r := e.as(b, "POST", "/api/v1/auth/password", pwChange(tempPW, tempPW)); r.code != 422 {
		t.Fatalf("keeping the temporary password: %d", r.code)
	}
	r = e.as(b, "POST", "/api/v1/auth/password", pwChange(tempPW, finalPW))
	b2 := e.rotated(t, r)
	if u := decode[apitypes.AuthSession](t, r); u.User.MustChangePassword {
		t.Fatal("the flag survived the change")
	}
	if g := e.as(b2, "GET", "/api/v1/groups", nil); g.code != 200 {
		t.Fatalf("after the change the user is a normal user: %d %s", g.code, g.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.users WHERE must_change_password`); n != 0 {
		t.Fatalf("flag in the database: %d", n)
	}

	// The temporary flag can be refused by the administrator.
	e.reauth(a, alicePW)
	if r := e.as(a, "POST", path(bobID), map[string]any{"new_password": tempPW, "must_change_password": false}); r.code != 200 {
		t.Fatalf("reset without the flag: %d %s", r.code, r.body)
	}
	if g := e.as(e.mustLogin("bob", tempPW), "GET", "/api/v1/groups", nil); g.code != 200 {
		t.Fatalf("no flag: %d", g.code)
	}

	// Logout stays possible for a flagged user.
	e.reauth(a, alicePW)
	e.as(a, "POST", path(bobID), map[string]any{"new_password": finalPW})
	fl := e.mustLogin("bob", finalPW)
	if r := e.logout(fl, fl.csrf); r.code != 204 {
		t.Fatalf("logout while flagged: %d", r.code)
	}

	rows := e.audit("user.password_reset")
	if !hasAudit(rows, "user.password_reset", "success", "ok") || !hasAudit(rows, "user.password_reset", "failure", "invalid_self") ||
		!hasAudit(rows, "user.password_reset", "failure", "not_found") || !hasAudit(rows, "user.password_reset", "failure", "invalid_password") {
		t.Fatalf("audit rows: %+v", rows)
	}
	for _, x := range rows {
		if strings.Contains(x.Details, "staple") || strings.Contains(x.Code, "staple") {
			t.Fatalf("secret in audit: %+v", x)
		}
	}
	for _, pw := range []string{tempPW, finalPW, bobPWbase} {
		if strings.Contains(e.logs.String(), pw) {
			t.Fatal("a password reached the logs")
		}
	}
}

func TestCreateUserWithTemporaryPassword(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	if r := e.as(a, "POST", "/api/v1/users", map[string]any{"username": "dora", "password": tempPW, "must_change_password": true}); r.code != 201 ||
		!strings.Contains(string(r.body), `"must_change_password":true`) {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	d := e.mustLogin("dora", tempPW)
	if r := e.as(d, "GET", "/api/v1/tokens", nil); r.code != 403 || r.errCode() != "password_change_required" {
		t.Fatalf("flagged new user: %d %s", r.code, r.body)
	}
	if r := e.as(a, "POST", "/api/v1/users", map[string]any{"username": "erin", "password": tempPW}); r.code != 201 ||
		!strings.Contains(string(r.body), `"must_change_password":false`) {
		t.Fatalf("default stays unflagged: %d %s", r.code, r.body)
	}
	if r := e.as(a, "GET", "/api/v1/users", nil); r.code != 200 || !strings.Contains(string(r.body), `"must_change_password":true`) {
		t.Fatalf("list: %d %s", r.code, r.body)
	}
}

func TestMigration00006UpgradeKeepsData(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 5)).Up(ctx); err != nil || len(applied) != 5 {
		t.Fatalf("up to 5: %v %v", applied, err)
	}
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.users (username, username_norm, password_hash) VALUES ('Zed', 'zed', '$argon2id$x')`); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.sessions (token_hash, user_id, user_revision, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
		SELECT sha256('kept'), id, 1, now(), now(), now() + interval '1 hour', now() + interval '2 hours' FROM sakuraops.users`); err != nil {
		t.Fatal(describe(err))
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 6)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 6 {
		t.Fatalf("upgrade must apply only 00006: %v %v", applied, err)
	}
	if n := 0; su.QueryRow(ctx, `SELECT count(*) FROM sakuraops.sessions WHERE revoked_at IS NULL`).Scan(&n) != nil || n != 1 {
		t.Fatalf("the existing session was lost: %d", n)
	}
	var must bool
	if err := su.QueryRow(ctx, `SELECT must_change_password FROM sakuraops.users WHERE username_norm = 'zed'`).Scan(&must); err != nil || must {
		t.Fatalf("existing users must not be forced to change: %v %v", must, err)
	}
	// New values are accepted, unknown ones are still refused.
	var uid string
	if err := su.QueryRow(ctx, `SELECT id::text FROM sakuraops.users WHERE username_norm = 'zed'`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	ok := []string{
		`INSERT INTO sakuraops.sessions (token_hash, user_id, user_revision, created_at, last_seen_at, idle_expires_at, absolute_expires_at, revoked_at, revoke_reason)
		   VALUES (sha256('a'), '` + uid + `', 1, now(), now(), now() + interval '1 hour', now() + interval '2 hours', now(), 'password')`,
		`INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'auth.password_change', 'success', 'ok'), (now(), 'user.password_reset', 'success', 'ok'), (now(), 'settings.update', 'success', 'ok')`,
	}
	for _, q := range ok {
		if _, err := su.Exec(ctx, q); err != nil {
			t.Errorf("must be accepted: %s", describe(err))
		}
	}
	for name, q := range map[string]string{
		"bad session reason": `UPDATE sakuraops.sessions SET revoke_reason = 'whatever' WHERE revoke_reason = 'password'`,
		"bad audit action":   `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'auth.password_made_up', 'success', 'x')`,
	} {
		if _, err := su.Exec(ctx, q); pgCode(err) != "23514" {
			t.Errorf("%s: constraint did not hold: %v", name, err)
		}
	}
	// The runtime role may set the flag and nothing else new.
	app := mustConnect(t, c.appDSN(db))
	if _, err := app.Exec(ctx, `UPDATE sakuraops.users SET must_change_password = true WHERE username_norm = 'zed'`); err != nil {
		t.Errorf("app role cannot set the flag: %s", describe(err))
	}
}

func TestBreakGlassSetsTemporaryPassword(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	urlFile := writeDSNFile(t, e.c.appDSN(e.db))
	bobSess := e.mustLogin("bob", bobPWbase)
	tok, _ := e.mkToken(bobSess, bobPWbase, "ci", 7, "host.read")
	run := func(args ...string) (int, string) {
		return runCmd(t, time.Minute, serverBin, append([]string{"admin", "restore-admin", "-database-url-file", urlFile, "-username", "bob", "-confirm", "bob"}, args...)...)
	}
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content+"\n"), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Refusals change nothing: open file mode, weak password, no terminal for the prompt, both options.
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"open mode":     {[]string{"-password-file", write("open", tempPW, 0o644)}, 3},
		"weak":          {[]string{"-password-file", write("weak", "short", 0o600)}, 3},
		"prompt no tty": {[]string{"-set-password"}, 3},
		"both":          {[]string{"-set-password", "-password-file", write("both", tempPW, 0o600)}, 2},
	} {
		if code, out := run(c.args...); code != c.code || strings.Contains(out, tempPW) {
			t.Errorf("%s: %d %s", name, code, out)
		}
	}
	if e.revision("bob") != 2 || e.sessionGET(bobSess).code != 200 {
		t.Fatal("a refused run changed the user")
	}
	// The real run: temporary password, sessions and tokens end, audited with its own code.
	if code, out := run("-password-file", write("ok", tempPW, 0o600)); code != 0 || strings.Contains(out, tempPW) {
		t.Fatalf("restore with a password: %d %s", code, out)
	}
	if e.sessionGET(bobSess).code != 401 || e.cli(tok, "GET", "/api/v1/groups", nil).code != 401 {
		t.Fatal("sessions and tokens must end")
	}
	if r, _ := e.login("bob", bobPWbase); r.code != 401 {
		t.Fatalf("old password: %d", r.code)
	}
	b := e.mustLogin("bob", tempPW)
	if r := e.as(b, "GET", "/api/v1/tokens", nil); r.code != 403 || r.errCode() != "password_change_required" {
		t.Fatalf("temporary password must force a change: %d %s", r.code, r.body)
	}
	rows := e.audit("auth.break_glass")
	if len(rows) != 1 || rows[0].Code != "restore_admin_password_reset" || rows[0].Actor != "" || strings.Contains(rows[0].Details, "staple") {
		t.Fatalf("audit: %+v", rows)
	}
	if e.count(`SELECT count(*) FROM sakuraops.user_role_grants WHERE role = 'admin' AND revoked_at IS NULL AND user_id = $1`, e.userID("bob")) != 1 {
		t.Fatal("restore-admin must grant admin")
	}
}

// TestThrottleLockOrderNoDeadlock: successful and failed logins and reauths of one user from one
// address, in parallel. Every attempt locks the address row and the user row; with the completion
// steps taking them in the opposite order to ReserveAttempt, PostgreSQL reports a deadlock (40P01)
// and the request becomes a 503. Thresholds are raised so nothing is throttled.
func TestThrottleLockOrderNoDeadlock(t *testing.T) {
	e := newAliceEnv(t, authOpts{throttle: auth.ThrottleConfig{UserThreshold: 100000, AddrThreshold: 100000, Base: time.Second, Max: time.Second, Decay: time.Hour}})
	s := e.mustLogin("alice", alicePW)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bad := map[int]int{}
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 6; j++ {
				var code int
				switch (i + j) % 4 {
				case 0:
					r, _ := e.login("alice", alicePW)
					code = r.code
				case 1:
					r, _ := e.login("alice", "wrong wrong wrong")
					if r.code == 401 {
						continue
					}
					code = r.code
				case 2:
					r := e.reauth(s, alicePW)
					code = r.code
				default:
					r := e.as(s, "POST", "/api/v1/auth/reauth", map[string]string{"password": "wrong wrong wrong"})
					if r.code == 403 {
						continue
					}
					code = r.code
				}
				if code != 200 {
					mu.Lock()
					bad[code]++
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	if len(bad) != 0 {
		t.Fatalf("unexpected statuses under concurrency (503 means a database error such as a deadlock): %v\n%s", bad, e.logs.String())
	}
}
