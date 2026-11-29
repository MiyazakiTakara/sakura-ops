//go:build integration

package integration

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
)

// cli sends a bearer request the way a CLI would: no cookie, no Origin, no CSRF token.
func (e *authEnv) cli(token, method, path string, body any, opts ...reqOpt) resp {
	e.t.Helper()
	return e.do(method, path, body, append([]reqOpt{withoutHeader("Origin"), withHeader("Authorization", "Bearer "+token)}, opts...)...)
}

// mkToken creates a token as the signed-in user (after a fresh confirmation) and returns its value and id.
func (e *authEnv) mkToken(s session, pw, name string, days int, perms ...string) (string, string) {
	e.t.Helper()
	if r := e.reauth(s, pw); r.code != 200 {
		e.t.Fatalf("reauth: %d %s", r.code, r.body)
	}
	r := e.as(s, "POST", "/api/v1/tokens", map[string]any{"name": name, "permissions": perms, "expires_in_days": days})
	if r.code != 201 {
		e.t.Fatalf("create token: %d %s", r.code, r.body)
	}
	c := decode[apitypes.TokenCreated](e.t, r)
	return c.Token, c.Metadata.Id
}

func TestTokenLifecycle(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	b := e.mustLogin("bob", bobPW)
	req := map[string]any{"name": "ci", "permissions": []string{"host.read"}, "expires_in_days": 30}
	if r := e.as(b, "POST", "/api/v1/tokens", req); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("token creation needs a fresh confirmation: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/tokens", req); r.code != 401 {
		t.Fatalf("anonymous: %d", r.code)
	}
	e.reauth(b, bobPW)
	r := e.as(b, "POST", "/api/v1/tokens", req)
	if r.code != 201 || r.hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %s %v", r.code, r.body, r.hdr)
	}
	created := decode[apitypes.TokenCreated](t, r)
	tok, id := created.Token, created.Metadata.Id
	if !strings.HasPrefix(tok, "sot_") || len(tok) != 47 || created.Metadata.ExpiresAt.Sub(created.Metadata.CreatedAt) != 30*24*time.Hour {
		t.Fatalf("token shape or expiry: %q %+v", tok, created.Metadata)
	}

	// The value is shown once: the list has metadata only, the database only a hash.
	l := e.as(b, "GET", "/api/v1/tokens", nil)
	if l.code != 200 || strings.Contains(string(l.body), tok) || strings.Contains(string(l.body), "sot_") || !strings.Contains(string(l.body), id) {
		t.Fatalf("list: %d %s", l.code, l.body)
	}
	su := e.c.superConn(t, e.db)
	var stored int
	if err := su.QueryRow(context.Background(), `SELECT count(*) FROM sakuraops.api_tokens t WHERE t::text LIKE '%' || $1 || '%'`, tok[4:]).Scan(&stored); err != nil || stored != 0 {
		t.Fatalf("token value stored in the database: %d %v", stored, err)
	}
	var hashes int
	if err := su.QueryRow(context.Background(), `SELECT count(*) FROM sakuraops.api_tokens WHERE token_hash = sha256(convert_to($1, 'UTF8'))`, tok).Scan(&hashes); err != nil || hashes != 1 {
		t.Fatalf("hash of the token: %d %v", hashes, err)
	}

	// CLI use: no cookie, no Origin, no CSRF token.
	if g := e.cli(tok, "GET", "/api/v1/groups", nil); g.code != 200 {
		t.Fatalf("token request: %d %s", g.code, g.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.api_tokens WHERE last_used_at IS NOT NULL`); n != 1 {
		t.Fatalf("last_used_at not recorded: %d\n%s", n, e.logs.String())
	}
	if got := decode[apitypes.TokenList](t, e.as(b, "GET", "/api/v1/tokens", nil)); len(got.Items) != 1 || got.Items[0].LastUsedAt == nil {
		t.Fatalf("list after use: %+v", got)
	}
	// Lower-case scheme is fine (RFC 9110).
	if g := e.do("GET", "/api/v1/groups", nil, withoutHeader("Origin"), withHeader("Authorization", "bearer "+tok)); g.code != 200 {
		t.Fatalf("lower-case scheme: %d", g.code)
	}

	if d := e.as(b, "DELETE", "/api/v1/tokens/"+id, nil); d.code != 204 {
		t.Fatalf("revoke: %d %s", d.code, d.body)
	}
	if g := e.cli(tok, "GET", "/api/v1/groups", nil); g.code != 401 || g.hdr.Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("revoked token: %d", g.code)
	}
	if d := e.as(b, "DELETE", "/api/v1/tokens/"+id, nil); d.code != 404 {
		t.Fatalf("second revoke: %d", d.code)
	}
	if got := decode[apitypes.TokenList](t, e.as(b, "GET", "/api/v1/tokens", nil)); len(got.Items) != 1 || got.Items[0].RevokedAt == nil {
		t.Fatalf("revoked token must be listed as revoked: %+v", got)
	}
	// Nothing sensitive in the audit trail or the log.
	rows := e.audit("token.create", "token.revoke")
	if len(rows) != 2 || !hasAudit(rows, "token.create", "success", "ok") || !hasAudit(rows, "token.revoke", "success", "ok") ||
		!hasAll(rows[0].Details, `"permissions": "host.read"`, id) {
		t.Fatalf("audit: %+v", rows)
	}
	var leaks int
	if err := su.QueryRow(context.Background(), `SELECT count(*) FROM sakuraops.audit_events WHERE details::text LIKE '%sot_%' OR details::text LIKE '%' || $1 || '%'`, tok[4:]).Scan(&leaks); err != nil || leaks != 0 {
		t.Fatalf("token in audit: %d %v", leaks, err)
	}
	if strings.Contains(e.logs.String(), tok[4:]) {
		t.Fatal("token in the log")
	}
}

func TestTokenCreationValidation(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	g := e.superGroup("web")
	e.give("bob", "viewer", "allow", g) // only a group-scoped viewer
	b := e.mustLogin("bob", bobPW)
	e.reauth(b, bobPW)
	ok := func(over map[string]any) map[string]any {
		m := map[string]any{"name": "ci", "permissions": []string{"host.read"}, "expires_in_days": 7}
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	for name, body := range map[string]map[string]any{
		"permission not held":   ok(map[string]any{"permissions": []string{"host.read", "run.plan"}}),
		"admin permission":      ok(map[string]any{"permissions": []string{"rbac.manage"}}),
		"unknown permission":    ok(map[string]any{"permissions": []string{"host.read", "made.up"}}),
		"duplicate permission":  ok(map[string]any{"permissions": []string{"host.read", "host.read"}}),
		"no permissions":        ok(map[string]any{"permissions": []string{}}),
		"too many permissions":  ok(map[string]any{"permissions": []string{"host.read", "run.plan", "run.plan.change", "run.approve", "run.cancel.own", "run.cancel.any", "task.write", "task.publish", "ssh.session", "a", "b", "c", "d"}}),
		"no expiry":             {"name": "ci", "permissions": []string{"host.read"}},
		"zero expiry":           ok(map[string]any{"expires_in_days": 0}),
		"expiry beyond 90 days": ok(map[string]any{"expires_in_days": 91}),
		"negative expiry":       ok(map[string]any{"expires_in_days": -1}),
		"bad name":              ok(map[string]any{"name": "<script>"}),
		"empty name":            ok(map[string]any{"name": ""}),
		"long name":             ok(map[string]any{"name": strings.Repeat("a", 65)}),
	} {
		r := e.as(b, "POST", "/api/v1/tokens", body)
		if r.code != 422 && r.code != 400 {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := e.as(b, "POST", "/api/v1/tokens", ok(map[string]any{"permissions": []string{"run.plan"}})); r.code != 422 || !strings.Contains(string(r.body), "exceeds_grants") {
		t.Fatalf("subset rule: %d %s", r.code, r.body)
	}
	if r := e.as(b, "POST", "/api/v1/tokens", `{"name":"x","permissions":["host.read"],"expires_in_days":3,"user_id":"x"}`); r.code != 400 {
		t.Fatalf("unknown field: %d", r.code)
	}
	if r := e.as(b, "POST", "/api/v1/tokens", ok(map[string]any{"expires_in_days": 90})); r.code != 201 {
		t.Fatalf("90 days is the maximum: %d %s", r.code, r.body)
	}
	// Active tokens are limited per user.
	for i := 1; i < 20; i++ {
		if r := e.as(b, "POST", "/api/v1/tokens", ok(map[string]any{"name": fmt.Sprintf("t%d", i)})); r.code != 201 {
			t.Fatalf("token %d: %d %s", i, r.code, r.body)
		}
	}
	if r := e.as(b, "POST", "/api/v1/tokens", ok(map[string]any{"name": "one-too-many"})); r.code != 409 || r.errCode() != "token_limit" {
		t.Fatalf("limit: %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.api_tokens`); n != 20 {
		t.Fatalf("tokens: %d", n)
	}
	// The database mirrors the rules (defence in depth).
	su := e.c.superConn(t, e.db)
	for name, q := range map[string]string{
		"rbac in token": `INSERT INTO sakuraops.api_tokens (user_id, name, token_hash, permissions, user_revision, created_at, expires_at) SELECT id, 'x', sha256('a'), ARRAY['rbac.manage'], 1, now(), now() + interval '1 day' FROM sakuraops.users LIMIT 1`,
		"91 days":       `INSERT INTO sakuraops.api_tokens (user_id, name, token_hash, permissions, user_revision, created_at, expires_at) SELECT id, 'x', sha256('b'), ARRAY['host.read'], 1, now(), now() + interval '91 days' FROM sakuraops.users LIMIT 1`,
		"no expiry":     `INSERT INTO sakuraops.api_tokens (user_id, name, token_hash, permissions, user_revision, created_at, expires_at) SELECT id, 'x', sha256('c'), ARRAY['host.read'], 1, now(), now() FROM sakuraops.users LIMIT 1`,
		"empty perms":   `INSERT INTO sakuraops.api_tokens (user_id, name, token_hash, permissions, user_revision, created_at, expires_at) SELECT id, 'x', sha256('d'), ARRAY[]::text[], 1, now(), now() + interval '1 day' FROM sakuraops.users LIMIT 1`,
	} {
		if _, err := su.Exec(context.Background(), q); pgCode(err) != "23514" {
			t.Errorf("%s accepted by the database: %v", name, err)
		}
	}
	app := mustConnect(t, e.c.appDSN(e.db))
	for name, q := range map[string]string{
		"extend expiry": `UPDATE sakuraops.api_tokens SET expires_at = expires_at + interval '1 day'`,
		"widen perms":   `UPDATE sakuraops.api_tokens SET permissions = ARRAY['host.read','run.plan']`,
		"delete":        `DELETE FROM sakuraops.api_tokens`,
	} {
		if _, err := app.Exec(context.Background(), q); pgCode(err) != "42501" {
			t.Errorf("%s: want insufficient_privilege, got %v", name, err)
		}
	}
}

func TestTokenAuthenticationRules(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	e.give("carol", "viewer", "allow", "")
	b := e.mustLogin("bob", bobPW)
	tok, _ := e.mkToken(b, bobPW, "ci", 30, "host.read")
	if g := e.cli(tok, "GET", "/api/v1/groups", nil); g.code != 200 {
		t.Fatalf("baseline: %d", g.code)
	}

	// Never from the query string.
	for _, q := range []string{"access_token=" + tok, "token=" + tok, "bearer=" + tok, "authorization=Bearer+" + tok} {
		r := e.do("GET", "/api/v1/groups?"+q, nil, withoutHeader("Origin"))
		if r.code != 401 {
			t.Errorf("token in query (%s): %d", strings.SplitN(q, "=", 2)[0], r.code)
		}
	}
	// Malformed or foreign credentials.
	other := "A"
	if tok[10] == 'A' {
		other = "B"
	}
	for name, hdr := range map[string][]string{
		"scheme only":      {"Bearer"},
		"empty token":      {"Bearer "},
		"basic":            {"Basic " + tok},
		"two parts":        {"Bearer " + tok + " extra"},
		"token as scheme":  {tok},
		"wrong prefix":     {"Bearer sat_" + tok[4:]},
		"truncated":        {"Bearer " + tok[:20]},
		"flipped char":     {"Bearer " + tok[:10] + other + tok[11:]},
		"duplicate header": {"Bearer " + tok, "Bearer " + tok},
	} {
		req, _ := http.NewRequest("GET", e.srv.URL+"/api/v1/groups", nil)
		for _, h := range hdr {
			req.Header.Add("Authorization", h)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}

	// One credential per request.
	if r := e.as(b, "GET", "/api/v1/groups", nil, withHeader("Authorization", "Bearer "+tok)); r.code != 400 || r.errCode() != "ambiguous_credentials" {
		t.Fatalf("cookie and bearer: %d %s", r.code, r.body)
	}
	if r := e.as(b, "POST", "/api/v1/tokens", map[string]any{}, withHeader("Authorization", "Bearer "+tok)); r.code != 400 {
		t.Fatalf("cookie and bearer on a mutation: %d", r.code)
	}

	// A token reaches only the routes that declare it. Never session functions or administration.
	bearerOnly := func(method, path string, body any) resp { return e.cli(tok, method, path, body) }
	for _, rt := range []struct{ m, p string }{
		{"GET", "/api/v1/auth/session"}, {"POST", "/api/v1/auth/logout"}, {"POST", "/api/v1/auth/reauth"}, {"POST", "/api/v1/auth/login"},
		{"GET", "/api/v1/tokens"}, {"POST", "/api/v1/tokens"}, {"DELETE", "/api/v1/tokens/" + uuid0},
		{"GET", "/api/v1/users"}, {"POST", "/api/v1/users"}, {"PATCH", "/api/v1/users/" + uuid0}, {"POST", "/api/v1/groups"},
	} {
		if r := bearerOnly(rt.m, rt.p, map[string]any{}); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("%s %s with a token: %d %s", rt.m, rt.p, r.code, r.body)
		}
	}
	// Without any credential the origin rule is unchanged: a mutation without evidence is refused.
	if r := e.do("POST", "/api/v1/users", map[string]string{}, withoutHeader("Origin")); r.code != 403 || r.errCode() != "origin_forbidden" {
		t.Fatalf("no credential, no origin: %d %s", r.code, r.body)
	}

	// Expiry.
	e.advance(31 * 24 * time.Hour)
	if r := e.cli(tok, "GET", "/api/v1/groups", nil); r.code != 401 {
		t.Fatalf("expired token: %d", r.code)
	}
}

func TestTokenDiesWithItsUser(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	e.give("carol", "viewer", "allow", "")
	a := e.adminSession()
	b := e.mustLogin("bob", bobPW)
	btok, _ := e.mkToken(b, bobPW, "ci", 30, "host.read")
	c := e.mustLogin("carol", carolPW)
	ctok, _ := e.mkToken(c, carolPW, "ci", 30, "host.read")
	for _, tk := range []string{btok, ctok} {
		if r := e.cli(tk, "GET", "/api/v1/groups", nil); r.code != 200 {
			t.Fatal(r.code)
		}
	}
	// Disable: the token stops, and re-enabling does not bring a token of a changed user back.
	if r := e.as(a, "PATCH", "/api/v1/users/"+e.userID("bob"), map[string]bool{"disabled": true}); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.cli(btok, "GET", "/api/v1/groups", nil); r.code != 401 {
		t.Fatalf("disabled owner: %d", r.code)
	}
	if r := e.as(a, "PATCH", "/api/v1/users/"+e.userID("bob"), map[string]bool{"disabled": false}); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.cli(btok, "GET", "/api/v1/groups", nil); r.code != 401 {
		t.Fatalf("re-enabled owner (revision changed): %d", r.code)
	}
	// A role change (revision bump) ends the token as well.
	if r := e.as(a, "POST", "/api/v1/users/"+e.userID("carol")+"/grants", map[string]any{"role": "operator", "scope": map[string]string{"type": "global"}}); r.code != 201 {
		t.Fatal(r.code)
	}
	if r := e.cli(ctok, "GET", "/api/v1/groups", nil); r.code != 401 {
		t.Fatalf("token after a role change: %d", r.code)
	}
}

func TestTokenRightsAreIntersectedOnEveryRequest(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	g1, g2 := e.superGroup("one"), e.superGroup("two")
	e.give("bob", "operator", "allow", g1)
	e.give("carol", "viewer", "allow", g1)
	e.give("carol", "viewer", "allow", g2)
	b := e.mustLogin("bob", bobPW)
	c := e.mustLogin("carol", carolPW)

	// A token cannot be wider than its owner, and a narrower token is narrower than the owner.
	e.reauth(c, carolPW)
	if r := e.as(c, "POST", "/api/v1/tokens", map[string]any{"name": "x", "permissions": []string{"run.plan"}, "expires_in_days": 1}); r.code != 422 {
		t.Fatalf("viewer asks for run.plan: %d", r.code)
	}
	planOnly, _ := e.mkToken(b, bobPW, "plan", 7, "run.plan")
	if r := e.cli(planOnly, "GET", "/api/v1/groups", nil); r.code != 403 || r.errCode() != "forbidden" {
		t.Fatalf("bob has host.read but his token does not: %d %s", r.code, r.body)
	}
	if r := e.cli(planOnly, "GET", "/api/v1/groups/"+g1, nil); r.code != 404 {
		t.Fatalf("token without host.read must not see a group it could see as a user: %d", r.code)
	}
	readTok, _ := e.mkToken(b, bobPW, "read", 7, "host.read")
	if r := e.cli(readTok, "GET", "/api/v1/groups/"+g1, nil); r.code != 200 {
		t.Fatalf("own group: %d", r.code)
	}
	if r := e.cli(readTok, "GET", "/api/v1/groups/"+g2, nil); r.code != 404 {
		t.Fatalf("foreign group with a token: %d", r.code)
	}
	var names []string
	for _, x := range decode[apitypes.GroupPage](t, e.cli(readTok, "GET", "/api/v1/groups", nil)).Items {
		names = append(names, x.Name)
	}
	if strings.Join(names, ",") != "one" {
		t.Fatalf("bob's token sees %v", names)
	}
	// Re-evaluated on every request: the owner's grant disappears (no revision bump, the
	// worst case) and the same token loses the right immediately.
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE user_id = $1`, e.userID("bob")); err != nil {
		t.Fatal(err)
	}
	if r := e.cli(readTok, "GET", "/api/v1/groups", nil); r.code != 403 {
		t.Fatalf("token outlived the owner's grant: %d", r.code)
	}
	// And a grant added behind the back never widens a token beyond its own list.
	e.give("bob", "admin", "allow", "")
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.users SET revision = revision - 1 WHERE username_norm = 'bob'`); err != nil {
		t.Fatal(err)
	}
	if r := e.cli(planOnly, "GET", "/api/v1/groups", nil); r.code != 403 {
		t.Fatalf("a plan-only token reads groups: %d", r.code)
	}
	if r := e.cli(readTok, "GET", "/api/v1/users", nil); r.code != 403 || r.errCode() != "token_not_allowed" {
		t.Fatalf("token on administration: %d %s", r.code, r.body)
	}
}

func TestTokenIDOR(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("alice", "viewer", "allow", "")
	e.give("bob", "viewer", "allow", "")
	a := e.mustLogin("alice", alicePW)
	b := e.mustLogin("bob", bobPW)
	atok, aid := e.mkToken(a, alicePW, "alice-token", 30, "host.read")
	_, bid := e.mkToken(b, bobPW, "bob-token", 30, "host.read")

	la := decode[apitypes.TokenList](t, e.as(e.mustLogin("alice", alicePW), "GET", "/api/v1/tokens", nil))
	lb := decode[apitypes.TokenList](t, e.as(b, "GET", "/api/v1/tokens", nil))
	if len(la.Items) != 1 || la.Items[0].Id != aid || len(lb.Items) != 1 || lb.Items[0].Id != bid {
		t.Fatalf("each user sees exactly their own tokens: %+v %+v", la, lb)
	}
	missing := e.as(b, "DELETE", "/api/v1/tokens/"+uuid0, nil)
	for name, r := range map[string]resp{
		"another user's token": e.as(b, "DELETE", "/api/v1/tokens/"+aid, nil),
		"malformed id":         e.as(b, "DELETE", "/api/v1/tokens/not-a-uuid", nil),
	} {
		if !sameShape(missing, r) || r.code != 404 {
			t.Errorf("%s differs from a missing token: %d %s", name, r.code, r.body)
		}
	}
	if g := e.cli(atok, "GET", "/api/v1/groups", nil); g.code != 200 {
		t.Fatalf("a refused revoke must not revoke: %d", g.code)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.api_tokens WHERE revoked_at IS NOT NULL`); n != 0 {
		t.Fatalf("revoked: %d", n)
	}
	// A token cannot manage tokens (it would be a way to mint credentials from a stolen one).
	if r := e.cli(atok, "GET", "/api/v1/tokens", nil); r.code != 403 || r.errCode() != "token_not_allowed" {
		t.Fatalf("token lists tokens: %d %s", r.code, r.body)
	}
}

// TestTokensOnAllMutatingRoutes: with a valid token and no cookie, every mutating route
// that has not declared token access answers 403 token_not_allowed and changes nothing.
func TestTokensOnAllMutatingRoutes(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("alice", "viewer", "allow", "")
	s := e.mustLogin("alice", alicePW)
	tok, _ := e.mkToken(s, alicePW, "ci", 30, "host.read")
	before := e.count(`SELECT (SELECT count(*) FROM sakuraops.users) + (SELECT count(*) FROM sakuraops.user_role_grants) + (SELECT count(*) FROM sakuraops.host_groups) + (SELECT count(*) FROM sakuraops.api_tokens)`)
	n := 0
	for _, rt := range httpserver.Routes(e.h) {
		if !rt.Mutating() || rt.Requirement.Token {
			continue
		}
		path := strings.NewReplacer("{user_id}", uuid0, "{grant_id}", uuid0, "{group_id}", uuid0, "{token_id}", uuid0, "{host_id}", uuid0).Replace(rt.Pattern)
		if r := e.cli(tok, rt.Method, path, map[string]any{}); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("%s %s with a token: %d %s", rt.Method, rt.Pattern, r.code, r.body)
		}
		n++
	}
	if n < 10 {
		t.Fatalf("only %d routes exercised", n)
	}
	if after := e.count(`SELECT (SELECT count(*) FROM sakuraops.users) + (SELECT count(*) FROM sakuraops.user_role_grants) + (SELECT count(*) FROM sakuraops.host_groups) + (SELECT count(*) FROM sakuraops.api_tokens)`); after != before {
		t.Fatalf("state changed: %d -> %d", before, after)
	}
}
