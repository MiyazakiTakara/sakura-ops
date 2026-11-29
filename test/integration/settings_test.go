//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/db/migrations"
	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/settings"
)

const bobLogin = "bob correct horse battery"

func getSettings(t *testing.T, e *authEnv, s session) apitypes.InstanceSettings {
	t.Helper()
	r := e.as(s, "GET", "/api/v1/settings", nil)
	if r.code != 200 {
		t.Fatalf("GET /settings = %d %s", r.code, r.body)
	}
	return decode[apitypes.InstanceSettings](t, r)
}

func TestMigration00005UpgradeKeepsSettings(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 4)).Up(ctx); err != nil || len(applied) != 4 {
		t.Fatalf("up to 4: %v %v", applied, err)
	}
	app := mustConnect(t, c.appDSN(db))
	if _, err := app.Exec(ctx, `UPDATE sakuraops.instance_settings SET instance_name = 'Kept', timezone = 'Europe/Warsaw', revision = 5`); err != nil {
		t.Fatal(describe(err))
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 5)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 5 {
		t.Fatalf("upgrade must apply only 00005: %v %v", applied, err)
	}
	var name, tz string
	var url *string
	var rev int64
	if err := app.QueryRow(ctx, `SELECT instance_name, timezone, public_url, revision FROM sakuraops.instance_settings`).Scan(&name, &tz, &url, &rev); err != nil {
		t.Fatal(describe(err))
	}
	if name != "Kept" || tz != "Europe/Warsaw" || rev != 5 || url != nil {
		t.Fatalf("after upgrade: %q %q %v %d", name, tz, url, rev)
	}
	if v := migrations.LatestVersion(); v < 5 {
		t.Fatalf("latest = %d", v)
	}
	// The runtime role may write the new column; the database refuses what the API refuses.
	if _, err := app.Exec(ctx, `UPDATE sakuraops.instance_settings SET public_url = 'https://hub.example.test'`); err != nil {
		t.Fatalf("app may set public_url: %s", describe(err))
	}
	for name, q := range map[string]string{
		"http url":      `UPDATE sakuraops.instance_settings SET public_url = 'http://hub.example.test'`,
		"credentials":   `UPDATE sakuraops.instance_settings SET public_url = 'https://u@hub.example.test'`,
		"query":         `UPDATE sakuraops.instance_settings SET public_url = 'https://hub.example.test/?x'`,
		"space":         `UPDATE sakuraops.instance_settings SET public_url = 'https://hub .example.test'`,
		"tz traversal":  `UPDATE sakuraops.instance_settings SET timezone = '../etc/passwd '`,
		"tz space":      `UPDATE sakuraops.instance_settings SET timezone = 'Europe/War saw'`,
		"name padded":   `UPDATE sakuraops.instance_settings SET instance_name = ' x '`,
		"name control":  `UPDATE sakuraops.instance_settings SET instance_name = E'a\nb'`,
		"unknown audit": `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'settings.made_up', 'success', 'x')`,
	} {
		if _, err := app.Exec(ctx, q); pgCode(err) != "23514" {
			t.Errorf("%s: constraint did not hold: %v", name, err)
		}
	}
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'settings.update', 'success', 'ok')`); err != nil {
		t.Errorf("settings.update audit action: %s", describe(err))
	}
}

func TestSettingsReadAccess(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	for _, c := range []struct{ method, path string }{{"GET", "/api/v1/settings"}, {"PATCH", "/api/v1/settings"}, {"GET", "/api/v1/status"}} {
		if r := e.do(c.method, c.path, nil); r.code != 401 || r.errCode() != "unauthenticated" {
			t.Errorf("anonymous %s %s = %d %s", c.method, c.path, r.code, r.body)
		}
	}
	bob := e.mustLogin("bob", bobLogin)
	// No role: nothing to read settings with, but the status of the service is for any signed-in user.
	if r := e.as(bob, "GET", "/api/v1/settings", nil); r.code != 403 || r.errCode() != "forbidden" {
		t.Errorf("bob without roles GET /settings = %d %s", r.code, r.body)
	}
	if r := e.as(bob, "GET", "/api/v1/status", nil); r.code != 200 {
		t.Errorf("bob GET /status = %d %s", r.code, r.body)
	}
	// host.read in one group is enough to read.
	g := e.superGroup("web")
	e.give("bob", "viewer", "allow", g)
	bob = e.mustLogin("bob", bobLogin)
	got := getSettings(t, e, bob)
	if got.InstanceName != "SakuraOps" || got.Timezone != "UTC" || got.PublicUrl != "" || got.Revision != 1 {
		t.Errorf("defaults = %+v", got)
	}
	// A role without host.read (remote_access only) cannot.
	e.give("carol", "remote_access", "allow", "")
	if r := e.as(e.mustLogin("carol", carolPW), "GET", "/api/v1/settings", nil); r.code != 403 {
		t.Errorf("carol (remote_access) GET /settings = %d", r.code)
	}
}

func TestSettingsPatchAuthorisation(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	e.give("carol", "operator", "allow", "")
	body := map[string]any{"revision": 1, "instance_name": "Hacked"}

	// Viewer and operator cannot, with or without a password confirmation; the denial is audited.
	for _, who := range []struct{ name, pw string }{{"bob", bobLogin}, {"carol", carolPW}} {
		s := e.mustLogin(who.name, who.pw)
		e.reauth(s, who.pw)
		if r := e.as(s, "PATCH", "/api/v1/settings", body); r.code != 403 || r.errCode() != "forbidden" {
			t.Errorf("%s PATCH = %d %s", who.name, r.code, r.body)
		}
	}
	if rows := e.audit("authz.denied"); len(rows) != 2 {
		t.Errorf("authz.denied rows = %d, want 2", len(rows))
	}

	// Admin without a fresh confirmation: reauth_required and nothing changes.
	a := e.mustLogin("alice", alicePW)
	if r := e.as(a, "PATCH", "/api/v1/settings", body); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("no reauth = %d %s", r.code, r.body)
	}
	if g := getSettings(t, e, a); g.InstanceName != "SakuraOps" || g.Revision != 1 {
		t.Fatalf("settings changed without reauth: %+v", g)
	}
	// An expired confirmation counts as none.
	e.reauth(a, alicePW)
	e.advance(6 * time.Minute)
	if r := e.as(a, "PATCH", "/api/v1/settings", body); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("stale reauth = %d %s", r.code, r.body)
	}
	if g := getSettings(t, e, a); g.Revision != 1 {
		t.Fatalf("settings changed: %+v", g)
	}

	// Browser protections: no CSRF token, wrong token, foreign origin, no origin evidence, bearer.
	e.reauth(a, alicePW)
	for name, opts := range map[string][]reqOpt{
		"no csrf":      {withoutHeader("X-CSRF-Token")},
		"wrong csrf":   {withCSRF("not-the-token")},
		"foreign":      {withHeader("Origin", "https://evil.example.test")},
		"no origin":    {withoutHeader("Origin")},
		"cross-site":   {withHeader("Sec-Fetch-Site", "cross-site")},
		"bearer+nocok": {withoutHeader("Origin"), withHeader("Authorization", "Bearer sk_not_a_token")},
	} {
		r := e.do("PATCH", "/api/v1/settings", body, append([]reqOpt{withToken(e.cookieName(), a.token), withCSRF(a.csrf)}, opts...)...)
		want := map[string]string{"no csrf": "csrf_invalid", "wrong csrf": "csrf_invalid", "foreign": "origin_forbidden",
			"no origin": "origin_forbidden", "cross-site": "origin_forbidden", "bearer+nocok": "ambiguous_credentials"}[name]
		if r.errCode() != want || r.code < 400 {
			t.Errorf("%s = %d %s, want %s", name, r.code, r.body, want)
		}
	}
	// A bearer token never reaches the settings (session-only).
	if r := e.do("PATCH", "/api/v1/settings", body, withHeader("Authorization", "Bearer sk_not_a_token"), withoutHeader("Origin")); r.code != 403 || r.errCode() != "token_not_allowed" {
		t.Errorf("bearer PATCH = %d %s", r.code, r.body)
	}
	if g := getSettings(t, e, a); g.InstanceName != "SakuraOps" || g.Revision != 1 {
		t.Fatalf("a refused request changed the settings: %+v", g)
	}
	// Refused before the transaction (middleware): no success row exists, and the denials above are
	// the only audit evidence, exactly as for the other administrative routes.
	for _, r := range e.audit("settings.update") {
		if r.Result == "success" {
			t.Errorf("a refused request left a success audit row: %+v", r)
		}
	}
}

func TestSettingsPatchValidation(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	field := func(r resp) string {
		var v apitypes.Error
		_ = json.Unmarshal(r.body, &v)
		if v.FieldErrors == nil || len(*v.FieldErrors) != 1 {
			return "?"
		}
		return (*v.FieldErrors)[0].Path
	}
	for name, c := range map[string]struct {
		body any
		code int
		err  string
		path string
	}{
		"bad tz":        {map[string]any{"revision": 1, "timezone": "Mars/Olympus"}, 422, "invalid_request", "timezone"},
		"local tz":      {map[string]any{"revision": 1, "timezone": "Local"}, 422, "invalid_request", "timezone"},
		"traversal tz":  {map[string]any{"revision": 1, "timezone": "../../etc/passwd"}, 422, "invalid_request", "timezone"},
		"http url":      {map[string]any{"revision": 1, "public_url": "http://hub.example.test"}, 422, "invalid_request", "public_url"},
		"creds url":     {map[string]any{"revision": 1, "public_url": "https://u:p@hub.example.test"}, 422, "invalid_request", "public_url"},
		"query url":     {map[string]any{"revision": 1, "public_url": "https://hub.example.test/?a=b"}, 422, "invalid_request", "public_url"},
		"empty name":    {map[string]any{"revision": 1, "instance_name": "  "}, 422, "invalid_request", "instance_name"},
		"long name":     {map[string]any{"revision": 1, "instance_name": strings.Repeat("x", 101)}, 422, "invalid_request", "instance_name"},
		"no revision":   {map[string]any{"timezone": "UTC"}, 422, "invalid_request", "revision"},
		"nothing":       {map[string]any{"revision": 1}, 422, "invalid_request", "body"},
		"unknown field": {map[string]any{"revision": 1, "timezone": "UTC", "admin": true}, 400, "bad_request", ""},
		"wrong type":    {map[string]any{"revision": "1", "timezone": "UTC"}, 400, "bad_request", ""},
		"malformed":     {`{"revision":`, 400, "bad_request", ""},
	} {
		r := e.as(a, "PATCH", "/api/v1/settings", c.body)
		if r.code != c.code || r.errCode() != c.err || (c.path != "" && field(r) != c.path) {
			t.Errorf("%s = %d %s (field %s), want %d %s %s", name, r.code, r.body, field(r), c.code, c.err, c.path)
		}
	}
	if r := e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 1, "timezone": "UTC"}, withHeader("Content-Type", "text/plain")); r.code != 415 {
		t.Errorf("text/plain = %d", r.code)
	}
	if g := getSettings(t, e, a); g.Revision != 1 || g.Timezone != "UTC" || g.PublicUrl != "" {
		t.Fatalf("invalid requests changed the settings: %+v", g)
	}
	// Validation failures are audited by code, without echoing the offending value.
	rows := e.audit("settings.update")
	if !hasAudit(rows, "settings.update", "failure", "invalid_timezone") || !hasAudit(rows, "settings.update", "failure", "invalid_public_url") {
		t.Errorf("audit = %+v", rows)
	}
	for _, r := range rows {
		if strings.Contains(r.Details, "Mars") || strings.Contains(r.Details, "u:p") {
			t.Errorf("audit leaks a submitted value: %+v", r)
		}
	}
}

func TestSettingsPatchSucceedsAndIsAudited(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	r := e.as(a, "PATCH", "/api/v1/settings", map[string]any{
		"revision": 1, "instance_name": "  Lab Sakura ", "timezone": "Europe/Warsaw", "public_url": "HTTPS://Hub.Example.TEST/"})
	if r.code != 200 {
		t.Fatalf("PATCH = %d %s", r.code, r.body)
	}
	got := decode[apitypes.InstanceSettings](t, r)
	if got.InstanceName != "Lab Sakura" || got.Timezone != "Europe/Warsaw" || got.PublicUrl != "https://hub.example.test" || got.Revision != 2 {
		t.Fatalf("stored = %+v", got)
	}
	if g := getSettings(t, e, a); g != got {
		t.Fatalf("GET after PATCH = %+v, want %+v", g, got)
	}
	rows := e.audit("settings.update")
	if len(rows) != 1 || !hasAudit(rows, "settings.update", "success", "ok") || rows[0].Actor != e.userID("alice") ||
		!hasAll(rows[0].Details, "instance_name", "timezone", "public_url", `"revision": "2"`) {
		t.Fatalf("audit = %+v", rows)
	}
	if strings.Contains(rows[0].Details, "Lab Sakura") || strings.Contains(rows[0].Details, "hub.example.test") {
		t.Errorf("audit details carry values: %s", rows[0].Details)
	}

	// Partial update leaves the rest; an empty public_url clears it.
	r = e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 2, "public_url": ""})
	if got = decode[apitypes.InstanceSettings](t, r); r.code != 200 || got.PublicUrl != "" || got.Timezone != "Europe/Warsaw" || got.Revision != 3 {
		t.Fatalf("clear = %d %+v", r.code, got)
	}
	// A patch that changes nothing writes and audits nothing.
	r = e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 3, "timezone": "Europe/Warsaw"})
	if got = decode[apitypes.InstanceSettings](t, r); r.code != 200 || got.Revision != 3 || len(e.audit("settings.update")) != 2 {
		t.Fatalf("no-op = %d %+v, audits %d", r.code, got, len(e.audit("settings.update")))
	}
}

func TestSettingsRevisionConflict(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	if r := e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 1, "instance_name": "One"}); r.code != 200 {
		t.Fatalf("first = %d %s", r.code, r.body)
	}
	r := e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 1, "instance_name": "Two"})
	if r.code != 409 || r.errCode() != "settings_conflict" {
		t.Fatalf("stale = %d %s", r.code, r.body)
	}
	if g := getSettings(t, e, a); g.InstanceName != "One" || g.Revision != 2 {
		t.Fatalf("stale write changed settings: %+v", g)
	}
	if !hasAudit(e.audit("settings.update"), "settings.update", "failure", "settings_conflict") {
		t.Errorf("conflict not audited")
	}

	// Two writers from the same revision: exactly one wins.
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 2, "instance_name": []string{"A", "B"}[i]}).code
		}()
	}
	wg.Wait()
	if !(codes[0] == 200 && codes[1] == 409 || codes[0] == 409 && codes[1] == 200) {
		t.Fatalf("concurrent writers = %v, want one 200 and one 409", codes)
	}
	if g := getSettings(t, e, a); g.Revision != 3 {
		t.Fatalf("revision = %d, want 3", g.Revision)
	}
}

// The stored public URL is display data. It must not move the origin the hub trusts.
func TestPublicURLSettingDoesNotChangeTrustedOrigin(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	evil := "https://evil.example.test"
	if r := e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 1, "public_url": evil}); r.code != 200 {
		t.Fatalf("PATCH = %d %s", r.code, r.body)
	}
	r := e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 2, "instance_name": "X"}, withHeader("Origin", evil))
	if r.code != 403 || r.errCode() != "origin_forbidden" {
		t.Fatalf("an Origin equal to the stored public URL was accepted: %d %s", r.code, r.body)
	}
	if r := e.do("POST", "/api/v1/auth/login", map[string]string{"username": "alice", "password": alicePW}, withHeader("Origin", evil)); r.code != 403 {
		t.Fatalf("login from the stored public URL origin = %d", r.code)
	}
}

func TestStaleActorRevisionCannotPatch(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.users SET revision = revision + 1 WHERE username_norm = 'alice'`); err != nil {
		t.Fatal(err)
	}
	if r := e.as(a, "PATCH", "/api/v1/settings", map[string]any{"revision": 1, "instance_name": "Late"}); r.code != 401 {
		t.Fatalf("stale actor = %d %s", r.code, r.body)
	}
	var name string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT instance_name FROM sakuraops.instance_settings`).Scan(&name); err != nil || name != "SakuraOps" {
		t.Fatalf("name = %q, %v", name, err)
	}
}

func TestServiceStatus(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	bob := e.mustLogin("bob", bobLogin)
	r := e.as(bob, "GET", "/api/v1/status", nil)
	if r.code != 200 || r.hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d %v %s", r.code, r.hdr, r.body)
	}
	// Exactly the documented keys: no fabricated components.
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(r.body, &raw); err != nil || len(raw) != 4 {
		t.Fatalf("keys = %v, %v", raw, err)
	}
	got := decode[apitypes.ServiceStatus](t, r)
	if got.Database.Status != apitypes.ServiceStatusDatabaseStatusReady || got.Database.SchemaVersion == nil ||
		*got.Database.SchemaVersion != migrations.LatestVersion() || !got.Auth.Configured || got.Hub.Version == "" {
		t.Fatalf("status = %+v", got)
	}
	if d := got.Time.Sub(e.clock.Now()); d < -time.Second || d > time.Second {
		t.Errorf("time %v is not the server clock %v", got.Time, e.clock.Now())
	}
}

// The transaction rechecks the confirmation itself: a request that passed the first check but
// reaches the database after the window closed is refused and audited, and nothing is written.
func TestSettingsUpdateRechecksReauthInsideTransaction(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	su := e.c.superConn(t, e.db)
	var sid string
	var rev int64
	if err := su.QueryRow(context.Background(), `SELECT s.id::text, u.revision FROM sakuraops.sessions s JOIN sakuraops.users u ON u.id = s.user_id WHERE u.username_norm = 'alice' AND s.revoked_at IS NULL ORDER BY s.created_at DESC LIMIT 1`).Scan(&sid, &rev); err != nil {
		t.Fatal(describe(err))
	}
	late := func() time.Time { return e.clock.Now().Add(10 * time.Minute) }
	svc := settings.New(openApp(t, e.c, e.db), settings.Config{Now: late}, nil)
	name := "Late"
	_, err := svc.Update(context.Background(), admin.Actor{UserID: e.userID("alice"), SessionID: sid, Revision: rev},
		settings.Patch{Revision: 1, InstanceName: &name})
	if !errors.Is(err, admin.ErrReauthRequired) {
		t.Fatalf("err = %v, want reauth required", err)
	}
	if g := getSettings(t, e, a); g.InstanceName != "SakuraOps" || g.Revision != 1 {
		t.Fatalf("settings changed: %+v", g)
	}
	if !hasAudit(e.audit("settings.update"), "settings.update", "failure", "reauth_required") {
		t.Errorf("refusal not audited: %+v", e.audit("settings.update"))
	}
}
