//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/builtin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// newCatalogSvc builds a catalog service over st. builtins nil means the embedded set.
func newCatalogSvc(t testing.TB, st *store.Store, reauth time.Duration, now func() time.Time, log *slog.Logger, builtins []*task.Definition, sim ...task.SimulatorMode) *catalog.Service {
	t.Helper()
	comp, err := task.NewCompiler(task.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	if builtins == nil {
		docs, err := builtin.Docs()
		if err != nil {
			t.Fatal(err)
		}
		m := map[string][]byte{}
		for _, d := range docs {
			m[d.Name] = d.Source
		}
		if builtins, err = catalog.LoadBuiltins(comp, m); err != nil {
			t.Fatal(err)
		}
	}
	return catalog.New(st, comp, catalog.Config{ReauthWindow: reauth, Now: now, Builtins: builtins, Simulator: simOrLab(sim)}, log)
}

func echoDoc(slug string, version int, msg string) string {
	return fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":%q,"version":%d,"name":"Echo task"},`+
		`"steps":[{"id":"one","action":"sakura.simulator.echo","version":1,"with":{"message":%q}}]}`, slug, version, msg)
}

func srcBody(doc string) map[string]string { return map[string]string{"format": "json", "source": doc} }

func etagOf(r resp) string { return r.hdr.Get("ETag") }

// importDraft imports doc as s and returns the draft id and ETag.
func (e *authEnv) importDraft(s session, doc string) (id, etag string) {
	e.t.Helper()
	r := e.as(s, "POST", "/api/v1/task-drafts", srcBody(doc))
	if r.code != 201 {
		e.t.Fatalf("import = %d %s", r.code, r.body)
	}
	return decode[apitypes.TaskDraft](e.t, r).Id, etagOf(r)
}

func (e *authEnv) publish(s session, id, etag string) resp {
	e.t.Helper()
	return e.as(s, "POST", "/api/v1/task-drafts/"+id+"/publish", nil, ifMatch(etag))
}

func (e *authEnv) mustPublish(s session, doc string) apitypes.TaskVersion {
	e.t.Helper()
	id, tag := e.importDraft(s, doc)
	r := e.publish(s, id, tag)
	if r.code != 201 {
		e.t.Fatalf("publish = %d %s", r.code, r.body)
	}
	return decode[apitypes.TaskVersion](e.t, r)
}

func TestMigration00008Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 7)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 8)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 8 {
		t.Fatalf("upgrade must apply only 00008: %v %v", applied, err)
	}
	app := mustConnect(t, c.appDSN(db))
	for _, a := range []string{"task.import", "task.draft_update", "task.draft_delete", "task.publish", "task.retire", "host.create", "settings.update", "user.password_reset"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); err != nil {
			t.Errorf("audit action %s: %s", a, describe(err))
		}
	}
	if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), 'task.made_up', 'success', 'ok')`); pgCode(err) != "23514" {
		t.Errorf("unknown audit action accepted: %v", err)
	}
}

func TestBuiltinCatalog(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	bob := e.mustLogin("bob", bobPW)

	r := e.as(bob, "GET", "/api/v1/tasks?limit=200", nil)
	if r.code != 200 {
		t.Fatalf("catalog = %d %s", r.code, r.body)
	}
	page := decode[apitypes.TaskCatalogPage](t, r)
	if len(page.Items) != 20 || page.NextCursor != nil {
		t.Fatalf("catalog has %d items", len(page.Items))
	}
	for _, it := range page.Items {
		// NEXT-022 and NEXT-030: exactly the four tasks whose adapters exist are runnable; the other fourteen stay refused.
		switch it.Slug {
		case "agent-ping", "agent-version", "linux-facts", "linux-resources", "linux-status", "linux-updates-status":
			if it.Source != "builtin" || !it.Availability.Runnable || it.Availability.Reason != nil || it.Retired {
				t.Errorf("builtin %s must be published, runnable and not retired: %+v", it.Slug, it)
			}
		default:
			if it.Source != "builtin" || it.Availability.Runnable || it.Availability.Reason == nil || *it.Availability.Reason != "adapter_not_accepted" || it.Retired {
				t.Errorf("builtin %s must be published, not runnable and not retired: %+v", it.Slug, it)
			}
		}
	}

	// Paging by cursor visits every task once, in slug order.
	seen := map[string]bool{}
	cursor, prev := "", ""
	for i := 0; i < 10; i++ {
		path := "/api/v1/tasks?limit=5"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		pg := decode[apitypes.TaskCatalogPage](t, e.as(bob, "GET", path, nil))
		for _, it := range pg.Items {
			if seen[it.Slug] || it.Slug <= prev {
				t.Fatalf("paging repeated or misordered %s after %s", it.Slug, prev)
			}
			seen[it.Slug], prev = true, it.Slug
		}
		if pg.NextCursor == nil {
			break
		}
		cursor = *pg.NextCursor
	}
	if len(seen) != 20 {
		t.Errorf("paging saw %d tasks", len(seen))
	}

	// Filters.
	for _, it := range decode[apitypes.TaskCatalogPage](t, e.as(bob, "GET", "/api/v1/tasks?risk=Z2", nil)).Items {
		if it.Risk != "Z2" {
			t.Errorf("risk filter leaked %s", it.Risk)
		}
	}
	if n := len(decode[apitypes.TaskCatalogPage](t, e.as(bob, "GET", "/api/v1/tasks?source=custom", nil)).Items); n != 0 {
		t.Errorf("custom filter = %d", n)
	}
	if n := len(decode[apitypes.TaskCatalogPage](t, e.as(bob, "GET", "/api/v1/tasks?q=REBOOT", nil)).Items); n < 2 {
		t.Errorf("q=REBOOT = %d", n)
	}
	if n := len(decode[apitypes.TaskCatalogPage](t, e.as(bob, "GET", "/api/v1/tasks?q=%25", nil)).Items); n != 0 {
		t.Errorf("a LIKE wildcard in q matched %d tasks", n)
	}
	for _, bad := range []string{"source=x", "risk=D9", "cursor=!!", "limit=0", "include_retired=maybe", "q=" + strings.Repeat("a", 65)} {
		if r := e.as(bob, "GET", "/api/v1/tasks?"+bad, nil); r.code != 400 {
			t.Errorf("%s = %d", bad, r.code)
		}
	}

	// Detail and the integrity of what is served.
	tv := decode[apitypes.Task](t, e.as(bob, "GET", "/api/v1/tasks/linux-facts", nil))
	if tv.Source != "builtin" || len(tv.Versions) != 1 || tv.Versions[0].Version != 1 {
		t.Fatalf("task = %+v", tv)
	}
	vr := e.as(bob, "GET", "/api/v1/tasks/linux-facts/versions/1", nil)
	if vr.code != 200 {
		t.Fatalf("version = %d %s", vr.code, vr.body)
	}
	v := decode[apitypes.TaskVersion](t, vr)
	canon, _ := json.Marshal(v.Definition.Document) // map keys are sorted: this is JCS for this ASCII document
	comp, _ := task.NewCompiler(task.BuiltinRegistry())
	def, err := comp.Compile(canon, task.FormatJSON)
	if err != nil || def.Digest != v.Definition.Digest || etagOf(vr) != `"`+def.Digest+`"` {
		t.Fatalf("digest of the served document: %v %v", err, def)
	}
	if v.PublishedBy != nil || !v.Definition.Availability.Runnable || len(v.Definition.Steps) != 1 {
		t.Errorf("version = %+v", v)
	}
	var stored []byte
	var dig string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT v.canonical, v.digest FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id=v.task_id WHERE t.slug='linux-facts'`).Scan(&stored, &dig); err != nil {
		t.Fatal(err)
	}
	again, err := comp.Compile(stored, task.FormatJSON)
	if err != nil || again.Digest != dig {
		t.Fatalf("stored canonical bytes do not recompile to the stored digest: %v", err)
	}
	for _, p := range []string{"/api/v1/tasks/nope", "/api/v1/tasks/linux-facts/versions/2", "/api/v1/tasks/linux-facts/versions/0", "/api/v1/tasks/linux-facts/versions/01", "/api/v1/tasks/Bad_Slug"} {
		if r := e.as(bob, "GET", p, nil); r.code != 404 {
			t.Errorf("%s = %d", p, r.code)
		}
	}

	// Syncing again changes nothing.
	res, err := e.cat.SyncBuiltins(context.Background())
	if err != nil || res.Inserted != 0 || res.Unchanged != 21 {
		t.Errorf("second sync = %+v %v", res, err)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_versions`); n != 21 {
		t.Errorf("versions = %d", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action LIKE 'task.%'`); n != 0 {
		t.Errorf("builtin sync must not write per-row audit events: %d", n)
	}
}

func TestBuiltinDriftAndSlugTakenFailClosed(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	comp, _ := task.NewCompiler(task.BuiltinRegistry())
	src, _ := builtin.Docs()
	var facts []byte
	for _, d := range src {
		if d.Name == "linux-facts.yaml" {
			facts = d.Source
		}
	}
	// Same id and version, different content: a release that forgot to bump the version.
	drifted, err := comp.Compile([]byte(strings.Replace(string(facts), "Informacje o systemie", "Zmieniona nazwa", 1)), task.FormatYAML)
	if err != nil {
		t.Fatal(err)
	}
	extra, err := comp.Compile([]byte(echoDoc("brand-new-builtin", 1, "x")), task.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	before := e.count(`SELECT count(*) FROM sakuraops.task_versions`)
	// The drifted document comes after the new one: the new one must be rolled back with it.
	svc := newCatalogSvc(t, e.st, 0, e.clock.Now, nil, []*task.Definition{extra, drifted})
	_, err = svc.SyncBuiltins(context.Background())
	var drift *catalog.BuiltinDriftError
	if !errors.As(err, &drift) || drift.Slug != "linux-facts" || drift.Version != 1 || !catalog.Permanent(err) {
		t.Fatalf("drift must be a permanent error naming the task, got %v", err)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_versions`); n != before {
		t.Errorf("drift left %d new rows behind", n-before)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.tasks WHERE slug = 'brand-new-builtin'`); n != 0 {
		t.Error("the sync was not atomic")
	}
	var name string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT name FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id=v.task_id WHERE t.slug='linux-facts'`).Scan(&name); err != nil || name != "Informacje o systemie" {
		t.Errorf("stored builtin was overwritten: %q %v", name, err)
	}

	// A bumped version is the legitimate way to change a builtin: both versions then exist.
	bumped, _ := comp.Compile([]byte(strings.Replace(strings.Replace(string(facts), "Informacje o systemie", "Zmieniona nazwa", 1), "version: 1\n  name", "version: 2\n  name", 1)), task.FormatYAML)
	if bumped == nil || bumped.Task.Metadata.Version != 2 {
		t.Fatalf("bumped doc: %v", bumped)
	}
	svc = newCatalogSvc(t, e.st, 0, e.clock.Now, nil, []*task.Definition{bumped})
	if res, err := svc.SyncBuiltins(context.Background()); err != nil || res.Inserted != 1 {
		t.Fatalf("bumped sync = %+v %v", res, err)
	}

	// A custom task on the id of a builtin that a later release adds.
	admin := e.adminSession()
	e.mustPublish(admin, echoDoc("late-builtin", 1, "custom"))
	late, _ := comp.Compile([]byte(echoDoc("late-builtin", 1, "builtin")), task.FormatJSON)
	svc = newCatalogSvc(t, e.st, 0, e.clock.Now, nil, []*task.Definition{late})
	var taken *catalog.BuiltinSlugTakenError
	if _, err := svc.SyncBuiltins(context.Background()); !errors.As(err, &taken) || !catalog.Permanent(err) {
		t.Errorf("custom task on a builtin id: %v", err)
	}
}

func TestTaskAuthorisation(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	e.give("carol", "operator", "allow", "")
	e.addUser("dave", "dave correct horse battery", false)
	doc := echoDoc("authz-task", 1, "hello")

	// Anonymous.
	for _, c := range []struct{ m, p string }{{"GET", "/api/v1/tasks"}, {"POST", "/api/v1/tasks/validate"}, {"GET", "/api/v1/task-drafts"},
		{"POST", "/api/v1/task-drafts/" + zeroUUID + "/publish"}, {"POST", "/api/v1/tasks/linux-facts/retire"}} {
		if r := e.do(c.m, c.p, nil); r.code != 401 {
			t.Errorf("anonymous %s %s = %d", c.m, c.p, r.code)
		}
	}
	// A signed-in user without any role cannot browse (host.read nowhere).
	if r := e.as(e.mustLogin("dave", "dave correct horse battery"), "GET", "/api/v1/tasks", nil); r.code != 403 {
		t.Errorf("no role GET /tasks = %d", r.code)
	}
	// Viewer and operator browse but cannot write or publish, fresh password confirmation or not.
	for _, who := range []struct{ name, pw string }{{"bob", bobPW}, {"carol", carolPW}} {
		s := e.mustLogin(who.name, who.pw)
		if r := e.reauth(s, who.pw); r.code != 200 {
			t.Fatal(r.code)
		}
		if r := e.as(s, "GET", "/api/v1/tasks", nil); r.code != 200 {
			t.Errorf("%s browse = %d", who.name, r.code)
		}
		if r := e.as(s, "GET", "/api/v1/tasks/linux-facts/versions/1", nil); r.code != 200 {
			t.Errorf("%s version = %d", who.name, r.code)
		}
		for _, c := range []struct {
			m, p string
			b    any
		}{
			{"POST", "/api/v1/tasks/validate", srcBody(doc)},
			{"GET", "/api/v1/task-drafts", nil},
			{"POST", "/api/v1/task-drafts", srcBody(doc)},
			{"POST", "/api/v1/tasks/linux-facts/versions/1/copy", map[string]string{"slug": "mine"}},
			{"POST", "/api/v1/task-drafts/" + zeroUUID + "/publish", nil},
			{"POST", "/api/v1/tasks/linux-facts/retire", nil},
		} {
			if r := e.as(s, c.m, c.p, c.b, ifMatch(`"d1"`)); r.code != 403 || r.errCode() != "forbidden" {
				t.Errorf("%s %s %s = %d %s", who.name, c.m, c.p, r.code, r.body)
			}
		}
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_drafts`); n != 0 {
		t.Errorf("denied requests stored %d drafts", n)
	}
	if e.denials() == 0 {
		t.Error("denied mutations are not counted")
	}

	// Admin: CSRF and Origin are enforced, a token can never mutate.
	alice := e.adminSession()
	if r := e.do("POST", "/api/v1/tasks/validate", srcBody(doc), withToken(e.cookieName(), alice.token)); r.code != 403 || r.errCode() != "csrf_invalid" {
		t.Errorf("no CSRF = %d %s", r.code, r.body)
	}
	if r := e.as(alice, "POST", "/api/v1/tasks/validate", srcBody(doc), withHeader("Origin", "https://evil.example.test")); r.code != 403 || r.errCode() != "origin_forbidden" {
		t.Errorf("foreign origin = %d %s", r.code, r.body)
	}
	if r := e.as(alice, "POST", "/api/v1/tasks/validate", srcBody(doc), withoutHeader("Origin")); r.code != 403 {
		t.Errorf("no origin = %d", r.code)
	}
	tok := e.as(alice, "POST", "/api/v1/tokens", map[string]any{"name": "ci", "permissions": []string{"task.write", "task.publish", "host.read"}, "expires_in_days": 1})
	if tok.code != 201 {
		t.Fatalf("token = %d %s", tok.code, tok.body)
	}
	raw := decode[apitypes.TokenCreated](t, tok).Token
	bearer := func(m, p string, b any) resp {
		return e.do(m, p, b, withoutHeader("Origin"), withHeader("Authorization", "Bearer "+raw))
	}
	if r := bearer("GET", "/api/v1/tasks", nil); r.code != 200 {
		t.Errorf("token read = %d %s", r.code, r.body)
	}
	for _, c := range []struct{ m, p string }{{"POST", "/api/v1/tasks/validate"}, {"POST", "/api/v1/task-drafts"}, {"GET", "/api/v1/task-drafts"},
		{"POST", "/api/v1/task-drafts/" + zeroUUID + "/publish"}, {"POST", "/api/v1/tasks/linux-facts/retire"}} {
		if r := bearer(c.m, c.p, srcBody(doc)); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("token %s %s = %d %s", c.m, c.p, r.code, r.body)
		}
	}
	// A request with the wrong method says so.
	if r := e.as(alice, "DELETE", "/api/v1/tasks", nil); r.code != 405 {
		t.Errorf("DELETE /tasks = %d", r.code)
	}
}

const zeroUUID = "00000000-0000-4000-8000-000000000000"

func TestValidateEndpoint(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	alice := e.adminSession()
	r := e.as(alice, "POST", "/api/v1/tasks/validate", srcBody(echoDoc("ok-task", 1, "x")))
	if r.code != 200 {
		t.Fatalf("validate = %d %s", r.code, r.body)
	}
	v := decode[apitypes.TaskValidation](t, r)
	if !v.Ok || v.Definition == nil || v.Definition.Id != "ok-task" || len(v.Issues) != 0 || !v.Definition.Availability.Runnable {
		t.Errorf("valid = %+v", v)
	}
	// A YAML source with a located error.
	yamlSrc := "apiVersion: \"sakuraops/v1\"\nkind: \"Task\"\nmetadata:\n  id: \"bad\"\n  version: 1\n  name: \"x\"\nsteps:\n  - id: \"a\"\n    action: \"no.such.action\"\n    version: 1\n"
	r = e.as(alice, "POST", "/api/v1/tasks/validate", map[string]string{"format": "yaml", "source": yamlSrc})
	v = decode[apitypes.TaskValidation](t, r)
	if r.code != 200 || v.Ok || len(v.Issues) == 0 || v.Issues[0].Code != "unknown_action" || v.Issues[0].Line == nil || *v.Issues[0].Line != 9 || v.Definition != nil {
		t.Errorf("invalid = %d %+v", r.code, v)
	}
	// Reserved builtin id, and the API word.
	for _, slug := range []string{"linux-facts", "validate"} {
		v = decode[apitypes.TaskValidation](t, e.as(alice, "POST", "/api/v1/tasks/validate", srcBody(echoDoc(slug, 1, "x"))))
		if v.Ok || v.Issues[0].Code != "reserved_slug" {
			t.Errorf("%s: %+v", slug, v)
		}
	}
	// A source over 64 KiB that still fits the request body limit is an issue, not a transport error.
	big := map[string]string{"format": "yaml", "source": strings.Repeat("# c\n", 20000)}
	v = decode[apitypes.TaskValidation](t, e.as(alice, "POST", "/api/v1/tasks/validate", big))
	if v.Ok || v.Issues[0].Code != "input_too_large" {
		t.Errorf("oversized source: %+v", v)
	}
	// A body over the limit is refused before it is read in full.
	huge := map[string]string{"format": "yaml", "source": strings.Repeat("a", 500<<10)}
	if r := e.as(alice, "POST", "/api/v1/tasks/validate", huge); r.code != 413 || r.errCode() != "payload_too_large" {
		t.Errorf("huge body = %d %s", r.code, r.body)
	}
	if r := e.as(alice, "POST", "/api/v1/task-drafts", huge); r.code != 413 {
		t.Errorf("huge draft body = %d", r.code)
	}
	// Wrong envelope.
	if r := e.as(alice, "POST", "/api/v1/tasks/validate", `{"format":"yaml","source":"x","extra":1}`); r.code != 400 {
		t.Errorf("unknown field = %d", r.code)
	}
	if r := e.as(alice, "POST", "/api/v1/tasks/validate", `{"format":"yaml","source":"x"}`, withHeader("Content-Type", "text/plain")); r.code != 415 {
		t.Errorf("content type = %d", r.code)
	}
	if n := e.count(`SELECT (SELECT count(*) FROM sakuraops.task_drafts) + (SELECT count(*) FROM sakuraops.audit_events WHERE action LIKE 'task.%')`); n != 0 {
		t.Errorf("validate wrote %d rows", n)
	}
}

func TestDraftLifecycle(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("carol", "admin", "allow", "")
	alice := e.adminSession()
	carol := e.mustLogin("carol", carolPW)

	// An invalid source is a 422 with issues and nothing is stored.
	r := e.as(alice, "POST", "/api/v1/task-drafts", srcBody(`{"apiVersion":"sakuraops/v1"}`))
	var inv apitypes.TaskInvalidError
	if r.code != 422 || json.Unmarshal(r.body, &inv) != nil || inv.Code != "invalid_task" || len(inv.Issues) == 0 || inv.RequestId == "" {
		t.Fatalf("invalid import = %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_drafts`); n != 0 {
		t.Fatalf("invalid import stored %d drafts", n)
	}
	for _, slug := range []string{"linux-facts", "linux-mine", "agent-x", "sakura-x", "builtin-x"} {
		if r := e.as(alice, "POST", "/api/v1/task-drafts", srcBody(echoDoc(slug, 1, "x"))); r.code != 409 || r.errCode() != "slug_reserved" {
			t.Errorf("%s import = %d %s", slug, r.code, r.body)
		}
	}

	id, tag := e.importDraft(alice, echoDoc("my-draft", 1, "one"))
	if tag != `"d1"` {
		t.Errorf("etag = %s", tag)
	}
	g := e.as(alice, "GET", "/api/v1/task-drafts/"+id, nil)
	d := decode[apitypes.TaskDraft](t, g)
	if g.code != 200 || etagOf(g) != tag || !d.Validation.Ok || d.Published || d.Slug != "my-draft" || !strings.Contains(d.Source, "one") {
		t.Fatalf("get = %d %+v", g.code, d)
	}
	if l := decode[apitypes.TaskDraftList](t, e.as(alice, "GET", "/api/v1/task-drafts", nil)); len(l.Items) != 1 || l.Items[0].Id != id {
		t.Errorf("list = %+v", l)
	}

	// If-Match: missing 428, malformed 400, stale 412, good 200 with the next ETag.
	put := func(s session, tag, doc string) resp {
		opts := []reqOpt{}
		if tag != "" {
			opts = append(opts, ifMatch(tag))
		}
		return e.as(s, "PUT", "/api/v1/task-drafts/"+id, srcBody(doc), opts...)
	}
	if r := put(alice, "", echoDoc("my-draft", 1, "two")); r.code != 428 {
		t.Errorf("no If-Match = %d", r.code)
	}
	if r := put(alice, "d1", echoDoc("my-draft", 1, "two")); r.code != 400 {
		t.Errorf("weak/malformed If-Match = %d", r.code)
	}
	if r := put(alice, `"d9"`, echoDoc("my-draft", 1, "two")); r.code != 412 || r.errCode() != "precondition_failed" {
		t.Errorf("stale If-Match = %d %s", r.code, r.body)
	}
	if r := put(alice, tag, `{"apiVersion":"x"}`); r.code != 422 {
		t.Errorf("invalid replace = %d", r.code)
	}
	r = put(alice, tag, echoDoc("my-draft", 1, "two"))
	if r.code != 200 || etagOf(r) != `"d2"` {
		t.Fatalf("replace = %d %s", r.code, r.body)
	}
	if got := decode[apitypes.TaskDraft](t, e.as(alice, "GET", "/api/v1/task-drafts/"+id, nil)); !strings.Contains(got.Source, "two") {
		t.Error("replace did not take")
	}
	if r := put(alice, tag, echoDoc("my-draft", 1, "three")); r.code != 412 {
		t.Errorf("replaying the old tag = %d", r.code)
	}

	// Another administrator never sees or touches it: 404 like a missing draft.
	for _, c := range []struct{ m, p string }{{"GET", "/api/v1/task-drafts/" + id}, {"DELETE", "/api/v1/task-drafts/" + id}} {
		if r := e.as(carol, c.m, c.p, nil); r.code != 404 {
			t.Errorf("foreign %s = %d", c.m, r.code)
		}
	}
	if r := e.as(carol, "PUT", "/api/v1/task-drafts/"+id, srcBody(echoDoc("my-draft", 1, "x")), ifMatch(`"d2"`)); r.code != 404 {
		t.Errorf("foreign PUT = %d", r.code)
	}
	if r := e.reauth(carol, carolPW); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.publish(carol, id, `"d2"`); r.code != 404 {
		t.Errorf("foreign publish = %d", r.code)
	}
	if l := decode[apitypes.TaskDraftList](t, e.as(carol, "GET", "/api/v1/task-drafts", nil)); len(l.Items) != 0 {
		t.Errorf("foreign list leaked %d drafts", len(l.Items))
	}
	for _, bad := range []string{"not-a-uuid", zeroUUID} {
		if r := e.as(alice, "GET", "/api/v1/task-drafts/"+bad, nil); r.code != 404 {
			t.Errorf("GET %s = %d", bad, r.code)
		}
	}

	if r := e.as(alice, "DELETE", "/api/v1/task-drafts/"+id, nil); r.code != 204 {
		t.Errorf("delete = %d", r.code)
	}
	if r := e.as(alice, "DELETE", "/api/v1/task-drafts/"+id, nil); r.code != 404 {
		t.Errorf("second delete = %d", r.code)
	}
	var okActions []string
	for _, a := range e.audit("task.import", "task.draft_update", "task.draft_delete") {
		if a.Result == "success" {
			okActions = append(okActions, a.Action)
		}
	}
	if strings.Join(okActions, ",") != "task.import,task.draft_update,task.draft_delete" {
		t.Errorf("successful audit = %v", okActions)
	}
	if !hasAudit(e.audit("task.draft_update"), "task.draft_update", "failure", "draft_conflict") {
		t.Error("a stale update is not audited as a failure")
	}

	// Per-user cap.
	for i := 0; i < catalog.MaxDraftsPerOwner; i++ {
		e.importDraft(alice, echoDoc(fmt.Sprintf("cap-%d", i), 1, "x"))
	}
	if r := e.as(alice, "POST", "/api/v1/task-drafts", srcBody(echoDoc("one-too-many", 1, "x"))); r.code != 409 || r.errCode() != "draft_limit" {
		t.Errorf("over the cap = %d %s", r.code, r.body)
	}
}

func TestPublishRules(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	// A session that has not confirmed its password cannot publish.
	fresh := e.mustLogin("alice", alicePW)
	id, tag := e.importDraft(fresh, echoDoc("pub-task", 1, "v1"))
	if r := e.publish(fresh, id, tag); r.code != 403 || r.errCode() != "reauth_required" {
		t.Fatalf("publish without reauth = %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_versions WHERE published_by IS NOT NULL`); n != 0 {
		t.Fatal("a refused publish wrote a version")
	}
	if r := e.reauth(fresh, alicePW); r.code != 200 {
		t.Fatal(r.code)
	}
	alice := fresh

	// If-Match is mandatory and must be current.
	if r := e.as(alice, "POST", "/api/v1/task-drafts/"+id+"/publish", nil); r.code != 428 {
		t.Errorf("publish without If-Match = %d", r.code)
	}
	if r := e.publish(alice, id, `"d7"`); r.code != 412 {
		t.Errorf("publish stale = %d", r.code)
	}

	r := e.publish(alice, id, tag)
	if r.code != 201 {
		t.Fatalf("publish = %d %s", r.code, r.body)
	}
	v1 := decode[apitypes.TaskVersion](t, r)
	if v1.Source != "custom" || v1.PublishedBy == nil || v1.Definition.Version != 1 || !v1.Definition.Availability.Runnable {
		t.Errorf("v1 = %+v", v1)
	}
	// The stored digest equals the compile of the stored canonical bytes.
	comp, _ := task.NewCompiler(task.BuiltinRegistry())
	var stored []byte
	var dig string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT v.canonical, v.digest FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id=v.task_id WHERE t.slug='pub-task'`).Scan(&stored, &dig); err != nil {
		t.Fatal(err)
	}
	if def, err := comp.Compile(stored, task.FormatJSON); err != nil || def.Digest != dig || dig != v1.Definition.Digest {
		t.Fatalf("stored digest %s vs recompiled: %v", dig, err)
	}

	// Idempotent: the same draft again, and a second draft with the same content, return the version.
	if r := e.publish(alice, id, tag); r.code != 200 || decode[apitypes.TaskVersion](t, r).Definition.Digest != v1.Definition.Digest {
		t.Errorf("republish same draft = %d %s", r.code, r.body)
	}
	id2, tag2 := e.importDraft(alice, echoDoc("pub-task", 1, "v1"))
	if r := e.publish(alice, id2, tag2); r.code != 200 {
		t.Errorf("republish same content = %d %s", r.code, r.body)
	}
	if d := decode[apitypes.TaskDraft](t, e.as(alice, "GET", "/api/v1/task-drafts/"+id, nil)); !d.Published {
		t.Error("draft should report that its content is published")
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id=v.task_id WHERE t.slug='pub-task'`); n != 1 {
		t.Errorf("idempotent publish wrote %d versions", n)
	}

	// Same version, different content: 409 and the stored version is unchanged.
	id3, tag3 := e.importDraft(alice, echoDoc("pub-task", 1, "other"))
	if r := e.publish(alice, id3, tag3); r.code != 409 || r.errCode() != "version_conflict" {
		t.Errorf("same version other digest = %d %s", r.code, r.body)
	}
	if d := decode[apitypes.TaskDraft](t, e.as(alice, "GET", "/api/v1/task-drafts/"+id3, nil)); d.Validation.Ok || d.Validation.Issues[0].Code != "version_conflict" {
		t.Errorf("draft validation should show the conflict: %+v", d.Validation)
	}

	// Higher versions publish; lower ones are refused even though they never existed.
	if v := e.mustPublish(alice, echoDoc("pub-task", 3, "v3")); v.Definition.Version != 3 {
		t.Errorf("v3 = %+v", v)
	}
	id4, tag4 := e.importDraft(alice, echoDoc("pub-task", 2, "v2"))
	if r := e.publish(alice, id4, tag4); r.code != 409 || r.errCode() != "version_not_greater" {
		t.Errorf("lower version = %d %s", r.code, r.body)
	}
	tv := decode[apitypes.Task](t, e.as(alice, "GET", "/api/v1/tasks/pub-task", nil))
	if len(tv.Versions) != 2 || tv.Versions[0].Version != 3 || tv.Versions[1].Version != 1 || tv.Source != "custom" {
		t.Errorf("task = %+v", tv)
	}
	cat := decode[apitypes.TaskCatalogPage](t, e.as(alice, "GET", "/api/v1/tasks?source=custom", nil))
	if len(cat.Items) != 1 || cat.Items[0].LatestVersion != 3 {
		t.Errorf("catalog = %+v", cat)
	}

	// Retire: builtin refused, custom retired, versions stay readable, no new version, idempotent.
	if r := e.as(alice, "POST", "/api/v1/tasks/linux-facts/retire", nil); r.code != 409 || r.errCode() != "builtin_immutable" {
		t.Errorf("retire builtin = %d %s", r.code, r.body)
	}
	if r := e.as(alice, "POST", "/api/v1/tasks/nope/retire", nil); r.code != 404 {
		t.Errorf("retire missing = %d", r.code)
	}
	r = e.as(alice, "POST", "/api/v1/tasks/pub-task/retire", nil)
	if rt := decode[apitypes.Task](t, r); r.code != 200 || !rt.Retired || rt.RetiredAt == nil {
		t.Fatalf("retire = %d %s", r.code, r.body)
	}
	if r := e.as(alice, "POST", "/api/v1/tasks/pub-task/retire", nil); r.code != 200 {
		t.Errorf("retire twice = %d", r.code)
	}
	okRetire := 0
	for _, a := range e.audit("task.retire") {
		if a.Result == "success" {
			okRetire++
		}
	}
	if okRetire != 1 {
		t.Errorf("retire succeeded-audited %d times (a no-op must not be audited)", okRetire)
	}
	if r := e.as(alice, "GET", "/api/v1/tasks/pub-task/versions/1", nil); r.code != 200 || !decode[apitypes.TaskVersion](t, r).Retired {
		t.Errorf("retired version unreadable: %d", r.code)
	}
	if n := len(decode[apitypes.TaskCatalogPage](t, e.as(alice, "GET", "/api/v1/tasks?source=custom", nil)).Items); n != 0 {
		t.Errorf("retired task listed by default: %d", n)
	}
	if n := len(decode[apitypes.TaskCatalogPage](t, e.as(alice, "GET", "/api/v1/tasks?source=custom&include_retired=true", nil)).Items); n != 1 {
		t.Errorf("include_retired = %d", n)
	}
	id5, tag5 := e.importDraft(alice, echoDoc("pub-task", 4, "v4"))
	if r := e.publish(alice, id5, tag5); r.code != 409 || r.errCode() != "task_retired" {
		t.Errorf("publish to retired = %d %s", r.code, r.body)
	}

	pub := e.audit("task.publish")
	okRows := 0
	for _, a := range pub {
		if a.Result == "success" {
			okRows++
		}
	}
	// v1, the idempotent returns (two), v3 succeeded; the refusals are audited as failures.
	if okRows != 4 || !hasAudit(pub, "task.publish", "failure", "version_conflict") || !hasAudit(pub, "task.publish", "failure", "version_not_greater") ||
		!hasAudit(pub, "task.publish", "failure", "task_retired") {
		t.Errorf("publish audit = %+v", pub)
	}
	if !strings.Contains(pub[1].Details, "pub-task") || !strings.Contains(pub[1].Details, "sha256:") {
		t.Errorf("audit details = %s", pub[1].Details)
	}
}

func TestPublishBuiltinIDIsRefusedEvenInsideTheTransaction(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	alice := e.adminSession()
	// Bypass the service's namespace check: a draft written straight into the table (as an older
	// release might have) still cannot publish onto a builtin task.
	var uid string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `SELECT id::text FROM sakuraops.users WHERE username_norm='alice'`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	doc := echoDoc("linux-facts", 2, "x")
	comp, _ := task.NewCompiler(task.BuiltinRegistry())
	def, err := comp.Compile([]byte(doc), task.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	if err := e.c.superConn(t, e.db).QueryRow(context.Background(), `INSERT INTO sakuraops.task_drafts (owner_id, format, source, slug, version, name, digest, created_at, updated_at)
		VALUES ($1, 'json', $2, 'linux-facts', 2, 'Echo task', $3, now(), now()) RETURNING id::text`, uid, doc, def.Digest).Scan(&id); err != nil {
		t.Fatal(err)
	}
	r := e.publish(alice, id, `"d1"`)
	if r.code != 422 && !(r.code == 409 && r.errCode() == "slug_reserved") {
		t.Errorf("publish onto a builtin = %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id=v.task_id WHERE t.slug='linux-facts'`); n != 1 {
		t.Errorf("builtin has %d versions", n)
	}
}

func TestCopyAsCustom(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	alice := e.adminSession()
	src := decode[apitypes.TaskVersion](t, e.as(alice, "GET", "/api/v1/tasks/linux-services-restart/versions/1", nil))

	r := e.as(alice, "POST", "/api/v1/tasks/linux-services-restart/versions/1/copy", map[string]string{"slug": "my-restart"})
	if r.code != 201 {
		t.Fatalf("copy = %d %s", r.code, r.body)
	}
	d := decode[apitypes.TaskDraft](t, r)
	if d.Slug != "my-restart" || d.Format != "json" || !d.Validation.Ok || d.Digest == src.Definition.Digest || etagOf(r) != `"d1"` {
		t.Fatalf("draft = %+v", d)
	}
	cd := d.Validation.Definition
	srcSteps, _ := json.Marshal(src.Definition.Document["steps"])
	cpSteps, _ := json.Marshal(cd.Document["steps"])
	srcIn, _ := json.Marshal(src.Definition.Document["inputs"])
	cpIn, _ := json.Marshal(cd.Document["inputs"])
	if string(srcSteps) != string(cpSteps) || string(srcIn) != string(cpIn) || cd.Risk != src.Definition.Risk {
		t.Errorf("the copy changed the steps or inputs:\n%s\n%s", srcSteps, cpSteps)
	}
	if src.Definition.Document["metadata"].(map[string]any)["id"] != "linux-services-restart" {
		t.Error("source changed")
	}

	for name, c := range map[string]struct {
		path, slug string
		code       int
	}{
		"builtin id":      {"/api/v1/tasks/linux-services-restart/versions/1/copy", "linux-facts", 409},
		"prefix":          {"/api/v1/tasks/linux-services-restart/versions/1/copy", "linux-my-restart", 409},
		"validate word":   {"/api/v1/tasks/linux-services-restart/versions/1/copy", "validate", 409},
		"bad slug":        {"/api/v1/tasks/linux-services-restart/versions/1/copy", "Bad Slug", 422},
		"missing source":  {"/api/v1/tasks/nope/versions/1/copy", "fine", 404},
		"missing version": {"/api/v1/tasks/linux-services-restart/versions/9/copy", "fine", 404},
	} {
		if r := e.as(alice, "POST", c.path, map[string]string{"slug": c.slug}); r.code != c.code {
			t.Errorf("%s = %d %s", name, r.code, r.body)
		}
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_drafts`); n != 1 {
		t.Errorf("drafts = %d", n)
	}

	// Publishing the copy: a custom task, no inherited approvals, still not runnable (real actions).
	r = e.publish(alice, d.Id, `"d1"`)
	if r.code != 201 {
		t.Fatalf("publish copy = %d %s", r.code, r.body)
	}
	pv := decode[apitypes.TaskVersion](t, r)
	if pv.Source != "custom" || pv.Definition.Availability.Runnable || pv.PublishedBy == nil {
		t.Errorf("published copy = %+v", pv)
	}
	rows := e.audit("task.import")
	if len(rows) == 0 || rows[0].Result != "success" || !strings.Contains(rows[0].Details, "linux-services-restart@1") || !hasAudit(rows, "task.import", "failure", "slug_reserved") {
		t.Errorf("copy audit = %+v", rows)
	}
}

func TestPublishedRowsAreImmutableInTheDatabase(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	alice := e.adminSession()
	e.mustPublish(alice, echoDoc("frozen", 1, "x"))
	ctx := context.Background()
	app := mustConnect(t, e.c.appDSN(e.db))
	super := e.c.superConn(t, e.db)

	// The application role holds no UPDATE or DELETE on versions and cannot delete tasks.
	for name, q := range map[string]string{
		"app update version":   `UPDATE sakuraops.task_versions SET name = 'x' WHERE true`,
		"app update digest":    `UPDATE sakuraops.task_versions SET digest = digest WHERE true`,
		"app update canon":     `UPDATE sakuraops.task_versions SET canonical = canonical WHERE true`,
		"app delete version":   `DELETE FROM sakuraops.task_versions`,
		"app delete task":      `DELETE FROM sakuraops.tasks`,
		"app update slug":      `UPDATE sakuraops.tasks SET slug = 'other' WHERE true`,
		"app truncate":         `TRUNCATE sakuraops.task_versions`,
		"app update drafts id": `UPDATE sakuraops.task_drafts SET owner_id = owner_id WHERE true`,
	} {
		if _, err := app.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("%s: expected permission denied, got %v", name, err)
		}
	}
	// Even a superuser cannot rewrite a published version: the trigger refuses.
	for name, q := range map[string]string{
		"update":   `UPDATE sakuraops.task_versions SET name = 'x'`,
		"delete":   `DELETE FROM sakuraops.task_versions`,
		"truncate": `TRUNCATE sakuraops.task_versions CASCADE`,
		"task del": `DELETE FROM sakuraops.tasks`,
		"task upd": `UPDATE sakuraops.tasks SET slug = 'other'`,
	} {
		_, err := super.Exec(ctx, q)
		if pgCode(err) != "23000" {
			t.Errorf("superuser %s: expected the immutability trigger, got %v", name, err)
		}
	}
	// Retirement is final.
	if r := e.as(alice, "POST", "/api/v1/tasks/frozen/retire", nil); r.code != 200 {
		t.Fatal(r.code)
	}
	if _, err := super.Exec(ctx, `UPDATE sakuraops.tasks SET retired_at = NULL, retired_by = NULL`); pgCode(err) != "23000" {
		t.Errorf("un-retire: %v", err)
	}
	// A builtin can never be marked retired, whatever the role.
	if _, err := app.Exec(ctx, `UPDATE sakuraops.tasks SET retired_at = now(), retired_by = (SELECT id FROM sakuraops.users LIMIT 1) WHERE source = 'builtin'`); pgCode(err) != "23514" {
		t.Errorf("retire builtin in SQL: %v", err)
	}

	// An insert cannot lie: the trigger recomputes the digest and cross-checks the document.
	var taskID string
	if err := super.QueryRow(ctx, `SELECT id::text FROM sakuraops.tasks WHERE slug='linux-facts'`).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	var cTask string
	if err := super.QueryRow(ctx, `SELECT id::text FROM sakuraops.tasks WHERE slug='frozen'`).Scan(&cTask); err != nil {
		t.Fatal(err)
	}
	comp, _ := task.NewCompiler(task.BuiltinRegistry())
	def, _ := comp.Compile([]byte(echoDoc("linux-facts", 5, "x")), task.FormatJSON)
	ins := func(taskID string, d *task.Definition, version int, name, digest string, by any) error {
		_, err := app.Exec(ctx, `INSERT INTO sakuraops.task_versions (task_id, version, name, digest, canonical, risk, capabilities, actions, published_by)
			VALUES ($1, $2, $3, $4, $5, 'D0', '{}', $6, $7)`, taskID, version, name, digest, d.Canonical, d.Task.Actions(), by)
		return err
	}
	if err := ins(taskID, def, 5, "Echo task", "sha256:"+strings.Repeat("0", 64), nil); pgCode(err) != "23000" {
		t.Errorf("wrong digest accepted: %v", err)
	}
	if err := ins(taskID, def, 6, "Echo task", def.Digest, nil); pgCode(err) != "23000" {
		t.Errorf("version not matching the document accepted: %v", err)
	}
	if err := ins(taskID, def, 5, "Other name", def.Digest, nil); pgCode(err) != "23000" {
		t.Errorf("name not matching the document accepted: %v", err)
	}
	var uid string
	_ = super.QueryRow(ctx, `SELECT id::text FROM sakuraops.users LIMIT 1`).Scan(&uid)
	if err := ins(taskID, def, 5, "Echo task", def.Digest, uid); pgCode(err) != "23000" {
		t.Errorf("builtin version with a publisher accepted: %v", err)
	}
	if err := ins(cTask, def, 5, "Echo task", def.Digest, nil); pgCode(err) != "23000" {
		t.Errorf("document of another slug accepted: %v", err)
	}
	// Valid builtin insert works; then a lower version is refused.
	if err := ins(taskID, def, 5, "Echo task", def.Digest, nil); err != nil {
		t.Errorf("valid builtin insert refused: %s", describe(err))
	}
	low, _ := comp.Compile([]byte(echoDoc("linux-facts", 3, "x")), task.FormatJSON)
	if err := ins(taskID, low, 3, "Echo task", low.Digest, nil); pgCode(err) != "23000" {
		t.Errorf("lower version accepted: %v", err)
	}
	if err := ins(taskID, low, 5, "Echo task", low.Digest, nil); pgCode(err) == "" {
		t.Error("duplicate version accepted")
	}
	// The slug "validate" and malformed slugs cannot exist at all.
	for _, slug := range []string{"validate", "Bad", "a b", "", "linux-x", "agent-x", "sakura-x", "builtin-x"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.tasks (slug, source, created_by) VALUES ($1, 'custom', (SELECT id FROM sakuraops.users LIMIT 1))`, slug); pgCode(err) != "23514" {
			t.Errorf("slug %q accepted: %v", slug, err)
		}
	}
}

func TestConcurrentPublishOfTheSameVersion(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	alice := e.adminSession()
	type draft struct{ id, tag string }
	var ds []draft
	for i := 0; i < 6; i++ {
		id, tag := e.importDraft(alice, echoDoc("race-task", 1, fmt.Sprintf("content %d", i)))
		ds = append(ds, draft{id, tag})
	}
	codes := make([]int, len(ds))
	var wg sync.WaitGroup
	for i, d := range ds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = e.publish(alice, d.id, d.tag).code
		}()
	}
	wg.Wait()
	created, conflict := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflict++
		}
	}
	if created != 1 || conflict != len(ds)-1 {
		t.Errorf("codes = %v, want exactly one 201 and the rest 409", codes)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id=v.task_id WHERE t.slug='race-task'`); n != 1 {
		t.Errorf("versions = %d", n)
	}
}

func TestPublishRechecksThePermissionInTheTransaction(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("carol", "admin", "allow", "")
	carol := e.mustLogin("carol", carolPW)
	if r := e.reauth(carol, carolPW); r.code != 200 {
		t.Fatal(r.code)
	}
	id, tag := e.importDraft(carol, echoDoc("recheck", 1, "x"))
	// The grant is removed after the request was authorised by the middleware but before the
	// transaction: simulate by revoking now and replaying through the service with the old revision.
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(),
		`UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE user_id = (SELECT id FROM sakuraops.users WHERE username_norm='carol')`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.users SET revision = revision + 1 WHERE username_norm='carol'`); err != nil {
		t.Fatal(err)
	}
	if r := e.publish(carol, id, tag); r.code != 401 && r.code != 403 {
		t.Errorf("publish after the grant was revoked = %d %s", r.code, r.body)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.task_versions WHERE published_by IS NOT NULL`); n != 0 {
		t.Error("a revoked administrator published")
	}
}
