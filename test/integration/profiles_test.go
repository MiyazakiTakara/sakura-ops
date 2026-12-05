//go:build integration

package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/builtin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/profiles"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// newProfilesSvc builds a profile service over st. builtins nil means the embedded set.
func newProfilesSvc(t testing.TB, st *store.Store, builtins []*profiles.Definition, sim ...task.SimulatorMode) *profiles.Service {
	t.Helper()
	if builtins == nil {
		comp, err := task.NewCompiler(task.BuiltinRegistry())
		if err != nil {
			t.Fatal(err)
		}
		tdocs, err := builtin.Docs()
		if err != nil {
			t.Fatal(err)
		}
		tm := map[string][]byte{}
		for _, d := range tdocs {
			tm[d.Name] = d.Source
		}
		tdefs, err := catalog.LoadBuiltins(comp, tm)
		if err != nil {
			t.Fatal(err)
		}
		pdocs, err := builtin.ProfileDocs()
		if err != nil {
			t.Fatal(err)
		}
		pm := map[string][]byte{}
		for _, d := range pdocs {
			pm[d.Name] = d.Source
		}
		if builtins, err = profiles.LoadBuiltins(pm, tdefs); err != nil {
			t.Fatal(err)
		}
	}
	return profiles.New(st, profiles.Config{Builtins: builtins, Simulator: simOrLab(sim)}, slog.New(slog.DiscardHandler))
}

func (e *authEnv) assign(s session, host, tag, versionID string) resp {
	e.t.Helper()
	return e.as(s, "PUT", "/api/v1/hosts/"+host+"/profile", map[string]string{"profile_version_id": versionID}, ifMatch(tag))
}

func (e *authEnv) effective(s session, host string) resp {
	e.t.Helper()
	return e.as(s, "GET", "/api/v1/hosts/"+host+"/effective-config", nil)
}

func (e *authEnv) basicV1(s session) apitypes.ProfileVersion { return e.basicV(s, 1) }

func (e *authEnv) basicV(s session, v int) apitypes.ProfileVersion {
	e.t.Helper()
	r := e.as(s, "GET", fmt.Sprintf("/api/v1/profiles/linux-basic/versions/%d", v), nil)
	if r.code != 200 {
		e.t.Fatalf("linux-basic v%d: %d %s", v, r.code, r.body)
	}
	return decode[apitypes.ProfileVersion](e.t, r)
}

// taskDigest reads the digest of a published task version.
func (e *authEnv) taskDigest(slug string, version int) string {
	e.t.Helper()
	var d string
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(),
		`SELECT v.digest FROM sakuraops.task_versions v JOIN sakuraops.tasks t ON t.id = v.task_id WHERE t.slug = $1 AND v.version = $2`, slug, version).Scan(&d); err != nil {
		e.t.Fatal(err)
	}
	return d
}

// customProfile inserts a custom profile version directly (there is no authoring API in the MVP)
// with the given defaults JSON object and returns the version id. The profile row is created on
// first use.
func (e *authEnv) customProfile(slug string, version int, defaults string, retire bool) string {
	e.t.Helper()
	ctx := context.Background()
	su := e.c.superConn(e.t, e.db)
	var pid string
	err := su.QueryRow(ctx, `SELECT id::text FROM sakuraops.profiles WHERE slug = $1`, slug).Scan(&pid)
	if err != nil {
		if err := su.QueryRow(ctx, `INSERT INTO sakuraops.profiles (slug, source, created_by) VALUES ($1, 'custom', $2) RETURNING id::text`,
			slug, e.userID("alice")).Scan(&pid); err != nil {
			e.t.Fatal(describe(err))
		}
	}
	doc := fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Profile","metadata":{"id":%q,"version":%d,"name":"Team base"},"defaults":%s,`+
		`"policy":{"max_risk":"D0"},"tasks":[{"id":"agent-ping","version":1,"digest":%q}]}`, slug, version, defaults, e.taskDigest("agent-ping", 1))
	id, err := e.insertVersion(pid, doc, true)
	if err != nil {
		e.t.Fatal(describe(err))
	}
	if retire {
		if _, err := su.Exec(ctx, `UPDATE sakuraops.profiles SET retired_at = now(), retired_by = $2 WHERE id = $1`, pid, e.userID("alice")); err != nil {
			e.t.Fatal(describe(err))
		}
	}
	return id
}

// insertVersion inserts raw canonical bytes (the digest is computed here, so only the trigger's
// content checks can refuse them) as the owner role.
func (e *authEnv) insertVersion(profileID, doc string, custom bool) (string, error) {
	sum := sha256.Sum256([]byte(doc))
	var by any
	if custom {
		by = e.userID("alice")
	}
	var id string
	ver, name := 1, "Team base"
	if i := strings.Index(doc, `"version":`); i >= 0 {
		fmt.Sscanf(doc[i+len(`"version":`):], "%d", &ver)
	}
	err := e.c.superConn(e.t, e.db).QueryRow(context.Background(),
		`INSERT INTO sakuraops.profile_versions (profile_id, version, name, digest, canonical, published_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id::text`,
		profileID, ver, name, "sha256:"+hex.EncodeToString(sum[:]), []byte(doc), by).Scan(&id)
	return id, err
}

func (e *authEnv) profileID(slug string) string {
	e.t.Helper()
	var id string
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(), `SELECT id::text FROM sakuraops.profiles WHERE slug = $1`, slug).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

// --- migration -------------------------------------------------------------------------------

func TestMigration00009Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 8)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.hosts (alias, alias_norm, env) VALUES ('Kept-01', 'kept-01', 'lab')`); err != nil {
		t.Fatal(describe(err))
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 9)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 9 {
		t.Fatalf("upgrade must apply only 00009: %v %v", applied, err)
	}
	var n int
	var pv *string
	if err := su.QueryRow(ctx, `SELECT count(*), max(profile_version_id::text) FROM sakuraops.hosts WHERE alias_norm = 'kept-01'`).Scan(&n, &pv); err != nil || n != 1 || pv != nil {
		t.Fatalf("an existing host must survive with no profile: %d %v %v", n, pv, err)
	}
	app := mustConnect(t, c.appDSN(db))
	for _, a := range []string{"host.profile_assign", "host.create", "task.publish"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); err != nil {
			t.Errorf("audit action %s: %s", a, describe(err))
		}
	}
	for _, a := range []string{"profile.made_up", "profile.publish"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); pgCode(err) != "23514" {
			t.Errorf("audit action %s must not be accepted before profile authoring exists: %v", a, err)
		}
	}
	// A custom profile may not take a builtin-namespace slug; a builtin one has no creator.
	for name, q := range map[string]string{
		"custom linux-":   `INSERT INTO sakuraops.profiles (slug, source, created_by) VALUES ('linux-mine', 'custom', NULL)`,
		"bad slug":        `INSERT INTO sakuraops.profiles (slug, source) VALUES ('Bad Slug', 'builtin')`,
		"builtin retired": `INSERT INTO sakuraops.profiles (slug, source, retired_at, retired_by) VALUES ('linux-x', 'builtin', now(), NULL)`,
	} {
		if _, err := su.Exec(ctx, q); pgCode(err) != "23514" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// --- builtin profile ---------------------------------------------------------------------

func TestBuiltinProfileCatalogAndSync(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("bob", "viewer", "allow", "")
	bob := e.mustLogin("bob", bobPW)

	r := e.as(bob, "GET", "/api/v1/profiles", nil)
	if r.code != 200 {
		t.Fatalf("catalog: %d %s", r.code, r.body)
	}
	page := decode[apitypes.ProfileCatalogPage](t, r)
	if len(page.Items) != 1 || page.Items[0].Slug != "linux-basic" || page.Items[0].Source != "builtin" || page.Items[0].LatestVersion != 3 ||
		page.Items[0].TaskCount != 6 || page.Items[0].Retired {
		t.Fatalf("catalog: %+v", page.Items)
	}
	pv := e.basicV1(bob)
	if pv.MaxRisk != "D0" || len(pv.Tasks) != 5 || pv.PublishedBy != nil || pv.Defaults.DiskWarnPercent == nil || *pv.Defaults.DiskWarnPercent != 80 {
		t.Fatalf("version: %+v", pv)
	}
	want := map[string]bool{"agent-ping": true, "linux-facts": true, "linux-resources": true, "linux-updates-audit": true, "agent-version": true}
	for _, tr := range pv.Tasks {
		if !want[tr.Slug] || tr.Digest != e.taskDigest(tr.Slug, tr.Version) {
			t.Errorf("task ref %+v is not pinned to the published digest", tr)
		}
		delete(want, tr.Slug)
	}
	if len(want) != 0 {
		t.Errorf("missing refs: %v", want)
	}
	if rr := e.as(bob, "GET", "/api/v1/profiles/linux-basic/versions/1", nil); rr.hdr.Get("ETag") != `"`+pv.Digest+`"` {
		t.Errorf("ETag %q", rr.hdr.Get("ETag"))
	}
	for path, code := range map[string]int{"/api/v1/profiles/nope": 404, "/api/v1/profiles/linux-basic/versions/4": 404,
		"/api/v1/profiles/linux-basic/versions/0": 404, "/api/v1/profiles?limit=0": 400, "/api/v1/profiles?cursor=!!": 400} {
		if rr := e.as(bob, "GET", path, nil); rr.code != code {
			t.Errorf("%s: %d %s", path, rr.code, rr.body)
		}
	}
	if rr := e.do("GET", "/api/v1/profiles", nil); rr.code != 401 {
		t.Errorf("anonymous: %d", rr.code)
	}
	// A user with no host.read anywhere cannot read the catalog.
	cs := e.mustLogin("carol", carolPW)
	if rr := e.as(cs, "GET", "/api/v1/profiles", nil); rr.code != 403 {
		t.Errorf("no grant: %d", rr.code)
	}

	// A second start of the hub on the same database loads nothing new (idempotent).
	res, err := e.prof.SyncBuiltins(context.Background())
	if err != nil || res.Inserted != 0 || res.Unchanged != 3 {
		t.Fatalf("resync: %+v %v", res, err)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.profile_versions`); n != 3 {
		t.Fatalf("versions: %d", n)
	}

	// Drift: same slug and version, other content. The hub must refuse to start and write nothing.
	doc := strings.Replace(string(mustProfileDoc(t)), `"disk_warn_percent": 80`, `"disk_warn_percent": 75`, 1)
	drifted := compileProfile(t, e, doc)
	svc := newProfilesSvc(t, e.st, []*profiles.Definition{drifted})
	_, err = svc.SyncBuiltins(context.Background())
	var d *profiles.BuiltinDriftError
	if !errors.As(err, &d) || !profiles.Permanent(err) || d.Slug != "linux-basic" || d.Version != 1 {
		t.Fatalf("drift must be refused: %v", err)
	}
	if got := e.basicV1(bob); got.Digest != pv.Digest {
		t.Fatal("drift changed the stored version")
	}
	// A bumped version is accepted as a new immutable version; the old ones stay and no host moves (version 2 is the shipped linux-resources@2 one).
	bumped := compileProfile(t, e, strings.Replace(doc, `"version": 1,`, `"version": 4,`, 1))
	svc = newProfilesSvc(t, e.st, []*profiles.Definition{bumped})
	if res, err := svc.SyncBuiltins(context.Background()); err != nil || res.Inserted != 1 {
		t.Fatalf("v2: %+v %v", res, err)
	}
	if got := e.basicV1(bob); got.Digest != pv.Digest {
		t.Fatal("v1 changed")
	}
}

func mustProfileDoc(t testing.TB) []byte {
	t.Helper()
	docs, err := builtin.ProfileDocs()
	if err != nil || len(docs) != 3 {
		t.Fatalf("embedded profiles: %v %d", err, len(docs))
	}
	for _, d := range docs {
		if d.Name == "linux-basic.json" { // version 1, the profile of the first release; linux-basic-v2.json is NEXT-030's
			return d.Source
		}
	}
	t.Fatal("linux-basic.json is not embedded")
	return nil
}

func compileProfile(t testing.TB, e *authEnv, doc string) *profiles.Definition {
	t.Helper()
	def, err := profiles.Compile([]byte(doc), func(slug string, version int) (string, bool) {
		var d string
		err := e.c.superConn(t, e.db).QueryRow(context.Background(),
			`SELECT v.digest FROM sakuraops.task_versions v JOIN sakuraops.tasks k ON k.id = v.task_id WHERE k.slug = $1 AND v.version = $2`, slug, version).Scan(&d)
		return d, err == nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return def
}

// --- immutability ------------------------------------------------------------------------

func TestProfileVersionIsImmutableAndChecked(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	ctx := context.Background()
	app := mustConnect(t, e.c.appDSN(e.db))
	su := e.c.superConn(t, e.db)
	for name, q := range map[string]string{
		"app update":   `UPDATE sakuraops.profile_versions SET name = 'x'`,
		"app delete":   `DELETE FROM sakuraops.profile_versions`,
		"app truncate": `TRUNCATE sakuraops.profile_versions`,
		"app delete p": `DELETE FROM sakuraops.profiles`,
		"app update p": `UPDATE sakuraops.profiles SET slug = 'x'`,
	} {
		if _, err := app.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("%s: the application role must hold no such grant: %v", name, err)
		}
	}
	// The triggers refuse even the owner role.
	for name, q := range map[string]string{
		"owner update":   `UPDATE sakuraops.profile_versions SET name = 'x'`,
		"owner delete":   `DELETE FROM sakuraops.profile_versions`,
		"owner truncate": `TRUNCATE sakuraops.profile_versions CASCADE`,
		"owner delete p": `DELETE FROM sakuraops.profiles`,
		"owner slug":     `UPDATE sakuraops.profiles SET slug = 'x'`,
	} {
		if _, err := su.Exec(ctx, q); pgCode(err) != "23000" {
			t.Errorf("%s must be refused by a trigger: %v", name, err)
		}
	}
	e.customProfile("team-base", 1, `{}`, false) // a valid custom version works
	team := e.profileID("team-base")
	ping := e.taskDigest("agent-ping", 1)
	reboot := e.taskDigest("linux-reboot", 1) // D1+: above the D0 policy
	doc := func(version int, defaults, maxRisk, tasks string) string {
		return fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Profile","metadata":{"id":"team-base","version":%d,"name":"Team base"},"defaults":%s,"policy":{"max_risk":%q},"tasks":%s}`,
			version, defaults, maxRisk, tasks)
	}
	ref := func(slug string, v int, digest string) string {
		return fmt.Sprintf(`{"id":%q,"version":%d,"digest":%q}`, slug, v, digest)
	}
	bad := map[string]string{
		"digest mismatch of a task ref": doc(2, `{}`, "D0", `[`+ref("agent-ping", 1, "sha256:"+strings.Repeat("0", 64))+`]`),
		"unknown task":                  doc(2, `{}`, "D0", `[`+ref("no-such-task", 1, ping)+`]`),
		"unknown task version":          doc(2, `{}`, "D0", `[`+ref("agent-ping", 9, ping)+`]`),
		"task above the policy risk":    doc(2, `{}`, "D0", `[`+ref("linux-reboot", 1, reboot)+`]`),
		"max_risk above D0":             doc(2, `{}`, "D1", `[`+ref("agent-ping", 1, ping)+`]`),
		"duplicate task":                doc(2, `{}`, "D0", `[`+ref("agent-ping", 1, ping)+`,`+ref("agent-ping", 1, ping)+`]`),
		"no tasks":                      doc(2, `{}`, "D0", `[]`),
		"unknown default":               doc(2, `{"timezone":5}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`),
		"default out of range":          doc(2, `{"disk_warn_percent":10,"disk_crit_percent":90}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`),
		"warn not below crit":           doc(2, `{"disk_warn_percent":90,"disk_crit_percent":80}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`),
		"warn without crit":             doc(2, `{"disk_warn_percent":80}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`),
		"string default":                doc(2, `{"load_warn_per_cpu":"2"}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`),
		"version not greater":           doc(1, `{}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`),
		"wrong slug":                    strings.Replace(doc(2, `{}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`), `"id":"team-base"`, `"id":"other"`, 1),
		"wrong kind":                    strings.Replace(doc(2, `{}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`), `"Profile"`, `"Task"`, 1),
	}
	for name, d := range bad {
		if _, err := e.insertVersion(team, d, true); pgCode(err) != "23000" {
			t.Errorf("%s must be refused by the trigger: %v", name, err)
		}
	}
	if _, err := e.insertVersion(team, doc(2, `{"disk_warn_percent":70,"disk_crit_percent":90}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`), true); err != nil {
		t.Fatalf("a valid version 2: %s", describe(err))
	}
	// A digest that does not match the bytes, and a builtin/custom publisher mismatch.
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.profile_versions (profile_id, version, name, digest, canonical, published_by) VALUES ($1, 3, 'x', $2, '{}', $3)`,
		team, "sha256:"+strings.Repeat("a", 64), e.userID("alice")); pgCode(err) != "23000" {
		t.Errorf("digest vs bytes: %v", err)
	}
	if _, err := e.insertVersion(team, doc(3, `{}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`), false); pgCode(err) != "23000" {
		t.Errorf("custom version without a publisher: %v", err)
	}
	basic := e.profileID("linux-basic")
	if _, err := e.insertVersion(basic, doc(2, `{}`, "D0", `[`+ref("agent-ping", 1, ping)+`]`), true); pgCode(err) != "23000" {
		t.Errorf("a builtin profile cannot have a publisher: %v", err)
	}
}

// --- assignment --------------------------------------------------------------------------

func TestNewHostGetsLinuxBasicAndAssignmentIsExplicit(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	basic := e.basicV(a, 3) // (NEXT-031/032: version 3 is the latest; the latest published version: 2 pins linux-resources@2 (NEXT-030); version 1 stays for hosts already on it

	h, tag := e.newHost(a, "web-01", "lab")
	if h.Profile == nil || h.Profile.Slug != "linux-basic" || h.Profile.Version != 3 || h.Profile.VersionId != basic.Id || h.Profile.Retired {
		t.Fatalf("a new host must get linux-basic: %+v", h.Profile)
	}
	if h.PolicyRev != 1 || tag != `"m1-p1"` {
		t.Fatalf("creation must not bump policy_rev: %d %s", h.PolicyRev, tag)
	}
	if hostAuditCount(e, "host.create") != 1 || !strings.Contains(e.audit("host.create")[0].Details, "linux-basic@3") {
		t.Fatal("creation audit must name the default profile")
	}
	if got := decode[apitypes.Host](t, e.getHost(a, h.Id)); got.Profile == nil || got.Profile.Slug != "linux-basic" {
		t.Fatalf("card: %+v", got.Profile)
	}
	if p := e.hostList(a, ""); p.Items[0].Profile == nil || p.Items[0].Profile.Slug != "linux-basic" {
		t.Fatalf("list: %+v", p.Items[0].Profile)
	}

	// Publishing a new profile version moves no host.
	v1 := e.customProfile("team-base", 1, `{"observation_ttl_minutes":30}`, false)
	if r := e.assign(a, h.Id, tag, v1); r.code != 200 {
		t.Fatalf("assign v1: %d %s", r.code, r.body)
	} else {
		tag = etag(r)
		if got := decode[apitypes.Host](t, r); got.Profile.Slug != "team-base" || got.PolicyRev != 2 || tag != `"m1-p2"` {
			t.Fatalf("assigned: %+v %d %s", got.Profile, got.PolicyRev, tag)
		}
	}
	v2 := e.customProfile("team-base", 2, `{"observation_ttl_minutes":10}`, false)
	if _, _, _, p := e.hostRow(h.Id); p != 2 {
		t.Fatalf("publishing a version bumped the host: %d", p)
	}
	if got := decode[apitypes.Host](t, e.getHost(a, h.Id)); got.Profile.Version != 1 || got.Profile.VersionId != v1 {
		t.Fatalf("host moved to a newer version without consent: %+v", got.Profile)
	}
	eff := decode[apitypes.EffectiveConfig](t, e.effective(a, h.Id))
	if eff.Settings.ObservationTtlMinutes.Value != 30 {
		t.Fatalf("effective config follows the pinned version: %+v", eff.Settings.ObservationTtlMinutes)
	}
	// Explicit reassignment moves it and bumps policy_rev; the same version again is a no-op.
	r := e.assign(a, h.Id, tag, v2)
	if r.code != 200 || decode[apitypes.Host](t, r).PolicyRev != 3 {
		t.Fatalf("assign v2: %d %s", r.code, r.body)
	}
	tag = etag(r)
	audits := hostAuditCount(e, "host.profile_assign")
	r = e.assign(a, h.Id, tag, v2)
	if r.code != 200 || etag(r) != tag || hostAuditCount(e, "host.profile_assign") != audits {
		t.Fatalf("same version again must change and audit nothing: %d %s", r.code, r.body)
	}
	row := e.audit("host.profile_assign")
	if len(row) != 2 || !strings.Contains(row[1].Details, "team-base@1") || !strings.Contains(row[1].Details, "team-base@2") || row[1].Actor != e.userID("alice") {
		t.Fatalf("audit: %+v", row)
	}
	// Back to the builtin as a new revision.
	if r := e.assign(a, h.Id, tag, basic.Id); r.code != 200 || decode[apitypes.Host](t, r).PolicyRev != 4 {
		t.Fatalf("back to linux-basic: %d %s", r.code, r.body)
	}
}

func TestAssignmentPreconditionsAndErrors(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	basic := e.basicV1(a)
	h, tag := e.newHost(a, "web-02", "lab")
	v1 := e.customProfile("team-base", 1, `{}`, false)
	url := "/api/v1/hosts/" + h.Id + "/profile"

	// If-Match: missing 428, malformed 400, stale 412.
	if r := e.as(a, "PUT", url, map[string]string{"profile_version_id": v1}); r.code != 428 {
		t.Errorf("no If-Match: %d", r.code)
	}
	if r := e.assign(a, h.Id, "garbage", v1); r.code != 400 {
		t.Errorf("malformed If-Match: %d", r.code)
	}
	if r := e.assign(a, h.Id, `"m1-p7"`, v1); r.code != 412 {
		t.Errorf("stale If-Match: %d", r.code)
	}
	// Body validation: unknown version and malformed id are 422; unknown fields are refused.
	if r := e.assign(a, h.Id, tag, uuid0); r.code != 422 {
		t.Errorf("unknown version: %d %s", r.code, r.body)
	}
	if r := e.assign(a, h.Id, tag, "not-a-uuid"); r.code != 422 {
		t.Errorf("malformed id: %d %s", r.code, r.body)
	}
	if r := e.as(a, "PUT", url, map[string]string{"profile_version_id": v1, "extra": "x"}, ifMatch(tag)); r.code != 400 {
		t.Errorf("unknown field: %d", r.code)
	}
	if r := e.assign(a, uuid0, tag, v1); r.code != 404 {
		t.Errorf("missing host: %d", r.code)
	}
	if _, _, _, p := e.hostRow(h.Id); p != 1 {
		t.Fatalf("refused calls bumped policy_rev: %d", p)
	}

	// Reauth: a session that has not confirmed its password recently is refused.
	fresh := e.mustLogin("alice", alicePW)
	if r := e.assign(fresh, h.Id, tag, v1); r.code != 403 || r.errCode() != "reauth_required" {
		t.Errorf("no reauth: %d %s", r.code, r.body)
	}
	e.advance(10 * time.Minute)
	if r := e.assign(a, h.Id, tag, v1); r.code != 403 || r.errCode() != "reauth_required" {
		t.Errorf("stale reauth: %d %s", r.code, r.body)
	}
	a = e.adminSession()

	// Permissions: only policy.manage globally. viewer, operator, approver, a group-scoped admin: 403.
	g := e.superGroup("ops")
	e.give("bob", "viewer", "allow", "")
	e.give("carol", "admin", "allow", g)
	e.addUser("dora", "dora correct horse battery", false)
	e.give("dora", "operator", "allow", "")
	for u, pw := range map[string]string{"bob": bobPW, "carol": carolPW, "dora": "dora correct horse battery"} {
		s := e.mustLogin(u, pw)
		e.reauth(s, pw)
		if r := e.assign(s, h.Id, tag, v1); r.code != 403 || r.errCode() != "forbidden" {
			t.Errorf("%s: %d %s", u, r.code, r.body)
		}
	}

	// A token never assigns, even the administrator's.
	tok, _ := e.mkToken(a, alicePW, "ci", 7, "host.read")
	if r := e.cli(tok, "PUT", url, map[string]string{"profile_version_id": v1}, ifMatch(tag)); r.code != 403 || r.errCode() != "token_not_allowed" {
		t.Errorf("token: %d %s", r.code, r.body)
	}
	// CSRF and origin.
	if r := e.as(a, "PUT", url, map[string]string{"profile_version_id": v1}, ifMatch(tag), withHeader("X-CSRF-Token", "bad")); r.code != 403 || r.errCode() != "csrf_invalid" {
		t.Errorf("csrf: %d %s", r.code, r.body)
	}
	if r := e.as(a, "PUT", url, map[string]string{"profile_version_id": v1}, ifMatch(tag), withHeader("Origin", "https://evil.example.test")); r.code != 403 {
		t.Errorf("origin: %d", r.code)
	}
	if r := e.do("PUT", url, map[string]string{"profile_version_id": v1}, ifMatch(tag)); r.code != 401 {
		t.Errorf("anonymous: %d", r.code)
	}
	if _, _, _, p := e.hostRow(h.Id); p != 1 {
		t.Fatalf("refused calls bumped policy_rev: %d", p)
	}
	if n := e.denials(); n < 3 {
		t.Errorf("denials must be audited: %d", n)
	}

	// Retired profile: 409 and nothing changes. The assignment that predates the retirement stays, flagged.
	if r := e.assign(a, h.Id, tag, v1); r.code != 200 {
		t.Fatalf("assign: %d %s", r.code, r.body)
	} else {
		tag = etag(r)
	}
	retired := e.customProfile("old-base", 1, `{}`, true)
	if r := e.assign(a, h.Id, tag, retired); r.code != 409 || r.errCode() != "profile_retired" {
		t.Errorf("retired profile: %d %s", r.code, r.body)
	}
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.profiles SET retired_at = now(), retired_by = $1 WHERE slug = 'team-base'`, e.userID("alice")); err != nil {
		t.Fatal(describe(err))
	}
	if got := decode[apitypes.Host](t, e.getHost(a, h.Id)); got.Profile == nil || got.Profile.Slug != "team-base" || !got.Profile.Retired {
		t.Fatalf("assignment to a retired profile stays visible and flagged: %+v", got.Profile)
	}
	if eff := decode[apitypes.EffectiveConfig](t, e.effective(a, h.Id)); eff.Profile == nil || !eff.Profile.Retired {
		t.Fatalf("effective config flags it too: %+v", eff.Profile)
	}
	// The database refuses it as well, whatever the service does.
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(),
		`UPDATE sakuraops.hosts SET profile_version_id = $2, policy_rev = policy_rev + 1 WHERE id = $1`, h.Id, retired); pgConstraint(err) != "hosts_profile_retired" {
		t.Errorf("trigger: %v", err)
	}
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(),
		`UPDATE sakuraops.hosts SET profile_version_id = $2 WHERE id = $1`, h.Id, basic.Id); pgConstraint(err) != "hosts_profile_needs_policy_rev" {
		t.Errorf("a profile change without a policy_rev bump: %v", err)
	}

	// Retired host: 409 and terminal.
	rh, rtag := e.newHost(a, "gone-01", "lab")
	if r := e.as(a, "POST", "/api/v1/hosts/"+rh.Id+"/retire", map[string]string{"reason": "decommissioned"}); r.code != 200 {
		t.Fatalf("retire: %d", r.code)
	} else {
		rtag = etag(r)
	}
	if r := e.assign(a, rh.Id, rtag, basic.Id); r.code != 409 || r.errCode() != "host_retired" {
		t.Errorf("retired host: %d %s", r.code, r.body)
	}
}

func TestAssignmentOnAHiddenHostIsNotFound(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	basic := e.basicV1(a)
	g1 := e.superGroup("secret")
	h, _ := e.newHost(a, "hidden-02", "lab")
	if r := e.joinGroup(a, h.Id, g1); r.code != 200 {
		t.Fatal(r.code)
	}
	e.give("alice", "viewer", "deny", g1)
	a = e.adminSession()
	missing := e.assign(a, uuid0, `"m1-p2"`, basic.Id)
	r := e.assign(a, h.Id, `"m1-p2"`, basic.Id)
	if r.code != 404 || !sameShape(r, missing) {
		t.Fatalf("assign on a hidden host: %d %s", r.code, r.body)
	}
	if r := e.effective(a, h.Id); r.code != 404 || !sameShape(r, e.effective(a, uuid0)) {
		t.Fatalf("effective config of a hidden host: %d %s", r.code, r.body)
	}
	if _, _, _, p := e.hostRow(h.Id); p != 2 {
		t.Fatalf("the hidden host changed: %d", p)
	}
}

// --- effective config --------------------------------------------------------------------

func TestEffectiveConfigSourcesAndScope(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	g1, g2 := e.superGroup("web"), e.superGroup("db")
	h1, _ := e.newHost(a, "h1-web", "lab")
	h2, _ := e.newHost(a, "h2-db", "lab")
	for _, j := range [][2]string{{h1.Id, g1}, {h2.Id, g2}} {
		if r := e.joinGroup(a, j[0], j[1]); r.code != 200 {
			t.Fatal(r.code)
		}
	}
	e.give("bob", "viewer", "allow", g1)
	e.give("carol", "viewer", "allow", "")
	b := e.mustLogin("bob", bobPW)
	c := e.mustLogin("carol", carolPW)

	r := e.effective(c, h1.Id)
	if r.code != 200 {
		t.Fatalf("effective: %d %s", r.code, r.body)
	}
	eff := decode[apitypes.EffectiveConfig](t, r)
	profSrc := func(s apitypes.EffectiveSource) bool {
		return s.Kind == "profile" && s.ProfileSlug != nil && *s.ProfileSlug == "linux-basic" && s.ProfileVersion != nil && *s.ProfileVersion == 3
	}
	if eff.HostId != h1.Id || eff.HostState != "pending" || eff.Profile == nil || eff.Profile.Slug != "linux-basic" ||
		eff.Settings.DiskWarnPercent.Value != 80 || !profSrc(eff.Settings.DiskWarnPercent.Source) ||
		eff.Settings.DiskCritPercent.Value != 90 || eff.Settings.LoadWarnPerCpu.Value != 2 || eff.Settings.ObservationTtlMinutes.Value != 60 ||
		eff.MaxRisk.Value != "D0" || !profSrc(eff.MaxRisk.Source) {
		t.Fatalf("profile layer: %+v", eff)
	}
	if len(eff.Tasks) != 6 {
		t.Fatalf("tasks: %+v", eff.Tasks)
	}
	for _, tk := range eff.Tasks {
		// Nothing becomes runnable on a pending host. The tasks whose adapters exist (NEXT-022) say so; the others still lack an adapter.
		wantReason := "adapter_not_accepted"
		switch tk.Slug {
		case "agent-ping", "agent-version", "linux-facts", "linux-resources", "linux-status", "linux-updates-status":
			wantReason = "host_not_active"
		}
		if tk.Runnable || tk.Reason == nil || string(*tk.Reason) != wantReason || tk.Risk != "D0" || tk.Digest != e.taskDigest(tk.Slug, tk.Version) {
			t.Errorf("task %+v", tk)
		}
	}

	// A profile that sets only some fields: those come from it, the rest from the global default.
	v := e.customProfile("team-base", 1, `{"observation_ttl_minutes":15}`, false)
	tag1 := etag(e.getHost(a, h1.Id)) // joining the group bumped policy_rev
	if r := e.assign(a, h1.Id, tag1, v); r.code != 200 {
		t.Fatalf("assign: %d %s", r.code, r.body)
	}
	eff = decode[apitypes.EffectiveConfig](t, e.effective(c, h1.Id))
	if eff.Settings.ObservationTtlMinutes.Value != 15 || eff.Settings.ObservationTtlMinutes.Source.Kind != "profile" ||
		*eff.Settings.ObservationTtlMinutes.Source.ProfileSlug != "team-base" ||
		eff.Settings.DiskWarnPercent.Value != profiles.GlobalDefaults.DiskWarnPercent || eff.Settings.DiskWarnPercent.Source.Kind != "global_default" ||
		eff.Settings.DiskWarnPercent.Source.ProfileSlug != nil || eff.PolicyRev != 3 || len(eff.Tasks) != 1 {
		t.Fatalf("mixed sources: %+v", eff)
	}

	// A host with no profile: everything is the global default, no tasks.
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.hosts SET profile_version_id = NULL, policy_rev = policy_rev + 1 WHERE id = $1`, h2.Id); err != nil {
		t.Fatal(describe(err))
	}
	eff = decode[apitypes.EffectiveConfig](t, e.effective(c, h2.Id))
	if eff.Profile != nil || len(eff.Tasks) != 0 || eff.Settings.DiskCritPercent.Source.Kind != "global_default" || eff.MaxRisk.Source.Kind != "global_default" {
		t.Fatalf("no profile: %+v", eff)
	}
	if hc := decode[apitypes.Host](t, e.getHost(c, h2.Id)); hc.Profile != nil {
		t.Fatalf("card must show no profile: %+v", hc.Profile)
	}

	// Scope: the group-scoped reader sees its own host and a hidden one looks like a missing one.
	if r := e.effective(b, h1.Id); r.code != 200 {
		t.Fatalf("bob own host: %d", r.code)
	}
	if r := e.effective(b, h2.Id); r.code != 404 || !sameShape(r, e.effective(b, uuid0)) {
		t.Fatalf("bob hidden host: %d %s", r.code, r.body)
	}
	if r := e.effective(b, "not-a-uuid"); r.code != 404 {
		t.Fatalf("malformed id: %d", r.code)
	}
	// A token: same filtered answers.
	tok, _ := e.mkToken(b, bobPW, "ci", 7, "host.read")
	if r := e.cli(tok, "GET", "/api/v1/hosts/"+h1.Id+"/effective-config", nil); r.code != 200 {
		t.Fatalf("token: %d %s", r.code, r.body)
	}
	if r := e.cli(tok, "GET", "/api/v1/hosts/"+h2.Id+"/effective-config", nil); r.code != 404 {
		t.Fatalf("token hidden: %d", r.code)
	}
	if r := e.cli(tok, "GET", "/api/v1/profiles/linux-basic", nil); r.code != 200 {
		t.Fatalf("token profile: %d", r.code)
	}
	// No grant at all.
	dora := "dora correct horse battery"
	e.addUser("dora", dora, false)
	if r := e.effective(e.mustLogin("dora", dora), h1.Id); r.code != 404 { // the route hides denials like a missing host
		t.Fatalf("no grant: %d", r.code)
	}
}

// --- listing ----------------------------------------------------------------------------

func TestHostListExcludeRetired(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	a := e.adminSession()
	e.newHost(a, "live-01", "lab")
	gone, _ := e.newHost(a, "gone-02", "lab")
	if r := e.as(a, "POST", "/api/v1/hosts/"+gone.Id+"/retire", map[string]string{"reason": "replaced"}); r.code != 200 {
		t.Fatalf("retire: %d", r.code)
	}
	for q, want := range map[string]string{"": "gone-02,live-01", "?exclude_retired=false": "gone-02,live-01", "?exclude_retired=true": "live-01",
		"?exclude_retired=true&state=retired": ""} {
		if got := strings.Join(aliases(e.hostList(a, q)), ","); got != want {
			t.Errorf("%q: %s, want %s", q, got, want)
		}
	}
	if r := e.as(a, "GET", "/api/v1/hosts?exclude_retired=maybe", nil); r.code != 400 {
		t.Errorf("bad value: %d", r.code)
	}
	// Pages are filtered before paging: one visible host fills one page and has no next page.
	if p := e.hostList(a, "?exclude_retired=true&limit=1"); len(p.Items) != 1 || p.NextCursor != nil {
		t.Errorf("paging: %+v", p)
	}
}
