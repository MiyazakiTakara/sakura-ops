package profiles

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/builtin"
	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

const pingDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func resolver(slug string, v int) (string, bool) {
	if slug == "agent-ping" && v == 1 {
		return pingDigest, true
	}
	return "", false
}

func doc(defaults, policy, tasks string) []byte {
	return []byte(`{"apiVersion":"sakuraops/v1","kind":"Profile","metadata":{"id":"team-base","version":1,"name":"Team"},"defaults":` + defaults +
		`,"policy":` + policy + `,"tasks":` + tasks + `}`)
}

const okTasks = `[{"id":"agent-ping","version":1}]`

func TestCompileCanonicalAndDigestAreStable(t *testing.T) {
	t.Parallel()
	a, err := Compile(doc(`{"load_warn_per_cpu":3,"disk_warn_percent":70,"disk_crit_percent":90}`, `{"max_risk":"D0"}`, okTasks), resolver)
	if err != nil {
		t.Fatal(err)
	}
	// Key order and whitespace of the source do not matter; the digest covers the canonical bytes.
	b, err := Compile([]byte(`{ "tasks":[{"version":1,"id":"agent-ping","digest":"`+pingDigest+`"}], "policy":{"max_risk":"D0"},
	  "defaults":{"disk_crit_percent":90,"disk_warn_percent":70,"load_warn_per_cpu":3}, "metadata":{"name":"Team","version":1,"id":"team-base"},"kind":"Profile","apiVersion":"sakuraops/v1"}`), resolver)
	if err != nil {
		t.Fatal(err)
	}
	if a.Digest != b.Digest || string(a.Canonical) != string(b.Canonical) {
		t.Fatalf("not canonical:\n%s\n%s", a.Canonical, b.Canonical)
	}
	want := `{"apiVersion":"sakuraops/v1","defaults":{"disk_crit_percent":90,"disk_warn_percent":70,"load_warn_per_cpu":3},"kind":"Profile",` +
		`"metadata":{"id":"team-base","name":"Team","version":1},"policy":{"max_risk":"D0"},"tasks":[{"digest":"` + pingDigest + `","id":"agent-ping","version":1}]}`
	if string(a.Canonical) != want {
		t.Fatalf("canonical bytes:\n%s\nwant\n%s", a.Canonical, want)
	}
}

func TestCompileRefusals(t *testing.T) {
	t.Parallel()
	good := `{"max_risk":"D0"}`
	cases := map[string][]byte{
		"empty":                  nil,
		"unknown top field":      []byte(strings.Replace(string(doc(`{}`, good, okTasks)), `"kind"`, `"schedules":[],"kind"`, 1)),
		"unknown default":        doc(`{"timezone":1}`, good, okTasks),
		"secret-like field":      doc(`{"password":"x"}`, good, okTasks),
		"max_risk D1":            doc(`{}`, `{"max_risk":"D1"}`, okTasks),
		"max_risk missing":       doc(`{}`, `{}`, okTasks),
		"warn out of range":      doc(`{"disk_warn_percent":49,"disk_crit_percent":90}`, good, okTasks),
		"crit out of range":      doc(`{"disk_warn_percent":60,"disk_crit_percent":101}`, good, okTasks),
		"warn without crit":      doc(`{"disk_warn_percent":60}`, good, okTasks),
		"warn not below crit":    doc(`{"disk_warn_percent":90,"disk_crit_percent":90}`, good, okTasks),
		"load out of range":      doc(`{"load_warn_per_cpu":0}`, good, okTasks),
		"ttl out of range":       doc(`{"observation_ttl_minutes":1441}`, good, okTasks),
		"no tasks":               doc(`{}`, good, `[]`),
		"unknown task":           doc(`{}`, good, `[{"id":"nope","version":1}]`),
		"unknown task version":   doc(`{}`, good, `[{"id":"agent-ping","version":2}]`),
		"digest mismatch":        doc(`{}`, good, `[{"id":"agent-ping","version":1,"digest":"sha256:`+strings.Repeat("2", 64)+`"}]`),
		"malformed digest":       doc(`{}`, good, `[{"id":"agent-ping","version":1,"digest":"x"}]`),
		"duplicate task":         doc(`{}`, good, `[{"id":"agent-ping","version":1},{"id":"agent-ping","version":1}]`),
		"bad slug":               []byte(strings.Replace(string(doc(`{}`, good, okTasks)), `team-base`, `Team Base`, 1)),
		"wrong kind":             []byte(strings.Replace(string(doc(`{}`, good, okTasks)), `"Profile"`, `"Task"`, 1)),
		"version zero":           []byte(strings.Replace(string(doc(`{}`, good, okTasks)), `"version":1,"name"`, `"version":0,"name"`, 1)),
		"trailing data":          append(doc(`{}`, good, okTasks), []byte(` {}`)...),
		"control char in name":   []byte(strings.Replace(string(doc(`{}`, good, okTasks)), `"Team"`, `"Te\u0001am"`, 1)),
		"float default":          doc(`{"load_warn_per_cpu":2.5}`, good, okTasks),
		"null default stays out": doc(`{"load_warn_per_cpu":"2"}`, good, okTasks),
	}
	for name, src := range cases {
		if _, err := Compile(src, resolver); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func builtinTasks(t *testing.T) []*task.Definition {
	t.Helper()
	comp, err := task.NewCompiler(task.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	docs, err := builtin.Docs()
	if err != nil {
		t.Fatal(err)
	}
	m := map[string][]byte{}
	for _, d := range docs {
		m[d.Name] = d.Source
	}
	defs, err := catalog.LoadBuiltins(comp, m)
	if err != nil {
		t.Fatal(err)
	}
	return defs
}

func embedded(t *testing.T) map[string][]byte {
	t.Helper()
	docs, err := builtin.ProfileDocs()
	if err != nil || len(docs) == 0 {
		t.Fatalf("embedded profiles: %v", err)
	}
	m := map[string][]byte{}
	for _, d := range docs {
		m[d.Name] = d.Source
	}
	return m
}

func TestEmbeddedBuiltinProfilesAreInsideTheReservedNamespace(t *testing.T) {
	t.Parallel()
	defs, err := LoadBuiltins(embedded(t), builtinTasks(t))
	if err != nil {
		t.Fatal(err)
	}
	// linux-basic v1 is the published version of the first release (it pins linux-resources v1); v2 pins linux-resources v2 (NEXT-030).
	if len(defs) == 3 && (defs[0].Version != 1 || defs[1].Version != 2 || defs[2].Version != 3) {
		t.Errorf("profile versions must be ordered ascending for the store, got %d then %d", defs[0].Version, defs[1].Version)
	}
	byVersion := map[int]*Definition{}
	for _, d := range defs {
		if d.Slug != "linux-basic" || len(d.Tasks) != 5+map[int]int{1: 0, 2: 0, 3: 1}[d.Version] {
			t.Fatalf("linux-basic: %+v", d)
		}
		byVersion[d.Version] = d
	}
	if len(defs) != 3 || byVersion[1] == nil || byVersion[2] == nil || byVersion[3] == nil {
		t.Fatalf("linux-basic versions: %+v", defs)
	}
	pinned := func(d *Definition) int {
		for _, r := range d.Tasks {
			if r.Slug == "linux-resources" {
				return r.Version
			}
		}
		return 0
	}
	if pinned(byVersion[1]) != 1 || pinned(byVersion[2]) != 2 || pinned(byVersion[3]) != 2 {
		t.Errorf("linux-resources pins: v1 -> %d, v2 -> %d", pinned(byVersion[1]), pinned(byVersion[2]))
	}
	for _, d := range defs {
		if !ReservedSlug(d.Slug) {
			t.Errorf("builtin %q is outside %v: a custom profile could already own that id", d.Slug, ReservedPrefixes)
		}
		if d.MaxRisk != "D0" {
			t.Errorf("%s: max risk %s", d.Slug, d.MaxRisk)
		}
	}
}

func TestOutsideTheNamespaceIsABuildDefect(t *testing.T) {
	t.Parallel()
	m := map[string][]byte{"x.json": []byte(strings.Replace(string(embedded(t)["linux-basic.json"]), `"linux-basic"`, `"acme-basic"`, 1))}
	if _, err := LoadBuiltins(m, builtinTasks(t)); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("a builtin outside the namespace must be refused: %v", err)
	}
	dup := map[string][]byte{"a.json": embedded(t)["linux-basic.json"], "b.json": embedded(t)["linux-basic.json"]}
	if _, err := LoadBuiltins(dup, builtinTasks(t)); err == nil {
		t.Fatal("a duplicate must be refused")
	}
	for _, s := range []string{"linux-x", "sakura-x", "builtin-x"} {
		if !ReservedSlug(s) {
			t.Errorf("%s must be reserved", s)
		}
	}
	if ReservedSlug("agent-x") || ReservedSlug("team-base") {
		t.Error("only linux-, sakura- and builtin- are reserved for profiles")
	}
}

// fake store for the effective computation.
type fakeStore struct {
	in    HostInput
	err   error
	tasks map[string]TaskInfo
}

func (f *fakeStore) ListProfiles(context.Context, string, int, bool) ([]VersionRow, error) {
	return nil, nil
}
func (f *fakeStore) GetProfile(context.Context, string) (Record, []VersionRow, error) {
	return Record{}, nil, ErrNotFound
}
func (f *fakeStore) GetProfileVersion(context.Context, string, int) (VersionRow, error) {
	return VersionRow{}, ErrNotFound
}
func (f *fakeStore) TaskVersionByDigest(_ context.Context, d string) (TaskInfo, error) {
	if ti, ok := f.tasks[d]; ok {
		return ti, nil
	}
	return TaskInfo{}, ErrNotFound
}
func (f *fakeStore) HostInput(context.Context, authz.Visibility, string) (HostInput, error) {
	return f.in, f.err
}
func (f *fakeStore) SyncBuiltinProfiles(context.Context, []BuiltinData) (SyncResult, error) {
	return SyncResult{}, nil
}

func row(t *testing.T, src []byte) VersionRow {
	t.Helper()
	d, err := Compile(src, resolver)
	if err != nil {
		t.Fatal(err)
	}
	return VersionRow{ID: "pv", Slug: d.Slug, Source: SourceCustom, Version: d.Version, Name: d.Name, Digest: d.Digest, Canonical: d.Canonical}
}

func TestEffectiveSourcesAndRunnable(t *testing.T) {
	t.Parallel()
	f := &fakeStore{tasks: map[string]TaskInfo{pingDigest: {Slug: "agent-ping", Version: 1, Name: "Ping", Digest: pingDigest, Risk: "D0", Actions: []string{task.SimulatorEchoID}}}}
	svc := New(f, Config{Simulator: task.SimulatorLab}, nil) // the fixture task uses the simulator action: opt in (issue #105)

	// No profile: global defaults only.
	f.in = HostInput{HostID: "h", State: "pending", PolicyRev: 1}
	e, err := svc.Effective(context.Background(), authz.Visibility{}, "h")
	if err != nil || e.Profile != nil || len(e.Tasks) != 0 || e.Settings.DiskWarnPercent.Source.Kind != SourceGlobalDefault ||
		e.Settings.DiskWarnPercent.Value != GlobalDefaults.DiskWarnPercent || e.MaxRisk.Value != "D0" {
		t.Fatalf("no profile: %+v %v", e, err)
	}

	// Profile layer overlays only what it sets.
	f.in.Profile = ptr(row(t, doc(`{"observation_ttl_minutes":30}`, `{"max_risk":"D0"}`, okTasks)))
	f.in.State = "active"
	e, err = svc.Effective(context.Background(), authz.Visibility{}, "h")
	if err != nil {
		t.Fatal(err)
	}
	if e.Settings.ObservationTTLMinutes.Value != 30 || e.Settings.ObservationTTLMinutes.Source != (Source{Kind: SourceProfile, ProfileSlug: "team-base", ProfileVersion: 1}) ||
		e.Settings.LoadWarnPerCPU.Source.Kind != SourceGlobalDefault {
		t.Fatalf("sources: %+v", e.Settings)
	}
	// A runnable action on an active host is runnable; a pending host is not, with its own reason.
	if len(e.Tasks) != 1 || !e.Tasks[0].Runnable || e.Tasks[0].Reason != "" {
		t.Fatalf("active host: %+v", e.Tasks)
	}
	f.in.State = "suspended"
	if e, _ = svc.Effective(context.Background(), authz.Visibility{}, "h"); e.Tasks[0].Runnable || e.Tasks[0].Reason != ReasonHostNotActive {
		t.Fatalf("suspended host: %+v", e.Tasks)
	}
	// With the simulator off (the default) the same simulator task is not runnable: adapter_not_accepted plus blocked_by simulator_disabled.
	f.in.State = "active"
	off := New(f, Config{}, nil)
	if e, _ = off.Effective(context.Background(), authz.Visibility{}, "h"); e.Tasks[0].Runnable || e.Tasks[0].Reason != task.ReasonAdapterNotAccepted || e.Tasks[0].BlockedBy != task.ReasonSimulatorDisabled {
		t.Fatalf("simulator off: %+v", e.Tasks)
	}
	// An action without an accepted adapter stays blocked on an active host.
	f.in.State = "active"
	f.tasks[pingDigest] = TaskInfo{Slug: "agent-ping", Version: 1, Name: "Ping", Digest: pingDigest, Risk: "D0", Actions: []string{"linux.reboot.status"}}
	if e, _ = svc.Effective(context.Background(), authz.Visibility{}, "h"); e.Tasks[0].Runnable || e.Tasks[0].Reason != task.ReasonAdapterNotAccepted {
		t.Fatalf("no adapter: %+v", e.Tasks)
	}

	// Integrity: tampered bytes, and a pinned task that vanished, are never served.
	bad := *f.in.Profile
	bad.Canonical = append([]byte(nil), bad.Canonical...)
	bad.Canonical[5] ^= 1
	f.in.Profile = &bad
	if _, err := svc.Effective(context.Background(), authz.Visibility{}, "h"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampered: %v", err)
	}
	f.in.Profile = ptr(row(t, doc(`{}`, `{"max_risk":"D0"}`, okTasks)))
	delete(f.tasks, pingDigest)
	if _, err := svc.Effective(context.Background(), authz.Visibility{}, "h"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("dangling ref: %v", err)
	}
	// An invisible host.
	f.err = admin.ErrNotFound
	if _, err := svc.Effective(context.Background(), authz.Visibility{}, "h"); !errors.Is(err, admin.ErrNotFound) {
		t.Fatalf("hidden: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }

func TestCursor(t *testing.T) {
	t.Parallel()
	if s, ok := decodeCursor(encodeCursor("linux-basic")); !ok || s != "linux-basic" {
		t.Fatal("round trip")
	}
	for _, c := range []string{"!!", encodeCursor("Bad Slug"), strings.Repeat("a", 200)} {
		if _, ok := decodeCursor(c); ok {
			t.Errorf("cursor %q accepted", c)
		}
	}
}
