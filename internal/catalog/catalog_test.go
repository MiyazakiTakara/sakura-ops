package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/builtin"
	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

func builtinDefs(t testing.TB) (*task.Compiler, []*task.Definition) {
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
	defs, err := LoadBuiltins(comp, m)
	if err != nil {
		t.Fatal(err)
	}
	return comp, defs
}

const customDoc = `{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":"my-echo","version":1,"name":"Echo"},
"inputs":{"msg":{"type":"string","label":"Message","default":"hi"}},
"steps":[{"id":"one","action":"sakura.simulator.echo","version":1,"with":{"message":{"input":"msg"}}}]}`

func TestAllEighteenBuiltinsLoad(t *testing.T) {
	t.Parallel()
	_, defs := builtinDefs(t)
	// 18 task ids; linux-resources has two published versions (1: declared by the first release, never runnable; 2: NEXT-030).
	if len(defs) != 21 {
		t.Fatalf("got %d builtin definitions, want 21 (18 ids + linux-status + linux-updates-status, linux-resources twice)", len(defs))
	}
	runnable := map[string]bool{"agent-ping": true, "agent-version": true, "linux-facts": true, "linux-resources": true, "linux-status": true, "linux-updates-status": true} // NEXT-022, NEXT-030, NEXT-031/032
	n := 0
	for _, d := range defs {
		ok, reason := task.Availability(d.Task.Actions())
		id := d.Task.Metadata.ID
		switch {
		case runnable[id] && (!ok || reason != ""):
			t.Errorf("%s must be runnable (%v %q)", id, ok, reason)
		case !runnable[id] && (ok || reason != task.ReasonAdapterNotAccepted):
			t.Errorf("%s must not be runnable yet (%v %q)", id, ok, reason)
		}
		if ok {
			n++
		}
	}
	if n != 7 {
		t.Errorf("%d runnable builtin versions, want exactly 7 (linux-resources v1 and v2 share an action id; linux-status and linux-updates-status are NEXT-031/032)", n)
	}
}

func TestLoadBuiltinsRejectsBrokenAndDuplicate(t *testing.T) {
	t.Parallel()
	comp, _ := builtinDefs(t)
	if _, err := LoadBuiltins(comp, map[string][]byte{"x.yaml": []byte("nope: [")}); err == nil {
		t.Error("a broken manifest must be an error")
	}
	if _, err := LoadBuiltins(comp, map[string][]byte{"a.yaml": []byte(customDoc), "b.yaml": []byte(customDoc)}); err == nil {
		t.Error("two manifests with the same id and version must be an error")
	}
}

// The store refuses a version that is not greater than every published one, so builtin versions of one task must come out ascending even
// though "linux-resources-v2.yaml" sorts before "linux-resources.yaml" by file name.
func TestBuiltinVersionsAreOrderedAscendingPerTask(t *testing.T) {
	t.Parallel()
	_, defs := builtinDefs(t)
	last := map[string]int{}
	for i, d := range defs {
		id, v := d.Task.Metadata.ID, d.Task.Metadata.Version
		if v <= last[id] {
			t.Errorf("%s version %d comes after version %d", id, v, last[id])
		}
		last[id] = v
		if i > 0 && defs[i-1].Task.Metadata.ID > id {
			t.Errorf("tasks are not ordered by id at %s", id)
		}
	}
	if last["linux-resources"] != 2 {
		t.Errorf("linux-resources latest builtin version %d, want 2", last["linux-resources"])
	}
}

func TestValidateRules(t *testing.T) {
	t.Parallel()
	comp, defs := builtinDefs(t)
	svc := New(nil, comp, Config{Builtins: defs, Simulator: task.SimulatorLab}, nil) // customDoc uses the simulator: opt in (issue #105)
	off := New(nil, comp, Config{Builtins: defs}, nil)
	if ov, err := off.Validate(FormatJSON, customDoc); err != nil || !ov.OK || ov.Definition == nil || ov.Definition.Availability.Runnable ||
		ov.Definition.Availability.Reason != task.ReasonAdapterNotAccepted || ov.Definition.Availability.BlockedBy != task.ReasonSimulatorDisabled {
		t.Fatalf("simulator off by default: %+v %v", ov.Definition, err)
	}

	v, err := svc.Validate(FormatJSON, customDoc)
	if err != nil || !v.OK || v.Definition == nil || v.Definition.Slug != "my-echo" || !v.Definition.Availability.Runnable {
		t.Fatalf("custom doc: %+v %v", v, err)
	}
	if len(v.Definition.Inputs) != 1 || v.Definition.Inputs[0].Required || v.Definition.Inputs[0].Default != "hi" {
		t.Errorf("inputs = %+v", v.Definition.Inputs)
	}

	builtinSlug := strings.Replace(customDoc, `"my-echo"`, `"linux-facts"`, 1)
	for name, c := range map[string]struct{ src, code string }{
		"builtin id":    {builtinSlug, string(CodeReservedSlug)},
		"validate word": {strings.Replace(customDoc, `"my-echo"`, `"validate"`, 1), string(CodeReservedSlug)},
		"syntax":        {`{`, "syntax_error"},
		"unknown field": {strings.Replace(customDoc, `"kind"`, `"extra":1,"kind"`, 1), "unknown_field"},
	} {
		v, err := svc.Validate(FormatJSON, c.src)
		if err != nil || v.OK || len(v.Issues) == 0 || string(v.Issues[0].Code) != c.code {
			t.Errorf("%s: %+v %v", name, v, err)
		}
	}
	if v, _ := svc.Validate("toml", customDoc); v.OK || v.Issues[0].Code != task.CodeUnknownFormat {
		t.Errorf("unknown format accepted: %+v", v)
	}
	if v, _ := svc.Validate(FormatYAML, strings.Repeat("a", task.MaxInputBytes+1)); v.OK || v.Issues[0].Code != task.CodeInputTooLarge {
		t.Errorf("oversized: %+v", v)
	}
}

func TestVersionViewVerifiesDigest(t *testing.T) {
	t.Parallel()
	comp, _ := builtinDefs(t)
	def, err := comp.Compile([]byte(customDoc), task.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	row := VersionRow{Slug: "my-echo", Source: SourceCustom, Version: 1, Name: "Echo", Digest: def.Digest, Risk: string(def.Risk),
		Capabilities: def.Capabilities, Actions: def.Task.Actions(), Canonical: def.Canonical}
	v, err := versionView(task.SimulatorOff, row)
	if err != nil || v.Digest != def.Digest || len(v.Steps) != 1 {
		t.Fatalf("view: %+v %v", v, err)
	}
	// The stored digest is re-verified against a fresh compile of the stored bytes.
	again, err := comp.Compile(v.canonicalBytes(t), task.FormatJSON)
	if err != nil || again.Digest != def.Digest {
		t.Fatalf("recompile of canonical: %v", err)
	}
	row.Canonical = append([]byte(nil), row.Canonical...)
	row.Canonical[len(row.Canonical)-3] ^= 1
	if _, err := versionView(task.SimulatorOff, row); !errors.Is(err, ErrIntegrity) {
		t.Errorf("tampered bytes served: %v", err)
	}
	row.Canonical = def.Canonical
	row.Version = 2
	if _, err := versionView(task.SimulatorOff, row); !errors.Is(err, ErrIntegrity) {
		t.Errorf("row/document mismatch served: %v", err)
	}
}

func (v VersionView) canonicalBytes(t testing.TB) []byte {
	t.Helper()
	b, err := json.Marshal(v.Document)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type fakeStore struct {
	Store
	row     VersionRow
	written *DraftWrite
}

func (f *fakeStore) GetVersion(context.Context, string, int) (VersionRow, error) { return f.row, nil }
func (f *fakeStore) CreateDraft(_ context.Context, _ admin.Check, d DraftWrite, _ auth.AuditEvent) (Draft, error) {
	f.written = &d
	return Draft{ID: "d", Revision: 1, DraftWrite: d}, nil
}
func (f *fakeStore) RecordAudit(context.Context, auth.AuditEvent) error           { return nil }
func (f *fakeStore) Preflight(context.Context, string, int, string) (bool, error) { return false, nil }

func TestCopyReplacesOnlyTheIDOnTheModel(t *testing.T) {
	t.Parallel()
	comp, defs := builtinDefs(t)
	var src *task.Definition
	for _, d := range defs {
		if d.Task.Metadata.ID == "linux-services-restart" {
			src = d
		}
	}
	if src == nil {
		t.Fatal("builtin linux-services-restart missing")
	}
	fs := &fakeStore{row: VersionRow{Slug: src.Task.Metadata.ID, Source: SourceBuiltin, Version: src.Task.Metadata.Version, Name: src.Task.Metadata.Name,
		Digest: src.Digest, Canonical: src.Canonical}}
	svc := New(fs, comp, Config{Builtins: defs}, nil)
	a := admin.Actor{UserID: "u"}

	d, err := svc.CopyAsCustom(context.Background(), a, src.Task.Metadata.ID, src.Task.Metadata.Version, "my-restart")
	if err != nil {
		t.Fatal(err)
	}
	if d.Slug != "my-restart" || d.Format != FormatJSON || !d.Validation.OK || d.Digest == src.Digest {
		t.Fatalf("draft = %+v", d.Draft)
	}
	copyDef, err := comp.Compile([]byte(fs.written.Source), task.FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	var a1, a2 map[string]any
	_ = json.Unmarshal(src.Canonical, &a1)
	_ = json.Unmarshal(copyDef.Canonical, &a2)
	if a2["metadata"].(map[string]any)["id"] != "my-restart" {
		t.Error("id not replaced")
	}
	a1["metadata"].(map[string]any)["id"] = "my-restart"
	x, _ := json.Marshal(a1)
	y, _ := json.Marshal(a2)
	if string(x) != string(y) {
		t.Errorf("copy differs from the source beyond metadata.id:\n%s\n%s", x, y)
	}

	for name, slug := range map[string]string{"builtin id": "linux-facts", "validate": "validate", "prefix": "sakura-mine", "bad": "Bad Slug", "empty": ""} {
		fs.written = nil
		_, err := svc.CopyAsCustom(context.Background(), a, src.Task.Metadata.ID, src.Task.Metadata.Version, slug)
		var inv *InvalidError
		if slug == "linux-facts" || slug == "validate" || slug == "sakura-mine" {
			if !errors.Is(err, ErrSlugReserved) || fs.written != nil {
				t.Errorf("%s: err=%v written=%v", name, err, fs.written != nil)
			}
			continue
		}
		if !errors.As(err, &inv) || fs.written != nil {
			t.Errorf("%s: err=%v written=%v", name, err, fs.written != nil)
		}
	}
	// A tampered source row is never copied.
	fs.row.Canonical = append([]byte(nil), fs.row.Canonical...)
	fs.row.Canonical[10] ^= 1
	if _, err := svc.CopyAsCustom(context.Background(), a, src.Task.Metadata.ID, src.Task.Metadata.Version, "other"); !errors.Is(err, ErrIntegrity) {
		t.Errorf("tampered: %v", err)
	}
}

func TestCursorAndEscape(t *testing.T) {
	t.Parallel()
	if c, ok := decodeCursor(encodeCursor("abc-1")); !ok || c != "abc-1" {
		t.Error("round trip")
	}
	for _, bad := range []string{"!!", encodeCursor("Bad Slug"), strings.Repeat("a", 200)} {
		if _, ok := decodeCursor(bad); ok {
			t.Errorf("cursor %q accepted", bad)
		}
	}
	if got := likeEscape(`50%_\x`); got != `50\%\_\\x` {
		t.Errorf("escape = %q", got)
	}
	svc := New(nil, nil, Config{}, nil)
	for name, q := range map[string]ListQuery{
		"source": {Source: "x"}, "risk": {Risk: "D9"}, "ctrl": {Query: "a\x00"}, "long": {Query: strings.Repeat("a", 65)}, "cursor": {Cursor: "!!"},
	} {
		if _, _, err := svc.List(context.Background(), q); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPermanent(t *testing.T) {
	t.Parallel()
	if !Permanent(&BuiltinDriftError{}) || !Permanent(&BuiltinSlugTakenError{}) || !Permanent(ErrIntegrity) || Permanent(errors.New("x")) {
		t.Error("classification")
	}
}

func TestEveryBuiltinIDIsInsideTheReservedNamespace(t *testing.T) {
	t.Parallel()
	_, defs := builtinDefs(t)
	for _, d := range defs {
		ok := false
		for _, p := range ReservedPrefixes {
			ok = ok || strings.HasPrefix(d.Task.Metadata.ID, p)
		}
		if !ok {
			t.Errorf("builtin %q is outside the reserved prefixes %v: a custom task could already own that id", d.Task.Metadata.ID, ReservedPrefixes)
		}
	}
}

func TestReservedPrefixesAreRefusedForCustomTasks(t *testing.T) {
	t.Parallel()
	comp, _ := builtinDefs(t)
	svc := New(&fakeStore{}, comp, Config{}, nil)
	for _, p := range ReservedPrefixes {
		v, err := svc.Validate(FormatJSON, strings.Replace(customDoc, `"my-echo"`, `"`+p+`mine"`, 1))
		if err != nil || v.OK || !v.Reserved || v.Issues[0].Code != CodeReservedSlug {
			t.Errorf("%s: %+v %v", p, v, err)
		}
		_, err = svc.ImportDraft(context.Background(), admin.Actor{UserID: "u"}, FormatJSON, strings.Replace(customDoc, `"my-echo"`, `"`+p+`mine"`, 1))
		if !errors.Is(err, ErrSlugReserved) {
			t.Errorf("import %s: %v", p, err)
		}
	}
}
