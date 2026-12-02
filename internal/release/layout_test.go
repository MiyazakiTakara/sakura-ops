package release

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// TestPackageLayout pins the file list, owners and modes of ADR-0004 in three places that must agree: the layout the writers use
// (layout.go), the expected-contents file the package check compares real packages against, and the literal table below. A new path
// in the package has to be added to all three on purpose.
func TestPackageLayout(t *testing.T) {
	type want struct {
		kind         string
		mode         uint32
		owner, group string
	}
	wants := map[string]want{
		"/usr/lib/sakuraops":                              {kindDir, 0o755, "root", "root"},
		"/usr/lib/sakuraops/agent":                        {kindDir, 0o755, "root", "root"},
		"/usr/lib/sakuraops/agent/sakuraops-agent":        {kindFile, 0o755, "root", "root"},
		"/usr/lib/systemd/system/sakuraops-agent.service": {kindFile, 0o644, "root", "root"},
		"/usr/lib/sysusers.d/sakuraops-agent.conf":        {kindFile, 0o644, "root", "root"},
		"/etc/sakuraops":                                  {kindDir, 0o750, "root", "sakuraops-agent"},
		"/etc/sakuraops/agent.json":                       {kindConfig, 0o640, "root", "sakuraops-agent"},
		"/var/lib/sakuraops-agent":                        {kindDir, 0o700, "sakuraops-agent", "sakuraops-agent"},
	}
	if err := ValidateLayout(AgentLayout); err != nil {
		t.Fatal(err)
	}
	if len(AgentLayout) != len(wants) {
		t.Errorf("layout has %d paths, want %d", len(AgentLayout), len(wants))
	}
	for _, e := range AgentLayout {
		w, ok := wants[e.Path]
		if !ok {
			t.Errorf("unexpected package path %s", e.Path)
			continue
		}
		if got := (want{e.Kind, e.Mode, e.Owner, e.Group}); got != w {
			t.Errorf("%s = %+v, want %+v", e.Path, got, w)
		}
		if e.Src != "" && e.Src != "sakuraops-agent.bin" { // the binary is compiled into the stage directory by release-build.sh
			if _, err := os.Stat(filepath.Join(pkgDir, e.Src)); err != nil {
				t.Errorf("source of %s: %v", e.Path, err)
			}
		}
	}
	// The expected-contents file (what scripts/package-contents-check.sh compares real packages with) says the same.
	typ := map[string]string{kindDir: "d", kindFile: "f", kindConfig: "c"}
	var fromLayout []string
	for _, e := range AgentLayout {
		fromLayout = append(fromLayout, strings.Join([]string{typ[e.Kind], "0" + strconv.FormatUint(uint64(e.Mode), 8), e.Owner, e.Group, e.Path}, " "))
	}
	var fromFile []string
	sc := bufio.NewScanner(strings.NewReader(readPkg(t, "expected-contents.txt")))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
			fromFile = append(fromFile, l)
		}
	}
	sort.Strings(fromLayout)
	sort.Strings(fromFile)
	if strings.Join(fromLayout, "\n") != strings.Join(fromFile, "\n") {
		t.Errorf("expected-contents.txt differs from the layout:\n%s\n---\n%s", strings.Join(fromFile, "\n"), strings.Join(fromLayout, "\n"))
	}
	if len(AgentScriptlets) != 3 {
		t.Fatalf("scriptlets = %v (a post-remove script would be a place to delete state: ADR-0004 says there is none)", AgentScriptlets)
	}
	for _, s := range AgentScriptlets {
		if _, err := os.Stat(filepath.Join(pkgDir, s.Src)); err != nil {
			t.Errorf("script %s: %v", s.Src, err)
		}
	}
	if AgentMeta.License != "MIT" {
		t.Errorf("package licence = %q, want MIT (owner decision on #30, 2026-12-02)", AgentMeta.License)
	}
}

// ValidateLayout is the guard of both writers: each of these layouts must be refused.
func TestValidateLayoutRefusals(t *testing.T) {
	ok := LayoutEntry{Path: "/usr/lib/x", Kind: kindFile, Mode: 0o644, Owner: "root", Group: "root", Src: "x"}
	with := func(f func(e *LayoutEntry)) []LayoutEntry { e := ok; f(&e); return []LayoutEntry{e} }
	cases := map[string][]LayoutEntry{
		"setuid":         with(func(e *LayoutEntry) { e.Mode = 0o4755 }),
		"setgid":         with(func(e *LayoutEntry) { e.Mode = 0o2755 }),
		"sticky":         with(func(e *LayoutEntry) { e.Mode = 0o1755 }),
		"world-writable": with(func(e *LayoutEntry) { e.Mode = 0o666 }),
		"relative path":  with(func(e *LayoutEntry) { e.Path = "usr/lib/x" }),
		"dot dot":        with(func(e *LayoutEntry) { e.Path = "/usr/../etc/x" }),
		"trailing slash": with(func(e *LayoutEntry) { e.Path = "/usr/lib/x/" }),
		"space":          with(func(e *LayoutEntry) { e.Path = "/usr/lib/x y" }),
		"percent":        with(func(e *LayoutEntry) { e.Path = "/usr/lib/%{x}" }),
		"sudoers":        with(func(e *LayoutEntry) { e.Path = "/etc/sudoers.d/x" }),
		"path binary":    with(func(e *LayoutEntry) { e.Path = "/usr/bin/x" }),
		"no owner":       with(func(e *LayoutEntry) { e.Owner = "" }),
		"file no source": with(func(e *LayoutEntry) { e.Src = "" }),
		"source in dir":  with(func(e *LayoutEntry) { e.Kind = kindDir }),
		"source path":    with(func(e *LayoutEntry) { e.Src = "../x" }),
		"unknown kind":   with(func(e *LayoutEntry) { e.Kind = "symlink" }),
		"duplicate":      {ok, ok},
		"dot dot end":    with(func(e *LayoutEntry) { e.Path = "/usr/lib/.." }),
		"dot end":        with(func(e *LayoutEntry) { e.Path = "/etc/sakuraops/." }),
		"root":           with(func(e *LayoutEntry) { e.Path = "/" }),
		"dot dot root":   with(func(e *LayoutEntry) { e.Path = "/.." }),
		"owner inject":   with(func(e *LayoutEntry) { e.Owner = "root,0)\n%post\nid" }),
		"group inject":   with(func(e *LayoutEntry) { e.Group = "root)\n%post" }),
		"owner upper":    with(func(e *LayoutEntry) { e.Owner = "Root" }),
		"owner long":     with(func(e *LayoutEntry) { e.Owner = strings.Repeat("a", 33) }),
	}
	for name, l := range cases {
		if err := ValidateLayout(l); err == nil {
			t.Errorf("%s: layout accepted", name)
		}
	}
}

// ValidateMeta guards both writers against injected control fields and spec macros.
func TestValidateMetaRefusals(t *testing.T) {
	if err := ValidateMeta(AgentMeta); err != nil {
		t.Fatal(err)
	}
	with := func(f func(m *PackageMeta)) PackageMeta {
		m := AgentMeta
		m.Description = append([]string(nil), m.Description...)
		m.DebDepends = append([]string(nil), m.DebDepends...)
		f(&m)
		return m
	}
	cases := map[string]PackageMeta{
		"newline in maintainer":    with(func(m *PackageMeta) { m.Maintainer = "a\nEssential: yes" }),
		"newline in summary":       with(func(m *PackageMeta) { m.Summary = "x\nProvides: passwd" }),
		"macro in summary":         with(func(m *PackageMeta) { m.Summary = "%(id)" }),
		"macro in license":         with(func(m *PackageMeta) { m.License = "MIT%{x}" }),
		"empty homepage":           with(func(m *PackageMeta) { m.Homepage = "" }),
		"CR in release":            with(func(m *PackageMeta) { m.Release = "1\r" }),
		"empty description line":   with(func(m *PackageMeta) { m.Description = []string{"a", ""} }),
		"newline in description":   with(func(m *PackageMeta) { m.Description = []string{"a\nEssential: yes"} }),
		"macro in description":     with(func(m *PackageMeta) { m.Description = []string{"%post"} }),
		"no description":           with(func(m *PackageMeta) { m.Description = nil }),
		"dependency with operator": with(func(m *PackageMeta) { m.DebDepends = []string{"passwd, sudo"} }),
		"leading space":            with(func(m *PackageMeta) { m.Section = " admin" }),
	}
	stage := stageDir(t)
	for name, m := range cases {
		if err := ValidateMeta(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
		o := debOpts(stage)
		o.Meta = m
		if err := WriteDeb(io.Discard, o); err == nil {
			t.Errorf("%s: WriteDeb accepted", name)
		}
		if _, err := RPMSpec(RPMSpecOptions{Version: "1.0.0", Arch: ArchAMD64, SourceDateEpoch: 1, StageDir: stage, Meta: m, Layout: AgentLayout, Scriptlets: AgentScriptlets}); err == nil {
			t.Errorf("%s: RPMSpec accepted", name)
		}
	}
	if err := ValidateMeta(with(func(m *PackageMeta) { m.Description = []string{"a", "."} })); err != nil {
		t.Errorf("a dot line is allowed: %v", err)
	}
	if ValidateScriptlets([]Scriptlet{{Src: "x", Deb: "pre\ninst", RPM: "pre"}}) == nil || ValidateScriptlets([]Scriptlet{{Src: "x", Deb: "preinst", RPM: "pre -p /bin/x"}}) == nil {
		t.Error("a hook name with a newline or option was accepted")
	}
}
