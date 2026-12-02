package release

import (
	"bufio"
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
	}
	for name, l := range cases {
		if err := ValidateLayout(l); err == nil {
			t.Errorf("%s: layout accepted", name)
		}
	}
}
