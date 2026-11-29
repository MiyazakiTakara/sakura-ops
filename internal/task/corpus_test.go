package task

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/digests.golden from the current output")

func newTestCompiler(t testing.TB) *Compiler {
	t.Helper()
	c, err := NewCompiler(BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustCompile(t testing.TB, c *Compiler, src string) *Definition {
	t.Helper()
	d, err := c.Compile([]byte(src), FormatAuto)
	if err != nil {
		t.Fatalf("expected the document to compile: %v", err)
	}
	return d
}

// corpusFiles lists every shipped definition relative to the repository root.
func corpusFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pat := range []string{"builtin/tasks/*.yaml", "examples/tasks/*.yaml", "examples/tasks/*.json"} {
		m, err := filepath.Glob(filepath.Join("..", "..", pat))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, m...)
	}
	sort.Strings(files)
	if len(files) < 22 {
		t.Fatalf("expected at least 22 shipped task files, found %d", len(files))
	}
	return files
}

func rel(p string) string { return filepath.ToSlash(strings.TrimPrefix(p, "../../")) }

func TestCorpusDigestsMatchGolden(t *testing.T) {
	c := newTestCompiler(t)
	var lines []string
	for _, f := range corpusFiles(t) {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		d, err := c.Compile(data, FormatAuto)
		if err != nil {
			t.Errorf("%s: %v", f, err)
			continue
		}
		lines = append(lines, fmt.Sprintf("%s %s %s", d.Digest, d.Risk, rel(f)))
	}
	if t.Failed() {
		return
	}
	got := strings.Join(lines, "\n") + "\n"
	const golden = "testdata/digests.golden"
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run: go test ./internal/task -run Golden -update)", err)
	}
	if string(want) != got {
		sc := bufio.NewScanner(strings.NewReader(string(want)))
		wl := map[string]bool{}
		for sc.Scan() {
			wl[sc.Text()] = true
		}
		for _, l := range lines {
			if !wl[l] {
				t.Errorf("not in golden file: %s", l)
			}
		}
		t.Errorf("golden digests differ; if the change is intended run: go test ./internal/task -run Golden -update")
	}
}

func TestExampleYAMLAndJSONHaveTheSameDigest(t *testing.T) {
	c := newTestCompiler(t)
	y, _ := os.ReadFile("../../examples/tasks/system-health.yaml")
	j, _ := os.ReadFile("../../examples/tasks/system-health.json")
	dy, err := c.Compile(y, FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	dj, err := c.Compile(j, FormatAuto)
	if err != nil {
		t.Fatal(err)
	}
	if dy.Digest != dj.Digest || string(dy.Canonical) != string(dj.Canonical) {
		t.Fatalf("digests differ:\n%s\n%s", dy.Canonical, dj.Canonical)
	}
}

func TestCorpusRiskAndCapabilities(t *testing.T) {
	c := newTestCompiler(t)
	want := map[string]Risk{
		"builtin/tasks/agent-ping.yaml":             RiskD0,
		"builtin/tasks/linux-reboot-status.yaml":    RiskD1,
		"builtin/tasks/linux-updates-refresh.yaml":  RiskD1,
		"builtin/tasks/linux-updates-security.yaml": RiskZ2,
		"builtin/tasks/linux-reboot.yaml":           RiskZ2,
		"builtin/tasks/agent-upgrade.yaml":          RiskZ2,
		"examples/tasks/system-health.yaml":         RiskD0,
		"examples/tasks/conditional-audit.yaml":     RiskD0,
	}
	for _, f := range corpusFiles(t) {
		r, ok := want[rel(f)]
		if !ok {
			continue
		}
		data, _ := os.ReadFile(f)
		d, err := c.Compile(data, FormatAuto)
		if err != nil {
			t.Fatal(err)
		}
		if d.Risk != r {
			t.Errorf("%s: risk %s, want %s", f, d.Risk, r)
		}
	}
	d := mustCompile(t, c, "apiVersion: sakuraops/v1\nkind: Task\nmetadata: {id: x, version: 1, name: X}\nsteps:\n  - {id: a, action: linux.facts, version: 1}\n  - {id: b, action: linux.services.restart, version: 1, when: {left: {output: {step: a, field: uptime_seconds}}, op: gt, right: 5}, with: {service_id: web}}\n")
	if d.Risk != RiskZ2 {
		t.Errorf("a conditional Z2 step must raise the aggregate risk, got %s", d.Risk)
	}
	if strings.Join(d.Capabilities, ",") != "linux.facts,privileged.exec,service.control" {
		t.Errorf("capabilities: %v", d.Capabilities)
	}
}
