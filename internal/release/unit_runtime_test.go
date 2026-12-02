//go:build linux

package release

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

// These tests exercise the packaged unit's hardening against the real agent binary, as far as that is possible without
// systemd: no unit is started, nothing is installed. What cannot be shown here (the unit under a real systemd, on a real host,
// with SELinux enforcing) is listed as NOT RUN in docs/16-linux-compatibility.md.
//
// They need strace and systemd-analyze. Without them a test is skipped, unless SAKURAOPS_REQUIRE_UNIT_CHECKS=1 (set by the CI
// package job), which turns a missing tool into a failure.

func requireTool(t *testing.T, name string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		if os.Getenv("SAKURAOPS_REQUIRE_UNIT_CHECKS") == "1" {
			t.Fatalf("%s is required (SAKURAOPS_REQUIRE_UNIT_CHECKS=1) but not installed", name)
		}
		t.Skipf("%s is not installed; run in CI (the package job sets SAKURAOPS_REQUIRE_UNIT_CHECKS=1)", name)
	}
}

var (
	agentOnce sync.Once
	agentPath string
	agentErr  error
)

// builtAgent compiles ./cmd/sakuraops-agent once per test binary, the way the release build does (static, trimpath).
func builtAgent(t *testing.T) string {
	t.Helper()
	agentOnce.Do(func() {
		dir, err := os.MkdirTemp("", "sakuraops-agent-test-")
		if err != nil {
			agentErr = err
			return
		}
		agentPath = filepath.Join(dir, "sakuraops-agent")
		cmd := exec.Command("go", "build", "-trimpath", "-o", agentPath, "./cmd/sakuraops-agent")
		cmd.Dir = "../.."
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			agentErr = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if agentErr != nil {
		t.Fatal(agentErr)
	}
	return agentPath
}

// agentEnv writes a valid configuration (the shipped skeleton plus a throwaway trust key) and a 0700 state directory.
func agentEnv(t *testing.T) (cfg string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	raw := readPkg(t, "agent.json")
	raw = strings.Replace(raw, `"trust_keys": []`, `"trust_keys": [{"key_id": "`+signing.KeyID(pub)+`", "public_key": "`+hex.EncodeToString(pub)+`"}]`, 1)
	raw = strings.Replace(raw, "00000000-0000-0000-0000-000000000000", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 1)
	raw = strings.Replace(raw, `"/var/lib/sakuraops-agent"`, `"`+state+`"`, 1)
	cfg = filepath.Join(dir, "agent.json")
	if err := os.WriteFile(cfg, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

const (
	prSetNoNewPrivs = 38
	prSetMDWE       = 65 // Linux 6.3+; the same property systemd's MemoryDenyWriteExecute= requests
	prMDWERefuse    = 1
)

// TestHelperProcess is the child of the tests below: it applies NoNewPrivileges and MemoryDenyWriteExecute to itself and then either
// proves the restriction is real (a writable+executable mapping fails) or replaces itself with the agent, which inherits both.
func TestHelperProcess(t *testing.T) {
	mode := os.Getenv("SAKURAOPS_HELPER")
	if mode == "" {
		t.Skip("helper process of the tests below, not a test")
	}
	for _, p := range [][3]uintptr{{prSetNoNewPrivs, 1, 0}, {prSetMDWE, prMDWERefuse, 0}} {
		if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, p[0], p[1], p[2], 0, 0, 0); e != 0 {
			fmt.Fprintf(os.Stderr, "prctl(%d): %v\n", p[0], e)
			os.Exit(77)
		}
	}
	switch mode {
	case "probe":
		_, err := syscall.Mmap(-1, 0, 4096, syscall.PROT_READ|syscall.PROT_WRITE|syscall.PROT_EXEC, syscall.MAP_ANON|syscall.MAP_PRIVATE)
		if err == nil {
			fmt.Println("W+X mapping allowed")
			os.Exit(1)
		}
		fmt.Println("W+X mapping refused:", err)
		os.Exit(0)
	case "exec":
		args := strings.Split(os.Getenv("SAKURAOPS_HELPER_ARGS"), "\n")
		err := syscall.Exec(args[0], args, os.Environ())
		fmt.Fprintln(os.Stderr, "exec:", err)
		os.Exit(1)
	}
}

func helper(t *testing.T, mode string, args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), "SAKURAOPS_HELPER="+mode, "SAKURAOPS_HELPER_ARGS="+strings.Join(args, "\n"))
	return cmd
}

func skipIfNoMDWE(t *testing.T, err error) {
	t.Helper()
	if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 77 {
		t.Skip("this kernel has no PR_SET_MDWE (Linux 6.3+ needed)")
	}
}

// MemoryDenyWriteExecute=true is only acceptable if the Go agent still works with it. First prove the control bites, then run the
// real binary under it (and under NoNewPrivileges): version, check, and a short `run` that must stop cleanly on SIGTERM.
func TestAgentRunsWithMemoryDenyWriteExecuteAndNoNewPrivileges(t *testing.T) {
	out, err := helper(t, "probe").CombinedOutput()
	skipIfNoMDWE(t, err)
	if err != nil || !bytes.Contains(out, []byte("refused")) {
		t.Fatalf("MDWE is not enforced here, so a pass below would mean nothing: %v\n%s", err, out)
	}
	agent, cfg := builtAgent(t), agentEnv(t)
	for _, args := range [][]string{{"version"}, {"check", "-config", cfg}} {
		cmd := helper(t, "exec", append([]string{agent}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("agent %v under MDWE: %v\n%s", args, err, out)
		}
	}
	cmd := helper(t, "exec", agent, "run", "-config", cfg)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("agent died before SIGTERM under MDWE: %v\n%s", err, stderr.String())
	}
	if err := cmd.Wait(); err != nil || !strings.Contains(stderr.String(), "shutting down") {
		t.Fatalf("agent run under MDWE: %v\n%s", err, stderr.String())
	}
}

// systemdGroups parses `systemd-analyze syscall-filter` (all groups) into group -> members.
func systemdGroups(t *testing.T) map[string][]string {
	t.Helper()
	cmd := exec.Command("systemd-analyze", "syscall-filter")
	cmd.Env = append(os.Environ(), "SYSTEMD_COLORS=0", "NO_COLOR=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("systemd-analyze syscall-filter: %v", err)
	}
	// Some systemd versions (seen with 255 on ubuntu-24.04) underline the nested group references even without a terminal; an
	// escape sequence left in "@aio" would turn a group into an unknown system call name and silently shrink the allowed set.
	clean := ansiEscape.ReplaceAllString(string(out), "")
	g := map[string][]string{}
	cur := ""
	for _, l := range strings.Split(clean, "\n") {
		switch {
		case strings.HasPrefix(l, "@"):
			cur = strings.TrimSpace(l)
			g[cur] = nil
		case strings.HasPrefix(l, "    ") && cur != "" && !strings.HasPrefix(strings.TrimSpace(l), "#"):
			g[cur] = append(g[cur], strings.TrimSpace(l))
		}
	}
	return g
}

func expandSyscalls(g map[string][]string, names []string, into map[string]bool, depth int) {
	for _, n := range names {
		switch {
		case strings.HasPrefix(n, "@") && depth < 8:
			expandSyscalls(g, g[n], into, depth+1)
		case !strings.HasPrefix(n, "@"):
			into[n] = true
		}
	}
}

// allowedSyscalls evaluates the unit's SystemCallFilter= lines the way systemd does for an allow-list: in order, a positive entry
// adds its system calls and an entry with a leading ~ removes them again (so a later line can re-add what an earlier one removed).
func allowedSyscalls(t *testing.T) map[string]bool {
	t.Helper()
	g := systemdGroups(t)
	d, _ := unitDirectives(t)
	allow := map[string]bool{}
	for i, line := range d["[Service]SystemCallFilter"] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if i == 0 && strings.HasPrefix(f[0], "~") {
			t.Fatal("the first SystemCallFilter line must be the allow-list")
		}
		set := map[string]bool{}
		neg := strings.HasPrefix(f[0], "~")
		f[0] = strings.TrimPrefix(f[0], "~")
		expandSyscalls(g, f, set, 0)
		for k := range set {
			if neg {
				delete(allow, k)
			} else {
				allow[k] = true
			}
		}
	}
	if len(allow) < 100 || !allow["read"] || allow["setuid"] || allow["mount"] || allow["settimeofday"] || allow["clock_settime"] {
		sizes := make([]string, 0, len(g))
		for k, v := range g {
			sizes = append(sizes, fmt.Sprintf("%s=%d", k, len(v)))
		}
		sort.Strings(sizes)
		t.Fatalf("implausible allowed set (%d syscalls); has systemd-analyze changed its output?\ngroups: %v\n@system-service: %q",
			len(allow), sizes, g["@system-service"])
	}
	return allow
}

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

var syscallLine = regexp.MustCompile(`(?m)^\d+\s+([a-z_][a-z_0-9]*)\(`)

func straceSet(t *testing.T, dir string, argv ...string) map[string]bool {
	t.Helper()
	trace := filepath.Join(t.TempDir(), "trace")
	cmd := exec.Command("strace", append([]string{"-f", "-qq", "-o", trace}, argv...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		if bytes.Contains(out, []byte("ptrace")) || bytes.Contains(out, []byte("Operation not permitted")) {
			if os.Getenv("SAKURAOPS_REQUIRE_UNIT_CHECKS") != "1" {
				t.Skipf("ptrace is not permitted here: %s", bytes.TrimSpace(out))
			}
		}
		t.Fatalf("strace %v: %v\n%s", argv, err, out)
	}
	b, _ := os.ReadFile(trace)
	set := map[string]bool{}
	for _, m := range syscallLine.FindAllStringSubmatch(string(b), -1) {
		set[m[1]] = true
	}
	if len(set) < 10 {
		t.Fatalf("strace %v recorded only %d system calls", argv, len(set))
	}
	return set
}

// TestUnitSyscallFilterCoversTheAgent is the check that found two defects in the NEXT-016 example unit: `adjtimex` (the agent's clock
// check) is not in @system-service, so the example would have killed the agent with SIGSYS. It traces the real binary (version,
// check, a short run) and the test binaries of the action and core packages (which run the adapters and the journal), and fails if
// any traced system call is outside the unit's effective filter.
func TestUnitSyscallFilterCoversTheAgent(t *testing.T) {
	requireTool(t, "strace")
	requireTool(t, "systemd-analyze")
	allowed := allowedSyscalls(t)
	agent, cfg := builtAgent(t), agentEnv(t)

	used := map[string]bool{}
	merge := func(s map[string]bool) {
		for k := range s {
			used[k] = true
		}
	}
	tmp := t.TempDir()
	merge(straceSet(t, tmp, agent, "version"))
	merge(straceSet(t, tmp, agent, "check", "-config", cfg))
	// A bounded run: SIGTERM after 1.5 s through timeout(1) would add a process; use the agent's own signal handling via -s.
	merge(straceSet(t, tmp, "timeout", "--preserve-status", "-s", "TERM", "2", agent, "run", "-config", cfg))
	for _, pkg := range []string{"./internal/agent/action", "./internal/agent/core"} {
		bin := filepath.Join(t.TempDir(), "pkg.test")
		build := exec.Command("go", "test", "-c", "-o", bin, pkg)
		build.Dir = "../.."
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go test -c %s: %v\n%s", pkg, err, out)
		}
		wd, _ := filepath.Abs(filepath.Join("../..", pkg))
		merge(straceSet(t, wd, bin, "-test.count=1"))
	}
	t.Logf("traced %d distinct system calls, the unit's filter allows %d", len(used), len(allowed))
	if !used["adjtimex"] {
		t.Error("expected the clock check to be traced (adjtimex); the trace is incomplete")
	}
	var bad []string
	for s := range used {
		if !allowed[s] {
			bad = append(bad, s)
		}
	}
	if len(bad) > 0 {
		t.Errorf("system calls used by the agent but outside the unit's SystemCallFilter (the service would be killed with SIGSYS): %v", bad)
	}
	if !allowed["adjtimex"] {
		t.Error("adjtimex must be allowed by name")
	}
}

// TestUnitIsAcceptedBySystemd lints the unit with systemd-analyze verify (ExecStart pointed at a real file, since the packaged path
// exists only after an install). Any line mentioning the unit is a finding: unknown directive, bad value, missing file.
func TestUnitIsAcceptedBySystemd(t *testing.T) {
	requireTool(t, "systemd-analyze")
	dir := t.TempDir()
	exe := filepath.Join(dir, "sakuraops-agent")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	unit := strings.Replace(readPkg(t, "sakuraops-agent.service"), "/usr/lib/sakuraops/agent/sakuraops-agent", exe, 1)
	unit = strings.Replace(unit, "ConditionPathExists=/etc/sakuraops/agent.json\n", "", 1)
	up := filepath.Join(dir, "sakuraops-agent.service")
	if err := os.WriteFile(up, []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("systemd-analyze", "verify", "--man=no", up)
	out, err := cmd.CombinedOutput()
	var findings []string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "sakuraops-agent.service") {
			findings = append(findings, l)
		}
	}
	if len(findings) > 0 {
		t.Errorf("systemd-analyze verify (exit %v) reports on the unit:\n%s", err, strings.Join(findings, "\n"))
	}
}
