package release

import (
	"bufio"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/config"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

const pkgDir = "../../deployment/package/agent"

func readPkg(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(pkgDir, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// unitDirectives returns every "Key=Value" line of the unit, in order, with the section it belongs to.
func unitDirectives(t *testing.T) (map[string][]string, []string) {
	t.Helper()
	got := map[string][]string{}
	var sections []string
	sc := bufio.NewScanner(strings.NewReader(readPkg(t, "sakuraops-agent.service")))
	section := ""
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "["):
			section = l
			sections = append(sections, l)
		default:
			k, v, ok := strings.Cut(l, "=")
			if !ok {
				t.Fatalf("not a directive: %q", l)
			}
			got[section+k] = append(got[section+k], v)
		}
	}
	return got, sections
}

func TestUnitHardening(t *testing.T) {
	d, sections := unitDirectives(t)
	if strings.Join(sections, ",") != "[Unit],[Service],[Install]" {
		t.Fatalf("sections = %v", sections)
	}
	one := func(k, want string) {
		t.Helper()
		got := d["[Service]"+k]
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s = %q, want exactly %q", k, got, want)
		}
	}
	for k, v := range map[string]string{
		"User": "sakuraops-agent", "Group": "sakuraops-agent", "Type": "simple", "UMask": "0077",
		"ExecStart":               "/usr/lib/sakuraops/agent/sakuraops-agent run -config /etc/sakuraops/agent.json",
		"StateDirectory":          "sakuraops-agent",
		"StateDirectoryMode":      "0700",
		"ReadWritePaths":          "/var/lib/sakuraops-agent",
		"ProtectSystem":           "strict",
		"ProtectHome":             "true",
		"PrivateTmp":              "true",
		"PrivateDevices":          "true",
		"ProtectKernelTunables":   "true",
		"ProtectKernelModules":    "true",
		"ProtectKernelLogs":       "true",
		"ProtectControlGroups":    "true",
		"ProtectHostname":         "true",
		"NoNewPrivileges":         "true",
		"CapabilityBoundingSet":   "",
		"AmbientCapabilities":     "",
		"RestrictSUIDSGID":        "true",
		"LockPersonality":         "true",
		"MemoryDenyWriteExecute":  "true",
		"RestrictRealtime":        "true",
		"RestrictNamespaces":      "true",
		"RemoveIPC":               "true",
		"RestrictAddressFamilies": "AF_INET AF_INET6 AF_UNIX",
		"SystemCallArchitectures": "native",
	} {
		one(k, v)
	}
	// The denylist and the one named exception, (systemd applies the lines in order: adjtimex is in @clock, which @privileged contains, so it must come last).
	if got := d["[Service]SystemCallFilter"]; strings.Join(got, "|") != "@system-service|~@privileged @resources|adjtimex" {
		t.Errorf("SystemCallFilter = %q", got)
	}
	// Directives that look like hardening but break the agent (verified in docs/dev/release.md): never set them.
	for _, k := range []string{"ProcSubset", "ProtectClock", "PrivateNetwork", "IPAddressDeny", "SocketBindDeny"} {
		if v, ok := d["[Service]"+k]; ok {
			t.Errorf("%s=%v must not be set (see the unit's header comment)", k, v)
		}
	}
	// No listener, no secret in the environment, no privilege escalation hooks.
	for k := range d {
		for _, bad := range []string{"Listen", "Socket", "Environment", "PassEnvironment", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload", "SupplementaryGroups", "DynamicUser", "PermissionsStartOnly", "AmbientCapabilities+"} {
			if strings.Contains(k, bad) && !strings.HasSuffix(k, "SocketBindDeny") {
				t.Errorf("unexpected directive %s", k)
			}
		}
	}
	if got := d["[Install]WantedBy"]; len(got) != 1 || got[0] != "multi-user.target" {
		t.Errorf("WantedBy = %v", got)
	}
}

func TestSysusersMatchesTheMaintainerScript(t *testing.T) {
	line := ""
	for _, l := range strings.Split(readPkg(t, "sakuraops-agent.sysusers.conf"), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			if line != "" {
				t.Fatal("more than one sysusers line")
			}
			line = l
		}
	}
	m := regexp.MustCompile(`^u (\S+) - "([^"]*)" (\S+) (\S+)$`).FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("sysusers line %q", line)
	}
	pre := readPkg(t, "scripts/preinstall.sh")
	for _, kv := range [][2]string{{"user", m[1]}, {"home", m[3]}, {"shell", m[4]}} {
		if !strings.Contains(pre, "\n"+kv[0]+"="+kv[1]+"\n") {
			t.Errorf("preinstall.sh does not set %s=%s as sysusers.d does", kv[0], kv[1])
		}
	}
	if !strings.Contains(pre, `--comment "`+m[2]+`"`) {
		t.Errorf("preinstall.sh comment differs from %q", m[2])
	}
	if m[4] != "/usr/sbin/nologin" || m[1] != "sakuraops-agent" || m[3] != config.DefaultStateDir {
		t.Errorf("account = %v", m[1:])
	}
}

func TestMaintainerScriptsAreMinimal(t *testing.T) {
	forbidden := regexp.MustCompile(`(?m)(^|[^A-Za-z_-])(curl|wget|eval|sudo|su|nc|ncat|bash|sh -c|chmod\s+[0-7]*[2367][0-7]\b|set\s+-[a-z]*x|source|\.\s+/)(\s|$)`)
	svc := regexp.MustCompile(`systemctl\s+(enable|start|restart|reload|try-restart|reload-or-restart|daemon-reload|mask|unmask|edit|set-)`)
	for _, n := range []string{"scripts/preinstall.sh", "scripts/postinstall.sh", "scripts/preremove.sh"} {
		s := readPkg(t, n)
		if !strings.HasPrefix(s, "#!/bin/sh\n") || !strings.Contains(s, "\nset -eu\n") {
			t.Errorf("%s: needs #!/bin/sh and set -eu", n)
		}
		code := stripComments(s)
		if m := forbidden.FindString(code); m != "" {
			t.Errorf("%s: forbidden construct %q", n, strings.TrimSpace(m))
		}
		if svc.MatchString(code) {
			t.Errorf("%s: a package script must not enable, start, restart or reload anything (enrollment does)", n)
		}
		if strings.Contains(code, "systemctl") && n != "scripts/preremove.sh" {
			t.Errorf("%s: only pre-remove may call systemctl (stop and disable on removal)", n)
		}
		if st, err := os.Stat(filepath.Join(pkgDir, n)); err != nil || st.Mode().Perm()&0o111 == 0 {
			t.Errorf("%s: not executable in the repository", n)
		}
	}
	if s := stripComments(readPkg(t, "scripts/preremove.sh")); !strings.Contains(s, "systemctl disable --now sakuraops-agent.service") {
		t.Error("pre-remove must stop and disable the unit on removal")
	}
}

func stripComments(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if i := strings.Index(l, " #"); i >= 0 {
			l = l[:i]
		}
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

type nfpmFile struct {
	Src      string `yaml:"src"`
	Dst      string `yaml:"dst"`
	Type     string `yaml:"type"`
	FileInfo struct {
		Mode  uint32 `yaml:"mode"`
		Owner string `yaml:"owner"`
		Group string `yaml:"group"`
	} `yaml:"file_info"`
}

// TestPackageLayout pins the file list, owners and modes of ADR-0004. A new path in the package has to be added here on purpose.
func TestPackageLayout(t *testing.T) {
	var doc struct {
		Contents []nfpmFile `yaml:"contents"`
		Scripts  map[string]string
	}
	if err := yaml.Unmarshal([]byte(readPkg(t, "nfpm.yaml")), &doc); err != nil {
		t.Fatal(err)
	}
	type want struct {
		mode         uint32
		owner, group string
		typ          string
	}
	wants := map[string]want{
		"/usr/lib/sakuraops":                              {0o755, "root", "root", "dir"},
		"/usr/lib/sakuraops/agent":                        {0o755, "root", "root", "dir"},
		"/usr/lib/sakuraops/agent/sakuraops-agent":        {0o755, "root", "root", ""},
		"/usr/lib/systemd/system/sakuraops-agent.service": {0o644, "root", "root", ""},
		"/usr/lib/sysusers.d/sakuraops-agent.conf":        {0o644, "root", "root", ""},
		"/etc/sakuraops":                                  {0o750, "root", "sakuraops-agent", "dir"},
		"/etc/sakuraops/agent.json":                       {0o640, "root", "sakuraops-agent", "config|noreplace"},
		"/var/lib/sakuraops-agent":                        {0o700, "sakuraops-agent", "sakuraops-agent", "dir"},
	}
	var dsts []string
	for _, f := range doc.Contents {
		dsts = append(dsts, f.Dst)
		w, ok := wants[f.Dst]
		if !ok {
			t.Errorf("unexpected package path %s", f.Dst)
			continue
		}
		got := want{f.FileInfo.Mode, f.FileInfo.Owner, f.FileInfo.Group, f.Type}
		if got != w {
			t.Errorf("%s = %+v, want %+v", f.Dst, got, w)
		}
		if f.FileInfo.Mode&0o7000 != 0 || f.FileInfo.Mode&0o002 != 0 {
			t.Errorf("%s: setuid, setgid, sticky or world-writable", f.Dst)
		}
		if strings.Contains(f.Dst, "sudoers") || strings.Contains(f.Dst, "/bin/") || strings.Contains(f.Dst, "/sbin/") {
			t.Errorf("%s: no sudoers entries or PATH binaries", f.Dst)
		}
	}
	sort.Strings(dsts)
	if len(dsts) != len(wants) {
		t.Errorf("package paths = %v", dsts)
	}
	for k, v := range doc.Scripts {
		if _, err := os.Stat(filepath.Join(pkgDir, v)); err != nil {
			t.Errorf("script %s: %v", k, err)
		}
	}
	if len(doc.Scripts) != 3 || doc.Scripts["preinstall"] == "" || doc.Scripts["postinstall"] == "" || doc.Scripts["preremove"] == "" {
		t.Errorf("scripts = %v (a postremove script would be a place to delete state: ADR-0004 says there is none)", doc.Scripts)
	}
}

// The shipped configuration is a skeleton: the agent must refuse it until the installer (NEXT-025) provisions the host id and
// the pinned trust keys, and once it does it must allow exactly the three D0 actions of issue #97 and nothing else.
func TestShippedConfig(t *testing.T) {
	const real = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	raw := readPkg(t, "agent.json")
	if _, err := config.Parse([]byte(raw)); err == nil || !strings.Contains(err.Error(), "host_id") {
		t.Fatalf("the skeleton must be refused for its placeholder host_id, got %v", err)
	}
	pub := []byte(vectorKey().Public().(ed25519.PublicKey))
	key := `"trust_keys": [{"key_id": "` + signing.KeyID(pub) + `", "public_key": "` + hexOf(pub) + `"}]`
	if _, err := config.Parse([]byte(strings.Replace(raw, "00000000-0000-0000-0000-000000000000", real, 1))); err == nil || !strings.Contains(err.Error(), "trust_keys") {
		t.Fatalf("a real host_id without trust keys must be refused, got %v", err)
	}
	if _, err := config.Parse([]byte(strings.Replace(raw, `"trust_keys": []`, key, 1))); err == nil {
		t.Fatal("trust keys with the placeholder host_id must be refused")
	}
	withKey := strings.Replace(strings.Replace(raw, `"trust_keys": []`, key, 1), "00000000-0000-0000-0000-000000000000", real, 1)
	l, err := config.Parse([]byte(withKey))
	if err != nil {
		t.Fatalf("skeleton provisioned with a host id and one trust key: %v", err)
	}
	var got []string
	for _, a := range l.Allow {
		got = append(got, a.ID+"@"+strconv.FormatInt(a.Version, 10))
	}
	sort.Strings(got)
	if strings.Join(got, ",") != "agent.ping@1,agent.version@1,linux.facts@1" {
		t.Errorf("allow = %v", got)
	}
	if l.StateDir != config.DefaultStateDir || l.AgentID != "" || l.Gateway != nil || l.CertFile != "" || l.MaxConcurrent != 1 {
		t.Errorf("config = %+v", l.File)
	}
	if strings.Contains(raw, "token") || strings.Contains(raw, "secret") || strings.Contains(raw, "password") {
		t.Error("the shipped configuration must hold no token or secret")
	}
}
