package release

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

var accountRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ValidateMeta is the one metadata validator both writers call: every field is a single line without a macro character, the
// description lines are non-empty text or ".", and dependency names are plain package names.
func ValidateMeta(m PackageMeta) error {
	single := func(name, v string) error {
		if v == "" || strings.ContainsAny(v, "\r\n%\x00") || strings.TrimSpace(v) != v {
			return fmt.Errorf("release: metadata %s must be one non-empty line without %%, NUL or surrounding space", name)
		}
		return nil
	}
	for name, v := range map[string]string{"name": m.Name, "release": m.Release, "section": m.Section, "priority": m.Priority,
		"maintainer": m.Maintainer, "summary": m.Summary, "homepage": m.Homepage, "license": m.License} {
		if err := single(name, v); err != nil {
			return err
		}
	}
	if len(m.Description) == 0 {
		return fmt.Errorf("release: metadata description is empty")
	}
	for _, l := range m.Description {
		if l != "." {
			if err := single("description line", l); err != nil {
				return err
			}
		}
	}
	for _, d := range append(append([]string(nil), m.DebDepends...), m.RPMDepends...) {
		if !regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`).MatchString(d) {
			return fmt.Errorf("release: dependency %q is not a plain package name", d)
		}
	}
	return nil
}

// The single description of what the SakuraOps agent package contains (ADR-0004). The deb writer (deb.go) and the rpm spec generator
// (rpmspec.go) both read it, so the two formats cannot drift apart; layout_test.go and the package contents check pin it.

// Entry kinds.
const (
	kindDir    = "dir"
	kindFile   = "file"
	kindConfig = "config" // a conffile / %config(noreplace): local edits survive upgrades
)

// LayoutEntry is one path owned by the package.
type LayoutEntry struct {
	Path  string // absolute, no trailing slash
	Kind  string
	Mode  uint32
	Owner string
	Group string
	Src   string // file name in the stage directory; empty for directories
}

// Scriptlet maps a package-manager hook to the script in the stage directory.
type Scriptlet struct {
	Src string // scripts/<name>.sh
	Deb string // control member name
	RPM string // spec section
}

// PackageMeta is the metadata shared by both formats.
type PackageMeta struct {
	Name        string
	Release     string
	Section     string
	Priority    string
	Maintainer  string
	Summary     string
	Description []string // long description, one line per element
	Homepage    string
	License     string
	DebDepends  []string
	RPMDepends  []string
}

// AgentMeta is the metadata of the agent package. The licence is MIT (owner decision recorded on #30, 2026-12-02).
var AgentMeta = PackageMeta{
	Name:       "sakuraops-agent",
	Release:    "1",
	Section:    "admin",
	Priority:   "optional",
	Maintainer: "SakuraOps maintainers <sakuraops@invalid.example>",
	Summary:    "SakuraOps host agent.",
	Description: []string{
		"Unprivileged outbound-only agent for the SakuraOps controller (read-only D0 actions).",
		"Not enabled or started by the package; enrollment completes the configuration.",
	},
	Homepage:   "https://github.com/MiyazakiTakara/sakura-ops",
	License:    "MIT",
	DebDepends: []string{"passwd"},
	RPMDepends: []string{"shadow-utils"},
}

// AgentLayout lists, in a fixed order, everything the package owns. Implicit parents (/usr, /etc, ...) are not owned by the package;
// the deb additionally carries them as root:root 0755 directories (see deb.go).
var AgentLayout = []LayoutEntry{
	{Path: "/usr/lib/sakuraops", Kind: kindDir, Mode: 0o755, Owner: "root", Group: "root"},
	{Path: "/usr/lib/sakuraops/agent", Kind: kindDir, Mode: 0o755, Owner: "root", Group: "root"},
	{Path: "/usr/lib/sakuraops/agent/sakuraops-agent", Kind: kindFile, Mode: 0o755, Owner: "root", Group: "root", Src: "sakuraops-agent.bin"},
	{Path: "/usr/lib/systemd/system/sakuraops-agent.service", Kind: kindFile, Mode: 0o644, Owner: "root", Group: "root", Src: "sakuraops-agent.service"},
	{Path: "/usr/lib/sysusers.d/sakuraops-agent.conf", Kind: kindFile, Mode: 0o644, Owner: "root", Group: "root", Src: "sakuraops-agent.sysusers.conf"},
	{Path: "/etc/sakuraops", Kind: kindDir, Mode: 0o750, Owner: "root", Group: "sakuraops-agent"},
	{Path: "/etc/sakuraops/agent.json", Kind: kindConfig, Mode: 0o640, Owner: "root", Group: "sakuraops-agent", Src: "agent.json"},
	{Path: "/var/lib/sakuraops-agent", Kind: kindDir, Mode: 0o700, Owner: "sakuraops-agent", Group: "sakuraops-agent"},
}

// AgentScriptlets: exactly three hooks and no post-remove (removal must never delete state or the account, ADR-0004).
var AgentScriptlets = []Scriptlet{
	{Src: "scripts/preinstall.sh", Deb: "preinst", RPM: "pre"},
	{Src: "scripts/postinstall.sh", Deb: "postinst", RPM: "post"},
	{Src: "scripts/preremove.sh", Deb: "prerm", RPM: "preun"},
}

// ValidateLayout refuses a layout that could never be safe: setuid, setgid, sticky or world-writable modes, relative or unclean
// paths, a duplicate, a missing source for a file, a source for a directory, sudoers or PATH entries.
func ValidateLayout(l []LayoutEntry) error {
	seen := map[string]bool{}
	for _, e := range l {
		switch {
		case e.Path == "" || e.Path[0] != '/' || e.Path == "/" || path.Clean(e.Path) != e.Path:
			return fmt.Errorf("release: layout path %q is not a clean absolute path", e.Path)
		case strings.ContainsAny(e.Path, " \t\n%*?[]\\\"'"):
			return fmt.Errorf("release: layout path %q has a character that needs quoting", e.Path)
		case seen[e.Path]:
			return fmt.Errorf("release: layout path %s listed twice", e.Path)
		case e.Mode&0o7000 != 0 || e.Mode&0o002 != 0 || e.Mode > 0o777:
			return fmt.Errorf("release: layout %s has setuid, setgid, sticky or world-writable mode %04o", e.Path, e.Mode)
		case !accountRE.MatchString(e.Owner) || !accountRE.MatchString(e.Group):
			return fmt.Errorf("release: layout %s has an owner or group that is not a plain account name", e.Path)
		case strings.Contains(e.Path, "sudoers") || strings.HasPrefix(e.Path, "/usr/bin/") || strings.HasPrefix(e.Path, "/bin/") || strings.HasPrefix(e.Path, "/usr/sbin/") || strings.HasPrefix(e.Path, "/sbin/"):
			return fmt.Errorf("release: layout %s is a sudoers entry or a PATH binary", e.Path)
		}
		seen[e.Path] = true
		switch e.Kind {
		case kindDir:
			if e.Src != "" {
				return fmt.Errorf("release: directory %s has a source", e.Path)
			}
		case kindFile, kindConfig:
			if e.Src == "" || strings.Contains(e.Src, "/") {
				return fmt.Errorf("release: file %s needs a plain source name", e.Path)
			}
		default:
			return fmt.Errorf("release: layout %s has unknown kind %q", e.Path, e.Kind)
		}
	}
	return nil
}

// debVersion maps a SemVer to a Debian version: the pre-release separator becomes "~" so that 1.0.0-rc.1 sorts before 1.0.0.
func debVersion(v, release string) string {
	return strings.Replace(v, "-", "~", 1) + "-" + release
}

// rpmVersion is the same mapping for the rpm Version tag (rpm accepts "~" since 4.10; "-" is illegal there).
func rpmVersion(v string) string { return strings.Replace(v, "-", "~", 1) }

// archNames returns the deb and rpm architecture names of an amd64/arm64 release architecture.
func archNames(arch string) (deb, rpm string, err error) {
	switch arch {
	case ArchAMD64:
		return "amd64", "x86_64", nil
	case ArchARM64:
		return "arm64", "aarch64", nil
	}
	return "", "", fmt.Errorf("release: architecture %q is not amd64 or arm64", arch)
}

var hookRE = regexp.MustCompile(`^[a-z]{2,10}$`)

// ValidateScriptlets accepts only plain hook names (they become a control member name and a spec section header).
func ValidateScriptlets(l []Scriptlet) error {
	for _, s := range l {
		if !hookRE.MatchString(s.Deb) || !hookRE.MatchString(s.RPM) {
			return fmt.Errorf("release: scriptlet hook names %q/%q are not plain lower-case names", s.Deb, s.RPM)
		}
	}
	return nil
}
