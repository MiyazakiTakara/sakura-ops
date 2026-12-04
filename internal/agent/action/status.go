package action

import (
	"bufio"
	"context"
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

// linux.status@1 (adapter linux-status, NEXT-031): running systemd services, installed package count and reboot-required, read from files
// only (cgroup v2 tree, /var/lib/dpkg/status, /var/run/reboot-required) through the injected fs.FS. No process, no shell, no D-Bus, no
// network, no write, no root, no parameter. What an unprivileged reader cannot know is reported as `unsupported` or `unknown` with a reason
// code, never guessed:
//   - FAILED units need the systemd manager (D-Bus or systemctl); the contract does not declare them.
//   - rpm installed count and the RHEL "needs-restarting" answer need the rpm database or a process: unsupported / unknown.
//   - certificate expiry needs an operator-configured path list: backlog (docs/dev/status.md).

const (
	linuxStatusAdapter    = "linux-status"
	linuxStatusAdapterVer = "1"

	// States of one part of a reading.
	StateOK          = "ok"
	StateUnsupported = "unsupported"
	StateUnknown     = "unknown"

	// Reboot states.
	RebootRequired    = "required"
	RebootNotRequired = "not_required"

	// Package managers (the family this host's package database belongs to).
	PkgDpkg = "dpkg"
	PkgRPM  = "rpm"
	PkgNone = "none"

	CodeCgroupV2Unavailable = "cgroup_v2_unavailable"
	CodeCgroupUnreadable    = "cgroup_unreadable"
	CodeDpkgStatusUnread    = "dpkg_status_unreadable"
	CodeDpkgStatusMalformed = "dpkg_status_malformed"
	CodeRPMCountUnsupported = "rpm_count_unsupported"
	CodePkgManagerUnknown   = "package_manager_unknown"
	CodeRebootUnsupportedRH = "reboot_unsupported_rpm"
	CodeRebootUnreadable    = "reboot_unreadable"

	cgroupRoot        = "sys/fs/cgroup"
	cgroupServiceDir  = "sys/fs/cgroup/system.slice"
	maxServiceUnits   = 2048
	maxCgroupEvents   = 512
	dpkgStatusPath    = "var/lib/dpkg/status"
	maxDpkgStatusSize = 64 << 20
	maxDpkgLine       = 1 << 20
	maxDpkgPackages   = 200000
)

// pkgFamily says which package database the host has: dpkg (a readable /var/lib/dpkg/status), rpm (RPM database directory or release
// file of the Red Hat family) or none. Stat only.
func pkgFamily(fsys fs.FS) string {
	if _, err := fs.Stat(fsys, dpkgStatusPath); err == nil {
		return PkgDpkg
	}
	for _, p := range []string{"var/lib/rpm", "usr/lib/sysimage/rpm", "etc/redhat-release"} {
		if _, err := fs.Stat(fsys, p); err == nil {
			return PkgRPM
		}
	}
	return PkgNone
}

// Status implements linux.status@1.
func (s Sources) Status(ctx context.Context, _ map[string]any, now time.Time) (Outputs, error) {
	out := Outputs{"changed": false, "observed_at": now.UTC().Format(signing.TimeFormat),
		"adapter_id": linuxStatusAdapter, "adapter_version": linuxStatusAdapterVer}
	var first string
	note := func(code string) {
		if first == "" {
			first = code
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n, st, code := runningServices(ctx, s.FS)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out["services_state"] = st
	if st == StateOK {
		out["services_running_count"] = n
	} else {
		note(code)
	}

	fam := pkgFamily(s.FS)
	out["pkg_manager"] = fam
	switch fam {
	case PkgDpkg:
		cnt, code := dpkgInstalledCount(ctx, s.FS)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if code == "" {
			out["packages_state"], out["packages_installed_count"] = StateOK, cnt
		} else {
			out["packages_state"] = StateUnknown
			note(code)
		}
	case PkgRPM:
		out["packages_state"] = StateUnsupported
		note(CodeRPMCountUnsupported)
	default:
		out["packages_state"] = StateUnsupported
		note(CodePkgManagerUnknown)
	}

	rs, code := rebootState(s.FS, fam)
	out["reboot_state"] = rs
	if code != "" {
		note(code)
	}

	if first == "" {
		out["status"], out["error_code"] = StatusOK, ""
	} else {
		out["status"], out["error_code"] = StatusPartial, first
	}
	return out, nil
}

// runningServices counts the *.service cgroups of system.slice whose cgroup.events says populated 1 (a unit with a live process). Only
// cgroup v2 is supported. Unit names are not reported.
func runningServices(ctx context.Context, fsys fs.FS) (int64, string, string) {
	if _, err := fs.Stat(fsys, cgroupRoot+"/cgroup.controllers"); err != nil {
		return 0, StateUnsupported, CodeCgroupV2Unavailable
	}
	ents, err := fs.ReadDir(fsys, cgroupServiceDir)
	if err != nil {
		return 0, StateUnknown, CodeCgroupUnreadable
	}
	var n int64
	seen, read := 0, 0
	for _, e := range ents {
		if !e.IsDir() || !strings.HasSuffix(e.Name(), ".service") {
			continue
		}
		if seen++; seen > maxServiceUnits {
			return 0, StateUnknown, CodeCgroupUnreadable
		}
		if ctx.Err() != nil {
			return 0, StateUnknown, CodeCgroupUnreadable
		}
		if read++; read > maxServiceUnits {
			break
		}
		data, _, err := readSmall(fsys, cgroupServiceDir+"/"+e.Name()+"/cgroup.events", maxCgroupEvents)
		if err != nil {
			continue // a unit that vanished between listing and reading is not running
		}
		for _, l := range strings.Split(string(data), "\n") {
			if l == "populated 1" {
				n++
				break
			}
		}
	}
	return n, StateOK, ""
}

// dpkgStanzas streams /var/lib/dpkg/status and calls fn for every stanza with its fields Package, Status, Version, Architecture. fn returning
// false stops. It returns a code ("" on success): bounded size, line length and package count; an unreadable or malformed file is refused.
func dpkgStanzas(ctx context.Context, fsys fs.FS, fn func(pkg, status, version, arch string) bool) string {
	fi, err := fs.Stat(fsys, dpkgStatusPath)
	if err != nil || !fi.Mode().IsRegular() {
		return CodeDpkgStatusUnread
	}
	if fi.Size() > maxDpkgStatusSize {
		return CodeDpkgStatusMalformed
	}
	f, err := fsys.Open(dpkgStatusPath)
	if err != nil {
		return CodeDpkgStatusUnread
	}
	defer f.Close()
	sc := bufio.NewScanner(&limitedReader{r: f, n: maxDpkgStatusSize + 1})
	sc.Buffer(make([]byte, 0, 64<<10), maxDpkgLine)
	var pkg, status, version, arch string
	have := false
	count, lines := 0, 0
	flush := func() bool {
		if !have {
			return true
		}
		have = false
		count++
		ok := fn(pkg, status, version, arch)
		pkg, status, version, arch = "", "", "", ""
		return ok && count <= maxDpkgPackages
	}
	for sc.Scan() {
		if lines++; lines%8192 == 0 && ctx.Err() != nil {
			return CodeDpkgStatusUnread
		}
		l := sc.Text()
		if l == "" {
			if !flush() {
				return codeIf(count > maxDpkgPackages, CodeDpkgStatusMalformed)
			}
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			continue // continuation of a multi-line field (Description, Depends)
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return CodeDpkgStatusMalformed
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Package":
			pkg, have = v, true
		case "Status":
			status = v
		case "Version":
			version = v
		case "Architecture":
			arch = v
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return CodeDpkgStatusMalformed
		}
		return CodeDpkgStatusUnread
	}
	if !flush() {
		return codeIf(count > maxDpkgPackages, CodeDpkgStatusMalformed)
	}
	return ""
}

func codeIf(c bool, code string) string {
	if c {
		return code
	}
	return ""
}

type limitedReader struct {
	r interface{ Read([]byte) (int, error) }
	n int64
}

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

func isInstalled(status string) bool {
	f := strings.Fields(status)
	return len(f) == 3 && f[2] == "installed"
}

func dpkgInstalledCount(ctx context.Context, fsys fs.FS) (int64, string) {
	var n int64
	code := dpkgStanzas(ctx, fsys, func(pkg, status, _, _ string) bool {
		if pkg != "" && isInstalled(status) {
			n++
		}
		return true
	})
	if code != "" {
		return 0, code
	}
	return n, ""
}

// rebootState: Debian and Ubuntu write /run/reboot-required (the older /var/run path is a symlink to it) when a package asks for a reboot.
// The Red Hat family has no such file; the answer there needs `needs-restarting` (a process), so it is unknown, not "not required".
func rebootState(fsys fs.FS, fam string) (string, string) {
	switch fam {
	case PkgDpkg:
		for _, p := range []string{"run/reboot-required", "var/run/reboot-required"} {
			_, err := fs.Stat(fsys, p)
			if err == nil {
				return RebootRequired, ""
			}
			if !errors.Is(err, fs.ErrNotExist) {
				return StateUnknown, CodeRebootUnreadable
			}
		}
		return RebootNotRequired, ""
	case PkgRPM:
		return StateUnknown, CodeRebootUnsupportedRH
	}
	return StateUnknown, CodePkgManagerUnknown
}
