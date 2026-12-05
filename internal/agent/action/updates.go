package action

import (
	"bufio"
	"context"
	"io/fs"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

// linux.updates.status@1 (adapter linux-updates, NEXT-032): an update audit from caches that are ALREADY on disk. It never runs apt, dnf or rpm,
// never refreshes a cache, never touches the network and writes nothing.
//   - Debian/Ubuntu: installed versions from /var/lib/dpkg/status against the highest candidate version in the uncompressed
//     /var/lib/apt/lists/*_Packages files (dpkg version order). Security = the winning candidate is listed by a "-security" archive. Pins, holds
//     and phased updates are not modelled, so the count is the number of packages with a newer version in the cache, not what `apt upgrade` would do.
//   - Red Hat family (RHEL, Oracle Linux): the dnf cache age is reported (repomd.xml mtime) but the counts are `unknown`: the installed set
//     lives in the rpm database, which an unprivileged agent cannot read without running rpm.
//
// Cache age is the age of /var/lib/apt/periodic/update-success-stamp when present, else of the newest list file: a lower bound of "last refresh".

const (
	linuxUpdatesAdapter    = "linux-updates"
	linuxUpdatesAdapterVer = "1"

	SrcApt  = "apt"
	SrcDnf  = "dnf"
	SrcNone = "none"

	CodeAptListsMissing    = "apt_lists_missing"
	CodeAptListsCompressed = "apt_lists_compressed"
	CodeAptListsUnreadable = "apt_lists_unreadable"
	CodeAptListsTooLarge   = "apt_lists_too_large"
	CodeDnfCacheMissing    = "dnf_cache_missing"
	CodeRPMDBUnreadable    = "rpm_db_unreadable"

	aptListsDir      = "var/lib/apt/lists"
	aptStampPath     = "var/lib/apt/periodic/update-success-stamp"
	maxAptListFiles  = 256
	maxAptListBytes  = 512 << 20
	maxAptTotalBytes = 1 << 30
	maxAptLine       = 1 << 20
	maxCacheAgeSecs  = 10 * 365 * 24 * 3600
)

type aptCand struct {
	ver string
	sec bool
}

// Updates implements linux.updates.status@1.
func (s Sources) Updates(ctx context.Context, _ map[string]any, now time.Time) (Outputs, error) {
	out := Outputs{"changed": false, "observed_at": now.UTC().Format(signing.TimeFormat),
		"adapter_id": linuxUpdatesAdapter, "adapter_version": linuxUpdatesAdapterVer}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	unknown := func(src, code string) (Outputs, error) {
		out["updates_source"], out["updates_state"] = src, StateUnknown
		out["status"], out["error_code"] = StatusPartial, code
		return out, nil
	}
	switch pkgFamily(s.FS) {
	case PkgDpkg:
		out["updates_source"] = SrcApt
		cnt, sec, age, code := aptAudit(ctx, s.FS, now)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if age >= 0 {
			out["cache_age_seconds"] = age
		}
		if code != "" {
			out["updates_state"] = StateUnknown
			out["status"], out["error_code"] = StatusPartial, code
			return out, nil
		}
		out["updates_state"], out["upgradable_count"], out["security_count"] = StateOK, cnt, sec
		out["status"], out["error_code"] = StatusOK, ""
		return out, nil
	case PkgRPM:
		if age, ok := dnfCacheAge(s.FS, now); ok {
			out["cache_age_seconds"] = age
			return unknown(SrcDnf, CodeRPMDBUnreadable)
		}
		return unknown(SrcDnf, CodeDnfCacheMissing)
	}
	return unknown(SrcNone, CodePkgManagerUnknown)
}

func ageSecs(mod, now time.Time) int64 {
	a := int64(now.Sub(mod) / time.Second)
	if a < 0 {
		a = 0
	}
	if a > maxCacheAgeSecs {
		a = maxCacheAgeSecs
	}
	return a
}

// dnfCacheAge is the age of the newest repomd.xml under /var/cache/dnf (or yum). ok is false when there is none.
func dnfCacheAge(fsys fs.FS, now time.Time) (int64, bool) {
	var newest time.Time
	for _, root := range []string{"var/cache/dnf", "var/cache/yum"} {
		ents, err := fs.ReadDir(fsys, root)
		if err != nil {
			continue
		}
		for i, e := range ents {
			if i >= 64 {
				break
			}
			if !e.IsDir() {
				continue
			}
			if fi, err := fs.Stat(fsys, root+"/"+e.Name()+"/repodata/repomd.xml"); err == nil && fi.Mode().IsRegular() && fi.ModTime().After(newest) {
				newest = fi.ModTime()
			}
		}
	}
	if newest.IsZero() {
		return 0, false
	}
	return ageSecs(newest, now), true
}

// aptAudit returns (upgradable, security, cacheAgeSeconds or -1, code).
func aptAudit(ctx context.Context, fsys fs.FS, now time.Time) (int64, int64, int64, string) {
	ents, err := fs.ReadDir(fsys, aptListsDir)
	if err != nil {
		return 0, 0, -1, CodeAptListsMissing
	}
	var files []string
	var newest time.Time
	compressed := false
	for _, e := range ents {
		n := e.Name()
		if e.IsDir() {
			continue
		}
		switch {
		case strings.HasSuffix(n, "_Packages"):
			files = append(files, n)
			if len(files) > maxAptListFiles {
				return 0, 0, -1, CodeAptListsTooLarge
			}
			if fi, err := fs.Stat(fsys, aptListsDir+"/"+n); err == nil && fi.ModTime().After(newest) {
				newest = fi.ModTime()
			}
		case strings.Contains(n, "_Packages."):
			compressed = true
		}
	}
	age := int64(-1)
	if fi, err := fs.Stat(fsys, aptStampPath); err == nil && fi.Mode().IsRegular() {
		age = ageSecs(fi.ModTime(), now)
	} else if !newest.IsZero() {
		age = ageSecs(newest, now)
	}
	if len(files) == 0 {
		if compressed {
			return 0, 0, age, CodeAptListsCompressed
		}
		return 0, 0, age, CodeAptListsMissing
	}
	installed := map[string]string{}
	if code := dpkgStanzas(ctx, fsys, func(pkg, status, version, arch string) bool {
		if pkg != "" && version != "" && isInstalled(status) {
			installed[pkg+"/"+arch] = version
		}
		return true
	}); code != "" {
		return 0, 0, age, code
	}
	best := map[string]aptCand{}
	var total int64
	for _, n := range files {
		if ctx.Err() != nil {
			return 0, 0, age, CodeAptListsUnreadable
		}
		sz, code := aptReadList(ctx, fsys, aptListsDir+"/"+n, strings.Contains(n, "-security_"), installed, best)
		if code != "" {
			return 0, 0, age, code
		}
		if total += sz; total > maxAptTotalBytes {
			return 0, 0, age, CodeAptListsTooLarge
		}
	}
	var up, sec int64
	for k, c := range best {
		if DpkgVersionCompare(c.ver, installed[k]) > 0 {
			up++
			if c.sec {
				sec++
			}
		}
	}
	return up, sec, age, ""
}

// aptReadList streams one Packages file and keeps, for packages that are installed, the highest version seen. It returns the bytes read.
func aptReadList(ctx context.Context, fsys fs.FS, name string, secList bool, installed map[string]string, best map[string]aptCand) (int64, string) {
	fi, err := fs.Stat(fsys, name)
	if err != nil || !fi.Mode().IsRegular() {
		return 0, CodeAptListsUnreadable
	}
	if fi.Size() > maxAptListBytes {
		return 0, CodeAptListsTooLarge
	}
	f, err := fsys.Open(name)
	if err != nil {
		return 0, CodeAptListsUnreadable
	}
	defer f.Close()
	sc := bufio.NewScanner(&limitedReader{r: f, n: maxAptListBytes + 1})
	sc.Buffer(make([]byte, 0, 64<<10), maxAptLine)
	var pkg, ver, arch string
	flush := func() {
		if pkg != "" && ver != "" {
			k := pkg + "/" + arch
			if _, ok := installed[k]; ok {
				c, seen := best[k]
				if !seen {
					best[k] = aptCand{ver, secList}
				} else if d := DpkgVersionCompare(ver, c.ver); d > 0 {
					best[k] = aptCand{ver, secList}
				} else if d == 0 && secList {
					best[k] = aptCand{c.ver, true}
				}
			}
		}
		pkg, ver, arch = "", "", ""
	}
	lines := 0
	for sc.Scan() {
		if lines++; lines%8192 == 0 && ctx.Err() != nil {
			return 0, CodeAptListsUnreadable
		}
		l := sc.Text()
		if l == "" {
			flush()
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch k {
		case "Package":
			pkg = strings.TrimSpace(v)
		case "Version":
			ver = strings.TrimSpace(v)
		case "Architecture":
			arch = strings.TrimSpace(v)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, CodeAptListsUnreadable
	}
	flush()
	return fi.Size(), ""
}

// DpkgVersionCompare orders two Debian version strings (epoch:upstream-revision) as dpkg --compare-versions does: -1, 0 or 1.
func DpkgVersionCompare(a, b string) int {
	ea, ra := splitEpoch(a)
	eb, rb := splitEpoch(b)
	if ea != eb {
		if ea < eb {
			return -1
		}
		return 1
	}
	ua, da := splitRevision(ra)
	ub, db := splitRevision(rb)
	if c := dpkgPartCompare(ua, ub); c != 0 {
		return c
	}
	return dpkgPartCompare(da, db)
}

func splitEpoch(v string) (int64, string) {
	i := strings.IndexByte(v, ':')
	if i < 0 {
		return 0, v
	}
	var e int64
	for _, c := range v[:i] {
		if c < '0' || c > '9' || e > 1<<40 {
			return 0, v[i+1:]
		}
		e = e*10 + int64(c-'0')
	}
	return e, v[i+1:]
}

func splitRevision(v string) (string, string) {
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, ""
}

func dpkgOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return int(c)
	default:
		return int(c) + 256
	}
}

func dpkgPartCompare(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			var ca, cb int
			if i < len(a) && !isDigit(a[i]) {
				ca = dpkgOrder(a[i])
			}
			if j < len(b) && !isDigit(b[j]) {
				cb = dpkgOrder(b[j])
			}
			if ca != cb {
				if ca < cb {
					return -1
				}
				return 1
			}
			if i < len(a) && !isDigit(a[i]) {
				i++
			}
			if j < len(b) && !isDigit(b[j]) {
				j++
			}
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		si, sj := i, j
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if la, lb := i-si, j-sj; la != lb {
			if la < lb {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a[si:i], b[sj:j]); c != 0 {
			return c
		}
	}
	return 0
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
