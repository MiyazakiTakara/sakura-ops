package action

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"math/bits"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

// linux.resources@2 (adapter linux-procfs, NEXT-030): memory, swap, load, CPUs, uptime and disk and inode use of the real local
// filesystems. Read only and bounded: /proc/meminfo, /proc/loadavg, /proc/stat, /proc/cpuinfo (first 64 KiB), /proc/uptime and
// /proc/self/mountinfo through an fs.FS, and statfs(2) on mount points taken from mountinfo (never on a path from a command: the action has
// no parameters). No process, no shell, no network, no environment, no write. A value that cannot be read is ABSENT from the outputs and
// the first reason is the `error_code` of a `partial` result; nothing is guessed or defaulted (except cpu_model, which is the explicit
// string "unknown": x86 has a model name in /proc/cpuinfo, other architectures often do not).

// Codes of the resources adapter (stable; the UI has Polish wording for each).
const (
	CodeMeminfoUnavailable   = "meminfo_unavailable"
	CodeMeminfoMalformed     = "meminfo_malformed"
	CodeMemAvailUnsupported  = "mem_available_unsupported"
	CodeSwapUnsupported      = "swap_unsupported"
	CodeLoadavgUnavailable   = "loadavg_unavailable"
	CodeLoadavgMalformed     = "loadavg_malformed"
	CodeCPUCountUnavailable  = "cpu_count_unavailable"
	CodeMountinfoUnavailable = "mountinfo_unavailable"
	CodeMountinfoMalformed   = "mountinfo_malformed"
	CodeMountsTruncated      = "mounts_truncated"
	CodeDiskUnreadable       = "disk_unreadable"
	CodeDiskStatInvalid      = "disk_stat_invalid"
	CodeNoLocalFilesystems   = "no_local_filesystems"
	CodeInodesUnsupported    = "inodes_unsupported"
)

const (
	linuxProcfsAdapter    = "linux-procfs"
	linuxProcfsAdapterVer = "1"

	procMeminfo   = "proc/meminfo"
	procLoadavg   = "proc/loadavg"
	procStat      = "proc/stat"
	procCPUInfo   = "proc/cpuinfo"
	procMountinfo = "proc/self/mountinfo"

	maxMeminfoBytes   = 16 << 10
	maxLoadavgBytes   = 256
	maxProcStatBytes  = 4 << 20
	maxCPUInfoPrefix  = 64 << 10
	maxMountinfoBytes = 1 << 20 // a larger table is read up to here and reported as truncated
	maxMountLines     = 4096
	maxFilesystems    = 64 // distinct allowlisted filesystems evaluated (statfs calls)
	maxMountPoint     = 256
	maxCPUs           = 65536
	maxCPUModel       = 128
	maxLoadMilli      = 10_000_000
	statfsTimeout     = 5 * time.Second
	maxStatfsInFlight = 4         // process-wide cap on statfs calls still blocked (abandoned) before the disk part is skipped
	maxExactInt       = 1<<53 - 1 // the contract's integer range
)

// localFSTypes is the explicit allowlist of filesystem types that are evaluated. Everything else (proc, sysfs, tmpfs, devtmpfs, cgroup,
// overlay, squashfs, fuse, autofs, nfs, cifs, ...) is skipped: pseudo and read-only image filesystems say nothing about capacity, and a
// network or automount filesystem could block statfs. Adding a type is a code change.
var localFSTypes = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "f2fs": true,
	"zfs": true, "jfs": true, "vfat": true, "exfat": true,
}

// StatfsResult is the part of statfs(2) the adapter uses.
type StatfsResult struct {
	Bsize, Blocks, Bfree, Bavail uint64
	Files, Ffree                 uint64
}

// readPrefix reads at most limit bytes of one regular file (same checks as readSmall) and reports whether the file was longer. A truncated
// result ends at a line boundary, so no partial line is parsed.
func readPrefix(fsys fs.FS, name string, limit int64) (data []byte, truncated bool, err error) {
	fi, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, errNotRegular
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		data = data[:limit]
		if i := bytes.LastIndexByte(data, '\n'); i >= 0 {
			data = data[:i+1]
		}
		return data, true, nil
	}
	return data, false, nil
}

// StatfsGate is the process-wide record of statfs calls that have not returned. A statfs on a hung mount cannot be interrupted, so the
// run gives up after a deadline and the blocked OS thread stays until the kernel lets go. Without a record every later run would call statfs
// on the same mount again and add another blocked thread, without bound. The gate makes that bounded: a mount whose call is still in
// flight is skipped (reported as disk_unreadable), and once maxStatfsInFlight calls are blocked no statfs is started at all.
type StatfsGate struct {
	mu       sync.Mutex
	inflight map[string]struct{}
}

var defaultGate = &StatfsGate{}

// begin registers a call; false means the mount is busy or the cap is reached and no call may be made.
func (g *StatfsGate) begin(point string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inflight == nil {
		g.inflight = map[string]struct{}{}
	}
	if _, busy := g.inflight[point]; busy || len(g.inflight) >= maxStatfsInFlight {
		return false
	}
	g.inflight[point] = struct{}{}
	return true
}

func (g *StatfsGate) end(point string) {
	g.mu.Lock()
	delete(g.inflight, point)
	g.mu.Unlock()
}

// InFlight is the number of statfs calls that have not returned (tests and diagnostics).
func (g *StatfsGate) InFlight() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.inflight)
}

// guardedStatfs runs one statfs in its own goroutine under the gate and gives up after the deadline or when ctx ends. The goroutine stays
// registered until the call really returns.
func guardedStatfs(ctx context.Context, g *StatfsGate, fn func(path, mountID string) (StatfsResult, error), timeout time.Duration, m mount) (StatfsResult, error) {
	if !g.begin(m.point) {
		return StatfsResult{}, errStatfsSkipped
	}
	type res struct {
		r   StatfsResult
		err error
	}
	ch := make(chan res, 1)
	go func() {
		r, err := fn(m.point, m.id)
		g.end(m.point)
		ch <- res{r, err}
	}()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.r, r.err
	case <-t.C:
		return StatfsResult{}, errStatfsTimeout
	case <-ctx.Done():
		return StatfsResult{}, ctx.Err()
	}
}

var (
	errStatfsSkipped = errors.New("statfs skipped: a call on this mount is still blocked or the cap is reached")
	errStatfsTimeout = errors.New("statfs timed out")
)

type memInfo struct {
	total, avail, swapTotal, swapUsed int64
	haveAvail, haveSwap               bool
}

// readMeminfo parses "Name:   1234 kB" lines; only four names are read. A used field that is present but malformed makes the whole reading
// malformed; a missing MemAvailable (kernels before 3.14) is reported as unsupported, with the other values still returned.
func readMeminfo(fsys fs.FS) (memInfo, string) {
	data, _, err := readSmall(fsys, procMeminfo, maxMeminfoBytes)
	if err != nil {
		return memInfo{}, CodeMeminfoUnavailable
	}
	vals := map[string]int64{}
	for _, line := range strings.Split(string(data), "\n") {
		name, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch name {
		case "MemTotal", "MemAvailable", "SwapTotal", "SwapFree":
		default:
			continue
		}
		if _, dup := vals[name]; dup {
			return memInfo{}, CodeMeminfoMalformed
		}
		f := strings.Fields(rest)
		if len(f) != 2 || f[1] != "kB" {
			return memInfo{}, CodeMeminfoMalformed
		}
		kb, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil || kb > maxExactInt/1024 {
			return memInfo{}, CodeMeminfoMalformed
		}
		vals[name] = int64(kb) * 1024
	}
	total, ok := vals["MemTotal"]
	if !ok || total == 0 {
		return memInfo{}, CodeMeminfoMalformed
	}
	m := memInfo{total: total}
	if a, ok := vals["MemAvailable"]; ok {
		if a > total {
			return memInfo{}, CodeMeminfoMalformed
		}
		m.avail, m.haveAvail = a, true
	}
	st, okT := vals["SwapTotal"]
	sf, okF := vals["SwapFree"]
	switch {
	case okT && okF:
		if sf > st {
			return memInfo{}, CodeMeminfoMalformed
		}
		m.swapTotal, m.swapUsed, m.haveSwap = st, st-sf, true
	case okT != okF:
		return memInfo{}, CodeMeminfoMalformed
	}
	if !m.haveAvail {
		return m, CodeMemAvailUnsupported
	}
	if !m.haveSwap { // a kernel built without swap has no SwapTotal line: unknown, not zero
		return m, CodeSwapUnsupported
	}
	return m, ""
}

// readLoadavg returns the 1, 5 and 15 minute load in thousandths. Format: "0.52 0.58 0.59 1/467 12345".
func readLoadavg(fsys fs.FS) ([3]int64, string) {
	data, _, err := readSmall(fsys, procLoadavg, maxLoadavgBytes)
	if err != nil {
		return [3]int64{}, CodeLoadavgUnavailable
	}
	f := strings.Fields(string(data))
	if len(f) != 5 {
		return [3]int64{}, CodeLoadavgMalformed
	}
	var out [3]int64
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v*1000 > maxLoadMilli {
			return [3]int64{}, CodeLoadavgMalformed
		}
		out[i] = int64(math.Round(v * 1000))
	}
	return out, ""
}

// readCPUCount counts the "cpuN" lines of /proc/stat (the aggregate "cpu" line is not a CPU).
func readCPUCount(fsys fs.FS) (int64, string) {
	data, truncated, err := readPrefix(fsys, procStat, maxProcStatBytes)
	if err != nil || truncated {
		return 0, CodeCPUCountUnavailable
	}
	var n int64
	for _, line := range bytes.Split(data, []byte{'\n'}) {
		if len(line) < 4 || !bytes.HasPrefix(line, []byte("cpu")) || line[3] < '0' || line[3] > '9' {
			continue
		}
		name, _, _ := bytes.Cut(line, []byte{' '})
		if _, err := strconv.ParseUint(string(name[3:]), 10, 32); err != nil {
			return 0, CodeCPUCountUnavailable
		}
		if n++; n > maxCPUs {
			return 0, CodeCPUCountUnavailable
		}
	}
	if n == 0 {
		return 0, CodeCPUCountUnavailable
	}
	return n, ""
}

// readCPUModel returns the first "model name" of /proc/cpuinfo or "unknown". Only the first 64 KiB are read; the value must be printable
// ASCII of at most 128 characters, whitespace is collapsed.
func readCPUModel(fsys fs.FS) string {
	data, _, err := readPrefix(fsys, procCPUInfo, maxCPUInfoPrefix)
	if err != nil {
		return "unknown"
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 8192)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok || strings.TrimSpace(k) != "model name" {
			continue
		}
		v = strings.Join(strings.Fields(v), " ")
		if v == "" || len(v) > maxCPUModel {
			return "unknown"
		}
		for i := 0; i < len(v); i++ {
			if v[i] < 0x20 || v[i] > 0x7e {
				return "unknown"
			}
		}
		return v
	}
	return "unknown"
}

type mount struct{ id, dev, point, fstype string }

// unescapeMount decodes the octal escapes of mountinfo (\040 space, \011 tab, \012 newline, \134 backslash) and refuses anything that is
// not an absolute path of printable characters (no control, format, private-use or invalid UTF-8).
func unescapeMount(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if i+3 >= len(s) {
			return "", false
		}
		v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
		if err != nil {
			return "", false
		}
		b.WriteByte(byte(v))
		i += 3
	}
	out := b.String()
	if len(out) == 0 || len(out) > maxMountPoint || out[0] != '/' || !utf8.ValidString(out) {
		return "", false
	}
	for _, r := range out {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) {
			return "", false
		}
	}
	return out, true
}

// parseMountinfo returns the mounts of allowlisted filesystems, deduplicated by device (a bind mount or a second mount of the same
// filesystem is one filesystem), at most maxFilesystems. malformed counts lines that did not parse; overflow is true when the table or
// the number of filesystems exceeded the bounds. Format (proc(5)): "36 35 98:0 /root /mount/point opts [optional...] - fstype source superopts".
//
// Stacked mounts: when several lines share one mount point only the LAST one is visible (a later mount covers the earlier ones, and that is
// the one a path lookup reaches). The earlier lines are shadowed and skipped, whatever their types: they are not failures to read. This is what
// the agent's own sandbox produces (ProtectHome= mounts an inaccessible node over a real /home), and what an initramfs root leaves behind.
func parseMountinfo(data []byte) (mounts []mount, malformed int, overflow bool) {
	var all []mount
	lastAt := map[string]int{} // mount point -> index in all of its topmost line
	lines := 0
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		if lines++; lines > maxMountLines {
			overflow = true
			break
		}
		f := strings.Split(line, " ")
		sep := -1
		for i := 6; i < len(f); i++ {
			if f[i] == "-" {
				sep = i
				break
			}
		}
		if len(f) < 10 || sep < 0 || sep+2 >= len(f) || !strings.Contains(f[2], ":") || !isMountID(f[0]) {
			malformed++
			continue
		}
		point, ok := unescapeMount(f[4])
		if !ok {
			malformed++
			continue
		}
		lastAt[point] = len(all)
		all = append(all, mount{id: f[0], dev: f[2], point: point, fstype: f[sep+1]})
	}
	seen := map[string]bool{}
	for i, m := range all {
		if !localFSTypes[m.fstype] {
			continue // explicit allowlist: pseudo, image, network and unknown types are not evaluated
		}
		if lastAt[m.point] != i {
			continue // shadowed by a later mount on the same point
		}
		if seen[m.dev] {
			continue
		}
		if len(mounts) >= maxFilesystems {
			overflow = true
			continue
		}
		seen[m.dev] = true
		mounts = append(mounts, m)
	}
	return mounts, malformed, overflow
}

// isMountID: the mount ID field of mountinfo is a decimal number (at most 10 digits here: the kernel uses an int).
func isMountID(s string) bool {
	if len(s) == 0 || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// usedPercent is df's rounding: used*100/(used+avail) rounded up, so a nearly full disk is never shown lower. -1: not computable.
func usedPercent(used, avail uint64) int64 {
	d := used + avail
	if d < used || d == 0 {
		return -1
	}
	hi, lo := bits.Mul64(used, 100)
	q, r := bits.Div64(hi, lo, d) // hi < d because used <= d
	if r != 0 {
		q++
	}
	return int64(q)
}

type diskReading struct {
	maxPercent, maxInodePercent, count int64
	maxMount                           string
	haveInode                          bool
}

func readDisks(ctx context.Context, s Sources) (r diskReading, codes []string) {
	data, truncated, err := readPrefix(s.FS, procMountinfo, maxMountinfoBytes)
	if err != nil {
		return r, []string{CodeMountinfoUnavailable}
	}
	mounts, malformed, overflow := parseMountinfo(data)
	if malformed > 0 {
		codes = append(codes, CodeMountinfoMalformed)
	}
	if truncated || overflow {
		codes = append(codes, CodeMountsTruncated)
	}
	if len(mounts) == 0 {
		return r, append(codes, CodeNoLocalFilesystems)
	}
	statfs := s.Statfs
	if statfs == nil {
		statfs = RealStatfs
	}
	gate, timeout := s.Gate, s.StatfsTimeout
	if gate == nil {
		gate = defaultGate
	}
	if timeout <= 0 {
		timeout = statfsTimeout
	}
	var unreadable, invalid bool
	for _, m := range mounts {
		if ctx.Err() != nil {
			return r, codes
		}
		st, err := guardedStatfs(ctx, gate, statfs, timeout, m)
		if err != nil {
			if ctx.Err() != nil {
				return r, codes
			}
			unreadable = true
			continue
		}
		if st.Bsize == 0 || st.Blocks == 0 || st.Bfree > st.Blocks || st.Bavail > st.Bfree || st.Ffree > st.Files {
			invalid = true
			continue
		}
		p := usedPercent(st.Blocks-st.Bfree, st.Bavail)
		if p < 0 || p > 100 {
			invalid = true
			continue
		}
		if r.count == 0 || p > r.maxPercent {
			r.maxPercent, r.maxMount = p, m.point
		}
		r.count++
		if st.Files > 0 { // btrfs, vfat and others report no inode table: unknown, not 0
			ip := usedPercent(st.Files-st.Ffree, st.Ffree)
			if ip < 0 || ip > 100 {
				invalid = true
				continue
			}
			if !r.haveInode || ip > r.maxInodePercent {
				r.maxInodePercent = ip
			}
			r.haveInode = true
		}
	}
	if unreadable {
		codes = append(codes, CodeDiskUnreadable)
	}
	if invalid {
		codes = append(codes, CodeDiskStatInvalid)
	}
	if r.count == 0 {
		return r, append(codes, CodeNoLocalFilesystems)
	}
	if !r.haveInode {
		codes = append(codes, CodeInodesUnsupported)
	}
	return r, codes
}

// Resources implements linux.resources@2 (adapter linux-procfs). `status` is "ok" when every declared value was read; otherwise "partial",
// `error_code` holds the first failing code and the values that could not be read are absent. The context is checked between reads.
func (s Sources) Resources(ctx context.Context, _ map[string]any, now time.Time) (Outputs, error) {
	out := Outputs{"changed": false, "observed_at": now.UTC().Format(signing.TimeFormat),
		"adapter_id": linuxProcfsAdapter, "adapter_version": linuxProcfsAdapterVer}
	var first string
	note := func(code string) {
		if code != "" && first == "" {
			first = code
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m, code := readMeminfo(s.FS)
	note(code)
	if m.total > 0 {
		out["mem_total_bytes"] = m.total
		if m.haveAvail {
			out["mem_available_bytes"] = m.avail
		}
		if m.haveSwap {
			out["swap_total_bytes"], out["swap_used_bytes"] = m.swapTotal, m.swapUsed
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l, code := readLoadavg(s.FS)
	note(code)
	if code == "" {
		out["load1_milli"], out["load5_milli"], out["load15_milli"] = l[0], l[1], l[2]
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	n, code := readCPUCount(s.FS)
	note(code)
	if code == "" {
		out["cpu_count"] = n
	}
	out["cpu_model"] = readCPUModel(s.FS)

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	up, err := readUptime(s.FS)
	note(CodeOf(err))
	if err == nil {
		out["uptime_seconds"] = up
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	d, codes := readDisks(ctx, s)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, c := range codes {
		note(c)
	}
	if d.count > 0 {
		out["disk_max_used_percent"], out["disk_max_used_mount"], out["disk_mounts_count"] = d.maxPercent, d.maxMount, d.count
		if d.haveInode {
			out["inode_max_used_percent"] = d.maxInodePercent
		}
	}

	if first == "" {
		out["status"], out["error_code"] = StatusOK, ""
	} else {
		out["status"], out["error_code"] = StatusPartial, first
	}
	return out, nil
}
