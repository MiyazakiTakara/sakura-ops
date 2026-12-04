package action

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

// Status values of the common `status` output of the real adapters. "ok": every declared fact was read. "partial": some facts are
// reported and the missing ones are absent from the outputs, with the first reason in `error_code`; nothing is guessed to fill a gap.
const (
	StatusOK      = "ok"
	StatusPartial = "partial"
)

// Codes of facts other than os-release.
const (
	CodeKernelInvalid           = "kernel_invalid"
	CodeUnameFailed             = "uname_failed"
	CodeArchUnknown             = "arch_unknown"
	CodeUptimeUnavailable       = "uptime_unavailable"
	CodeUptimeUnparseable       = "uptime_unparseable"
	CodeBootIDUnavailable       = "boot_id_unavailable"
	CodeBootIDInvalid           = "boot_id_invalid"
	CodeProtocolUnknown         = "protocol_unknown"
	CodeBuildUnknown            = "build_unknown"
	maxProcFile                 = 256
	linuxFactsAdapter           = "linux-common"
	linuxFactsAdapterVer        = "1"
	osReleasePrimary            = "etc/os-release"
	osReleaseFallback           = "usr/lib/os-release"
	procUptime                  = "proc/uptime"
	procBootID                  = "proc/sys/kernel/random/boot_id"
	maxKernelRelease            = 128
	maxUptimeSeconds      int64 = 100 * 365 * 24 * 3600
)

// Utsname is the part of uname(2) the facts adapter reads.
type Utsname struct{ Release, Machine string }

// RealUname calls uname(2).
func RealUname() (Utsname, error) {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return Utsname{}, err
	}
	return Utsname{Release: cstr(u.Release[:]), Machine: cstr(u.Machine[:])}, nil
}

// cstr converts a NUL-terminated C char array (int8 or uint8 depending on the architecture) to a string.
func cstr[T ~int8 | ~uint8](a []T) string {
	b := make([]byte, 0, len(a))
	for _, c := range a {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

// Sources are the only inputs of linux.facts: a filesystem rooted at "/" (paths without a leading slash) and uname. Tests inject fixtures;
// the agent uses os.DirFS("/") and RealUname. The adapter reads /etc/os-release (else /usr/lib/os-release), /proc/uptime and
// /proc/sys/kernel/random/boot_id, never anything else, never an environment variable, and starts no process.
type Sources struct {
	FS    fs.FS
	Uname func() (Utsname, error)
	// Statfs is used by linux.resources only (mount points taken from /proc/self/mountinfo). Nil: RealStatfs.
	Statfs func(path, mountID string) (StatfsResult, error)
	// Gate records statfs calls that are still blocked (nil: the process-wide gate); StatfsTimeout is the per-call deadline (0: 5 s).
	Gate          *StatfsGate
	StatfsTimeout time.Duration
}

// normArch maps uname(2) machine names to GOARCH-style names. An unlisted machine is refused, not passed through.
func normArch(machine string) (string, bool) {
	switch machine {
	case "x86_64", "amd64":
		return "amd64", true
	case "aarch64", "arm64":
		return "arm64", true
	case "i386", "i486", "i586", "i686":
		return "386", true
	case "armv6l", "armv7l", "armv8l":
		return "arm", true
	case "ppc64le":
		return "ppc64le", true
	case "s390x":
		return "s390x", true
	case "riscv64":
		return "riscv64", true
	}
	return "", false
}

// readSmall reads one regular file of at most limit bytes. A directory, device, FIFO or socket (after following symlinks) is refused before it
// is opened (opening a FIFO would block); a symlink loop or any other error is reported as unreadable. notExist reports "no such file".
func readSmall(fsys fs.FS, name string, limit int64) (data []byte, notExist bool, err error) {
	fi, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, errors.Is(err, fs.ErrNotExist), err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, errNotRegular
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, errors.Is(err, fs.ErrNotExist), err
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, false, errTooLarge
	}
	return data, false, nil
}

var (
	errTooLarge   = errors.New("too large")
	errNotRegular = errors.New("not a regular file")
)

func readOSRelease(fsys fs.FS) (OSRelease, error) {
	for i, name := range []string{osReleasePrimary, osReleaseFallback} {
		data, missing, err := readSmall(fsys, name, maxOSReleaseBytes)
		switch {
		case err == nil:
			return ParseOSRelease(data)
		case missing && i == 0:
			continue // fall back only when the primary file does not exist; an unreadable or malformed one is never masked
		case missing:
			return OSRelease{}, factErr(CodeOSReleaseMissing)
		case errors.Is(err, errTooLarge):
			return OSRelease{}, factErr(CodeOSReleaseTooLarge)
		case errors.Is(err, errNotRegular):
			return OSRelease{}, factErr(CodeOSReleaseNotFile)
		default:
			return OSRelease{}, factErr(CodeOSReleaseUnread)
		}
	}
	return OSRelease{}, factErr(CodeOSReleaseMissing)
}

func readUptime(fsys fs.FS) (int64, error) {
	data, _, err := readSmall(fsys, procUptime, maxProcFile)
	if err != nil {
		return 0, factErr(CodeUptimeUnavailable)
	}
	// "12345.67 54321.00\n": the first field is seconds since boot.
	f := strings.Fields(string(data))
	if len(f) != 2 {
		return 0, factErr(CodeUptimeUnparseable)
	}
	v, err := strconv.ParseFloat(f[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > float64(maxUptimeSeconds) {
		return 0, factErr(CodeUptimeUnparseable)
	}
	if _, err := strconv.ParseFloat(f[1], 64); err != nil {
		return 0, factErr(CodeUptimeUnparseable)
	}
	return int64(v), nil
}

func readBootID(fsys fs.FS) (string, error) {
	data, _, err := readSmall(fsys, procBootID, maxProcFile)
	if err != nil {
		return "", factErr(CodeBootIDUnavailable)
	}
	s := strings.TrimSuffix(string(data), "\n")
	if !isUUID(s) {
		return "", factErr(CodeBootIDInvalid)
	}
	return strings.ToLower(s), nil
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'):
			return false
		}
	}
	return true
}

func kernelOK(s string) bool {
	if s == "" || len(s) > maxKernelRelease {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// Facts implements linux.facts@1 (adapter linux-common). It reads what it can and reports the rest explicitly: `status` "ok" when all six facts
// were read, otherwise "partial" with the first failing code in `error_code` and the failed facts absent from the outputs.
func (s Sources) Facts(ctx context.Context, _ map[string]any, now time.Time) (Outputs, error) {
	out := Outputs{"changed": false, "observed_at": now.UTC().Format(signing.TimeFormat),
		"adapter_id": linuxFactsAdapter, "adapter_version": linuxFactsAdapterVer}
	var first string
	note := func(err error) {
		if err != nil && first == "" {
			first = CodeOf(err)
		}
	}
	step := func() error { return ctx.Err() } // checked between reads: every read is a bounded, non-blocking file

	if err := step(); err != nil {
		return nil, err
	}
	osr, err := readOSRelease(s.FS)
	note(err)
	if osr.ID != "" {
		out["os_id"] = osr.ID
	}
	if osr.VersionID != "" && CodeOf(err) != CodeOSVersionInvalid {
		out["os_version"] = osr.VersionID
	}

	if err := step(); err != nil {
		return nil, err
	}
	u, uerr := s.Uname()
	if uerr != nil {
		note(factErr(CodeUnameFailed))
	} else {
		if kernelOK(u.Release) {
			out["kernel"] = u.Release
		} else {
			note(factErr(CodeKernelInvalid))
		}
		if a, ok := normArch(u.Machine); ok {
			out["arch"] = a
		} else {
			note(factErr(CodeArchUnknown))
		}
	}

	if err := step(); err != nil {
		return nil, err
	}
	up, err := readUptime(s.FS)
	note(err)
	if err == nil {
		out["uptime_seconds"] = up
	}

	if err := step(); err != nil {
		return nil, err
	}
	bid, err := readBootID(s.FS)
	note(err)
	if err == nil {
		out["boot_id"] = bid
	}

	if first == "" {
		out["status"], out["error_code"] = StatusOK, ""
	} else {
		out["status"], out["error_code"] = StatusPartial, first
	}
	return out, nil
}
