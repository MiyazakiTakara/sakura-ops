package server

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// ResourcesActionID is the action whose success updates a host's resource observation (NEXT-030, docs/dev/resources.md).
const ResourcesActionID = "linux.resources"

// ResourcesActionVersion is the only version whose result is stored as an observation (@1 never had an adapter).
const ResourcesActionVersion = 2

var (
	resCode  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	resModel = regexp.MustCompile(`^[ -~]{1,128}$`)
	resMount = regexp.MustCompile(`^/.{0,255}$`)
)

const maxExact = int64(1)<<53 - 1

// HostResources is the observation of a host as reported by a succeeded linux.resources command. A nil pointer is a value the agent did not
// report (a partial reading); Status "ok" guarantees every pointer is set. Every field obeyed the same rules as the table's
// CHECK constraints (resourcesFrom), so storing it cannot fail on content.
type HostResources struct {
	Status, ErrorCode string // ErrorCode is empty for "ok"

	MemTotalBytes, MemAvailableBytes, SwapTotalBytes, SwapUsedBytes *int64
	Load1Milli, Load5Milli, Load15Milli                             *int64
	CPUCount                                                        *int32
	CPUModel                                                        *string
	UptimeSeconds                                                   *int64
	DiskMaxUsedPercent, InodeMaxUsedPercent                         *int16
	DiskMaxUsedMount                                                *string
	DiskMountsCount                                                 *int32

	ObservedAt time.Time
}

// resourcesFrom builds the observation from the outputs of a SUCCEEDED linux.resources result, or returns nil (the result is still stored as
// a result, shown as such, and just is not an observation). A partial reading is kept: its absent values stay absent. Any value outside its
// range, an `ok` reading with a missing value, a partial one without a valid code, or an observation time outside factsClockWindow of the
// hub's clock yields nil; the hub never repairs, clamps or fills a value.
func resourcesFrom(outputs map[string]any, observed, now time.Time) *HostResources {
	if observed.IsZero() || observed.Before(now.Add(-factsClockWindow)) || observed.After(now.Add(factsClockWindow)) {
		return nil
	}
	status, _ := outputs["status"].(string)
	code, _ := outputs["error_code"].(string)
	if status != "ok" && status != "partial" {
		return nil
	}
	if (status == "ok") != (code == "") || (code != "" && !resCode.MatchString(code)) {
		return nil
	}
	r := &HostResources{Status: status, ErrorCode: code, ObservedAt: observed}
	bad := false
	num := func(name string, lo, hi int64) *int64 {
		v, present := outputs[name]
		if !present {
			return nil
		}
		n, ok := v.(json.Number)
		if !ok {
			bad = true
			return nil
		}
		i, err := n.Int64()
		if err != nil || i < lo || i > hi {
			bad = true
			return nil
		}
		return &i
	}
	i32 := func(p *int64) *int32 {
		if p == nil {
			return nil
		}
		v := int32(*p)
		return &v
	}
	i16 := func(p *int64) *int16 {
		if p == nil {
			return nil
		}
		v := int16(*p)
		return &v
	}
	str := func(name string, re *regexp.Regexp) *string {
		v, present := outputs[name]
		if !present {
			return nil
		}
		s, ok := v.(string)
		if !ok || !re.MatchString(s) {
			bad = true
			return nil
		}
		return &s
	}
	r.MemTotalBytes = num("mem_total_bytes", 1, maxExact)
	r.MemAvailableBytes = num("mem_available_bytes", 0, maxExact)
	r.SwapTotalBytes = num("swap_total_bytes", 0, maxExact)
	r.SwapUsedBytes = num("swap_used_bytes", 0, maxExact)
	r.Load1Milli = num("load1_milli", 0, 10_000_000)
	r.Load5Milli = num("load5_milli", 0, 10_000_000)
	r.Load15Milli = num("load15_milli", 0, 10_000_000)
	r.CPUCount = i32(num("cpu_count", 1, 65536))
	r.CPUModel = str("cpu_model", resModel)
	r.UptimeSeconds = num("uptime_seconds", 0, maxUptimeOK)
	r.DiskMaxUsedPercent = i16(num("disk_max_used_percent", 0, 100))
	r.InodeMaxUsedPercent = i16(num("inode_max_used_percent", 0, 100))
	r.DiskMountsCount = i32(num("disk_mounts_count", 1, 64))
	r.DiskMaxUsedMount = str("disk_max_used_mount", resMount)
	if bad {
		return nil
	}
	// The agent's own mount-point rules, repeated here: no control, format (bidi overrides such as U+202E, zero-width), private-use or
	// surrogate characters and no invalid UTF-8, whatever an agent claims.
	if m := r.DiskMaxUsedMount; m != nil && (!utf8.ValidString(*m) || strings.IndexFunc(*m, func(c rune) bool {
		return unicode.IsControl(c) || unicode.Is(unicode.Cf, c) || unicode.Is(unicode.Co, c) || unicode.Is(unicode.Cs, c)
	}) >= 0) {
		return nil
	}
	// The table's CHECK constraints, here, so that a result that cannot be stored never becomes an INSERT that fails the whole transaction.
	if (r.MemAvailableBytes != nil && r.MemTotalBytes != nil && *r.MemAvailableBytes > *r.MemTotalBytes) ||
		(r.SwapUsedBytes != nil && r.SwapTotalBytes != nil && *r.SwapUsedBytes > *r.SwapTotalBytes) ||
		(r.SwapTotalBytes == nil) != (r.SwapUsedBytes == nil) ||
		(r.Load1Milli == nil) != (r.Load5Milli == nil) || (r.Load1Milli == nil) != (r.Load15Milli == nil) ||
		(r.DiskMaxUsedPercent == nil) != (r.DiskMaxUsedMount == nil) || (r.DiskMaxUsedPercent == nil) != (r.DiskMountsCount == nil) ||
		(r.InodeMaxUsedPercent != nil && r.DiskMaxUsedPercent == nil) {
		return nil
	}
	if status == "ok" && (r.MemTotalBytes == nil || r.MemAvailableBytes == nil || r.SwapTotalBytes == nil || r.Load1Milli == nil ||
		r.CPUCount == nil || r.CPUModel == nil || r.UptimeSeconds == nil || r.DiskMaxUsedPercent == nil || r.InodeMaxUsedPercent == nil) {
		return nil
	}
	return r
}
