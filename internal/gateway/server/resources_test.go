package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var resTestNow = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func num(v int64) json.Number { return json.Number(jsonInt(v)) }

func jsonInt(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func okOutputs() map[string]any {
	return map[string]any{
		"status": "ok", "error_code": "",
		"mem_total_bytes": num(8 << 30), "mem_available_bytes": num(4 << 30), "swap_total_bytes": num(0), "swap_used_bytes": num(0),
		"load1_milli": num(500), "load5_milli": num(400), "load15_milli": num(300), "cpu_count": num(4), "cpu_model": "Fictional CPU",
		"uptime_seconds": num(1000), "disk_max_used_percent": num(55), "disk_max_used_mount": "/data", "disk_mounts_count": num(2),
		"inode_max_used_percent": num(10),
	}
}

func TestResourcesFromAcceptsOkAndPartial(t *testing.T) {
	r := resourcesFrom(okOutputs(), resTestNow, resTestNow)
	if r == nil || r.Status != "ok" || r.ErrorCode != "" || *r.MemTotalBytes != 8<<30 || *r.CPUCount != 4 || *r.DiskMaxUsedPercent != 55 || *r.DiskMaxUsedMount != "/data" {
		t.Fatalf("%+v", r)
	}
	p := okOutputs()
	p["status"], p["error_code"] = "partial", "loadavg_malformed"
	for _, k := range []string{"load1_milli", "load5_milli", "load15_milli", "inode_max_used_percent"} {
		delete(p, k)
	}
	r = resourcesFrom(p, resTestNow, resTestNow)
	if r == nil || r.Status != "partial" || r.ErrorCode != "loadavg_malformed" || r.Load1Milli != nil || r.InodeMaxUsedPercent != nil || r.MemTotalBytes == nil {
		t.Fatalf("a partial reading is kept as partial: %+v", r)
	}
	// A partial reading with nothing but its reason is still a (useless but honest) observation.
	if r := resourcesFrom(map[string]any{"status": "partial", "error_code": "meminfo_unavailable"}, resTestNow, resTestNow); r == nil || r.MemTotalBytes != nil {
		t.Fatalf("%+v", r)
	}
}

func TestResourcesFromRefusesWhatCannotBeAnObservation(t *testing.T) {
	mut := func(f func(m map[string]any)) map[string]any {
		m := okOutputs()
		f(m)
		return m
	}
	for name, m := range map[string]map[string]any{
		"ok with an error code":        mut(func(m map[string]any) { m["error_code"] = "x_y" }),
		"partial without a code":       mut(func(m map[string]any) { m["status"] = "partial" }),
		"unknown status":               mut(func(m map[string]any) { m["status"] = "fine" }),
		"no status":                    mut(func(m map[string]any) { delete(m, "status") }),
		"code with uppercase":          mut(func(m map[string]any) { m["status"], m["error_code"] = "partial", "Bad" }),
		"code injection":               mut(func(m map[string]any) { m["status"], m["error_code"] = "partial", "$(id)" }),
		"ok missing a value":           mut(func(m map[string]any) { delete(m, "cpu_count") }),
		"ok without inode":             mut(func(m map[string]any) { delete(m, "inode_max_used_percent") }),
		"percent over 100":             mut(func(m map[string]any) { m["disk_max_used_percent"] = num(101) }),
		"negative percent":             mut(func(m map[string]any) { m["disk_max_used_percent"] = num(-1) }),
		"available over total":         mut(func(m map[string]any) { m["mem_available_bytes"] = num(9 << 30) }),
		"swap used over total":         mut(func(m map[string]any) { m["swap_used_bytes"] = num(1) }),
		"zero memory total":            mut(func(m map[string]any) { m["mem_total_bytes"] = num(0) }),
		"zero cpus":                    mut(func(m map[string]any) { m["cpu_count"] = num(0) }),
		"huge load":                    mut(func(m map[string]any) { m["load1_milli"] = num(1 << 40) }),
		"load partially present":       mut(func(m map[string]any) { delete(m, "load5_milli") }),
		"disk without mount":           mut(func(m map[string]any) { delete(m, "disk_max_used_mount") }),
		"relative mount":               mut(func(m map[string]any) { m["disk_max_used_mount"] = "data" }),
		"control character in mount":   mut(func(m map[string]any) { m["disk_max_used_mount"] = "/a\x1bb" }),
		"mount too long":               mut(func(m map[string]any) { m["disk_max_used_mount"] = "/" + strings.Repeat("a", 300) }),
		"bidi override in mount":       mut(func(m map[string]any) { m["disk_max_used_mount"] = "/a\u202eb" }),
		"zero-width in mount":          mut(func(m map[string]any) { m["disk_max_used_mount"] = "/a\u200bb" }),
		"private use in mount":         mut(func(m map[string]any) { m["disk_max_used_mount"] = "/a\ue000b" }),
		"invalid utf-8 in mount":       mut(func(m map[string]any) { m["disk_max_used_mount"] = "/a\xffb" }),
		"model with control character": mut(func(m map[string]any) { m["cpu_model"] = "A\x07" }),
		"model too long":               mut(func(m map[string]any) { m["cpu_model"] = strings.Repeat("A", 200) }),
		"wrong type":                   mut(func(m map[string]any) { m["cpu_count"] = "4" }),
		"mounts count over the bound":  mut(func(m map[string]any) { m["disk_mounts_count"] = num(65) }),
		"inode without a disk reading": mut(func(m map[string]any) {
			delete(m, "disk_max_used_percent")
			delete(m, "disk_max_used_mount")
			delete(m, "disk_mounts_count")
			m["status"], m["error_code"] = "partial", "x"
		}),
		"uptime beyond a century":        mut(func(m map[string]any) { m["uptime_seconds"] = num(3153600001) }),
		"integer beyond the exact range": mut(func(m map[string]any) { m["mem_total_bytes"] = num(1 << 54) }),
	} {
		if r := resourcesFrom(m, resTestNow, resTestNow); r != nil {
			t.Errorf("%s: must not become an observation: %+v", name, r)
		}
	}
}

func TestResourcesFromChecksTheAgentsClock(t *testing.T) {
	for name, at := range map[string]time.Time{
		"zero": {}, "a day and a second ahead": resTestNow.Add(24*time.Hour + time.Second), "a day and a second behind": resTestNow.Add(-24*time.Hour - time.Second),
	} {
		if r := resourcesFrom(okOutputs(), at, resTestNow); r != nil {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := resourcesFrom(okOutputs(), resTestNow.Add(-24*time.Hour), resTestNow); r == nil {
		t.Error("exactly a day is inside the window")
	}
}
