package server

import (
	"encoding/json"
	"testing"
	"time"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
)

func statusOK() map[string]any {
	return map[string]any{"status": "ok", "error_code": "", "services_state": "ok", "services_running_count": num(12), "pkg_manager": "dpkg",
		"packages_state": "ok", "packages_installed_count": num(640), "reboot_state": "not_required"}
}

func updatesOK() map[string]any {
	return map[string]any{"status": "ok", "error_code": "", "updates_source": "apt", "updates_state": "ok", "upgradable_count": num(4),
		"security_count": num(1), "cache_age_seconds": num(3600)}
}

func mutate(m map[string]any, f func(map[string]any)) map[string]any {
	f(m)
	return m
}

func TestStatusFromAcceptsOkAndPartial(t *testing.T) {
	s := statusFrom(statusOK(), resTestNow, resTestNow)
	if s == nil || *s.ServicesRunning != 12 || *s.PackagesInstalled != 640 || s.RebootState != "not_required" {
		t.Fatalf("%+v", s)
	}
	p := map[string]any{"status": "partial", "error_code": "rpm_count_unsupported", "services_state": "ok", "services_running_count": num(3),
		"pkg_manager": "rpm", "packages_state": "unsupported", "reboot_state": "unknown"}
	if s := statusFrom(p, resTestNow, resTestNow); s == nil || s.PackagesInstalled != nil || s.PackagesState != "unsupported" {
		t.Fatalf("a partial reading keeps its unknown parts absent: %+v", s)
	}
}

func TestStatusFromRefuses(t *testing.T) {
	for name, m := range map[string]map[string]any{
		"ok with code":             mutate(statusOK(), func(m map[string]any) { m["error_code"] = "x" }),
		"partial without code":     mutate(statusOK(), func(m map[string]any) { m["status"] = "partial" }),
		"unknown enum":             mutate(statusOK(), func(m map[string]any) { m["reboot_state"] = "maybe" }),
		"unknown package manager":  mutate(statusOK(), func(m map[string]any) { m["pkg_manager"] = "brew" }),
		"missing state":            mutate(statusOK(), func(m map[string]any) { delete(m, "services_state") }),
		"state of wrong type":      mutate(statusOK(), func(m map[string]any) { m["services_state"] = true }),
		"count without ok state":   mutate(statusOK(), func(m map[string]any) { m["packages_state"] = "unknown" }),
		"ok state without count":   mutate(statusOK(), func(m map[string]any) { delete(m, "services_running_count") }),
		"negative count":           mutate(statusOK(), func(m map[string]any) { m["services_running_count"] = num(-1) }),
		"count too large":          mutate(statusOK(), func(m map[string]any) { m["packages_installed_count"] = num(1000001) }),
		"count is a string":        mutate(statusOK(), func(m map[string]any) { m["packages_installed_count"] = "5" }),
		"float count":              mutate(statusOK(), func(m map[string]any) { m["services_running_count"] = json.Number("1.5") }),
		"ok with unknown reboot":   mutate(statusOK(), func(m map[string]any) { m["reboot_state"] = "unknown" }),
		"ok with unsupported part": mutate(statusOK(), func(m map[string]any) { m["packages_state"] = "unsupported"; delete(m, "packages_installed_count") }),
		"bad code charset":         mutate(statusOK(), func(m map[string]any) { m["status"], m["error_code"] = "partial", "Bad Code" }),
	} {
		if s := statusFrom(m, resTestNow, resTestNow); s != nil {
			t.Errorf("%s: accepted %+v", name, s)
		}
	}
	for name, at := range map[string]time.Time{"zero": {}, "far past": resTestNow.Add(-factsClockWindow - time.Hour), "far future": resTestNow.Add(factsClockWindow + time.Hour)} {
		if statusFrom(statusOK(), at, resTestNow) != nil {
			t.Errorf("observation time %s accepted", name)
		}
	}
}

func TestUpdatesFromAcceptsAndRefuses(t *testing.T) {
	u := updatesFrom(updatesOK(), resTestNow, resTestNow)
	if u == nil || *u.Upgradable != 4 || *u.Security != 1 || *u.CacheAgeSeconds != 3600 || u.Source != "apt" {
		t.Fatalf("%+v", u)
	}
	unknown := map[string]any{"status": "partial", "error_code": "rpm_db_unreadable", "updates_source": "dnf", "updates_state": "unknown", "cache_age_seconds": num(7200)}
	if u := updatesFrom(unknown, resTestNow, resTestNow); u == nil || u.Upgradable != nil || u.State != "unknown" || *u.CacheAgeSeconds != 7200 {
		t.Fatalf("an unknown audit keeps only its cache age: %+v", u)
	}
	for name, m := range map[string]map[string]any{
		"security above total":    mutate(updatesOK(), func(m map[string]any) { m["security_count"] = num(5) }),
		"counts apart":            mutate(updatesOK(), func(m map[string]any) { delete(m, "security_count") }),
		"ok state without counts": mutate(updatesOK(), func(m map[string]any) { delete(m, "security_count"); delete(m, "upgradable_count") }),
		"counts on unknown":       mutate(updatesOK(), func(m map[string]any) { m["status"], m["error_code"], m["updates_state"] = "partial", "x", "unknown" }),
		"status ok but unknown":   mutate(unknownCopy(), func(m map[string]any) { m["status"], m["error_code"] = "ok", "" }),
		"bad source":              mutate(updatesOK(), func(m map[string]any) { m["updates_source"] = "yum" }),
		"negative age":            mutate(updatesOK(), func(m map[string]any) { m["cache_age_seconds"] = num(-5) }),
		"age beyond ten years":    mutate(updatesOK(), func(m map[string]any) { m["cache_age_seconds"] = num(315360001) }),
		"count above range":       mutate(updatesOK(), func(m map[string]any) { m["upgradable_count"] = num(1000001) }),
	} {
		if u := updatesFrom(m, resTestNow, resTestNow); u != nil {
			t.Errorf("%s: accepted %+v", name, u)
		}
	}
}

func unknownCopy() map[string]any {
	return map[string]any{"status": "partial", "error_code": "dnf_cache_missing", "updates_source": "dnf", "updates_state": "unknown"}
}

// The observation is recorded by action id and version from a succeeded result only; the contract check still comes first.
func TestStatusObservationsAreRecordedOnlyFromTheirOwnAction(t *testing.T) {
	t.Parallel()
	s := srvForResults(t)
	statusCmd := Command{ID: "c", Envelope: []byte(`{"action_id":"linux.status","action_version":1,"timeout_seconds":10}`)}
	updatesCmd := Command{ID: "c", Envelope: []byte(`{"action_id":"linux.updates.status","action_version":1,"timeout_seconds":10}`)}
	const goodStatus = `{"outputs":{"services_state":"ok","services_running_count":12,"pkg_manager":"dpkg","packages_state":"ok","packages_installed_count":640,` +
		`"reboot_state":"required","status":"ok","error_code":"","changed":false,"observed_at":"2026-03-04T05:06:07Z","adapter_id":"linux-status","adapter_version":"1"}}`
	const goodUpdates = `{"outputs":{"updates_source":"apt","updates_state":"ok","upgradable_count":4,"security_count":1,"cache_age_seconds":60,` +
		`"status":"ok","error_code":"","changed":false,"observed_at":"2026-03-04T05:06:07Z","adapter_id":"linux-updates","adapter_version":"1"}}`
	ok := func(body string) *pb.CommandResult {
		return result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, body)
	}
	rep := s.checkResult(statusCmd, ok(goodStatus))
	if rep.Status == nil || rep.Updates != nil || rep.Resources != nil || rep.Final.Status != StatusSucceeded || rep.Status.RebootState != "required" {
		t.Fatalf("%+v", rep)
	}
	rep = s.checkResult(updatesCmd, ok(goodUpdates))
	if rep.Updates == nil || rep.Status != nil || *rep.Updates.Upgradable != 4 {
		t.Fatalf("%+v", rep)
	}
	// Crossed: the other action's outputs do not satisfy this contract (result_invalid) and write nothing.
	if rep := s.checkResult(statusCmd, ok(goodUpdates)); rep.Status != nil || rep.Updates != nil || rep.Final.Reason != ReasonResultInvalid {
		t.Errorf("crossed result: %+v", rep)
	}
	if rep := s.checkResult(statusCmd, result(pb.CommandResult_OUTCOME_FAILED, pb.CommandResult_EFFECT_NONE, `{"code":"action_error"}`)); rep.Status != nil {
		t.Error("a failed result wrote an observation")
	}
	v2 := Command{ID: "c", Envelope: []byte(`{"action_id":"linux.status","action_version":2,"timeout_seconds":10}`)}
	if rep := s.checkResult(v2, ok(goodStatus)); rep.Status != nil {
		t.Error("an unknown version wrote an observation")
	}
}
