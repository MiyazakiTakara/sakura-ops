package server

import (
	"encoding/json"
	"time"
)

// Actions whose success updates a host observation (NEXT-031, NEXT-032, docs/dev/status.md). Version 1 is the first and only version.
const (
	StatusActionID  = "linux.status"
	UpdatesActionID = "linux.updates.status"
	StatusActionVer = 1
)

// HostStatus is the observation of a succeeded linux.status command. A nil count is a value the agent did not read.
type HostStatus struct {
	Status, ErrorCode                        string
	ServicesState, PkgManager, PackagesState string
	RebootState                              string
	ServicesRunning, PackagesInstalled       *int32
	ObservedAt                               time.Time
}

// HostUpdates is the observation of a succeeded linux.updates.status command.
type HostUpdates struct {
	Status, ErrorCode, Source, State string
	Upgradable, Security             *int32
	CacheAgeSeconds                  *int64
	ObservedAt                       time.Time
}

// outReader reads typed outputs of an untrusted agent result; any violation sets bad and the reading is dropped whole.
type outReader struct {
	o   map[string]any
	bad bool
}

func (r *outReader) enum(name string, allowed ...string) string {
	v, ok := r.o[name].(string)
	if !ok {
		r.bad = true
		return ""
	}
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	r.bad = true
	return ""
}

func (r *outReader) num(name string, lo, hi int64) *int64 {
	v, present := r.o[name]
	if !present {
		return nil
	}
	n, ok := v.(json.Number)
	if !ok {
		r.bad = true
		return nil
	}
	i, err := n.Int64()
	if err != nil || i < lo || i > hi {
		r.bad = true
		return nil
	}
	return &i
}

func (r *outReader) num32(name string, hi int64) *int32 {
	p := r.num(name, 0, hi)
	if p == nil {
		return nil
	}
	v := int32(*p)
	return &v
}

// head validates status and error_code and the observation time (the same rules as resourcesFrom).
func (r *outReader) head(observed, now time.Time) (status, code string) {
	if observed.IsZero() || observed.Before(now.Add(-factsClockWindow)) || observed.After(now.Add(factsClockWindow)) {
		r.bad = true
		return
	}
	status, _ = r.o["status"].(string)
	code, _ = r.o["error_code"].(string)
	if status != "ok" && status != "partial" || (status == "ok") != (code == "") || (code != "" && !resCode.MatchString(code)) {
		r.bad = true
	}
	return
}

// statusFrom builds the observation from the outputs of a SUCCEEDED linux.status result, or nil (the result is still stored as a result and
// simply is not an observation). The hub never repairs, clamps or fills a value; the table's CHECK constraints are applied here first so that
// a result that cannot be stored never becomes an INSERT that fails the transaction.
func statusFrom(outputs map[string]any, observed, now time.Time) *HostStatus {
	r := &outReader{o: outputs}
	st, code := r.head(observed, now)
	s := &HostStatus{Status: st, ErrorCode: code, ObservedAt: observed}
	s.ServicesState = r.enum("services_state", "ok", "unsupported", "unknown")
	s.PkgManager = r.enum("pkg_manager", "dpkg", "rpm", "none")
	s.PackagesState = r.enum("packages_state", "ok", "unsupported", "unknown")
	s.RebootState = r.enum("reboot_state", "required", "not_required", "unknown")
	s.ServicesRunning = r.num32("services_running_count", 100000)
	s.PackagesInstalled = r.num32("packages_installed_count", 1000000)
	if r.bad {
		return nil
	}
	if (s.ServicesState == "ok") != (s.ServicesRunning != nil) || (s.PackagesState == "ok") != (s.PackagesInstalled != nil) {
		return nil
	}
	if st == "ok" && (s.ServicesState != "ok" || s.PackagesState != "ok" || s.RebootState == "unknown") {
		return nil
	}
	return s
}

// updatesFrom is statusFrom for linux.updates.status.
func updatesFrom(outputs map[string]any, observed, now time.Time) *HostUpdates {
	r := &outReader{o: outputs}
	st, code := r.head(observed, now)
	u := &HostUpdates{Status: st, ErrorCode: code, ObservedAt: observed}
	u.Source = r.enum("updates_source", "apt", "dnf", "none")
	u.State = r.enum("updates_state", "ok", "unknown")
	u.Upgradable = r.num32("upgradable_count", 1000000)
	u.Security = r.num32("security_count", 1000000)
	u.CacheAgeSeconds = r.num("cache_age_seconds", 0, 315360000)
	if r.bad {
		return nil
	}
	if (u.State == "ok") != (u.Upgradable != nil) || (u.Upgradable == nil) != (u.Security == nil) ||
		(u.Security != nil && *u.Security > *u.Upgradable) || (st == "ok") != (u.State == "ok") {
		return nil
	}
	return u
}
