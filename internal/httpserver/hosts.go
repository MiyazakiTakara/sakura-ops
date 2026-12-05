package httpserver

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// registerHosts declares the host registry routes (NEXT-013a). Reads are scope-filtered in SQL;
// the middleware gate is only "host.read somewhere" and the handler's query decides per host.
// Mutations are session only (no WithToken) and recheck everything inside their transaction.
func (s *server) registerHosts(mux *http.ServeMux) {
	read := Needs(authz.HostRead).InAnyScope().NeedsHostService()
	manage := Needs(authz.EnrollmentManage).NeedsHostService()
	s.route(mux, "/api/v1/hosts",
		ep(http.MethodGet, read.WithToken(), s.listHosts),
		ep(http.MethodPost, manage, s.createHost))
	s.route(mux, "/api/v1/hosts/{host_id}",
		ep(http.MethodGet, read.Hidden().WithToken(), s.getHost),
		ep(http.MethodPatch, manage, s.updateHost))
	s.route(mux, "/api/v1/hosts/{host_id}/facts", ep(http.MethodGet, read.Hidden().WithToken(), s.getHostFacts))
	s.route(mux, "/api/v1/hosts/{host_id}/resources", ep(http.MethodGet, read.Hidden().WithToken().NeedsProfileService(), s.getHostResources))
	s.route(mux, "/api/v1/hosts/{host_id}/status", ep(http.MethodGet, read.Hidden().WithToken().NeedsProfileService(), s.getHostStatus))
	s.route(mux, "/api/v1/hosts/{host_id}/env", ep(http.MethodPut, manage.WithReauth(), s.setHostEnv))
	s.route(mux, "/api/v1/hosts/{host_id}/suspend", ep(http.MethodPost, manage.WithReauth(), s.suspendHost))
	s.route(mux, "/api/v1/hosts/{host_id}/resume", ep(http.MethodPost, manage.WithReauth(), s.resumeHost))
	s.route(mux, "/api/v1/hosts/{host_id}/retire", ep(http.MethodPost, manage.WithReauth(), s.retireHost))
	s.route(mux, "/api/v1/hosts/{host_id}/profile",
		ep(http.MethodPut, Needs(authz.PolicyManage).WithReauth().NeedsHostService(), s.assignHostProfile))
	membership := Needs(authz.RBACManage).WithReauth().NeedsHostService()
	s.route(mux, "/api/v1/hosts/{host_id}/groups/{group_id}",
		ep(http.MethodPut, membership, s.addHostToGroup),
		ep(http.MethodDelete, membership, s.removeHostFromGroup))
}

func toAPIHost(h hosts.Host) apitypes.Host {
	out := apitypes.Host{Id: h.ID, Alias: h.Alias, Description: h.Description, Env: apitypes.HostEnv(h.Env), State: apitypes.HostState(h.State),
		Tags: h.Tags, Groups: make([]apitypes.HostGroupRef, 0, len(h.Groups)), MetadataRev: h.MetadataRev, PolicyRev: h.PolicyRev,
		CreatedAt: h.CreatedAt, UpdatedAt: h.UpdatedAt, RetiredAt: h.RetiredAt}
	if out.Tags == nil {
		out.Tags = []string{}
	}
	if h.StateReason != "" {
		r := apitypes.HostReason(h.StateReason)
		out.StateReason = &r
	}
	if h.Profile != nil {
		out.Profile = &apitypes.HostProfileRef{VersionId: h.Profile.VersionID, Slug: h.Profile.Slug, Version: h.Profile.Version, Retired: h.Profile.Retired}
	}
	for _, g := range h.Groups {
		out.Groups = append(out.Groups, apitypes.HostGroupRef{Id: g.ID, Name: g.Name})
	}
	return out
}

func writeHost(w http.ResponseWriter, status int, h hosts.Host) {
	w.Header().Set("ETag", h.Rev().ETag())
	writeJSON(w, status, toAPIHost(h))
}

func (s *server) writeHostError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, hosts.ErrAliasTaken):
		writeError(w, http.StatusConflict, "alias_taken", "Host alias already taken.")
	case errors.Is(err, hosts.ErrRetired):
		writeError(w, http.StatusConflict, "host_retired", "The host is retired and cannot change.")
	case errors.Is(err, hosts.ErrProfileRetired):
		writeError(w, http.StatusConflict, "profile_retired", "The profile is retired and cannot be assigned.")
	case errors.Is(err, hosts.ErrInvalidState):
		writeError(w, http.StatusConflict, "invalid_state", "Not allowed in the current host state.")
	case errors.Is(err, hosts.ErrPreconditionFailed):
		writeError(w, http.StatusPreconditionFailed, "precondition_failed", "The host changed since it was read. Reload and try again.")
	case errors.Is(err, admin.ErrGroupNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	default:
		s.writeAdminError(w, err)
	}
}

// hostParam returns the path id; anything that is not a canonical UUID is a 404 like a missing host.
func hostParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("host_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return "", false
	}
	return id, true
}

// ifMatch requires exactly one valid strong tag: 428 when absent, 400 when malformed.
func ifMatch(w http.ResponseWriter, r *http.Request) (hosts.Rev, bool) {
	v := r.Header.Values("If-Match")
	if len(v) == 0 {
		writeError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match with the host's ETag is required.")
		return hosts.Rev{}, false
	}
	if len(v) > 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed If-Match.")
		return hosts.Rev{}, false
	}
	rev, ok := hosts.ParseETag(v[0])
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed If-Match.")
		return hosts.Rev{}, false
	}
	return rev, true
}

func (s *server) listHosts(w http.ResponseWriter, r *http.Request, p *principal) {
	limit, after, ok := page(w, r)
	if !ok {
		return
	}
	q, _ := url.ParseQuery(r.URL.RawQuery) // page() already refused a malformed query
	bad := func(msg string) {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
	}
	var f hosts.Filter
	if v := q.Get("state"); v != "" {
		if !hosts.ValidState(v) {
			bad("Invalid state filter.")
			return
		}
		f.State = v
	}
	if v := q.Get("exclude_retired"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			bad("Invalid exclude_retired filter.")
			return
		}
		f.ExcludeRetired = b
	}
	if v := q.Get("env"); v != "" {
		if !hosts.ValidEnv(v) {
			bad("Invalid env filter.")
			return
		}
		f.Env = v
	}
	if v := q.Get("group_id"); v != "" {
		if !isUUID(v) {
			bad("Invalid group_id filter.")
			return
		}
		f.GroupID = v
	}
	if v := q.Get("tag"); v != "" {
		t, ok := hosts.NormalizeTag(v)
		if !ok {
			bad("Invalid tag filter.")
			return
		}
		f.Tag = t
	}
	if v := q.Get("q"); v != "" {
		n, ok := hosts.NormalizePrefix(v)
		if !ok {
			bad("Invalid q filter.")
			return
		}
		f.AliasPrefix = n
	}
	vis := authz.Visible(p.subject(), authz.HostRead)
	rows, err := s.hosts.List(r.Context(), vis, f, after, limit+1)
	if err != nil {
		s.writeHostError(w, err)
		return
	}
	out := apitypes.HostPage{Items: []apitypes.Host{}}
	for i, h := range rows {
		if i == limit {
			c := encodeCursor(admin.Cursor{Norm: strings.ToLower(rows[limit-1].Alias), ID: rows[limit-1].ID})
			out.NextCursor = &c
			break
		}
		out.Items = append(out.Items, toAPIHost(h))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) getHost(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	h, err := s.hosts.Get(r.Context(), authz.Visible(p.subject(), authz.HostRead), id)
	if err != nil {
		if !errors.Is(err, admin.ErrNotFound) {
			s.log.Error("host read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeHostError(w, err) // absent and invisible are both ErrNotFound
		return
	}
	writeHost(w, http.StatusOK, h)
}

func (s *server) getHostFacts(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	f, err := s.hosts.Facts(r.Context(), authz.Visible(p.subject(), authz.HostRead), id)
	if err != nil {
		if !errors.Is(err, admin.ErrNotFound) {
			s.log.Error("host facts read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeHostError(w, err) // absent and invisible are both ErrNotFound
		return
	}
	out := apitypes.HostFacts{HostId: f.HostID, Collected: f.Collected}
	if f.Collected {
		arch := apitypes.HostFactsArch(f.Arch)
		secs := int(hosts.FactsStaleAfter.Seconds())
		up := f.UptimeSeconds
		out.OsId, out.OsVersion, out.Kernel, out.Arch, out.BootId = &f.OSID, &f.OSVersion, &f.Kernel, &arch, &f.BootID
		out.UptimeSeconds, out.ObservedAt, out.ReceivedAt = &up, &f.ObservedAt, &f.ReceivedAt
		out.Stale, out.StaleAfterSeconds = &f.Stale, &secs
	}
	writeJSON(w, http.StatusOK, out)
}

// getHostResources answers the last resource observation of a host (NEXT-030). Freshness follows the host's effective
// observation_ttl_minutes (global default, overlaid by the pinned profile): the TTL is resolved here, with the caller's own visibility, so
// a host the caller may not read is 404 before anything else is looked up.
func (s *server) getHostResources(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	vis := authz.Visible(p.subject(), authz.HostRead)
	eff, err := s.profiles.Effective(r.Context(), vis, id)
	if err != nil {
		s.writeProfileError(w, err)
		return
	}
	ttl := time.Duration(eff.Settings.ObservationTTLMinutes.Value) * time.Minute
	res, err := s.hosts.Resources(r.Context(), vis, id, ttl)
	if err != nil {
		if !errors.Is(err, admin.ErrNotFound) {
			s.log.Error("host resources read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeHostError(w, err) // absent and invisible are both ErrNotFound
		return
	}
	out := apitypes.HostResources{HostId: res.HostID, Collected: res.Collected}
	if res.Collected {
		st := apitypes.HostResourcesStatus(res.Status)
		secs := int(res.StaleAfter.Seconds())
		out.Status, out.ObservedAt, out.ReceivedAt, out.Stale, out.StaleAfterSeconds = &st, &res.ObservedAt, &res.ReceivedAt, &res.Stale, &secs
		if res.ErrorCode != "" {
			out.ErrorCode = &res.ErrorCode
		}
		toInt := func(p *int16) *int {
			if p == nil {
				return nil
			}
			v := int(*p)
			return &v
		}
		toInt32 := func(p *int32) *int {
			if p == nil {
				return nil
			}
			v := int(*p)
			return &v
		}
		out.MemTotalBytes, out.MemAvailableBytes, out.SwapTotalBytes, out.SwapUsedBytes = res.MemTotalBytes, res.MemAvailableBytes, res.SwapTotalBytes, res.SwapUsedBytes
		out.Load1Milli, out.Load5Milli, out.Load15Milli = res.Load1Milli, res.Load5Milli, res.Load15Milli
		out.CpuCount, out.CpuModel, out.UptimeSeconds = toInt32(res.CPUCount), res.CPUModel, res.UptimeSeconds
		out.DiskMaxUsedPercent, out.DiskMaxUsedMount, out.DiskMountsCount = toInt(res.DiskMaxUsedPercent), res.DiskMaxUsedMount, toInt32(res.DiskMountsCount)
		out.InodeMaxUsedPercent = toInt(res.InodeMaxUsedPercent)
	}
	writeJSON(w, http.StatusOK, out)
}

// getHostStatus answers the status and update-audit observations of a host (NEXT-031, NEXT-032); freshness as getHostResources.
func (s *server) getHostStatus(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	vis := authz.Visible(p.subject(), authz.HostRead)
	eff, err := s.profiles.Effective(r.Context(), vis, id)
	if err != nil {
		s.writeProfileError(w, err)
		return
	}
	ttl := time.Duration(eff.Settings.ObservationTTLMinutes.Value) * time.Minute
	rep, err := s.hosts.Status(r.Context(), vis, id, ttl)
	if err != nil {
		if !errors.Is(err, admin.ErrNotFound) {
			s.log.Error("host status read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeHostError(w, err)
		return
	}
	out := apitypes.HostStatus{HostId: rep.HostID}
	sy := rep.System
	out.System.Collected = sy.Collected
	if sy.Collected {
		st, ss, pm, ps, rb := apitypes.HostStatusSystemStatus(sy.Status), apitypes.HostStatusSystemServicesState(sy.ServicesState),
			apitypes.HostStatusSystemPkgManager(sy.PkgManager), apitypes.HostStatusSystemPackagesState(sy.PackagesState), apitypes.HostStatusSystemRebootState(sy.RebootState)
		secs := int(sy.StaleAfter.Seconds())
		out.System.Status, out.System.ServicesState, out.System.PkgManager, out.System.PackagesState, out.System.RebootState = &st, &ss, &pm, &ps, &rb
		out.System.ObservedAt, out.System.ReceivedAt, out.System.Stale, out.System.StaleAfterSeconds = &sy.ObservedAt, &sy.ReceivedAt, &sy.Stale, &secs
		out.System.ServicesRunningCount, out.System.PackagesInstalledCount = int32ToInt(sy.ServicesRunning), int32ToInt(sy.PackagesInstalled)
		if sy.ErrorCode != "" {
			out.System.ErrorCode = &sy.ErrorCode
		}
	}
	up := rep.Updates
	out.Updates.Collected = up.Collected
	if up.Collected {
		st, src, state := apitypes.HostStatusUpdatesStatus(up.Status), apitypes.HostStatusUpdatesUpdatesSource(up.Source), apitypes.HostStatusUpdatesUpdatesState(up.State)
		secs := int(up.StaleAfter.Seconds())
		out.Updates.Status, out.Updates.UpdatesSource, out.Updates.UpdatesState = &st, &src, &state
		out.Updates.ObservedAt, out.Updates.ReceivedAt, out.Updates.Stale, out.Updates.StaleAfterSeconds = &up.ObservedAt, &up.ReceivedAt, &up.Stale, &secs
		out.Updates.UpgradableCount, out.Updates.SecurityCount, out.Updates.CacheAgeSeconds = int32ToInt(up.Upgradable), int32ToInt(up.Security), up.CacheAgeSeconds
		if up.ErrorCode != "" {
			out.Updates.ErrorCode = &up.ErrorCode
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func int32ToInt(p *int32) *int {
	if p == nil {
		return nil
	}
	v := int(*p)
	return &v
}

func (s *server) createHost(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.CreateHostRequest
	if !readJSON(w, r, &req) {
		return
	}
	desc := ""
	if req.Description != nil {
		desc = *req.Description
	}
	var tags []string
	if req.Tags != nil {
		tags = *req.Tags
	}
	h, err := s.hosts.Create(r.Context(), s.actor(r, p, w), req.Alias, desc, string(req.Env), tags)
	if err != nil {
		s.writeHostError(w, err)
		return
	}
	w.Header().Set("Location", "/api/v1/hosts/"+h.ID)
	writeHost(w, http.StatusCreated, h)
}

func (s *server) updateHost(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	rev, ok := ifMatch(w, r)
	if !ok {
		return
	}
	var req apitypes.PatchHostRequest
	if !readJSON(w, r, &req) {
		return
	}
	h, err := s.hosts.Update(r.Context(), s.actor(r, p, w), id, rev, req.Alias, req.Description, req.Tags)
	if err != nil {
		s.writeHostError(w, err)
		return
	}
	writeHost(w, http.StatusOK, h)
}

func (s *server) setHostEnv(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	rev, ok := ifMatch(w, r)
	if !ok {
		return
	}
	var req apitypes.SetHostEnvRequest
	if !readJSON(w, r, &req) {
		return
	}
	h, err := s.hosts.SetEnv(r.Context(), s.actor(r, p, w), id, rev, string(req.Env))
	if err != nil {
		s.writeHostError(w, err)
		return
	}
	writeHost(w, http.StatusOK, h)
}

func (s *server) lifecycle(w http.ResponseWriter, r *http.Request, p *principal, withReason bool,
	do func(a admin.Actor, id, reason string) (hosts.Host, error)) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	reason := ""
	if withReason {
		var req apitypes.HostReasonRequest
		if !readJSON(w, r, &req) {
			return
		}
		reason = string(req.Reason)
	}
	h, err := do(s.actor(r, p, w), id, reason)
	if err != nil {
		s.writeHostError(w, err)
		return
	}
	writeHost(w, http.StatusOK, h)
}

func (s *server) suspendHost(w http.ResponseWriter, r *http.Request, p *principal) {
	s.lifecycle(w, r, p, true, func(a admin.Actor, id, reason string) (hosts.Host, error) {
		return s.hosts.Suspend(r.Context(), a, id, reason)
	})
}

func (s *server) resumeHost(w http.ResponseWriter, r *http.Request, p *principal) {
	s.lifecycle(w, r, p, false, func(a admin.Actor, id, _ string) (hosts.Host, error) {
		return s.hosts.Resume(r.Context(), a, id)
	})
}

func (s *server) retireHost(w http.ResponseWriter, r *http.Request, p *principal) {
	s.lifecycle(w, r, p, true, func(a admin.Actor, id, reason string) (hosts.Host, error) {
		return s.hosts.Retire(r.Context(), a, id, reason)
	})
}

func (s *server) membership(w http.ResponseWriter, r *http.Request, p *principal, add bool) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	gid := r.PathValue("group_id")
	if !isUUID(gid) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	var h hosts.Host
	var err error
	if add {
		h, err = s.hosts.AddToGroup(r.Context(), s.actor(r, p, w), id, gid)
	} else {
		h, err = s.hosts.RemoveFromGroup(r.Context(), s.actor(r, p, w), id, gid)
	}
	if err != nil {
		s.writeHostError(w, err)
		return
	}
	writeHost(w, http.StatusOK, h)
}

func (s *server) addHostToGroup(w http.ResponseWriter, r *http.Request, p *principal) {
	s.membership(w, r, p, true)
}

func (s *server) removeHostFromGroup(w http.ResponseWriter, r *http.Request, p *principal) {
	s.membership(w, r, p, false)
}

func (s *server) assignHostProfile(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	rev, ok := ifMatch(w, r)
	if !ok {
		return
	}
	var req apitypes.AssignHostProfileRequest
	if !readJSON(w, r, &req) {
		return
	}
	h, err := s.hosts.AssignProfile(r.Context(), s.actor(r, p, w), id, rev, req.ProfileVersionId)
	if err != nil {
		s.writeHostError(w, err)
		return
	}
	writeHost(w, http.StatusOK, h)
}
