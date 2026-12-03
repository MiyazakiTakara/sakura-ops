package httpserver

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/profiles"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// registerProfiles declares the read-only profile routes and the effective configuration of a
// host (NEXT-013c). The catalog needs host.read in some scope (installation-wide, like the task
// catalog); the effective configuration needs host.read on that host and a hidden host is 404.
// There is no profile authoring in the MVP, so no profile route mutates anything; the assignment
// of a profile to a host is a host route (hosts.go).
func (s *server) registerProfiles(mux *http.ServeMux) {
	read := Needs(authz.HostRead).InAnyScope().NeedsProfileService().WithToken()
	s.route(mux, "/api/v1/profiles", ep(http.MethodGet, read, s.listProfiles))
	s.route(mux, "/api/v1/profiles/{slug}", ep(http.MethodGet, read, s.getProfile))
	s.route(mux, "/api/v1/profiles/{slug}/versions/{version}", ep(http.MethodGet, read, s.getProfileVersion))
	s.route(mux, "/api/v1/hosts/{host_id}/effective-config",
		ep(http.MethodGet, Needs(authz.HostRead).InAnyScope().Hidden().NeedsProfileService().WithToken(), s.getEffectiveConfig))
}

func (s *server) writeProfileError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, profiles.ErrNotFound), errors.Is(err, admin.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, profiles.ErrBadCursor):
		writeError(w, http.StatusBadRequest, "bad_cursor", "Invalid cursor.")
	case errors.Is(err, profiles.ErrIntegrity):
		s.log.Error("stored profile version failed its integrity check", "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "integrity_error", "The stored profile failed its integrity check.")
	default:
		s.log.Error("profile read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "profiles_unavailable", "The service is temporarily unavailable.")
	}
}

func (s *server) listProfiles(w http.ResponseWriter, r *http.Request, p *principal) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed query string.")
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 200.")
			return
		}
		limit = n
	}
	inc := false
	if v := q.Get("include_retired"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "include_retired must be true or false.")
			return
		}
		inc = b
	}
	rows, next, err := s.profiles.List(r.Context(), profiles.ListQuery{IncludeRetired: inc, Cursor: q.Get("cursor"), Limit: limit})
	if err != nil {
		s.writeProfileError(w, err)
		return
	}
	out := apitypes.ProfileCatalogPage{Items: make([]apitypes.ProfileCatalogItem, 0, len(rows))}
	for _, v := range rows {
		out.Items = append(out.Items, apitypes.ProfileCatalogItem{Slug: v.Slug, Source: apitypes.ProfileCatalogItemSource(v.Source), Name: v.Name,
			LatestVersion: v.LatestVersion, Digest: v.Digest, Retired: v.Retired, TaskCount: v.TaskCount, PublishedAt: v.PublishedAt})
	}
	if next != "" {
		out.NextCursor = &next
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) getProfile(w http.ResponseWriter, r *http.Request, p *principal) {
	slug, ok := slugParam(w, r)
	if !ok {
		return
	}
	v, err := s.profiles.Get(r.Context(), slug)
	if err != nil {
		s.writeProfileError(w, err)
		return
	}
	out := apitypes.Profile{Slug: v.Slug, Source: apitypes.ProfileSource(v.Source), Retired: v.Retired, RetiredAt: v.RetiredAt, CreatedAt: v.CreatedAt,
		Versions: make([]apitypes.ProfileVersionSummary, 0, len(v.Versions))}
	for _, x := range v.Versions {
		out.Versions = append(out.Versions, apitypes.ProfileVersionSummary{Id: x.ID, Version: x.Version, Name: x.Name, Digest: x.Digest, PublishedAt: x.PublishedAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) getProfileVersion(w http.ResponseWriter, r *http.Request, p *principal) {
	slug, ok := slugParam(w, r)
	if !ok {
		return
	}
	n, ok := versionParam(w, r)
	if !ok {
		return
	}
	v, err := s.profiles.GetVersion(r.Context(), slug, n)
	if err != nil {
		s.writeProfileError(w, err)
		return
	}
	out := apitypes.ProfileVersion{Id: v.ID, Slug: v.Slug, Source: apitypes.ProfileVersionSource(v.Source), Retired: v.Retired, Version: v.Version,
		Name: v.Name, Description: v.Description, Digest: v.Digest, MaxRisk: apitypes.ProfileVersionMaxRisk(v.MaxRisk), PublishedAt: v.PublishedAt,
		Defaults: apitypes.ProfileDefaults{DiskWarnPercent: v.Defaults.DiskWarnPercent, DiskCritPercent: v.Defaults.DiskCritPercent,
			LoadWarnPerCpu: v.Defaults.LoadWarnPerCPU, ObservationTtlMinutes: v.Defaults.ObservationTTLMinutes},
		Tasks: make([]apitypes.ProfileTaskRef, 0, len(v.Tasks))}
	if v.PublishedBy != "" {
		by := v.PublishedBy
		out.PublishedBy = &by
	}
	for _, t := range v.Tasks {
		out.Tasks = append(out.Tasks, apitypes.ProfileTaskRef{Slug: t.Slug, Version: t.Version, Digest: t.Digest})
	}
	w.Header().Set("ETag", `"`+v.Digest+`"`)
	writeJSON(w, http.StatusOK, out)
}

func toAPISource(s profiles.Source) apitypes.EffectiveSource {
	out := apitypes.EffectiveSource{Kind: apitypes.EffectiveSourceKind(s.Kind)}
	if s.Kind == profiles.SourceProfile {
		slug, ver := s.ProfileSlug, s.ProfileVersion
		out.ProfileSlug, out.ProfileVersion = &slug, &ver
	}
	return out
}

func toAPIInt(s profiles.IntSetting) apitypes.EffectiveIntSetting {
	return apitypes.EffectiveIntSetting{Value: s.Value, Source: toAPISource(s.Source)}
}

func (s *server) getEffectiveConfig(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := hostParam(w, r)
	if !ok {
		return
	}
	e, err := s.profiles.Effective(r.Context(), authz.Visible(p.subject(), authz.HostRead), id)
	if err != nil {
		s.writeProfileError(w, err)
		return
	}
	out := apitypes.EffectiveConfig{HostId: e.HostID, HostState: apitypes.HostState(e.HostState), PolicyRev: e.PolicyRev,
		Settings: apitypes.EffectiveSettings{DiskWarnPercent: toAPIInt(e.Settings.DiskWarnPercent), DiskCritPercent: toAPIInt(e.Settings.DiskCritPercent),
			LoadWarnPerCpu: toAPIInt(e.Settings.LoadWarnPerCPU), ObservationTtlMinutes: toAPIInt(e.Settings.ObservationTTLMinutes)},
		MaxRisk: apitypes.EffectiveRiskSetting{Value: apitypes.EffectiveRiskSettingValue(e.MaxRisk.Value), Source: toAPISource(e.MaxRisk.Source)},
		Tasks:   make([]apitypes.EffectiveTask, 0, len(e.Tasks))}
	if e.Profile != nil {
		out.Profile = &apitypes.HostProfileRef{VersionId: e.Profile.VersionID, Slug: e.Profile.Slug, Version: e.Profile.Version, Retired: e.Profile.Retired}
	}
	for _, t := range e.Tasks {
		et := apitypes.EffectiveTask{Slug: t.Slug, Version: t.Version, Digest: t.Digest, Name: t.Name, Risk: apitypes.TaskRisk(t.Risk), Runnable: t.Runnable}
		if t.Reason != "" {
			rs := apitypes.EffectiveTaskReason(t.Reason)
			et.Reason = &rs
		}
		if t.BlockedBy != "" {
			b := apitypes.EffectiveTaskBlockedBy(t.BlockedBy)
			et.BlockedBy = &b
		}
		out.Tasks = append(out.Tasks, et)
	}
	writeJSON(w, http.StatusOK, out)
}
