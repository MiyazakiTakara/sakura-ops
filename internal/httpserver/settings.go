package httpserver

import (
	"context"
	"errors"
	"net/http"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/settings"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

func toInstanceSettings(v settings.Settings) apitypes.InstanceSettings {
	return apitypes.InstanceSettings{InstanceName: v.InstanceName, Timezone: v.Timezone, PublicUrl: v.PublicURL,
		Revision: v.Revision, UpdatedAt: v.UpdatedAt}
}

func (s *server) writeSettingsError(w http.ResponseWriter, err error) {
	if errors.Is(err, settings.ErrConflict) {
		writeError(w, http.StatusConflict, "settings_conflict", "The settings changed since they were read. Reload and try again.")
		return
	}
	s.writeAdminError(w, err)
}

func (s *server) getSettings(w http.ResponseWriter, r *http.Request, p *principal) {
	v, err := s.settings.Get(r.Context())
	if err != nil {
		s.log.Error("settings read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "settings_unavailable", "The service is temporarily unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, toInstanceSettings(v))
}

func (s *server) patchSettings(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.PatchSettingsRequest
	if !readJSON(w, r, &req) {
		return
	}
	v, err := s.settings.Update(r.Context(), s.actor(r, p, w), settings.Patch{
		Revision: req.Revision, InstanceName: req.InstanceName, Timezone: req.Timezone, PublicURL: req.PublicUrl})
	if err != nil {
		s.writeSettingsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toInstanceSettings(v))
}

// getStatus reports what the hub can truthfully say about itself: its build, the database check
// shared with /readyz, and the server time. A failing dependency is a value, not an error, so the
// page can show it. Nothing about components that do not exist yet is invented.
func (s *server) getStatus(w http.ResponseWriter, r *http.Request, p *principal) {
	out := apitypes.ServiceStatus{Time: s.auth.Now().UTC()}
	out.Hub.Version = s.build.Version
	if s.build.Commit != "" {
		c, m := s.build.Commit, s.build.Modified
		out.Hub.Commit, out.Hub.Modified = &c, &m
	}
	if s.build.GoVersion != "" {
		g := s.build.GoVersion
		out.Hub.GoVersion = &g
	}
	out.Auth.Configured = true // this handler runs only behind a valid session
	out.Database.Status, out.Database.SchemaVersion = s.databaseStatus(r.Context())
	writeJSON(w, http.StatusOK, out)
}

func (s *server) databaseStatus(ctx context.Context) (apitypes.ServiceStatusDatabaseStatus, *int64) {
	if s.ready == nil {
		return apitypes.ServiceStatusDatabaseStatusNotConfigured, nil
	}
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	v, err := s.ready.Ready(ctx)
	var version *int64
	if v > 0 {
		version = &v
	}
	switch {
	case errors.Is(err, ErrSchemaOutdated):
		return apitypes.ServiceStatusDatabaseStatusSchemaOutdated, version
	case errors.Is(err, ErrSchemaAhead):
		return apitypes.ServiceStatusDatabaseStatusSchemaAhead, version
	case err != nil:
		return apitypes.ServiceStatusDatabaseStatusUnavailable, nil
	}
	return apitypes.ServiceStatusDatabaseStatusReady, version
}
