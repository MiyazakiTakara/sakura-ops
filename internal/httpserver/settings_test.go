package httpserver

import (
	"context"
	"errors"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
)

type fakeReady struct {
	v   int64
	err error
}

func (f fakeReady) Ready(context.Context) (int64, error) { return f.v, f.err }

func TestDatabaseStatusMapsReadiness(t *testing.T) {
	for name, c := range map[string]struct {
		r       Readiness
		want    apitypes.ServiceStatusDatabaseStatus
		version int64 // 0: omitted
	}{
		"none":     {nil, apitypes.ServiceStatusDatabaseStatusNotConfigured, 0},
		"ready":    {fakeReady{v: 5}, apitypes.ServiceStatusDatabaseStatusReady, 5},
		"outdated": {fakeReady{v: 3, err: ErrSchemaOutdated}, apitypes.ServiceStatusDatabaseStatusSchemaOutdated, 3},
		"ahead":    {fakeReady{v: 9, err: ErrSchemaAhead}, apitypes.ServiceStatusDatabaseStatusSchemaAhead, 9},
		"down":     {fakeReady{err: errors.New("dial tcp 10.0.0.5:5432: refused")}, apitypes.ServiceStatusDatabaseStatusUnavailable, 0},
	} {
		s := &server{ready: c.r}
		got, v := s.databaseStatus(context.Background())
		if got != c.want || (c.version == 0) != (v == nil) || (v != nil && *v != c.version) {
			t.Errorf("%s: %s %v, want %s %d", name, got, v, c.want, c.version)
		}
	}
}

func TestSettingsRoutesNeedConfiguredServices(t *testing.T) {
	h := testHandler(t)
	for _, target := range []string{"/api/v1/settings", "/api/v1/status"} {
		if rec := do(h, "GET", target); rec.Code != 503 {
			t.Errorf("GET %s without auth = %d, want 503", target, rec.Code)
		}
	}
	if rec := do(h, "DELETE", "/api/v1/settings"); rec.Code != 405 || rec.Header().Get("Allow") != "GET, PATCH" {
		t.Errorf("DELETE /settings = %d Allow %q", rec.Code, rec.Header().Get("Allow"))
	}
}
