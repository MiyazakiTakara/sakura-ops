package httpserver

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
)

func routeTable(t *testing.T) []RouteInfo {
	t.Helper()
	rs := Routes(New(fstest.MapFS{"index.html": {Data: []byte("x")}}))
	if len(rs) == 0 {
		t.Fatal("Routes returned nothing for a handler built by New")
	}
	return rs
}

// TestRouteTableIsDeclared is a golden list on purpose: adding a route fails this test
// until its authorisation is written down here and reviewed with it.
func TestRouteTableIsDeclared(t *testing.T) {
	var got []string
	for _, r := range routeTable(t) {
		if r.Requirement.Kind == KindNone {
			t.Errorf("%s %s has no authorisation declaration", r.Method, r.Pattern)
		}
		if r.Requirement.Kind == KindPermission && !r.Requirement.Permission.Valid() {
			t.Errorf("%s %s declares an unknown permission", r.Method, r.Pattern)
		}
		if r.Requirement.Token && r.Mutating() {
			t.Errorf("%s %s: no mutating route may accept tokens yet (CSRF is skipped for bearer requests; review first)", r.Method, r.Pattern)
		}
		if r.Requirement.PendingPasswordChange && r.Pattern != "/api/v1/auth/session" && r.Pattern != "/api/v1/auth/logout" && r.Pattern != "/api/v1/auth/password" {
			t.Errorf("%s %s: only session, logout and password change may be open to a user that must change the password", r.Method, r.Pattern)
		}
		if r.Requirement.Reauth && !r.Mutating() {
			t.Errorf("%s %s: reauth on a read is a mistake", r.Method, r.Pattern)
		}
		switch r.Requirement.Kind {
		case KindPublic:
			got = append(got, r.Method+" "+r.Pattern+" public")
		case KindSelf:
			s := r.Method + " " + r.Pattern + " self"
			if r.Requirement.Reauth {
				s += " reauth"
			}
			if r.Requirement.PendingPasswordChange {
				s += " pending-ok"
			}
			got = append(got, s)
		default:
			s := r.Method + " " + r.Pattern + " " + string(r.Requirement.Permission)
			if r.Requirement.AnyScope {
				s += " any-scope"
			}
			if r.Requirement.Reauth {
				s += " reauth"
			}
			if r.Requirement.HideDenied {
				s += " hidden"
			}
			if r.Requirement.Token {
				s += " token"
			}
			got = append(got, s)
		}
	}
	sort.Strings(got)
	want := []string{
		"DELETE /api/v1/users/{user_id}/grants/{grant_id} rbac.manage reauth",
		"GET /api/v1/auth/session self pending-ok",
		"DELETE /api/v1/tokens/{token_id} self",
		"GET /api/v1/groups host.read any-scope token",
		"GET /api/v1/groups/{group_id} host.read hidden token",
		"GET /api/v1/hosts host.read any-scope token",
		"POST /api/v1/hosts enrollment.manage",
		"GET /api/v1/hosts/{host_id} host.read any-scope hidden token",
		"GET /api/v1/hosts/{host_id}/facts host.read any-scope hidden token",
		"GET /api/v1/hosts/{host_id}/resources host.read any-scope hidden token",
		"GET /api/v1/hosts/{host_id}/status host.read any-scope hidden token",
		"PATCH /api/v1/hosts/{host_id} enrollment.manage",
		"PUT /api/v1/hosts/{host_id}/env enrollment.manage reauth",
		"PUT /api/v1/hosts/{host_id}/profile policy.manage reauth",
		"GET /api/v1/hosts/{host_id}/effective-config host.read any-scope hidden token",
		"GET /api/v1/audit rbac.manage",
		"GET /api/v1/audit/denied rbac.manage",
		"GET /api/v1/profiles host.read any-scope token",
		"GET /api/v1/profiles/{slug} host.read any-scope token",
		"GET /api/v1/profiles/{slug}/versions/{version} host.read any-scope token",
		"POST /api/v1/hosts/{host_id}/agent-identity enrollment.manage reauth",
		"GET /api/v1/hosts/{host_id}/agent host.read any-scope hidden token",
		"GET /api/v1/enrollment-config enrollment.manage",
		"GET /api/v1/enrollments enrollment.manage",
		"POST /api/v1/enrollments enrollment.manage reauth",
		"GET /api/v1/enrollments/{enrollment_id} enrollment.manage",
		"POST /api/v1/enrollments/{enrollment_id}/approve enrollment.manage reauth",
		"POST /api/v1/enrollments/{enrollment_id}/revoke enrollment.manage reauth",
		"POST /api/v1/agents/{agent_id}/clear-freeze enrollment.manage reauth",
		"POST /api/v1/agents/{agent_id}/revoke enrollment.manage reauth",
		"POST /api/v1/agents/{agent_id}/certificates/{serial}/revoke enrollment.manage reauth",
		"POST /api/v1/hosts/{host_id}/suspend enrollment.manage reauth",
		"POST /api/v1/hosts/{host_id}/resume enrollment.manage reauth",
		"POST /api/v1/hosts/{host_id}/retire enrollment.manage reauth",
		"PUT /api/v1/hosts/{host_id}/groups/{group_id} rbac.manage reauth",
		"DELETE /api/v1/hosts/{host_id}/groups/{group_id} rbac.manage reauth",
		"GET /api/v1/tasks host.read any-scope token",
		"POST /api/v1/tasks/validate task.write",
		"GET /api/v1/tasks/{slug} host.read any-scope token",
		"GET /api/v1/tasks/{slug}/versions/{version} host.read any-scope token",
		"POST /api/v1/tasks/{slug}/versions/{version}/copy task.write",
		"POST /api/v1/tasks/{slug}/retire task.publish reauth",
		"GET /api/v1/task-drafts task.write",
		"POST /api/v1/task-drafts task.write",
		"GET /api/v1/task-drafts/{draft_id} task.write",
		"PUT /api/v1/task-drafts/{draft_id} task.write",
		"DELETE /api/v1/task-drafts/{draft_id} task.write",
		"POST /api/v1/task-drafts/{draft_id}/publish task.publish reauth",
		"GET /api/v1/plans host.read any-scope",
		"POST /api/v1/plans run.plan any-scope",
		"GET /api/v1/plans/{plan_id} host.read any-scope hidden",
		"GET /api/v1/plans/{plan_id}/check host.read any-scope hidden",
		"POST /api/v1/plans/{plan_id}/cancel host.read any-scope hidden",
		"POST /api/v1/plans/{plan_id}/runs run.plan any-scope",
		"POST /api/v1/runs/{run_id}/cancel host.read any-scope hidden",
		"POST /api/v1/runs/{run_id}/retry run.plan any-scope",
		"GET /api/v1/runs/{run_id}/export host.read any-scope hidden",
		"GET /api/v1/runs host.read any-scope",
		"GET /api/v1/runs/{run_id} host.read any-scope hidden",
		"GET /api/v1/runs/{run_id}/events host.read any-scope hidden",
		"GET /api/v1/tokens self",
		"GET /api/v1/settings host.read any-scope",
		"PATCH /api/v1/settings rbac.manage reauth",
		"GET /api/v1/status self",
		"POST /api/v1/tokens self reauth",
		"GET /api/v1/users rbac.manage",
		"GET /api/v1/users/{user_id}/grants rbac.manage",
		"PATCH /api/v1/users/{user_id} rbac.manage reauth",
		"POST /api/v1/auth/login public",
		"POST /api/v1/auth/logout self pending-ok",
		"POST /api/v1/auth/password self pending-ok",
		"POST /api/v1/auth/reauth self",
		"POST /api/v1/users/{user_id}/password rbac.manage reauth",
		"POST /api/v1/groups rbac.manage reauth",
		"POST /api/v1/users rbac.manage reauth",
		"POST /api/v1/users/{user_id}/grants rbac.manage reauth",
		"POST /api/v1/users/{user_id}/unlock rbac.manage reauth",
	}
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("route table changed:\n%s\n--- want ---\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestRouteWithoutDeclarationPanics(t *testing.T) {
	s := &server{}
	defer func() {
		if recover() == nil {
			t.Fatal("registering a route without an authorisation declaration must panic")
		}
	}()
	s.route(http.NewServeMux(), "/api/v1/x", ep(http.MethodPost, Requirement{}, nil))
}

func TestRouteRejectsUnknownPermissionAndDuplicates(t *testing.T) {
	for name, eps := range map[string][]endpoint{
		"unknown permission": {ep("GET", Requirement{Kind: KindPermission, Permission: "made.up"}, nil)},
		"duplicate method":   {ep("GET", Self(), nil), ep("GET", Self(), nil)},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s must panic", name)
				}
			}()
			(&server{}).route(http.NewServeMux(), "/api/v1/x", eps...)
		}()
	}
}

// TestNoUndeclaredAPIRegistration: /api/v1 paths may only be registered through route().
func TestNoUndeclaredAPIRegistration(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	raw := regexp.MustCompile(`\.Handle(Func)?\(\s*"[^"]*/api/v1`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if raw.Match(b) {
			t.Errorf("%s registers an /api/v1 path directly; use s.route with a Requirement", f)
		}
	}
}

func TestRequirementBuilders(t *testing.T) {
	r := Needs(authz.HostRead).InGroupParam("gid")
	req, _ := http.NewRequest("GET", "/x", nil)
	req.SetPathValue("gid", "g1")
	if d := authz.Decide(authz.Subject{UserID: "u", Grants: []authz.Grant{{Role: authz.Viewer, Effect: authz.Allow, GroupID: "g1"}}}, r.Permission, r.Resource(req)); !d.Allow {
		t.Fatalf("group param scope: %+v", d)
	}
	if d := authz.Decide(authz.Subject{UserID: "u", Grants: []authz.Grant{{Role: authz.Viewer, Effect: authz.Allow, GroupID: "g2"}}}, r.Permission, r.Resource(req)); d.Allow {
		t.Fatalf("foreign group: %+v", d)
	}
}
