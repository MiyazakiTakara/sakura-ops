//go:build integration

package integration

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollhttp"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
)

// The agent listener has its own route table and so its own matrix (the browser matrix cannot see it).
func TestEnrollListenerRouteMatrix(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	routes := enrollhttp.Routes(w.h)
	if len(routes) != 3 {
		t.Fatalf("routes: %v", routes)
	}
	admin := w.a
	cn := w.e.cookieName()
	tok, _ := w.e.mkToken(admin, alicePW, "ci", 30, "host.read")
	leak := regexp.MustCompile(`(?i)sqlstate|pgx|pgconn|ERROR:|goroutine |runtime error|panic|\.go:\d+|/home/|relation "|violates`)
	for _, rt := range routes {
		path := strings.NewReplacer("{enrollment_id}", uuid0, "{attempt_id}", uuid0).Replace(rt.Pattern)
		key := rt.Method + " " + rt.Pattern
		// No credential, a session cookie with a valid CSRF token and Origin, an API token, a basic credential: all the same 401.
		for name, hdr := range map[string][][2]string{
			"none":    nil,
			"session": {{"Cookie", cn + "=" + admin.token}, {"X-CSRF-Token", admin.csrf}, {"Origin", w.e.origin()}},
			"token":   {{"Authorization", "Bearer " + tok}},
			"basic":   {{"Authorization", "Basic dXNlcjpwdw=="}},
		} {
			r := w.post(path, "", map[string]string{"csr_pem": "x"}, hdr...)
			if rt.MaxBody == enrollhttp.MaxSmallBody {
				r = w.post(path, "", "{}", hdr...)
			}
			if r.code != 401 || r.errCode() != "invalid_credential" {
				t.Errorf("%s (%s): %d %s", key, name, r.code, r.body)
			}
			for h, want := range map[string]string{"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "X-Frame-Options": "DENY"} {
				if r.hdr.Get(h) != want {
					t.Errorf("%s: header %s = %q", key, h, r.hdr.Get(h))
				}
			}
			if r.hdr.Get("Set-Cookie") != "" || r.hdr.Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("%s: cookie or CORS header", key)
			}
		}
		for _, m := range []string{"GET", "PUT", "PATCH", "DELETE", "HEAD"} {
			req, _ := http.NewRequest(m, w.srv.URL+path, nil)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 405 || res.Header.Get("Allow") != "POST" {
				t.Errorf("%s %s: %d", m, key, res.StatusCode)
			}
		}
		// A secret in the URL is never read.
		if r := w.post(path+"?token=enr_"+strings.Repeat("A", 43), "", "{}"); r.code != 404 {
			t.Errorf("%s with a query string: %d", key, r.code)
		}
		// Hostile ids.
		for _, id := range []string{"%00", "..%2f..%2fetc", strings.Repeat("a", 4000), "'%20OR%201=1--", "0", "-1", "%E2%80%AE"} {
			p := strings.NewReplacer("{enrollment_id}", id, "{attempt_id}", id).Replace(rt.Pattern)
			r := w.post(p, "enr_"+strings.Repeat("A", 43), "{}")
			if r.code >= 500 || leak.Match(r.body) {
				t.Errorf("%s with id %q: %d %s", key, id, r.code, r.body)
			}
			if r.code >= 300 && r.code < 400 {
				t.Errorf("%s: redirect", key)
			}
		}
		// The body ceiling: a 9 MiB stream is cut off at the route's limit.
		var consumed atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			r.Body = countingBody{r.Body, &consumed}
			w.h.ServeHTTP(rw, r)
		}))
		req, _ := http.NewRequest("POST", srv.URL+path, &endlessJSON{})
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer enr_"+strings.Repeat("A", 43))
		res, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		srv.Close()
		if res.StatusCode != 413 || consumed.Load() > rt.MaxBody+1 {
			t.Errorf("%s: %d, consumed %d (limit %d)", key, res.StatusCode, consumed.Load(), rt.MaxBody)
		}
	}
}

// The two listeners share no route: the browser API cannot claim, the agent listener cannot approve or log in.
func TestEnrollmentListenersAreSeparate(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	host := w.pendingHost("lab-enr-sep")
	inv, tok := w.mustInvite(host.Id)
	ag := newFakeAgent(t)
	// Enrollment paths on the browser handler.
	for _, p := range []string{"/enroll/v1/enrollments/" + inv.Id + "/claim", "/api/v1/enrollments/" + inv.Id + "/claim", "/api/v1/attempts/" + uuid0 + "/status", "/api/v1/attempts/" + uuid0 + "/certificate"} {
		r := w.e.do("POST", p, map[string]string{"csr_pem": ag.csr}, withHeader("Authorization", "Bearer "+tok))
		if r.code == 201 || r.code == 200 || r.code >= 500 {
			t.Errorf("browser handler %s: %d %s", p, r.code, r.body)
		}
	}
	if s := w.state(inv.Id); s != "issued" {
		t.Fatalf("the browser API consumed an invite: %s", s)
	}
	// Browser paths on the agent handler.
	for _, p := range []string{"/", "/healthz", "/api/v1/auth/login", "/api/v1/enrollments", "/api/v1/enrollments/" + inv.Id + "/approve", "/api/v1/enrollments/" + inv.Id + "/revoke", "/enroll/v1/enrollments/" + inv.Id + "/approve"} {
		for _, m := range []string{"GET", "POST"} {
			req, _ := http.NewRequest(m, w.srv.URL+p, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Cookie", w.e.cookieName()+"="+w.a.token)
			req.Header.Set("X-CSRF-Token", w.a.csrf)
			req.Header.Set("Origin", w.e.origin())
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 404 {
				t.Errorf("agent handler %s %s: %d", m, p, res.StatusCode)
			}
		}
	}
	// An attempt credential or the token never authorises an administrator route.
	att := w.mustClaim(inv.Id, tok, ag)
	for _, secret := range []string{tok, att.AttemptCredential} {
		if r := w.e.do("POST", "/api/v1/enrollments/"+inv.Id+"/approve", map[string]string{"fingerprint": ag.fp}, withHeader("Authorization", "Bearer "+secret)); r.code != 403 && r.code != 401 {
			t.Errorf("approve with a bearer secret: %d", r.code)
		}
	}
	if s := w.state(inv.Id); s != "pending_verification" {
		t.Fatal(s)
	}
}

// A host the caller may not read is as absent as a missing one, for every enrollment route; and the routes are session-only.
func TestEnrollmentAdminRoutesHideHostsAndRefuseTokens(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	g := e.superGroup("g-enr")
	hidden := w.pendingHost("lab-enr-hidden")
	if r := e.joinGroup(w.a, hidden.Id, g); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	inv, _ := w.mustInvite(hidden.Id)
	// A second global administrator that is denied on the group.
	e.addUser("erin", "erin correct horse battery", false)
	e.give("erin", "admin", "allow", "")
	e.give("erin", "viewer", "deny", g)
	s := e.mustLogin("erin", "erin correct horse battery")
	if r := e.reauth(s, "erin correct horse battery"); r.code != 200 {
		t.Fatal(r.code)
	}
	fake := uuid0
	type call struct {
		m, p string
		b    any
	}
	for name, c := range map[string][2]call{
		"get":     {{"GET", "/api/v1/enrollments/" + inv.Id, nil}, {"GET", "/api/v1/enrollments/" + fake, nil}},
		"approve": {{"POST", "/api/v1/enrollments/" + inv.Id + "/approve", map[string]string{"fingerprint": strings.Repeat("a", 64)}}, {"POST", "/api/v1/enrollments/" + fake + "/approve", map[string]string{"fingerprint": strings.Repeat("a", 64)}}},
		"revoke":  {{"POST", "/api/v1/enrollments/" + inv.Id + "/revoke", map[string]string{"reason": "other"}}, {"POST", "/api/v1/enrollments/" + fake + "/revoke", map[string]string{"reason": "other"}}},
		"create":  {{"POST", "/api/v1/enrollments", map[string]string{"host_id": hidden.Id}}, {"POST", "/api/v1/enrollments", map[string]string{"host_id": fake}}},
	} {
		a, b := e.as(s, c[0].m, c[0].p, c[0].b), e.as(s, c[1].m, c[1].p, c[1].b)
		if a.code != 404 || b.code != 404 || stripReq(a.body) != stripReq(b.body) {
			t.Errorf("%s: hidden %d %s / missing %d %s", name, a.code, a.body, b.code, b.body)
		}
	}
	// The list leaves the hidden invite out.
	if r := e.as(s, "GET", "/api/v1/enrollments", nil); r.code != 200 || strings.Contains(string(r.body), inv.Id) {
		t.Fatalf("list: %d %s", r.code, r.body)
	}
	if r := e.as(w.a, "GET", "/api/v1/enrollments", nil); !strings.Contains(string(r.body), inv.Id) {
		t.Fatalf("the global administrator does not see it: %s", r.body)
	}
	// A viewer holds no enrollment.manage; a token is refused.
	e.give("bob", "viewer", "allow", "")
	bob := e.mustLogin("bob", "bob correct horse battery")
	if r := e.as(bob, "GET", "/api/v1/enrollments", nil); r.code != 403 {
		t.Fatalf("viewer: %d", r.code)
	}
	if r := e.as(bob, "POST", "/api/v1/enrollments", map[string]string{"host_id": hidden.Id}); r.code != 403 {
		t.Fatalf("viewer create: %d", r.code)
	}
	tk, _ := e.mkToken(w.a, alicePW, "ci", 30, "host.read")
	for _, c := range []call{{"GET", "/api/v1/enrollments", nil}, {"POST", "/api/v1/enrollments", map[string]string{"host_id": hidden.Id}}, {"GET", "/api/v1/enrollments/" + inv.Id, nil}} {
		if r := e.cli(tk, c.m, c.p, c.b); r.code != 403 || r.errCode() != "token_not_allowed" {
			t.Errorf("token on %s %s: %d", c.m, c.p, r.code)
		}
	}
	// Reauth is required for every mutation.
	e.advance(16 * time.Minute)
	for _, c := range []call{{"POST", "/api/v1/enrollments", map[string]string{"host_id": hidden.Id}}, {"POST", "/api/v1/enrollments/" + inv.Id + "/revoke", map[string]string{"reason": "other"}},
		{"POST", "/api/v1/enrollments/" + inv.Id + "/approve", map[string]string{"fingerprint": strings.Repeat("a", 64)}}} {
		if r := e.as(w.a, c.m, c.p, c.b); r.code != 403 || r.errCode() != "reauth_required" {
			t.Errorf("%s %s without reauth: %d %s", c.m, c.p, r.code, r.body)
		}
	}
	// Host state and identity rules at creation.
	w.reauth()
	open := w.pendingHost("lab-enr-open")
	w.mustInvite(open.Id)
	if _, _, r := w.invite(open.Id, 0); r.code != 409 || r.errCode() != "invite_exists" {
		t.Fatalf("second open invite: %d %s", r.code, r.body)
	}
	act := e.activeHost(w.a, "lab-enr-hasid", "lab")
	e.identityOf(w.a, act.Id)
	if _, _, r := w.invite(act.Id, 0); r.code != 409 || r.errCode() != "identity_exists" {
		t.Fatalf("host with an identity: %d %s", r.code, r.body)
	}
	if r := e.as(w.a, "POST", "/api/v1/enrollments", map[string]any{"host_id": hidden.Id, "bogus": 1}); r.code != 400 {
		t.Fatalf("unknown member: %d", r.code)
	}
}
