//go:build integration

package integration

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
)

// NEXT-021: route-table-driven web negatives. The table is the real route table of the
// handler, so a route added later is covered without anyone remembering to add a test; a
// route that needs an exception has to be named below, in a diff a reviewer reads.

var pathParam = regexp.MustCompile(`\{[a-z_]+\}`)

func fillPath(pattern string) string {
	return pathParam.ReplaceAllString(pattern, uuid0)
}

func TestWebRouteMatrix(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	routes := httpserver.Routes(e.h)
	if len(routes) < 50 {
		t.Fatalf("route table not exposed: %d", len(routes))
	}
	e.give("bob", "viewer", "allow", "")
	admin := e.adminSession()
	viewer := e.mustLogin("bob", "bob correct horse battery")
	tok, _ := e.mkToken(viewer, "bob correct horse battery", "ci", 30, "host.read")
	cn := e.cookieName()

	for _, rt := range routes {
		key := rt.Method + " " + rt.Pattern
		path := fillPath(rt.Pattern)
		public := rt.Requirement.Kind == httpserver.KindPublic

		{
			// Every answer of the API, refusals included, carries the security headers and is not cacheable.
			r := e.do(rt.Method, path, nil, withoutHeader("Origin"))
			for h, want := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"} {
				if r.hdr.Get(h) != want {
					t.Errorf("%s: header %s = %q, want %q", key, h, r.hdr.Get(h), want)
				}
			}
			if !strings.Contains(r.hdr.Get("Content-Security-Policy"), "default-src 'none'") && !strings.Contains(r.hdr.Get("Content-Security-Policy"), "default-src 'self'") {
				t.Errorf("%s: Content-Security-Policy = %q", key, r.hdr.Get("Content-Security-Policy"))
			}
		}
		if !public {
			// Authentication first: no cookie, an unknown cookie, an empty cookie, and a CSRF header alone.
			for name, opts := range map[string][]reqOpt{
				"no credentials":   nil,
				"unknown cookie":   {withToken(cn, "not-a-session-token-"+strings.Repeat("a", 30))},
				"empty cookie":     {withToken(cn, "")},
				"csrf header only": {withCSRF("x")},
			} {
				if r := e.do(rt.Method, path, map[string]any{}, opts...); r.code != 401 || r.errCode() != "unauthenticated" {
					t.Errorf("%s (%s): %d %s", key, name, r.code, r.body)
				}
			}
		}

		if rt.Mutating() && !public {
			// A valid session is not enough: the CSRF token must match, and the Origin must be ours.
			for name, opts := range map[string][]reqOpt{
				"no csrf header":     {withToken(cn, admin.token)},
				"wrong csrf header":  {withToken(cn, admin.token), withCSRF("AAAA" + admin.csrf)},
				"other session csrf": {withToken(cn, admin.token), withCSRF(viewer.csrf)},
			} {
				if r := e.do(rt.Method, path, map[string]any{}, opts...); r.code != 403 || r.errCode() != "csrf_invalid" {
					t.Errorf("%s (%s): %d %s", key, name, r.code, r.body)
				}
			}
		}
		if rt.Mutating() {
			for name, o := range map[string]reqOpt{
				"foreign origin": withHeader("Origin", "https://evil.example.test"),
				"null origin":    withHeader("Origin", "null"),
				"no origin":      withoutHeader("Origin"),
			} {
				opts := []reqOpt{withToken(cn, admin.token), withCSRF(admin.csrf), o}
				if r := e.do(rt.Method, path, map[string]any{}, opts...); r.code != 403 || r.errCode() != "origin_forbidden" {
					t.Errorf("%s (%s): %d %s", key, name, r.code, r.body)
				}
			}
		}

		// A bearer token is accepted only by routes that declared it; elsewhere it is refused
		// before anything is read, for every method (reads of session-only routes included).
		if !rt.Requirement.Token {
			if r := e.cli(tok, rt.Method, path, map[string]any{}); r.code != 403 || r.errCode() != "token_not_allowed" {
				t.Errorf("%s with a token: %d %s", key, r.code, r.body)
			}
		} else if r := e.cli("not-a-token", rt.Method, path, nil); r.code != 401 {
			t.Errorf("%s with a garbage token: %d %s", key, r.code, r.body)
		}
		// Cookie and bearer together are ambiguous and refused.
		if r := e.do(rt.Method, path, nil, withToken(cn, admin.token), withHeader("Authorization", "Bearer "+tok)); r.code != 400 || r.errCode() != "ambiguous_credentials" {
			t.Errorf("%s with cookie and token: %d %s", key, r.code, r.body)
		}

	}
}

// bodyCeiling is how many request-body bytes a route's handler may consume before it must
// stop (the limit of the route plus the one byte http.MaxBytesReader needs to notice it).
// The default is the small shared limit; the exceptions are named, so a new route cannot
// quietly read more.
func bodyCeiling(key string) int64 {
	switch {
	case strings.HasPrefix(key, "POST /api/v1/tasks/validate"), strings.HasPrefix(key, "POST /api/v1/task-drafts"), strings.HasPrefix(key, "PUT /api/v1/task-drafts"):
		return 6*(64<<10) + 1<<10 + 1 // maxTaskBody
	case key == "POST /api/v1/plans":
		return 160<<10 + 1 // maxPlanBody
	}
	return 8<<10 + 1 // maxAuthBody
}

type countingBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (c countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n.Add(int64(n))
	return n, err
}

type endlessJSON struct{ sent int64 }

func (e *endlessJSON) Read(p []byte) (int, error) {
	if e.sent >= 9<<20 {
		return 0, io.EOF
	}
	for i := range p {
		p[i] = 'a'
	}
	if e.sent == 0 {
		copy(p, `{"x":"`)
	}
	e.sent += int64(len(p))
	return len(p), nil
}

// TestEveryRouteBoundsWhatItReadsFromARequestBody sends a 9 MiB streamed body to every
// state-changing route as a fresh, authorised administrator and measures what the handler
// actually pulled from the connection.
func TestEveryRouteBoundsWhatItReadsFromARequestBody(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("alice", "operator", "allow", "")
	routes := httpserver.Routes(e.h)
	var consumed atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		consumed.Store(0)
		r.Body = countingBody{r.Body, &consumed}
		e.h.ServeHTTP(w, r)
	}))
	defer srv.Close()
	checked := 0
	for _, rt := range routes {
		if !rt.Mutating() || rt.Requirement.Kind == httpserver.KindPublic {
			continue
		}
		key := rt.Method + " " + rt.Pattern
		s := e.adminSession() // logout and password routes really execute: one session per request
		consumed.Store(0)
		req, _ := http.NewRequest(rt.Method, srv.URL+fillPath(rt.Pattern), &endlessJSON{})
		req.Header.Set("Origin", e.origin())
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "secreview-oversize-1")
		req.Header.Set("If-Match", `"m1-p1"`)
		req.Header.Set("X-CSRF-Token", s.csrf)
		req.AddCookie(&http.Cookie{Name: e.cookieName(), Value: s.token})
		res, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			t.Errorf("%s: %v", key, err)
			continue
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		got := consumed.Load()
		if res.StatusCode >= 500 {
			t.Errorf("%s with a big body: %d", key, res.StatusCode)
		}
		if got > bodyCeiling(key) {
			t.Errorf("%s: the handler consumed %d bytes of a 9 MiB body (ceiling %d)", key, got, bodyCeiling(key))
		}
		checked++
	}
	if checked < 30 {
		t.Fatalf("only %d routes exercised", checked)
	}
}

// stripReq removes the per-request id so two answers can be compared.
func stripReq(b []byte) string {
	return regexp.MustCompile(`"request_id":"[0-9a-f]*"`).ReplaceAllString(string(b), "")
}

// TestNoRouteIsAnExistenceOracle: for every route that names an object by id, a caller who
// may not see an object that EXISTS gets exactly the answer a caller gets for an id that
// does not exist: same status, same body. Callers: a viewer scoped to one group, an
// operator scoped to one group, a bearer token holder with host.read only, and, for the objects that are private to their owner
// (drafts, tokens), a second global administrator who may do everything except see another user's private object.
//
// Only a comparison in which the MISSING id answered 404 counts: a 403 is decided before any lookup and proves nothing about
// existence. Every route that names an object must contribute at least one such comparison, except those whose permission is
// global-only (a scoped caller can never hold it, so the 403 is the whole decision and a global administrator may see everything).
func TestNoRouteIsAnExistenceOracle(t *testing.T) {
	rw := newRunWorld(t)
	e := rw.e
	// Host H1 sits in group G1, host H2 in no group. The callers see G1 only.
	g1 := e.superGroup("g1")
	h1 := e.activeHost(rw.a, "lab-g1", "lab")
	if r := e.joinGroup(rw.a, h1.Id, g1); r.code != 200 {
		t.Fatalf("join: %d %s", r.code, r.body)
	}
	h2 := e.activeHost(rw.a, "lab-hidden", "lab")
	rw.identity(h2.Id)
	// The objects on H2 belong to the global operator (bob) and the administrator.
	plan := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), h2.Id))
	run := rw.mustRun(rw.bob, e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), h2.Id)).Id)
	agentID := rw.val(`SELECT id::text FROM sakuraops.agent_identities WHERE host_id = $1`, h2.Id)
	draftID, _ := e.importDraft(rw.a, planTaskDoc("hidden-draft"))
	otherTok, otherTokID := e.mkToken(rw.bob, bobPW, "bob-ci", 30, "host.read")
	_ = otherTok

	// Callers with a scope that excludes H2 and everything on it.
	for _, u := range []string{"carol", "dave"} {
		if u == "dave" {
			e.addUser("dave", "dave correct horse battery", false)
		}
	}
	e.give("carol", "viewer", "allow", g1)
	e.give("dave", "operator", "allow", g1)
	e.exec2(`UPDATE sakuraops.user_role_grants SET revoked_at = now() WHERE group_id IS NULL AND user_id = $1`, e.userID("carol"))
	e.exec2(`UPDATE sakuraops.users SET revision = revision + 1 WHERE username_norm IN ('carol', 'dave')`)
	e.addUser("erin", "erin correct horse battery", false)
	e.give("erin", "admin", "allow", "")
	adminNotOwner := e.mustLogin("erin", "erin correct horse battery")
	if r := e.reauth(adminNotOwner, "erin correct horse battery"); r.code != 200 { // publish needs a fresh password confirmation before any lookup
		t.Fatalf("reauth: %d %s", r.code, r.body)
	}
	callers := map[string]session{
		"viewer scoped to G1":   e.mustLogin("carol", carolPW),
		"operator scoped to G1": e.mustLogin("dave", "dave correct horse battery"),
	}
	// A token holder: the token belongs to carol (host.read only, so no global visibility).
	carolTok, _ := e.mkToken(callers["viewer scoped to G1"], carolPW, "carol-ci", 30, "host.read")

	real := map[string]string{"host_id": h2.Id, "plan_id": plan.Id, "run_id": run.Id, "agent_id": agentID, "draft_id": draftID, "token_id": otherTokID}
	tested := 0
	seen := map[string]int{}
	perRoute := map[string]int{}
	var mustCount []string
	for _, rt := range httpserver.Routes(e.h) {
		var uses []string
		for k := range real {
			if strings.Contains(rt.Pattern, "{"+k+"}") {
				uses = append(uses, k)
			}
		}
		if len(uses) == 0 {
			continue
		}
		realPath, fakePath := rt.Pattern, rt.Pattern
		for k, v := range real {
			realPath = strings.ReplaceAll(realPath, "{"+k+"}", v)
			fakePath = strings.ReplaceAll(fakePath, "{"+k+"}", uuid0)
		}
		realPath, fakePath = fillPath(realPath), fillPath(fakePath)
		key := rt.Method + " " + rt.Pattern
		ownerPrivate := strings.Contains(rt.Pattern, "{draft_id}") || strings.Contains(rt.Pattern, "{token_id}")
		if !rt.Requirement.Permission.GlobalOnly() || ownerPrivate {
			mustCount = append(mustCount, key)
		}
		body := any(nil)
		if rt.Mutating() {
			body = map[string]any{}
		}
		etag := `"m1-p1"`
		if strings.Contains(rt.Pattern, "{draft_id}") {
			etag = `"d1"` // the draft revision tag; a malformed one would be refused before the lookup
			if rt.Method == "PUT" {
				body = srcBody(planTaskDoc("hidden-draft")) // a valid document: the lookup, not the validation, must be what answers
			}
		}
		send := func(path string, who string, s session) resp {
			if who == "token" {
				if !rt.Requirement.Token {
					return resp{}
				}
				return e.cli(carolTok, rt.Method, path, body)
			}
			var opts []reqOpt
			if rt.Mutating() {
				opts = append(opts, withHeader("Idempotency-Key", "secreview-idor-1"), ifMatch(etag))
			}
			return e.as(s, rt.Method, path, body, opts...)
		}
		who := map[string]session{"token": {}}
		for n, s := range callers {
			who[n] = s
		}
		if ownerPrivate {
			who["global admin, not the owner"] = adminNotOwner
		}
		for n, s := range who {
			a, b := send(realPath, n, s), send(fakePath, n, s)
			if a.code == 0 && b.code == 0 {
				continue
			}
			if a.code != b.code || stripReq(a.body) != stripReq(b.body) {
				t.Errorf("%s as %s: an existing hidden object answers %d %s, a missing one %d %s", key, n, a.code, a.body, b.code, b.body)
			}
			if b.code != 404 {
				continue // decided before the lookup (403, validation): says nothing about existence
			}
			tested++
			perRoute[key]++
			seen[fmt.Sprintf("%d", a.code)]++
		}
	}
	t.Logf("%d comparisons in which the missing id answered 404, real-object answers by status: %v", tested, seen)
	for _, key := range mustCount {
		if perRoute[key] == 0 {
			t.Errorf("%s: no caller reached the lookup (the missing id never answered 404); the route is not covered", key)
		}
	}
	// A floor derived from the route table: at least one comparison per route that must be covered, and 404 for the real object too.
	if tested < len(mustCount) || seen["404"] != tested {
		t.Fatalf("%d comparisons for %d routes; real-object answers %v", tested, len(mustCount), seen)
	}
}

// TestHostileInputNeverReachesAServerErrorOrALeak throws malformed path ids, hostile query strings and
// headers at every route as an authorised caller. The answer may be any 2xx or 4xx, never a 5xx, and
// never carries a database, driver or Go-runtime message.
func TestHostileInputNeverReachesAServerErrorOrALeak(t *testing.T) {
	e := newRBACEnv(t, authOpts{})
	e.give("alice", "operator", "allow", "")
	leak := regexp.MustCompile(`(?i)sqlstate|pgx|pgconn|ERROR:|syntax error at|goroutine |runtime error|panic|\.go:\d+|/home/|relation "|column "|violates`)
	ids := []string{"%00", "..%2f..%2fetc%2fpasswd", strings.Repeat("a", 4000), "%E2%80%AE", "0", "-1", "9223372036854775808", "'%20OR%201=1--", "%25", "*", "latest"}
	queries := []string{
		"limit=-1", "limit=0", "limit=999999999999999999999", "limit=abc", "limit=1&limit=2", "after=%00", "after=" + strings.Repeat("A", 5000),
		"after=not-base64!!", "state=%00", "q=%25%5C", "action=" + strings.Repeat("x", 3000), "since=0000-00-00", "until=%00", "actor_id=%27", "host_id=not-a-uuid",
		"result=%00&action=%25", "env=%00&tag=" + strings.Repeat("t", 300), "sort=;drop", "&&&&", "a=b=c", strings.Repeat("k=v&", 2000),
	}
	n := 0
	check := func(label string, r resp) {
		n++
		if r.code >= 500 && r.code != 503 {
			t.Errorf("%s: %d %.200s", label, r.code, r.body)
		}
		if r.code == 503 {
			// 503 is a legitimate "not configured" only; none of the services of this environment is missing.
			t.Errorf("%s: 503 %.200s", label, r.body)
		}
		if leak.Match(r.body) {
			t.Errorf("%s leaks internals: %.200s", label, r.body)
		}
	}
	for _, rt := range httpserver.Routes(e.h) {
		if rt.Requirement.Kind == httpserver.KindPublic || rt.Pattern == "/api/v1/auth/logout" || rt.Pattern == "/api/v1/auth/password" {
			continue
		}
		s := e.adminSession()
		var body any
		if rt.Mutating() {
			body = map[string]any{"x": strings.Repeat("y", 100)}
		}
		get := func(path string) resp {
			var opts []reqOpt
			if rt.Mutating() {
				opts = append(opts, withHeader("Idempotency-Key", "secreview-hostile-1"), ifMatch(`"m1-p1"`))
			}
			return e.as(s, rt.Method, path, body, opts...)
		}
		key := rt.Method + " " + rt.Pattern
		for _, id := range ids {
			p := pathParam.ReplaceAllString(rt.Pattern, id)
			check(key+" id="+id[:min(len(id), 20)], get(p))
		}
		if rt.Method == "GET" {
			base := fillPath(rt.Pattern)
			for _, q := range queries {
				check(key+" ?"+q[:min(len(q), 30)], get(base+"?"+q))
			}
		}
		// Hostile header values on an otherwise good request.
		for _, h := range [][2]string{{"If-Match", strings.Repeat("\"", 100)}, {"If-Match", "*"}, {"Idempotency-Key", "a b"}, {"Content-Type", "application/json; charset=\""}, {"X-Forwarded-For", "'; --"}} {
			check(key+" header "+h[0], e.as(s, rt.Method, fillPath(rt.Pattern), body, withHeader(h[0], h[1])))
		}
	}
	if n < 500 {
		t.Fatalf("only %d probes", n)
	}
}
