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
