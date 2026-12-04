//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/db/migrations"
	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/apitoken"
	"github.com/MiyazakiTakara/sakura-ops/internal/audit"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollinfo"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
	"github.com/MiyazakiTakara/sakura-ops/internal/passwd"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/profiles"
	"github.com/MiyazakiTakara/sakura-ops/internal/runs"
	"github.com/MiyazakiTakara/sakura-ops/internal/settings"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

const (
	publicOrigin = "https://hub.example.test"
	alicePW      = "alice correct horse battery"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Now().UTC().Truncate(time.Millisecond)} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type authOpts struct {
	insecure bool
	hasher   passwd.Params
	throttle auth.ThrottleConfig
	idle     time.Duration
	abs      time.Duration
	reauth   time.Duration
	// planAvail replaces task.Availability in the plan service (construction-time test seam).
	planAvail plans.AvailabilityFunc
	// simOff turns the simulator switch OFF for the hub under test. The harness opts in (-simulator=lab) explicitly by default because
	// nearly every test uses a simulator task; the tests of the switch itself set this (issue #105).
	simOff bool
	// enrollInfo is what GET /api/v1/enrollment-config returns (NEXT-026); zero: nothing configured.
	enrollInfo enrollinfo.Info
	// trustedProxy is the one peer address whose X-SakuraOps-Client-IP the hub honours (zero: none, the default). The test server's peer is
	// 127.0.0.1, which the flag refuses on purpose, so the tests set the option directly.
	trustedProxy netip.Addr
	// streams bounds the run event streams (zero: the defaults).
	streams httpserver.RunStreamConfig
	// shutdown, when set, ends every open run stream with closed:shutdown once closed.
	shutdown <-chan struct{}
	// streamFault fails session rechecks of run streams (construction-time test seam).
	streamFault func(context.Context) error
}

// authEnv is one hub instance (store pool, service, handler, server) on a migrated database.
type authEnv struct {
	t     *testing.T
	c     *cluster
	db    string
	clock *fakeClock
	svc   *auth.Service
	srv   *httptest.Server
	h     http.Handler
	logs  *syncBuffer
	opts  authOpts
	st    *store.Store
	cat   *catalog.Service
	prof  *profiles.Service
	plans *plans.Service
}

func fastParams() passwd.Params {
	return passwd.Params{MemoryKiB: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}
}

// migratedAuthDB creates a bootstrapped database migrated to the latest version.
func migratedAuthDB(t *testing.T, c *cluster) string {
	t.Helper()
	db := c.newDB(t)
	if _, err := newRunner(t, c, db, migrations.FS()).Up(context.Background()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// startAuthEnv starts a hub instance on db. A second call on the same db with the same
// clock is a "restarted server": new pool, new service, same persisted state.
func startAuthEnv(t *testing.T, c *cluster, db string, clock *fakeClock, o authOpts) *authEnv {
	t.Helper()
	if o.hasher == (passwd.Params{}) {
		o.hasher = fastParams()
	}
	h, err := passwd.NewHasher(o.hasher, 4)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	st := openApp(t, c, db)
	svc, err := auth.New(st, h, auth.Config{IdleTTL: o.idle, AbsoluteTTL: o.abs, Throttle: o.throttle, Now: clock.Now}, log)
	if err != nil {
		t.Fatal(err)
	}
	web := fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}
	cfg := httpserver.AuthConfig{PublicOrigin: publicOrigin, InsecureCookies: o.insecure}
	if o.insecure {
		cfg.PublicOrigin = "http://127.0.0.1:8080"
	}
	adm, err := admin.New(st, h, admin.Config{ReauthWindow: o.reauth, Now: clock.Now}, log)
	if err != nil {
		t.Fatal(err)
	}
	hostsSvc, err := hosts.New(st, hosts.Config{ReauthWindow: o.reauth, Now: clock.Now}, log)
	if err != nil {
		t.Fatal(err)
	}
	agentsSvc, err := agents.New(st, agents.Config{ReauthWindow: o.reauth, Now: clock.Now}, log)
	if err != nil {
		t.Fatal(err)
	}
	enrSvc, err := enrollment.New(st, enrollment.Config{ReauthWindow: o.reauth, Now: clock.Now}, log)
	if err != nil {
		t.Fatal(err)
	}
	cat := newCatalogSvc(t, st, o.reauth, clock.Now, log, nil, o.sim())
	if _, err := cat.SyncBuiltins(context.Background()); err != nil {
		t.Fatalf("sync builtin tasks: %v", err)
	}
	prof := newProfilesSvc(t, st, nil, o.sim())
	if _, err := prof.SyncBuiltins(context.Background()); err != nil {
		t.Fatalf("sync builtin profiles: %v", err)
	}
	planComp, err := task.NewCompiler(task.BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	plansSvc := plans.New(st, planComp, plans.Config{Now: clock.Now, Availability: o.planAvail, Simulator: o.sim()}, log)
	handler := httpserver.New(web,
		httpserver.WithAdmin(adm),
		httpserver.WithAudit(audit.New(st)),
		httpserver.WithPlans(plansSvc),
		httpserver.WithRunStreams(o.streams),
		httpserver.WithShutdownSignal(o.shutdown),
		httpserver.WithStreamSessionFault(o.streamFault),
		httpserver.WithRuns(runs.New(st, planComp, runs.Config{Now: clock.Now, Availability: o.planAvail, Simulator: o.sim()}, log)),
		httpserver.WithProfiles(prof),
		httpserver.WithTasks(cat),
		httpserver.WithHosts(hostsSvc),
		httpserver.WithAgents(agentsSvc),
		httpserver.WithEnrollments(enrSvc),
		httpserver.WithEnrollInfo(o.enrollInfo),
		httpserver.WithTokens(apitoken.New(st, clock.Now, log)),
		httpserver.WithSettings(settings.New(st, settings.Config{ReauthWindow: o.reauth, Now: clock.Now}, log)),
		httpserver.WithReadiness(httpserver.DBReadiness{Store: st, Required: migrations.LatestVersion(), Log: log}),
		httpserver.WithTrustedProxy(o.trustedProxy, log),
		httpserver.WithAuth(svc, cfg, log))
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &authEnv{t: t, c: c, db: db, clock: clock, svc: svc, srv: srv, h: handler, logs: logs, opts: o, st: st, cat: cat, prof: prof, plans: plansSvc}
}

func (e *authEnv) origin() string {
	if e.opts.insecure {
		return "http://127.0.0.1:8080"
	}
	return publicOrigin
}

// addUser inserts a local user as the superuser (the application role cannot, by design).
func (e *authEnv) addUser(name, password string, disabled bool) {
	e.t.Helper()
	h, err := passwd.NewHasher(fastParams(), 1)
	if err != nil {
		e.t.Fatal(err)
	}
	enc, err := h.Hash(context.Background(), password)
	if err != nil {
		e.t.Fatal(err)
	}
	_, err = e.c.superConn(e.t, e.db).Exec(context.Background(),
		`INSERT INTO sakuraops.users (username, username_norm, password_hash, disabled) VALUES ($1, lower($1), $2, $3)`, name, enc, disabled)
	if err != nil {
		e.t.Fatalf("add user: %s", describe(err))
	}
}

type resp struct {
	code int
	hdr  http.Header
	body []byte
}

func (r resp) errCode() string {
	var v struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.body, &v)
	return v.Code
}

func (r resp) cookie(name string) *http.Cookie {
	for _, c := range (&http.Response{Header: r.hdr}).Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// sameShape compares two responses ignoring the request ID.
func sameShape(a, b resp) bool {
	strip := func(r resp) string {
		var m map[string]any
		_ = json.Unmarshal(r.body, &m)
		delete(m, "request_id")
		out, _ := json.Marshal(m)
		return string(out)
	}
	return a.code == b.code && strip(a) == strip(b) && a.hdr.Get("Retry-After") == "" == (b.hdr.Get("Retry-After") == "")
}

type reqOpt func(*http.Request)

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }
func withoutHeader(k string) reqOpt { return func(r *http.Request) { r.Header.Del(k) } }
func withToken(name, tok string) reqOpt {
	return func(r *http.Request) { r.AddCookie(&http.Cookie{Name: name, Value: tok}) }
}
func withCSRF(tok string) reqOpt { return withHeader("X-CSRF-Token", tok) }

func (e *authEnv) do(method, path string, body any, opts ...reqOpt) resp {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.srv.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Origin", e.origin())
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(req)
	}
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return resp{code: res.StatusCode, hdr: res.Header, body: raw}
}

func (e *authEnv) cookieName() string {
	if e.opts.insecure {
		return httpserver.InsecureCookieName
	}
	return httpserver.SecureCookieName
}

type session struct {
	token string
	csrf  string
}

func (e *authEnv) login(user, pw string, opts ...reqOpt) (resp, session) {
	e.t.Helper()
	r := e.do("POST", "/api/v1/auth/login", map[string]string{"username": user, "password": pw}, opts...)
	var s session
	if r.code == 200 {
		if c := r.cookie(e.cookieName()); c != nil {
			s.token = c.Value
		}
		var b struct {
			Csrf string `json:"csrf_token"`
		}
		_ = json.Unmarshal(r.body, &b)
		s.csrf = b.Csrf
	}
	return r, s
}

func (e *authEnv) mustLogin(user, pw string) session {
	e.t.Helper()
	r, s := e.login(user, pw)
	if r.code != 200 || s.token == "" || s.csrf == "" {
		e.t.Fatalf("login %s: %d %s", user, r.code, r.body)
	}
	return s
}

func (e *authEnv) sessionGET(s session) resp {
	return e.do("GET", "/api/v1/auth/session", nil, withToken(e.cookieName(), s.token))
}

func (e *authEnv) logout(s session, csrf string) resp {
	return e.do("POST", "/api/v1/auth/logout", nil, withToken(e.cookieName(), s.token), withCSRF(csrf))
}

// scalar runs a superuser query returning one int.
func (e *authEnv) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		e.t.Fatalf("query: %s", describe(err))
	}
	return n
}

func httpDo(t *testing.T, url, method string) resp {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return resp{code: res.StatusCode, hdr: res.Header, body: raw}
}

// exec2 runs one statement as the superuser (test data setup that the API cannot do).
func (e *authEnv) exec2(query string, args ...any) {
	e.t.Helper()
	if _, err := e.c.superConn(e.t, e.db).Exec(context.Background(), query, args...); err != nil {
		e.t.Fatalf("exec: %s", describe(err))
	}
}
