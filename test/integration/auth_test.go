//go:build integration

package integration

import (
	"context"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/passwd"
)

// newAliceEnv: bootstrap admin alice (through the service, as the CLI does), plus bob.
func newAliceEnv(t *testing.T, o authOpts) *authEnv {
	t.Helper()
	db := migratedAuthDB(t, sharedPG)
	e := startAuthEnv(t, sharedPG, db, newClock(), o)
	if _, err := e.svc.Bootstrap(context.Background(), "alice", alicePW); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	e.addUser("bob", "bob correct horse battery", false)
	return e
}

func TestMigration00002UpgradeFromBaseline(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if applied, err := newRunner(t, c, db, baselineOnly(t)).Up(ctx); err != nil || len(applied) != 1 {
		t.Fatalf("baseline: %v %v", applied, err)
	}
	app := mustConnect(t, c.appDSN(db))
	if _, err := app.Exec(ctx, `UPDATE sakuraops.instance_settings SET instance_name = 'Kept', revision = 7`); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := app.Exec(ctx, `SELECT 1 FROM sakuraops.users`); pgCode(err) != "42P01" {
		t.Fatalf("users must not exist before 00002, got %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 2)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 2 {
		t.Fatalf("upgrade must apply only 00002: %v %v", applied, err)
	}
	var name string
	var rev int64
	if err := app.QueryRow(ctx, `SELECT instance_name, revision FROM sakuraops.instance_settings`).Scan(&name, &rev); err != nil || name != "Kept" || rev != 7 {
		t.Fatalf("data after upgrade: %q %d %v", name, rev, err)
	}
	var v int64
	if err := app.QueryRow(ctx, `SELECT sakuraops.schema_version()`).Scan(&v); err != nil || v != 2 {
		t.Fatalf("schema version %d %v", v, err)
	}
}

func TestAppRoleGrantsOnAuthTables(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	_ = e.mustLogin("alice", alicePW)
	app := mustConnect(t, e.c.appDSN(e.db))
	ctx := context.Background()
	for name, sql := range map[string]string{
		"update audit":   `UPDATE sakuraops.audit_events SET code = 'x'`,
		"delete audit":   `DELETE FROM sakuraops.audit_events`,
		"truncate audit": `TRUNCATE sakuraops.audit_events`,
		"update users":   `UPDATE sakuraops.users SET username = 'x'`,
		"delete users":   `DELETE FROM sakuraops.users`,
		"create table":   `CREATE TABLE sakuraops.x (a int)`,
	} {
		if _, err := app.Exec(ctx, sql); pgCode(err) != "42501" {
			t.Errorf("%s: want insufficient_privilege, got %v", name, err)
		}
	}
	// Constraints: usernames are unique case-insensitively through username_norm.
	su := e.c.superConn(t, e.db)
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.users (username, username_norm) VALUES ('ALICE', 'alice')`); pgCode(err) != "23505" {
		t.Errorf("duplicate normalised username accepted: %v", err)
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.users (username, username_norm) VALUES ('Carol', 'carol2')`); pgCode(err) != "23514" {
		t.Errorf("inconsistent username_norm accepted: %v", err)
	}
	if _, err := su.Exec(ctx, `INSERT INTO sakuraops.users (username, username_norm, password_hash) VALUES ('dave', 'dave', 'plaintext')`); pgCode(err) != "23514" {
		t.Errorf("non-argon2id hash accepted: %v", err)
	}
}

func TestLoginSessionAndCookie(t *testing.T) {
	for _, insecure := range []bool{false, true} {
		t.Run(fmt.Sprintf("insecure=%v", insecure), func(t *testing.T) {
			e := newAliceEnv(t, authOpts{insecure: insecure})
			r, s := e.login("Alice", alicePW) // case-insensitive username
			if r.code != 200 {
				t.Fatalf("login: %d %s", r.code, r.body)
			}
			ck := r.cookie(e.cookieName())
			if ck == nil || ck.Value != s.token || len(s.token) != 43 {
				t.Fatalf("cookie: %+v", ck)
			}
			if !ck.HttpOnly || ck.Path != "/" || ck.SameSite != 3 /* Strict */ || ck.Domain != "" {
				t.Fatalf("cookie attributes: %+v", ck)
			}
			if insecure {
				if ck.Secure || strings.HasPrefix(ck.Name, "__Host-") {
					t.Fatalf("insecure dev cookie wrong: %+v", ck)
				}
			} else if !ck.Secure || !strings.HasPrefix(ck.Name, "__Host-") {
				t.Fatalf("secure cookie must be Secure with __Host- prefix: %+v", ck)
			}
			if r.hdr.Get("Cache-Control") != "no-store" {
				t.Fatalf("login response must not be cacheable")
			}
			g := e.sessionGET(s)
			if g.code != 200 || !strings.Contains(string(g.body), `"username":"alice"`) || !strings.Contains(string(g.body), s.csrf) ||
				!strings.Contains(string(g.body), `"is_admin":true`) {
				t.Fatalf("session: %d %s", g.code, g.body)
			}
			if strings.Contains(credentialFree(g.body), "password") {
				t.Fatal("session body mentions password")
			}
			bob := e.mustLogin("bob", "bob correct horse battery")
			if bob.token == s.token || bob.csrf == s.csrf {
				t.Fatal("two logins share a token")
			}
			if e.sessionGET(session{token: s.token}).code != 200 {
				t.Fatal("alice's session died when bob logged in")
			}
		})
	}
}

func TestNoPlaintextSecretsInDatabaseOrLogs(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	s := e.mustLogin("alice", alicePW)
	_, _ = e.login("alice", "a wrong password for alice")
	_, _ = e.login("mallory-no-such-user", "another wrong password")
	e.logout(s, s.csrf)

	secrets := []string{s.token, s.csrf, alicePW, "a wrong password for alice", "another wrong password", "mallory-no-such-user"}
	su := e.c.superConn(t, e.db)
	for _, table := range []string{"users", "sessions", "login_throttle", "audit_events"} {
		rows, err := su.Query(context.Background(), fmt.Sprintf(`SELECT t::text FROM sakuraops.%s t`, table))
		if err != nil {
			t.Fatal(describe(err))
		}
		for rows.Next() {
			var row string
			_ = rows.Scan(&row)
			for _, sec := range secrets {
				if strings.Contains(row, sec) {
					t.Errorf("table %s contains a plaintext secret: %.60q", table, row)
				}
				if strings.Contains(row, hex.EncodeToString([]byte(sec))) {
					t.Errorf("table %s contains a hex-encoded secret", table)
				}
			}
		}
		rows.Close()
	}
	// The stored session key is exactly SHA-256(token).
	if n := e.count(`SELECT count(*) FROM sakuraops.sessions WHERE token_hash = $1`, auth.HashToken(s.token)); n != 1 {
		t.Fatalf("session not stored under its SHA-256: %d", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.users WHERE password_hash LIKE '$argon2id$v=19$m=%'`); n != 2 {
		t.Fatalf("expected PHC argon2id hashes for both users, got %d", n)
	}
	logs := e.logs.String()
	for _, sec := range secrets {
		if strings.Contains(logs, sec) {
			t.Errorf("log output contains a secret (%d bytes)", len(sec))
		}
	}
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	e := newAliceEnv(t, authOpts{throttle: auth.ThrottleConfig{UserThreshold: 100, AddrThreshold: 100, Base: time.Second, Max: time.Minute, Decay: time.Hour}})
	e.addUser("carol", "carol correct horse battery", true) // disabled
	wrong, _ := e.login("alice", "totally wrong password")
	unknown, _ := e.login("nobody", "totally wrong password")
	disabledWrong, _ := e.login("carol", "totally wrong password")
	disabledRight, _ := e.login("carol", "carol correct horse battery") // correct password but disabled
	malformed, _ := e.login("not a name!", "totally wrong password")
	tooLong, _ := e.login("alice", strings.Repeat("a", 5000))
	nul, _ := e.login("alice", "has\x00nul but long enough")
	for name, r := range map[string]resp{"unknown": unknown, "disabled wrong": disabledWrong, "disabled right": disabledRight,
		"malformed": malformed, "too long": tooLong, "nul": nul} {
		if r.code != 401 || r.errCode() != "invalid_credentials" || !sameShape(wrong, r) {
			t.Errorf("%s differs from wrong password: %d %s vs %d %s", name, r.code, r.body, wrong.code, wrong.body)
		}
		if r.hdr.Get("Set-Cookie") != "" {
			t.Errorf("%s set a cookie", name)
		}
	}
	// Audit keeps the distinction internally, never the typed name.
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE code = 'user_disabled' AND result = 'failure'`); n != 1 {
		t.Errorf("user_disabled audit rows: %d", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE actor_user_id IS NULL AND action = 'auth.login' AND result = 'failure'`); n != 2 {
		t.Errorf("anonymous failure audit rows: %d", n)
	}
}

// TestUnknownUserRunsFullHash compares latency with the real default parameters:
// an unknown user must cost about as much as a wrong password.
func TestUnknownUserRunsFullHash(t *testing.T) {
	e := newAliceEnv(t, authOpts{hasher: passwd.DefaultParams(),
		throttle: auth.ThrottleConfig{UserThreshold: 1000, AddrThreshold: 1000, Base: time.Second, Max: time.Minute, Decay: time.Hour}})
	// alice and bob were hashed with fast params by addUser; hash alice with the real ones.
	h, _ := passwd.NewHasher(passwd.DefaultParams(), 1)
	enc, err := h.Hash(context.Background(), alicePW)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.superConn(t, e.db).Exec(context.Background(), `UPDATE sakuraops.users SET password_hash = $1 WHERE username_norm = 'alice'`, enc); err != nil {
		t.Fatal(err)
	}
	median := func(user string) time.Duration {
		var ds []time.Duration
		for i := 0; i < 5; i++ {
			start := time.Now()
			e.login(user, "wrong password here")
			ds = append(ds, time.Since(start))
		}
		sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
		return ds[2]
	}
	known, unknown := median("alice"), median("nobody-at-all")
	t.Logf("wrong password median %v, unknown user median %v", known, unknown)
	if unknown < known/2 || unknown > known*2 {
		t.Fatalf("timing differs too much: known %v unknown %v", known, unknown)
	}
	if unknown < 20*time.Millisecond {
		t.Fatalf("unknown user returned in %v: no real hash was computed", unknown)
	}
}

func TestThrottleUserPersistsAcrossRestart(t *testing.T) {
	th := auth.ThrottleConfig{UserThreshold: 3, AddrThreshold: 50, Base: 30 * time.Second, Max: 10 * time.Minute, Decay: time.Hour}
	e := newAliceEnv(t, authOpts{throttle: th})
	for i := 0; i < 3; i++ {
		if r, _ := e.login("alice", "wrong password number "+fmt.Sprint(i)); r.code != 401 {
			t.Fatalf("attempt %d: %d", i, r.code)
		}
	}
	// Locked: even the correct password is refused, identically for an unknown username
	// that has been failed as often.
	r, _ := e.login("alice", alicePW)
	if r.code != 429 || r.errCode() != "login_throttled" || r.hdr.Get("Retry-After") == "" {
		t.Fatalf("expected throttle: %d %s", r.code, r.body)
	}
	for i := 0; i < 3; i++ {
		e.login("ghost", "wrong password number "+fmt.Sprint(i))
	}
	g, _ := e.login("ghost", alicePW)
	if g.code != 429 || !sameShape(r, g) {
		t.Fatalf("unknown user throttle differs: %d %s vs %d %s", g.code, g.body, r.code, r.body)
	}
	// A new server instance (new pool, new service) keeps the lock: it lives in the database.
	e2 := startAuthEnv(t, e.c, e.db, e.clock, authOpts{throttle: th})
	if r, _ := e2.login("alice", alicePW); r.code != 429 {
		t.Fatalf("lock lost on restart: %d %s", r.code, r.body)
	}
	// Locked attempts do not extend the lock.
	e.clock.Advance(31 * time.Second)
	r, s := e2.login("alice", alicePW)
	if r.code != 200 || s.token == "" {
		t.Fatalf("lock must expire after the base window: %d %s", r.code, r.body)
	}
	// Success cleared the user counter: three more failures are needed to lock again.
	e2.login("alice", "wrong password again")
	if r, _ := e2.login("alice", alicePW); r.code != 200 {
		t.Fatalf("counter not reset after success: %d", r.code)
	}
}

func TestThrottleBackoffDoublesAndAddressScope(t *testing.T) {
	th := auth.ThrottleConfig{UserThreshold: 2, AddrThreshold: 6, Base: 30 * time.Second, Max: 10 * time.Minute, Decay: time.Hour}
	e := newAliceEnv(t, authOpts{throttle: th})
	retryAfter := func() int {
		r, _ := e.login("alice", "wrong password here")
		if r.code != 429 {
			t.Fatalf("expected 429, got %d %s", r.code, r.body)
		}
		var n int
		fmt.Sscan(r.hdr.Get("Retry-After"), &n)
		return n
	}
	e.login("alice", "wrong password here")
	e.login("alice", "wrong password here") // 2nd failure locks for 30 s
	first := retryAfter()
	e.clock.Advance(31 * time.Second)
	e.login("alice", "wrong password here") // 3rd failure: 60 s
	second := retryAfter()
	if first < 25 || first > 31 || second < 55 || second > 61 {
		t.Fatalf("backoff not exponential: first %d s, second %d s", first, second)
	}

	// Address scope: spraying many usernames from one address locks the address.
	e2 := newAliceEnv(t, authOpts{throttle: th})
	for i := 0; i < 6; i++ {
		e2.login(fmt.Sprintf("spray%d", i), "wrong password here")
	}
	r, _ := e2.login("bob", "bob correct horse battery")
	if r.code != 429 {
		t.Fatalf("address lock did not apply to a fresh username: %d %s", r.code, r.body)
	}
	e2.clock.Advance(31 * time.Second)
	if r, _ := e2.login("bob", "bob correct horse battery"); r.code != 200 {
		t.Fatalf("address lock did not expire: %d", r.code)
	}
	// Throttle keys are digests, never user input.
	if n := e2.count(`SELECT count(*) FROM sakuraops.login_throttle WHERE octet_length(key_hash) <> 32`); n != 0 {
		t.Fatal("unhashed throttle key")
	}
}

func TestThrottleHoldsUnderConcurrency(t *testing.T) {
	th := auth.ThrottleConfig{UserThreshold: 5, AddrThreshold: 500, Base: time.Minute, Max: time.Hour, Decay: time.Hour}
	e := newAliceEnv(t, authOpts{throttle: th})
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[int]int{}
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, _ := e.login("alice", "wrong password here")
			mu.Lock()
			codes[r.code]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	if codes[401] != 5 || codes[429] != 19 {
		t.Fatalf("parallel guesses slipped past the throttle: %v", codes)
	}
}

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	e := newAliceEnv(t, authOpts{idle: 10 * time.Minute, abs: time.Hour})

	t.Run("idle", func(t *testing.T) {
		s := e.mustLogin("alice", alicePW)
		e.clock.Advance(9 * time.Minute)
		if g := e.sessionGET(s); g.code != 200 { // slides the idle deadline
			t.Fatalf("at 9m: %d", g.code)
		}
		e.clock.Advance(9 * time.Minute) // 18 min after login, 9 after last use
		if g := e.sessionGET(s); g.code != 200 {
			t.Fatalf("sliding idle window not extended: %d", g.code)
		}
		e.clock.Advance(10*time.Minute + time.Second)
		if g := e.sessionGET(s); g.code != 401 || g.errCode() != "unauthenticated" {
			t.Fatalf("idle session accepted: %d %s", g.code, g.body)
		}
		if g := e.sessionGET(s); g.code != 401 {
			t.Fatal("expired session came back")
		}
	})

	t.Run("absolute", func(t *testing.T) {
		s := e.mustLogin("alice", alicePW)
		for i := 0; i < 5; i++ { // keep it busy every 9 minutes: idle never fires
			e.clock.Advance(9 * time.Minute)
			if g := e.sessionGET(s); g.code != 200 {
				t.Fatalf("busy session died early at step %d: %d", i, g.code)
			}
		}
		e.clock.Advance(9 * time.Minute) // 54 min
		e.clock.Advance(7 * time.Minute) // 61 min, but idle (7 min) is fine
		if g := e.sessionGET(s); g.code != 401 {
			t.Fatalf("absolute lifetime not enforced: %d %s", g.code, g.body)
		}
	})

	t.Run("deadline never exceeds the absolute one", func(t *testing.T) {
		s := e.mustLogin("alice", alicePW)
		for i := 0; i < 6; i++ { // 54 minutes of use, idle deadline slides to the cap
			e.clock.Advance(9 * time.Minute)
			if g := e.sessionGET(s); g.code != 200 {
				t.Fatalf("step %d: %d", i, g.code)
			}
		}
		if n := e.count(`SELECT count(*) FROM sakuraops.sessions WHERE idle_expires_at > absolute_expires_at`); n != 0 {
			t.Fatal("idle deadline beyond the absolute deadline")
		}
	})
}

func TestLogoutRevokesAndStolenCookieFails(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	s := e.mustLogin("alice", alicePW)
	stolen := s // an attacker copy of the cookie
	r := e.logout(s, s.csrf)
	if r.code != 204 {
		t.Fatalf("logout: %d %s", r.code, r.body)
	}
	if ck := r.cookie(e.cookieName()); ck == nil || ck.MaxAge >= 0 || ck.Value != "" {
		t.Fatalf("logout must clear the cookie: %+v", ck)
	}
	if g := e.sessionGET(stolen); g.code != 401 {
		t.Fatalf("stolen cookie still works after logout: %d", g.code)
	}
	if r := e.logout(stolen, stolen.csrf); r.code != 401 {
		t.Fatalf("second logout with the revoked cookie: %d", r.code)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.sessions WHERE revoked_at IS NOT NULL AND revoke_reason = 'logout'`); n != 1 {
		t.Fatalf("revocation not recorded: %d", n)
	}
	if n := e.count(`SELECT count(*) FROM sakuraops.audit_events WHERE action = 'auth.logout' AND result = 'success'`); n != 1 {
		t.Fatalf("logout not audited: %d", n)
	}
}

func TestLoginRotatesPreAuthSession(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	old := e.mustLogin("alice", alicePW)
	r, fresh := e.login("alice", alicePW, withToken(e.cookieName(), old.token))
	if r.code != 200 || fresh.token == old.token {
		t.Fatalf("rotation: %d same=%v", r.code, fresh.token == old.token)
	}
	if g := e.sessionGET(old); g.code != 401 {
		t.Fatalf("pre-login session survived the login: %d", g.code)
	}
	if g := e.sessionGET(fresh); g.code != 200 {
		t.Fatalf("new session not usable: %d", g.code)
	}
	// A garbage or foreign cookie value on login is ignored, not an error.
	if r, _ := e.login("alice", alicePW, withToken(e.cookieName(), "garbage")); r.code != 200 {
		t.Fatalf("garbage cookie broke login: %d", r.code)
	}
}

func TestSessionInvalidatedByUserChanges(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	su := e.c.superConn(t, e.db)
	bob := e.mustLogin("bob", "bob correct horse battery")
	if _, err := su.Exec(context.Background(), `UPDATE sakuraops.users SET disabled = true WHERE username_norm = 'bob'`); err != nil {
		t.Fatal(err)
	}
	if g := e.sessionGET(bob); g.code != 401 {
		t.Fatalf("disabled user keeps a session: %d", g.code)
	}
	if _, err := su.Exec(context.Background(), `UPDATE sakuraops.users SET disabled = false WHERE username_norm = 'bob'`); err != nil {
		t.Fatal(err)
	}
	// Re-enabling does not resurrect... the revision did not change, so the session is valid
	// again; a revision bump (password or role change) must kill it.
	s2 := e.mustLogin("bob", "bob correct horse battery")
	if _, err := su.Exec(context.Background(), `UPDATE sakuraops.users SET revision = revision + 1 WHERE username_norm = 'bob'`); err != nil {
		t.Fatal(err)
	}
	if g := e.sessionGET(s2); g.code != 401 {
		t.Fatalf("session survived a user revision bump: %d", g.code)
	}
}

func TestCSRF(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	a := e.mustLogin("alice", alicePW)
	b := e.mustLogin("bob", "bob correct horse battery")
	cn := e.cookieName()
	post := func(s session, opts ...reqOpt) resp {
		return e.do("POST", "/api/v1/auth/logout", nil, append([]reqOpt{withToken(cn, s.token)}, opts...)...)
	}
	for name, r := range map[string]resp{
		"missing":       post(a),
		"empty":         post(a, withCSRF("")),
		"wrong":         post(a, withCSRF("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")),
		"other session": post(a, withCSRF(b.csrf)),
		"session token": post(a, withCSRF(a.token)),
		"truncated":     post(a, withCSRF(a.csrf[:20])),
		"padded":        post(a, withCSRF(a.csrf+"=")),
	} {
		if r.code != 403 || r.errCode() != "csrf_invalid" {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
		if strings.Contains(string(r.body), a.csrf) {
			t.Errorf("%s: response echoes the CSRF token", name)
		}
	}
	// Nothing was revoked by the refused attempts.
	if g := e.sessionGET(a); g.code != 200 {
		t.Fatalf("refused CSRF attempts revoked the session: %d", g.code)
	}
	// Without a session the answer is 401, not a CSRF verdict.
	if r := e.do("POST", "/api/v1/auth/logout", nil, withCSRF(a.csrf)); r.code != 401 {
		t.Fatalf("no cookie: %d", r.code)
	}
	if r := post(a, withCSRF(a.csrf)); r.code != 204 {
		t.Fatalf("valid csrf: %d", r.code)
	}
}

func TestOriginAndFetchMetadata(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	s := e.mustLogin("alice", alicePW)
	cn := e.cookieName()
	creds := map[string]string{"username": "alice", "password": alicePW}
	loginWith := func(opts ...reqOpt) resp { return e.do("POST", "/api/v1/auth/login", creds, opts...) }
	bad := map[string][]reqOpt{
		"cross origin":          {withHeader("Origin", "https://evil.example.test")},
		"same host other port":  {withHeader("Origin", publicOrigin+":8443")},
		"http downgrade":        {withHeader("Origin", "http://hub.example.test")},
		"suffix trick":          {withHeader("Origin", publicOrigin+".evil.test")},
		"null origin":           {withHeader("Origin", "null")},
		"trailing slash":        {withHeader("Origin", publicOrigin+"/")},
		"no origin no metadata": {withoutHeader("Origin")},
		"cross-site metadata":   {withHeader("Sec-Fetch-Site", "cross-site")},
		"same-site metadata":    {withHeader("Sec-Fetch-Site", "same-site")},
		"origin ok, none":       {withHeader("Sec-Fetch-Site", "none")},
	}
	for name, o := range bad {
		r := loginWith(o...)
		if r.code != 403 || r.errCode() != "origin_forbidden" {
			t.Errorf("login %s: %d %s", name, r.code, r.body)
		}
		if r.hdr.Get("Set-Cookie") != "" {
			t.Errorf("login %s set a cookie", name)
		}
		lo := e.do("POST", "/api/v1/auth/logout", nil, append([]reqOpt{withToken(cn, s.token), withCSRF(s.csrf)}, o...)...)
		if lo.code != 403 || lo.errCode() != "origin_forbidden" {
			t.Errorf("logout %s: %d %s", name, lo.code, lo.body)
		}
	}
	if g := e.sessionGET(s); g.code != 200 {
		t.Fatalf("refused cross-origin requests revoked the session: %d", g.code)
	}
	// A request without Origin is accepted only with explicit same-origin metadata.
	if r := loginWith(withoutHeader("Origin"), withHeader("Sec-Fetch-Site", "same-origin")); r.code != 200 {
		t.Fatalf("same-origin metadata without Origin: %d %s", r.code, r.body)
	}
	// Every unsafe method on any /api/ path is checked, including unknown paths and
	// future routes; reads are not.
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if r := e.do(m, "/api/v1/anything", nil, withHeader("Origin", "https://evil.example.test")); r.code != 403 {
			t.Errorf("%s unknown path cross-origin: %d", m, r.code)
		}
		if r := e.do(m, "/api/v1/anything", nil); r.code != 404 {
			t.Errorf("%s unknown path same-origin: %d", m, r.code)
		}
	}
	if r := e.do("GET", "/api/v1/anything", nil, withHeader("Origin", "https://evil.example.test")); r.code != 404 {
		t.Errorf("GET must not be origin-checked: %d", r.code)
	}
}

func TestLoginInputValidation(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	cases := map[string]struct {
		body string
		opts []reqOpt
		code int
	}{
		"not json":       {"nope", nil, 400},
		"unknown field":  {`{"username":"alice","password":"x","admin":true}`, nil, 400},
		"trailing data":  {`{"username":"alice","password":"x"} {}`, nil, 400},
		"empty username": {`{"username":"","password":"x"}`, nil, 400},
		"huge body":      {`{"username":"alice","password":"` + strings.Repeat("a", 20000) + `"}`, nil, 400},
		"form post":      {"username=alice&password=x", []reqOpt{withHeader("Content-Type", "application/x-www-form-urlencoded")}, 415},
		"text plain":     {`{"username":"alice","password":"x"}`, []reqOpt{withHeader("Content-Type", "text/plain")}, 415},
	}
	for name, c := range cases {
		if r := e.do("POST", "/api/v1/auth/login", c.body, c.opts...); r.code != c.code || r.hdr.Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := e.do("GET", "/api/v1/auth/login", nil); r.code != 405 || r.hdr.Get("Allow") != "POST" {
		t.Errorf("GET login: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/auth/session", nil); r.code != 401 || r.errCode() != "unauthenticated" {
		t.Errorf("session without cookie: %d %s", r.code, r.body)
	}
	if r := e.do("GET", "/api/v1/auth/session", nil, withToken(e.cookieName(), "short")); r.code != 401 {
		t.Errorf("session with malformed cookie: %d", r.code)
	}
	// The session cookie of the other mode's name is not accepted.
	s := e.mustLogin("alice", alicePW)
	if r := e.do("GET", "/api/v1/auth/session", nil, withToken("sakuraops_session", s.token)); r.code != 401 {
		t.Errorf("wrong cookie name accepted: %d", r.code)
	}
}

func TestProbesAndSPAStayPublic(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	for path, want := range map[string]int{"/healthz": 200, "/readyz": 200, "/": 200, "/hosts": 200} {
		if r := e.do("GET", path, nil); r.code != want {
			t.Errorf("GET %s: %d", path, r.code)
		}
	}
}

func TestAuditTrail(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	s := e.mustLogin("alice", alicePW)
	e.login("alice", "wrong password here")
	e.logout(s, s.csrf)
	rows, err := e.c.superConn(t, e.db).Query(context.Background(),
		`SELECT action, result, code, client_addr, request_id, actor_user_id IS NOT NULL FROM sakuraops.audit_events ORDER BY seq`)
	if err != nil {
		t.Fatal(describe(err))
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var a, r, c, addr, rid string
		var actor bool
		if err := rows.Scan(&a, &r, &c, &addr, &rid, &actor); err != nil {
			t.Fatal(err)
		}
		got = append(got, fmt.Sprintf("%s/%s/%s actor=%v", a, r, c, actor))
		if a != "auth.bootstrap" && (addr != "127.0.0.1" || rid == "") {
			t.Errorf("%s: client address %q request id %q", a, addr, rid)
		}
	}
	want := []string{"auth.bootstrap/success/ok actor=true", "auth.login/success/ok actor=true",
		"auth.login/failure/invalid_credentials actor=true", "auth.logout/success/ok actor=true"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("audit trail:\n got %v\nwant %v", got, want)
	}
}

func TestBootstrapServiceRefusesSecondRun(t *testing.T) {
	e := newAliceEnv(t, authOpts{})
	for _, u := range []string{"alice", "someone-else"} {
		if _, err := e.svc.Bootstrap(context.Background(), u, "another long password"); err == nil || err != auth.ErrUsersExist {
			t.Fatalf("second bootstrap %s: %v", u, err)
		}
	}
	// Concurrent bootstraps on an empty database: exactly one wins.
	db := migratedAuthDB(t, sharedPG)
	e2 := startAuthEnv(t, sharedPG, db, newClock(), authOpts{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var okN, existN int
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e2.svc.Bootstrap(context.Background(), fmt.Sprintf("admin%d", i), "a long enough password")
			mu.Lock()
			defer mu.Unlock()
			switch err {
			case nil:
				okN++
			case auth.ErrUsersExist:
				existN++
			default:
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	wg.Wait()
	if okN != 1 || existN != 5 || e2.count(`SELECT count(*) FROM sakuraops.users`) != 1 {
		t.Fatalf("concurrent bootstrap: %d ok, %d refused", okN, existN)
	}
	if _, err := e2.svc.Bootstrap(context.Background(), "x", "short"); err == nil {
		t.Fatal("policy not enforced")
	}
}

func TestBootstrapCLI(t *testing.T) {
	c := sharedPG
	db := migratedAuthDB(t, c)
	urlFile := writeDSNFile(t, c.appDSN(db))
	dir := t.TempDir()
	pwFile := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(p, mode)
		return p
	}
	good := "cli bootstrap password 1"
	run := func(args ...string) (int, string) {
		return runCmd(t, time.Minute, serverBin, append([]string{"admin", "bootstrap", "-database-url-file", urlFile}, args...)...)
	}
	users := func() int {
		var n int
		if err := c.superConn(t, db).QueryRow(context.Background(), `SELECT count(*) FROM sakuraops.users`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// stdin is /dev/null in runCmd: not a TTY.
	if code, out := run("-username", "alice"); code != 3 || !strings.Contains(out, "not a terminal") || users() != 0 {
		t.Fatalf("non-TTY without file: %d %s", code, out)
	}
	for name, mode := range map[string]os.FileMode{"group-readable": 0o640, "world-readable": 0o644, "group-writable": 0o620, "world-writable": 0o666} {
		p := pwFile("pw-"+name, good+"\n", mode)
		if code, out := run("-username", "alice", "-password-file", p); code != 3 || !strings.Contains(out, "too open") || users() != 0 {
			t.Fatalf("%s: %d %s", name, code, out)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(pwFile("real", good, 0o600), link); err != nil {
		t.Fatal(err)
	}
	if code, _ := run("-username", "alice", "-password-file", link); code != 3 || users() != 0 {
		t.Fatalf("symlinked password file accepted: %d", code)
	}
	if code, _ := run("-username", "alice", "-password-file", filepath.Join(dir, "missing")); code != 3 {
		t.Fatalf("missing file: %d", code)
	}
	if code, out := run("-username", "alice", "-password-file", pwFile("short", "short\n", 0o600)); code != 3 || !strings.Contains(out, "at least") {
		t.Fatalf("weak password: %d %s", code, out)
	}
	if code, _ := run("-username", "alice", "-password-file", pwFile("empty", "", 0o600)); code != 3 {
		t.Fatalf("empty file: %d", code)
	}
	if code, _ := run("-username", "not a name", "-password-file", pwFile("ok0", good, 0o600)); code != 2 {
		t.Fatalf("bad username: %d", code)
	}
	if code, _ := run("-password-file", pwFile("ok1", good, 0o600)); code != 2 {
		t.Fatalf("missing username: %d", code)
	}
	// The password must not be accepted from argv or env: unknown flag is a usage error.
	if code, out := run("-username", "alice", "-password", good); code != 2 || strings.Contains(out, good) {
		t.Fatalf("argv password: %d %s", code, out)
	}
	if users() != 0 {
		t.Fatal("a refused run created a user")
	}

	code, out := run("-username", "alice", "-password-file", pwFile("ok2", good+"\n", 0o600))
	if code != 0 || strings.Contains(out, good) || users() != 1 {
		t.Fatalf("bootstrap: %d %s", code, out)
	}
	var admin bool
	var hash string
	if err := c.superConn(t, db).QueryRow(context.Background(), `SELECT EXISTS (SELECT 1 FROM sakuraops.user_role_grants g WHERE g.user_id = u.id AND g.role = 'admin' AND g.effect = 'allow' AND g.group_id IS NULL AND g.revoked_at IS NULL), password_hash FROM sakuraops.users u WHERE username_norm = 'alice'`).Scan(&admin, &hash); err != nil || !admin || strings.Contains(hash, good) {
		t.Fatalf("admin row: %v %v", admin, err)
	}
	// Second run refuses, whatever the name, and leaves the first user untouched.
	for _, u := range []string{"alice", "carol"} {
		if code, out := run("-username", u, "-password-file", pwFile("ok3"+u, "another long password", 0o600)); code != 4 || !strings.Contains(out, "already exist") || users() != 1 {
			t.Fatalf("second bootstrap %s: %d %s", u, code, out)
		}
	}
	// The created user can sign in through the HTTP API.
	e := startAuthEnv(t, c, db, newClock(), authOpts{})
	if r, s := e.login("alice", good); r.code != 200 || s.token == "" {
		t.Fatalf("bootstrapped admin cannot log in: %d %s", r.code, r.body)
	}
	_ = fs.ErrNotExist
}

func TestServerRefusesInsecureCookiesOffLoopback(t *testing.T) {
	c := sharedPG
	db := migratedAuthDB(t, c)
	urlFile := writeDSNFile(t, c.appDSN(db))
	port := freePort(t)
	for name, args := range map[string][]string{
		"wildcard":            {"-listen", "0.0.0.0:" + port, "-public-origin", "http://127.0.0.1:" + port, "-insecure-dev-cookies"},
		"empty host":          {"-listen", ":" + port, "-public-origin", "http://127.0.0.1:" + port, "-insecure-dev-cookies"},
		"private address":     {"-listen", "10.0.0.5:" + port, "-public-origin", "http://127.0.0.1:" + port, "-insecure-dev-cookies"},
		"non-loopback origin": {"-listen", "127.0.0.1:" + port, "-public-origin", "http://hub.example.test", "-insecure-dev-cookies"},
		"https origin":        {"-listen", "127.0.0.1:" + port, "-public-origin", "https://127.0.0.1", "-insecure-dev-cookies"},
		"http without flag":   {"-listen", "127.0.0.1:" + port, "-public-origin", "http://127.0.0.1:" + port},
		"flag without origin": {"-listen", "127.0.0.1:" + port, "-insecure-dev-cookies"},
		"origin with path":    {"-listen", "127.0.0.1:" + port, "-public-origin", "https://hub.example.test/app"},
		"origin trailing /":   {"-listen", "127.0.0.1:" + port, "-public-origin", "https://hub.example.test/"},
	} {
		code, out := runCmd(t, 20*time.Second, serverBin, append(args, "-database-url-file", urlFile)...)
		if code != 1 || !strings.Contains(out, "server failed") {
			t.Errorf("%s: exit %d: %s", name, code, out)
		}
		if strings.Contains(out, c.appPW) {
			t.Errorf("%s: output contains the database password", name)
		}
	}
	// The allowed combination starts and serves the login endpoint.
	h := startHub(t, "-database-url-file", urlFile, "-public-origin", "http://127.0.0.1:"+port, "-insecure-dev-cookies")
	_ = h
}

func TestHubWithoutPublicOriginKeepsAuthOff(t *testing.T) {
	c := sharedPG
	db := migratedAuthDB(t, c)
	h := startHub(t, "-database-url-file", writeDSNFile(t, c.appDSN(db)))
	r := httpDo(t, h.base+"/api/v1/auth/session", "GET")
	if r.code != 503 || r.errCode() != "auth_not_configured" {
		t.Fatalf("%d %s", r.code, r.body)
	}
}
