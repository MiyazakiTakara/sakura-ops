//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/db/migrations"
	"github.com/MiyazakiTakara/sakura-ops/internal/passwd"
)

const (
	bobPW   = "bob correct horse battery"
	carolPW = "carol correct horse battery"
)

// migrationsUpTo returns the embedded migrations with a version of at most n.
func migrationsUpTo(t testing.TB, n int) fstest.MapFS {
	t.Helper()
	out := fstest.MapFS{}
	entries, err := fs.ReadDir(migrations.FS(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if len(e.Name()) < 5 {
			continue
		}
		if v, err := strconv.Atoi(e.Name()[:5]); err != nil || v > n {
			continue
		}
		b, err := fs.ReadFile(migrations.FS(), e.Name())
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = &fstest.MapFile{Data: b}
	}
	return out
}

func decode[T any](t testing.TB, r resp) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(r.body, &v); err != nil {
		t.Fatalf("decode %q: %v", r.body, err)
	}
	return v
}

// as sends an authenticated request with the session cookie and CSRF token.
func (e *authEnv) as(s session, method, path string, body any, opts ...reqOpt) resp {
	e.t.Helper()
	return e.do(method, path, body, append([]reqOpt{withToken(e.cookieName(), s.token), withCSRF(s.csrf)}, opts...)...)
}

func (e *authEnv) reauth(s session, pw string) resp {
	e.t.Helper()
	return e.as(s, "POST", "/api/v1/auth/reauth", map[string]string{"password": pw})
}

// adminSession is alice, signed in and freshly re-confirmed.
func (e *authEnv) adminSession() session {
	e.t.Helper()
	s := e.mustLogin("alice", alicePW)
	if r := e.reauth(s, alicePW); r.code != 200 {
		e.t.Fatalf("reauth: %d %s", r.code, r.body)
	}
	return s
}

func (e *authEnv) userID(name string) string {
	e.t.Helper()
	var id string
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(),
		`SELECT id::text FROM sakuraops.users WHERE username_norm = lower($1)`, name).Scan(&id); err != nil {
		e.t.Fatalf("user %s: %v", name, err)
	}
	return id
}

// superGroup creates a group directly (no API) and returns its id.
func (e *authEnv) superGroup(name string) string {
	e.t.Helper()
	var id string
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(),
		`INSERT INTO sakuraops.host_groups (name, name_norm) VALUES ($1, lower($1)) RETURNING id::text`, name).Scan(&id); err != nil {
		e.t.Fatalf("group %s: %s", name, describe(err))
	}
	return id
}

// give inserts a grant directly (effect allow or deny; groupID "" is global) and bumps the revision as the API does.
func (e *authEnv) give(user, role, effect, groupID string) {
	e.t.Helper()
	su := e.c.superConn(e.t, e.db)
	var gid any
	if groupID != "" {
		gid = groupID
	}
	if _, err := su.Exec(context.Background(),
		`INSERT INTO sakuraops.user_role_grants (user_id, role, effect, group_id) SELECT id, $2, $3, $4::uuid FROM sakuraops.users WHERE username_norm = lower($1)`,
		user, role, effect, gid); err != nil {
		e.t.Fatalf("give %s %s: %s", user, role, describe(err))
	}
	if _, err := su.Exec(context.Background(), `UPDATE sakuraops.users SET revision = revision + 1 WHERE username_norm = lower($1)`, user); err != nil {
		e.t.Fatal(err)
	}
}

func (e *authEnv) revision(name string) int64 {
	e.t.Helper()
	var n int64
	if err := e.c.superConn(e.t, e.db).QueryRow(context.Background(), `SELECT revision FROM sakuraops.users WHERE username_norm = lower($1)`, name).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

type auditRow struct {
	Action, Result, Code, Target, Details string
	Actor                                 string
}

// audit returns the audit rows for the given actions in order.
func (e *authEnv) audit(actions ...string) []auditRow {
	e.t.Helper()
	rows, err := e.c.superConn(e.t, e.db).Query(context.Background(),
		`SELECT action, result, code, COALESCE(target_user_id::text, ''), details::text, COALESCE(actor_user_id::text, '')
		   FROM sakuraops.audit_events WHERE action = ANY($1) ORDER BY seq`, actions)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		if err := rows.Scan(&r.Action, &r.Result, &r.Code, &r.Target, &r.Details, &r.Actor); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// denials is the exact number of refused requests: individual authz.denied rows plus the counters of the buckets.
func (e *authEnv) denials() int {
	e.t.Helper()
	return e.count(`SELECT (SELECT count(*) FROM sakuraops.audit_events WHERE action = 'authz.denied')
	     + (SELECT COALESCE(sum(count), 0) FROM sakuraops.audit_denied_buckets WHERE action = 'authz.denied' OR kind = 'suppressed')`)
}

// countedDenial is the number of refusals counted (audit_denied_buckets) for an action and code.
func (e *authEnv) countedDenial(action, code string) int {
	e.t.Helper()
	return e.count(`SELECT COALESCE(sum(count), 0) FROM sakuraops.audit_denied_buckets WHERE action = $1 AND code = $2`, action, code)
}

func hasAudit(rows []auditRow, action, result, code string) bool {
	for _, r := range rows {
		if r.Action == action && r.Result == result && r.Code == code {
			return true
		}
	}
	return false
}

// rbacEnv: alice (global admin), bob and carol without roles.
func newRBACEnv(t *testing.T, o authOpts) *authEnv {
	t.Helper()
	e := newAliceEnv(t, o)
	e.addUser("carol", carolPW, false)
	return e
}

func (e *authEnv) advance(d time.Duration) { e.clock.Advance(d) }

func hasAll(s string, subs ...string) bool {
	for _, x := range subs {
		if !strings.Contains(s, x) {
			return false
		}
	}
	return true
}

func newTestHasher(t testing.TB) (*passwd.Hasher, error) {
	t.Helper()
	h, err := passwd.NewHasher(fastParams(), 2)
	if err != nil {
		t.Fatal(err)
	}
	return h, nil
}
