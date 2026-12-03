//go:build integration

package integration

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
)

// Issue #99, migration 00027: the database role of the separate enrollment process. Three kinds of proof:
//
//   - TestEnrollRoleIsRefusedEverywhereElse: on a database that holds finished and open enrollments, the role is refused (42501) on
//     everything outside its job: other tables, other columns, other audit actions, other state transitions.
//   - TestEnrollRoleHoldsExactlyWhatTheFlowNeeds: every privilege it holds is NECESSARY (revoking it alone makes the flow fail, restoring
//     it makes the flow work again) and the table of privileges in the test is the whole catalogue of the role's table privileges.
//     Together with role_grants.golden the grants are exactly the job. The INVOKER guard functions it fires (00021, 00024) and the two
//     of 00027 run with these grants and nothing more: there is no SECURITY DEFINER function on its path.
//   - TestEnrollRoleFiresNoDefinerFunction: structural check of the same.

func (w *enrollWorld) enrollConn() *pgx.Conn { return mustConnect(w.e.t, w.e.c.enrollDSN(w.e.db)) }

func TestEnrollRoleIsRefusedEverywhereElse(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	ctx := context.Background()
	w.fullEnroll("lab-enr-role")
	// An issued invite and a pending one, for the transition cases.
	h2 := w.pendingHost("lab-enr-role2")
	inv2, _ := w.mustInvite(h2.Id)
	h3 := w.pendingHost("lab-enr-role3")
	inv3, tok3 := w.mustInvite(h3.Id)
	w.mustClaim(inv3.Id, tok3, newFakeAgent(t))
	// An invite that is merely CLAIMED (no attempt yet): the only thing the role may do with it is pending_verification.
	h4 := w.pendingHost("lab-enr-role4")
	inv4, _ := w.mustInvite(h4.Id)

	en := w.enrollConn()
	defer en.Close(ctx)
	if _, err := en.Exec(ctx, `UPDATE sakuraops.enrollment_invites SET state = 'claimed', claimed_at = now(), updated_at = now() WHERE id = '`+inv4.Id+`'`); err != nil {
		t.Fatalf("issued -> claimed is the role's own step: %s", describe(err))
	}
	refused := func(name, q string, args ...any) {
		t.Helper()
		if _, err := en.Exec(ctx, q, args...); err == nil {
			t.Errorf("%s: the enrollment role was allowed: %s", name, q)
		} else if pgCode(err) != "42501" {
			t.Errorf("%s: sqlstate %s, want 42501 (%s)", name, pgCode(err), describe(err))
		}
	}

	// Every other table of the schema: no read, no write, no truncate.
	var tables []string
	rows, err := e.c.superConn(t, e.db).Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'sakuraops' AND c.relkind IN ('r','p') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	if len(tables) < 30 {
		t.Fatalf("suspiciously few tables: %v", tables)
	}
	for _, tbl := range tables {
		switch tbl {
		case "enrollment_invites", "enrollment_attempts":
			continue // below, column by column
		case "agent_certificates":
			refused("read the whole of "+tbl, `SELECT count(*) FROM sakuraops.`+tbl+` WHERE host_id IS NOT NULL`)
		case "audit_events":
			refused("read "+tbl, `SELECT count(*) FROM sakuraops.`+tbl)
		default:
			refused("read "+tbl, `SELECT count(*) FROM sakuraops.`+tbl)
			refused("delete from "+tbl, `DELETE FROM sakuraops.`+tbl)
		}
		refused("truncate "+tbl, `TRUNCATE sakuraops.`+tbl)
	}

	for name, q := range map[string]string{
		"the signer journal":   `SELECT count(*) FROM sakuraops.signer_journal`,
		"signer journal write": `DELETE FROM sakuraops.signer_journal`,
		"commands":             `SELECT count(*) FROM sakuraops.commands`,
		"commands write":       `UPDATE sakuraops.commands SET status = 'cancelled'`,
		"users":                `SELECT password_hash FROM sakuraops.users`,
		"users write":          `UPDATE sakuraops.users SET disabled = true`,
		"sessions":             `SELECT count(*) FROM sakuraops.sessions`,
		"hosts read":           `SELECT id FROM sakuraops.hosts`,
		"hosts insert":         `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('Lab-X', 'lab-x', 'lab', 'pending')`,
		"hosts update state":   `UPDATE sakuraops.hosts SET state = 'active'`,
		"hosts update alias":   `UPDATE sakuraops.hosts SET alias = alias`,
		"identities read":      `SELECT id FROM sakuraops.agent_identities`,
		"identity revoke":      `UPDATE sakuraops.agent_identities SET state = 'revoked'`,
		"connections write":    `UPDATE sakuraops.agent_connections SET epoch = epoch + 1`,
		"certificate insert":   `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial) VALUES ('x', 'y')`,
		"certificate revoke":   `UPDATE sakuraops.agent_certificates SET revoked_at = now()`,
		"certificate host":     `SELECT host_id FROM sakuraops.agent_certificates`,
		"certificate issued":   `SELECT issued_at FROM sakuraops.agent_certificates`,
		"certificate reason":   `SELECT revoked_reason FROM sakuraops.agent_certificates`,
		"audit update":         `UPDATE sakuraops.audit_events SET code = 'x'`,
		"audit delete":         `DELETE FROM sakuraops.audit_events`,
		"settings":             `UPDATE sakuraops.instance_settings SET instance_name = 'x'`,
		"the migration table":  `SELECT count(*) FROM sakuraops.goose_db_version`,
		"schema_version":       `SELECT sakuraops.schema_version()`,
		"create in the schema": `CREATE TABLE sakuraops.enr_x (i int)`,
		"create in public":     `CREATE TABLE public.enr_x (i int)`,
		"become the migrator":  `SET ROLE sakuraops_migrator`,
		"become the hub":       `SET ROLE sakuraops_app`,
		"password hashes":      `SELECT rolpassword FROM pg_authid`,
		"the view of results":  `SELECT count(*) FROM sakuraops.command_results`,
		"grant itself":         `GRANT SELECT ON sakuraops.users TO sakuraops_enroll`,
	} {
		refused(name, q)
	}

	// The enrollment tables, column by column: what is outside the grants.
	for name, q := range map[string]string{
		"invite insert":           `INSERT INTO sakuraops.enrollment_invites (host_id, token_hash, created_at, created_by, expires_at, updated_at) SELECT host_id, token_hash, created_at, created_by, expires_at, updated_at FROM sakuraops.enrollment_invites LIMIT 1`,
		"invite delete":           `DELETE FROM sakuraops.enrollment_invites`,
		"invite approved_by":      `UPDATE sakuraops.enrollment_invites SET approved_by = created_by`,
		"invite approved_at":      `UPDATE sakuraops.enrollment_invites SET approved_at = now()`,
		"invite agent_id":         `UPDATE sakuraops.enrollment_invites SET agent_id = gen_random_uuid()`,
		"invite activated_at":     `UPDATE sakuraops.enrollment_invites SET activated_at = now()`,
		"invite mismatches":       `UPDATE sakuraops.enrollment_invites SET mismatches = mismatches + 1`,
		"invite closed_by":        `UPDATE sakuraops.enrollment_invites SET closed_by = created_by`,
		"invite token_hash":       `UPDATE sakuraops.enrollment_invites SET token_hash = sha256('x'::bytea)`,
		"invite expires_at":       `UPDATE sakuraops.enrollment_invites SET expires_at = expires_at + interval '1 hour'`,
		"invite host_id":          `UPDATE sakuraops.enrollment_invites SET host_id = host_id`,
		"invite created_by":       `UPDATE sakuraops.enrollment_invites SET created_by = created_by`,
		"attempt delete":          `DELETE FROM sakuraops.enrollment_attempts`,
		"attempt insert nonce":    `INSERT INTO sakuraops.enrollment_attempts (invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint, nonce_hash) SELECT invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint, nonce_hash FROM sakuraops.enrollment_attempts LIMIT 1`,
		"attempt insert cert":     `INSERT INTO sakuraops.enrollment_attempts (invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint, cert_serial) SELECT invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint, cert_serial FROM sakuraops.enrollment_attempts LIMIT 1`,
		"attempt csr":             `UPDATE sakuraops.enrollment_attempts SET csr_pem = csr_pem`,
		"attempt key":             `UPDATE sakuraops.enrollment_attempts SET key_fingerprint = key_fingerprint`,
		"attempt credential":      `UPDATE sakuraops.enrollment_attempts SET credential_hash = credential_hash`,
		"attempt credential time": `UPDATE sakuraops.enrollment_attempts SET credential_expires_at = credential_expires_at + interval '1 hour'`,
		"attempt source":          `UPDATE sakuraops.enrollment_attempts SET source_addr = ''`,
		"audit with actor":        `INSERT INTO sakuraops.audit_events (occurred_at, actor_user_id, action, result, code) VALUES (now(), NULL, 'enrollment.claim', 'success', 'ok')`,
		"audit with target":       `INSERT INTO sakuraops.audit_events (occurred_at, target_user_id, action, result, code) VALUES (now(), NULL, 'enrollment.claim', 'success', 'ok')`,
	} {
		refused(name, q)
	}

	// Values a column grant cannot restrict: the two enrollment guards of 00027 refuse them (42501) for this role only.
	// The details an action defines (internal/store/enrollment_agent.go): the keys are exactly these.
	keys := map[string]string{
		"enrollment.claim":      `{"attempt_id":"a","enrollment_id":"e","host_id":"h","key_fingerprint":"f"}`,
		"agent.cert_issue":      `{"agent_id":"a","enrollment_id":"e","host_id":"h","issuer_key_id":"i","serial":"s"}`,
		"enrollment.cert_fetch": `{"agent_id":"a","attempt_id":"t","delivery":"first","enrollment_id":"e","host_id":"h","serial":"s"}`,
		"enrollment.expire":     `{"enrollment_id":"e","from_state":"issued","host_id":"h"}`,
	}
	audit := func(action string) string {
		d := keys[action]
		if d == "" {
			d = "{}"
		}
		return `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, details) VALUES (now(), '` + action + `', 'success', 'ok', '` + d + `')`
	}
	for _, a := range []string{"auth.login", "auth.bootstrap", "role.grant", "user.create", "token.create", "authz.denied", "audit.prune", "agent.revoke", "agent.identity_create",
		"host.create", "enrollment.approve", "enrollment.revoke", "enrollment.reject", "enrollment.activate", "enrollment.create", "run.create"} {
		refused("audit action "+a, audit(a))
	}
	for _, a := range []string{"enrollment.claim", "agent.cert_issue", "enrollment.cert_fetch", "enrollment.expire"} {
		if _, err := en.Exec(ctx, audit(a)); err != nil {
			t.Errorf("audit action %s must be allowed: %s", a, describe(err))
		}
	}
	// Review F4: inside the four actions the row is still bound to what the action defines.
	row := func(action, result, code, details string) string {
		return `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, details) VALUES (now(), '` + action + `', '` + result + `', '` + code + `', '` + details + `')`
	}
	refused("claim without details", row("enrollment.claim", "success", "ok", "{}"))
	refused("claim with an extra key", row("enrollment.claim", "success", "ok", `{"attempt_id":"a","enrollment_id":"e","host_id":"h","key_fingerprint":"f","note":"x"}`))
	refused("claim with a missing key", row("enrollment.claim", "success", "ok", `{"attempt_id":"a","enrollment_id":"e","host_id":"h"}`))
	refused("expire with the keys of a claim", row("enrollment.expire", "success", "ok", keys["enrollment.claim"]))
	refused("a failure row", row("enrollment.claim", "failure", "ok", keys["enrollment.claim"]))
	refused("another code", row("enrollment.claim", "success", "forged", keys["enrollment.claim"]))
	if _, err := en.Exec(ctx, row("enrollment.claim", "success", "ok", `[1]`)); err == nil {
		t.Error("an array as details was accepted")
	}
	// The writer's clock is not trusted: a back-dated or future-dated row is stamped with the database's own time.
	for _, ts := range []string{`now() - interval '40 days'`, `now() + interval '40 days'`} {
		if _, err := en.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code, details) VALUES (`+ts+`, 'enrollment.claim', 'success', 'ok', '`+keys["enrollment.claim"]+`')`); err != nil {
			t.Fatalf("%s: %s", ts, describe(err))
		}
		var skew float64
		if err := e.c.superConn(t, e.db).QueryRow(ctx, `SELECT abs(extract(epoch FROM now() - occurred_at)) FROM sakuraops.audit_events ORDER BY seq DESC LIMIT 1`).Scan(&skew); err != nil || skew > 30 {
			t.Errorf("a writer-supplied time (%s) was kept: skew %.0f s (%v)", ts, skew, err)
		}
	}
	// The same actions are not restricted for the hub's role: the guard is for the enrollment role only.
	app := mustConnect(t, e.c.appDSN(e.db))
	defer app.Close(ctx)
	if _, err := app.Exec(ctx, audit("auth.login")); err != nil {
		t.Errorf("the hub's role must be unaffected by the enrollment audit guard: %s", describe(err))
	}

	// State transitions that pass the column grant (state, closed_at, closed_reason are granted) but are not the claim.
	for name, q := range map[string]string{
		"approve":                           `UPDATE sakuraops.enrollment_invites SET state = 'approved', updated_at = now() WHERE id = '` + inv3.Id + `'`,
		"reject":                            `UPDATE sakuraops.enrollment_invites SET state = 'rejected', closed_at = now(), closed_reason = 'fingerprint_mismatch', updated_at = now() WHERE id = '` + inv3.Id + `'`,
		"revoke a pending invite":           `UPDATE sakuraops.enrollment_invites SET state = 'revoked', closed_at = now(), closed_reason = 'host_retired', updated_at = now() WHERE id = '` + inv3.Id + `'`,
		"revoke an issued invite":           `UPDATE sakuraops.enrollment_invites SET state = 'revoked', closed_at = now(), closed_reason = 'identity_revoked', updated_at = now() WHERE id = '` + inv2.Id + `'`,
		"activate":                          `UPDATE sakuraops.enrollment_invites SET state = 'active', updated_at = now() WHERE id = '` + inv3.Id + `'`,
		"claim twice":                       `UPDATE sakuraops.enrollment_invites SET state = 'claimed', claimed_at = now(), updated_at = now() WHERE id = '` + inv3.Id + `'`,
		"back to issued":                    `UPDATE sakuraops.enrollment_invites SET state = 'issued', updated_at = now() WHERE id = '` + inv3.Id + `'`,
		"expire a pending invite":           `UPDATE sakuraops.enrollment_invites SET state = 'expired', closed_at = now(), closed_reason = 'expired', updated_at = now() WHERE id = '` + inv3.Id + `'`,
		"claimed -> revoked (host_retired)": `UPDATE sakuraops.enrollment_invites SET state = 'revoked', closed_at = now(), closed_reason = 'host_retired', updated_at = now() WHERE id = '` + inv4.Id + `'`,
		"claimed -> revoked (identity)":     `UPDATE sakuraops.enrollment_invites SET state = 'revoked', closed_at = now(), closed_reason = 'identity_revoked', updated_at = now() WHERE id = '` + inv4.Id + `'`,
		"claimed -> rejected":               `UPDATE sakuraops.enrollment_invites SET state = 'rejected', closed_at = now(), closed_reason = 'fingerprint_mismatch', mismatches = 0, updated_at = now() WHERE id = '` + inv4.Id + `'`,
		"claimed -> expired":                `UPDATE sakuraops.enrollment_invites SET state = 'expired', closed_at = now(), closed_reason = 'expired', updated_at = now() WHERE id = '` + inv4.Id + `'`,
		"claimed -> approved":               `UPDATE sakuraops.enrollment_invites SET state = 'approved', updated_at = now() WHERE id = '` + inv4.Id + `'`,
		"claimed -> issued":                 `UPDATE sakuraops.enrollment_invites SET state = 'issued', updated_at = now() WHERE id = '` + inv4.Id + `'`,
		"pending -> claimed":                `UPDATE sakuraops.enrollment_invites SET state = 'claimed', updated_at = now() WHERE id = '` + inv3.Id + `'`,
		"issued -> pending (skips claim)":   `UPDATE sakuraops.enrollment_invites SET state = 'pending_verification', updated_at = now() WHERE id = '` + inv2.Id + `'`,
		"touch without a change":            `UPDATE sakuraops.enrollment_invites SET updated_at = now() WHERE id = '` + inv2.Id + `'`,
	} {
		refused(name, q)
	}
	if s := w.state(inv2.Id); s != "issued" {
		t.Errorf("the refused statements changed an invite: %s", s)
	}
	if s := w.state(inv3.Id); s != "pending_verification" {
		t.Errorf("the refused statements changed an invite: %s", s)
	}
	if s := w.state(inv4.Id); s != "claimed" {
		t.Errorf("the refused statements changed a claimed invite: %s", s)
	}

	// Review F5: resource limits of the role and large objects.
	var lim int
	var cfg string
	if err := e.c.superConn(t, e.db).QueryRow(ctx, `SELECT rolconnlimit, coalesce(array_to_string(rolconfig, ';'), '') FROM pg_roles WHERE rolname = 'sakuraops_enroll'`).Scan(&lim, &cfg); err != nil {
		t.Fatal(err)
	}
	if lim != 16 || !strings.Contains(cfg, "statement_timeout=15s") || !strings.Contains(cfg, "idle_in_transaction_session_timeout=30s") {
		t.Errorf("the enrollment role's limits: connection limit %d, config %q", lim, cfg)
	}
	refused("create a large object", `SELECT lo_create(0)`)
	refused("create a large object (lo_creat)", `SELECT lo_creat(-1)`)
	refused("create a large object (lo_from_bytea)", `SELECT lo_from_bytea(0, 'x'::bytea)`)
	for _, role := range []string{"sakuraops_app", "sakuraops_signer", "sakuraops_issuer", "sakuraops_gateway", "sakuraops_worker"} {
		var ok bool
		if err := e.c.superConn(t, e.db).QueryRow(ctx, `SELECT has_function_privilege($1, 'pg_catalog.lo_create(oid)', 'EXECUTE')`, role).Scan(&ok); err != nil || ok {
			t.Errorf("%s can still create large objects (%v)", role, err)
		}
	}
}

// What the role holds, as catalogue lines "table privilege column|*" (* = all columns).
func enrollGrantSet(t *testing.T, w *enrollWorld) []string {
	t.Helper()
	ctx := context.Background()
	rows, err := w.e.c.superConn(t, w.e.db).Query(ctx, `
SELECT g.table_name, g.privilege_type, g.column_name,
       (SELECT count(*) FROM information_schema.columns c WHERE c.table_schema = g.table_schema AND c.table_name = g.table_name) AS ncols
FROM information_schema.column_privileges g
WHERE g.grantee = 'sakuraops_enroll' AND g.table_schema = 'sakuraops'
ORDER BY 1, 2, 3`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type key struct{ tbl, priv string }
	cols := map[key][]string{}
	ncols := map[string]int{}
	for rows.Next() {
		var tbl, priv, col string
		var n int
		if err := rows.Scan(&tbl, &priv, &col, &n); err != nil {
			t.Fatal(err)
		}
		cols[key{tbl, priv}] = append(cols[key{tbl, priv}], col)
		ncols[tbl] = n
	}
	var out []string
	for k, c := range cols {
		if len(c) == ncols[k.tbl] {
			out = append(out, k.tbl+" "+k.priv+" *")
			continue
		}
		for _, x := range c {
			out = append(out, k.tbl+" "+k.priv+" "+x)
		}
	}
	sort.Strings(out)
	return out
}

type enrollPriv struct {
	line           string // catalogue line
	revoke, regive string
	stage          string // claim, expire, challenge, fetch
}

func enrollPrivileges() []enrollPriv {
	var out []enrollPriv
	add := func(tbl, priv, col, stage string) {
		p := enrollPriv{line: tbl + " " + priv + " " + col, stage: stage}
		if col == "*" {
			p.revoke = `REVOKE ` + priv + ` ON sakuraops.` + tbl + ` FROM sakuraops_enroll`
			p.regive = `GRANT ` + priv + ` ON sakuraops.` + tbl + ` TO sakuraops_enroll`
		} else {
			p.revoke = `REVOKE ` + priv + ` (` + col + `) ON sakuraops.` + tbl + ` FROM sakuraops_enroll`
			p.regive = `GRANT ` + priv + ` (` + col + `) ON sakuraops.` + tbl + ` TO sakuraops_enroll`
		}
		out = append(out, p)
	}
	add("enrollment_invites", "SELECT", "*", "claim")
	for _, c := range []string{"state", "claimed_at", "pending_at", "updated_at"} {
		add("enrollment_invites", "UPDATE", c, "claim")
	}
	for _, c := range []string{"closed_at", "closed_reason"} {
		add("enrollment_invites", "UPDATE", c, "expire")
	}
	add("enrollment_attempts", "SELECT", "*", "claim")
	for _, c := range []string{"invite_id", "host_id", "credential_hash", "created_at", "credential_expires_at", "csr_pem", "key_fingerprint", "source_addr"} {
		add("enrollment_attempts", "INSERT", c, "claim")
	}
	for _, c := range []string{"nonce_hash", "nonce_expires_at"} {
		add("enrollment_attempts", "UPDATE", c, "challenge")
	}
	for _, c := range []string{"cert_issuer_key_id", "cert_serial", "cert_issued_at"} {
		add("enrollment_attempts", "UPDATE", c, "fetch")
	}
	for _, c := range []string{"agent_id", "key_fingerprint", "issuer_key_id", "serial", "not_before", "not_after", "cert_der", "revoked_at"} {
		add("agent_certificates", "SELECT", c, "fetch")
	}
	for _, c := range []string{"occurred_at", "action", "result", "code", "client_addr", "request_id", "details"} {
		add("audit_events", "INSERT", c, "claim")
	}
	return out
}

// stageRun builds the state a stage starts from (fresh host and invite) and returns the step that touches the database through the
// enrollment process's code path, plus what a success looks like.
func (w *enrollWorld) stageRun(su *pgx.Conn, stage, alias string) (step func() (ok bool, detail string), done func() string) {
	t := w.e.t
	h := w.pendingHost(alias)
	var inv, tok = w.mustInvite(h.Id)
	ag := newFakeAgent(t)
	switch stage {
	case "claim":
		return func() (bool, string) {
				r := w.claim(inv.Id, tok, ag)
				return r.code == 201, string(r.body)
			}, func() string {
				return scalarOn(t, su, `SELECT state FROM sakuraops.enrollment_invites WHERE id = $1`, inv.Id)
			}
	case "expire":
		w.travel(30 * time.Minute) // the claim deadline (15 minutes) has passed
		return func() (bool, string) {
				r := w.claim(inv.Id, tok, ag)
				return r.code == 410, string(r.body) // the invite is expired: the process closes it
			}, func() string {
				return scalarOn(t, su, `SELECT state FROM sakuraops.enrollment_invites WHERE id = $1`, inv.Id)
			}
	}
	att := w.mustClaim(inv.Id, tok, ag)
	w.reauth()
	if r := w.approve(inv.Id, ag.fp); r.code != 200 {
		t.Fatalf("approve: %d %s", r.code, r.body)
	}
	switch stage {
	case "challenge":
		return func() (bool, string) {
				r := w.status(att.AttemptId, att.AttemptCredential)
				return r.code == 200 && strings.Contains(string(r.body), `"nonce"`), string(r.body)
			}, func() string {
				return scalarOn(t, su, `SELECT (nonce_hash IS NOT NULL)::text FROM sakuraops.enrollment_attempts WHERE id = $1`, att.AttemptId)
			}
	case "fetch":
		return func() (bool, string) {
				n := w.challenge(att.AttemptId, att.AttemptCredential)
				r := w.fetch(att.AttemptId, att.AttemptCredential, n, ag.sign(att.AttemptId, n, ag.key))
				return r.code == 200, string(r.body)
			}, func() string {
				return scalarOn(t, su, `SELECT (cert_serial IS NOT NULL)::text FROM sakuraops.enrollment_attempts WHERE id = $1`, att.AttemptId)
			}
	}
	t.Fatalf("unknown stage %s", stage)
	return nil, nil
}

func scalarOn(t testing.TB, c *pgx.Conn, q string, args ...any) string {
	t.Helper()
	var s string
	if err := c.QueryRow(context.Background(), q, args...).Scan(&s); err != nil {
		t.Fatalf("%s: %s", q, describe(err))
	}
	return s
}

func TestEnrollRoleHoldsExactlyWhatTheFlowNeeds(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	ctx := context.Background()
	su := w.e.c.superConn(t, w.e.db)
	mustSU := func(q string) {
		t.Helper()
		if _, err := su.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %s", q, describe(err))
		}
	}
	privs := enrollPrivileges()

	// The table above is the whole catalogue of the role's table privileges (the golden file pins the same, per column).
	have := enrollGrantSet(t, w)
	var want []string
	for _, p := range privs {
		want = append(want, p.line)
	}
	sort.Strings(want)
	if strings.Join(have, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the privileges of sakuraops_enroll differ from the ones this test proves necessary:\nhave:\n%s\nwant:\n%s", strings.Join(have, "\n"), strings.Join(want, "\n"))
	}

	// Control: with every grant in place each stage works.
	for _, stage := range []string{"claim", "expire", "challenge", "fetch"} {
		step, _ := w.stageRun(su, stage, "lab-enr-ctl-"+stage)
		if ok, d := step(); !ok {
			t.Fatalf("stage %s fails with the full grants: %s", stage, d)
		}
	}

	// Each privilege alone is necessary: without it its stage fails (and changes nothing), with it restored the stage works again.
	for i, p := range privs {
		mustSU(p.revoke)
		step, done := w.stageRun(su, p.stage, "lab-enr-"+p.stage+"-"+string(rune('a'+i/26))+string(rune('a'+i%26)))
		before := done()
		ok, detail := step()
		after := done()
		mustSU(p.regive)
		if ok {
			t.Errorf("%s: the stage %s still works without %q", p.line, p.stage, p.revoke)
			continue
		}
		if after != before {
			t.Errorf("%s: the failed %s stage changed state %q -> %q", p.line, p.stage, before, after)
		}
		if strings.Contains(detail, "sakuraops") || strings.Contains(detail, "SQLSTATE") || strings.Contains(detail, "permission") {
			t.Errorf("%s: the answer to the host leaks database detail: %s", p.line, detail)
		}
		if ok, d := step(); !ok {
			t.Errorf("%s: the stage %s does not work again after %q: %s", p.line, p.stage, p.regive, d)
		}
	}
}

// The role fires triggers on three tables (invites, attempts, audit_events). All their functions are SECURITY INVOKER with a pinned
// search_path; the one DEFINER function of the enrollment (activation, 00021) is on agent_connections, which this role cannot write.
func TestEnrollRoleFiresNoDefinerFunction(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	ctx := context.Background()
	su := w.e.c.superConn(t, w.e.db)
	rows, err := su.Query(ctx, `SELECT c.relname, t.tgname, p.proname, p.prosecdef, coalesce(array_to_string(p.proconfig, ';'), '')
		FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'sakuraops' AND NOT t.tgisinternal
		  AND c.relname IN ('enrollment_invites', 'enrollment_attempts', 'audit_events') ORDER BY 1, 2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var rel, trg, fn, cfg string
		var def bool
		if err := rows.Scan(&rel, &trg, &fn, &def, &cfg); err != nil {
			t.Fatal(err)
		}
		seen[fn] = true
		if def {
			t.Errorf("trigger %s on %s runs %s as SECURITY DEFINER: the enrollment role fires it", trg, rel, fn)
		}
		if fn != "audit_events_retention_guard" && fn != "append_only_guard" && !strings.Contains(cfg, "search_path=sakuraops, pg_catalog") {
			t.Errorf("%s: search_path is not pinned: %q", fn, cfg)
		}
	}
	for _, fn := range []string{"enrollment_invites_guard", "enrollment_attempts_guard", "enrollment_invites_enroll_guard", "audit_events_enroll_guard"} {
		if !seen[fn] {
			t.Errorf("trigger function %s is not on the enrollment tables: the test is out of date", fn)
		}
	}
	// The DEFINER trigger exists on agent_connections only, and the role has no grant there.
	var n int
	if err := su.QueryRow(ctx, `SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid JOIN pg_class c ON c.oid = t.tgrelid
		WHERE p.prosecdef AND p.proname = 'enrollment_on_connection' AND c.relname = 'agent_connections'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("enrollment_on_connection: %d %v", n, err)
	}
}

// A database at 00026 (with data) upgrades to 00027 by applying only 00027: the role gains exactly the grants and the two guard
// triggers, the data is untouched and a second run is a no-op. Before it the role could not even read the enrollment tables.
func TestMigration00027Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 26)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	for _, q := range []string{
		`INSERT INTO sakuraops.users (username, username_norm) VALUES ('Up', 'up')`,
		`INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('Lab-Up', 'lab-up', 'lab', 'pending')`,
		`INSERT INTO sakuraops.enrollment_invites (host_id, token_hash, created_at, created_by, expires_at, updated_at)
			SELECT h.id, sha256('up'::bytea), now(), u.id, now() + interval '10 minutes', now() FROM sakuraops.hosts h, sakuraops.users u`,
	} {
		if _, err := su.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %s", q, describe(err))
		}
	}
	can := func(priv, tbl string) bool {
		var ok bool
		if err := su.QueryRow(ctx, `SELECT has_table_privilege('sakuraops_enroll', 'sakuraops.`+tbl+`', $1)`, priv).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if can("SELECT", "enrollment_invites") || can("SELECT", "enrollment_attempts") || can("INSERT", "audit_events") {
		t.Fatal("the enrollment role has privileges before 00027")
	}
	var n int
	if err := su.QueryRow(ctx, `SELECT count(*) FROM pg_proc WHERE proname IN ('audit_events_enroll_guard', 'enrollment_invites_enroll_guard')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the guard functions exist before 00027: %d %v", n, err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 27)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 27 {
		t.Fatalf("the upgrade must apply only 00027: %v %v", applied, err)
	}
	if !can("SELECT", "enrollment_invites") || !can("SELECT", "enrollment_attempts") || can("INSERT", "enrollment_invites") || can("UPDATE", "hosts") || can("SELECT", "hosts") || can("SELECT", "users") {
		t.Fatal("the grants of 00027 are not what the design says")
	}
	if err := su.QueryRow(ctx, `SELECT count(*) FROM pg_trigger WHERE tgname IN ('audit_events_enroll_guard', 'enrollment_invites_enroll_guard') AND NOT tgisinternal`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("guard triggers after 00027: %d %v", n, err)
	}
	en := mustConnect(t, c.enrollDSN(db))
	if err := en.QueryRow(ctx, `SELECT count(*) FROM sakuraops.enrollment_invites`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("the data of the old schema after the upgrade: %d %v", n, err)
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 27)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// 00027 refuses to run on a cluster whose bootstrap predates the enroll role (the UPGRADE STEP: re-run db/bootstrap/roles.sql first),
// introduces no SECURITY DEFINER function and grants nothing to another role.
func TestMigration00027Text(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, "db", "migrations", "00027_enroll_role.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"role sakuraops_enroll does not exist: run db/bootstrap/roles.sql", "ERRCODE = 'undefined_object'"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("00027 lacks %q", want)
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "--") {
			continue
		}
		if strings.Contains(strings.ToUpper(line), "SECURITY DEFINER") {
			t.Errorf("00027 introduces a SECURITY DEFINER function: %s", line)
		}
		for _, other := range []string{"sakuraops_app", "sakuraops_gateway", "sakuraops_issuer", "sakuraops_signer", "sakuraops_worker", "PUBLIC"} {
			if strings.Contains(line, "GRANT") && strings.Contains(line, other) {
				t.Errorf("00027 grants to %s: %s", other, line)
			}
		}
	}
}
