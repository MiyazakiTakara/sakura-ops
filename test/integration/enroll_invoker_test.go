//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
)

var enrollTriggerFuncs = []struct {
	sig        string
	definerNow bool // after 00024
}{
	{"enrollment_invites_guard()", false},
	{"enrollment_attempts_guard()", false},
	{"enrollment_on_host_change()", false},
	{"enrollment_on_identity_revoked()", false},
	{"enrollment_on_connection()", true}, // the gateway has no grant on the tables it moves
}

// TestMigration00024Upgrade: a database at 00023 has all five enrollment trigger functions SECURITY DEFINER; applying only 00024
// makes four of them INVOKER, keeps enrollment_on_connection DEFINER, keeps the search_path pin, and PUBLIC without EXECUTE (the explicit grants are pinned by role_grants.golden), and a second up is
// a no-op.
func TestMigration00024Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 23)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	state := func(sig string) (definer bool, cfg string, publicExec bool) {
		t.Helper()
		if err := su.QueryRow(ctx, `SELECT p.prosecdef, coalesce(array_to_string(p.proconfig, ';'), ''), has_function_privilege('public', p.oid, 'EXECUTE')
			FROM pg_proc p WHERE p.oid = ('sakuraops.' || $1::text)::regprocedure`, sig).Scan(&definer, &cfg, &publicExec); err != nil {
			t.Fatalf("%s: %s", sig, describe(err))
		}
		return
	}
	for _, f := range enrollTriggerFuncs {
		if d, cfg, _ := state(f.sig); !d || cfg != "search_path=sakuraops, pg_catalog" {
			t.Fatalf("%s before 00024: definer=%t config=%q, want definer with a pinned search_path", f.sig, d, cfg)
		}
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 24)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 24 {
		t.Fatalf("the upgrade must apply only 00024: %v %v", applied, err)
	}
	for _, f := range enrollTriggerFuncs {
		d, cfg, pub := state(f.sig)
		if d != f.definerNow {
			t.Errorf("%s after 00024: security definer = %t, want %t", f.sig, d, f.definerNow)
		}
		if cfg != "search_path=sakuraops, pg_catalog" {
			t.Errorf("%s: the search_path pin changed: %q", f.sig, cfg)
		}
		if pub {
			t.Errorf("%s: PUBLIC may execute it", f.sig)
		}
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 24)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// With INVOKER cascades the actor's own privileges decide. A role that may retire a host (or revoke an identity) but has no grant on
// enrollment_invites is refused (42501) and nothing changes: the cascade no longer acts with the owner's rights. The positive proof
// that the hub's privileges suffice is the whole enrollment suite. This test covers the two cascades only: the two guards are pinned
// structurally (prosecdef in TestMigration00024Upgrade and the golden), because the cascade's own SELECT is refused first.
func TestEnrollmentCascadesNeedTheActorsOwnPrivileges(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 24)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	role := "it_nogrant_" + randHex(4)
	for _, q := range []string{
		`CREATE ROLE ` + role + ` NOLOGIN`,
		`GRANT USAGE ON SCHEMA sakuraops TO ` + role,
		`GRANT SELECT ON sakuraops.hosts, sakuraops.agent_identities, sakuraops.agent_certificates TO ` + role,
		`GRANT UPDATE (state, state_reason, suspended_from, retired_at, retired_by, policy_rev, updated_at) ON sakuraops.hosts TO ` + role,
		`GRANT UPDATE (state, revoked_at, revoked_by, revoked_reason) ON sakuraops.agent_identities TO ` + role,
		`GRANT UPDATE (revoked_at, revoked_reason) ON sakuraops.agent_certificates TO ` + role,
	} {
		if _, err := su.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %s", q, describe(err))
		}
	}
	t.Cleanup(func() {
		admin := c.superConn(t, db)
		_, _ = admin.Exec(ctx, `DROP OWNED BY `+role)
		_, _ = admin.Exec(ctx, `DROP ROLE `+role)
	})

	mustScan := func(dst *string, q string, args ...any) {
		t.Helper()
		if err := su.QueryRow(ctx, q, args...).Scan(dst); err != nil {
			t.Fatalf("%s: %s", q, describe(err))
		}
	}
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := su.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %s", q, describe(err))
		}
	}
	var user, h1, h2, h3, ag3, inv3 string
	mustScan(&user, `INSERT INTO sakuraops.users (username, username_norm) VALUES ('Inv', 'inv') RETURNING id::text`)
	mustScan(&h1, `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('Lab-Inv1', 'lab-inv1', 'lab', 'pending') RETURNING id::text`)
	mustScan(&h2, `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('Lab-Inv2', 'lab-inv2', 'lab', 'active') RETURNING id::text`)
	// An open (issued) invite for h1: the host-retire cascade has something to close.
	mustExec(`INSERT INTO sakuraops.enrollment_invites (host_id, token_hash, created_at, created_by, expires_at, updated_at)
		VALUES ($1, sha256('t1'::bytea), now(), $2, now() + interval '10 minutes', now())`, h1, user)

	retire := `UPDATE sakuraops.hosts SET state='retired', state_reason='other', retired_at=now(), retired_by=$2, policy_rev=policy_rev+1, updated_at=now() WHERE id=$1`
	mustExec(`SET ROLE ` + role)
	if _, err := su.Exec(ctx, retire, h1, user); pgCode(err) != "42501" || !strings.Contains(err.Error(), "enrollment_invites") {
		t.Errorf("retiring a host with an open invite without any grant on invites: %v (want 42501)", err)
	}
	// Control: the same role may suspend a host. The cascade function still fires (UPDATE OF state) but its body touches no invite.
	if _, err := su.Exec(ctx, `UPDATE sakuraops.hosts SET state='suspended', suspended_from=state, state_reason='other', policy_rev=policy_rev+1, updated_at=now() WHERE id=$1`, h2); err != nil {
		t.Errorf("a suspend must not need any grant on invites: %v", describe(err))
	}
	mustExec(`RESET ROLE`)
	var hs, is string
	mustScan(&hs, `SELECT state FROM sakuraops.hosts WHERE id=$1`, h1)
	mustScan(&is, `SELECT state FROM sakuraops.enrollment_invites WHERE host_id=$1`, h1)
	if hs != "pending" || is != "issued" {
		t.Errorf("the refused statement must change nothing: host %s, invite %s", hs, is)
	}

	// The identity cascade: an approved invite of an active identity (built by the superuser; the guard applies to it too).
	mustScan(&h3, `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('Lab-Inv3', 'lab-inv3', 'lab', 'pending') RETURNING id::text`)
	mustScan(&ag3, `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1) RETURNING id::text`, h3)
	mustScan(&inv3, `INSERT INTO sakuraops.enrollment_invites (host_id, token_hash, created_at, created_by, expires_at, updated_at)
		VALUES ($1, sha256('t3'::bytea), now(), $2, now() + interval '10 minutes', now()) RETURNING id::text`, h3, user)
	mustExec(`UPDATE sakuraops.enrollment_invites SET state='claimed', claimed_at=now(), updated_at=now() WHERE id=$1`, inv3)
	mustExec(`INSERT INTO sakuraops.enrollment_attempts (invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint)
		SELECT id, host_id, sha256('c3'::bytea), claimed_at, now() + interval '10 minutes', repeat('x', 200), 'sha256:' || repeat('3', 64) FROM sakuraops.enrollment_invites WHERE id=$1`, inv3)
	mustExec(`UPDATE sakuraops.enrollment_invites SET state='pending_verification', pending_at=now(), updated_at=now() WHERE id=$1`, inv3)
	mustExec(`UPDATE sakuraops.enrollment_invites SET state='approved', approved_at=now(), approved_by=created_by, agent_id=$2, updated_at=now() WHERE id=$1`, inv3, ag3)
	mustExec(`SET ROLE ` + role)
	if _, err := su.Exec(ctx, `UPDATE sakuraops.agent_identities SET state='revoked', revoked_at=now(), revoked_by=$2, revoked_reason='other' WHERE id=$1`, ag3, user); pgCode(err) != "42501" || !strings.Contains(err.Error(), "enrollment_invites") {
		t.Errorf("revoking an identity with an approved invite without any grant on invites: %v (want 42501)", err)
	}
	mustExec(`RESET ROLE`)
	var ist string
	mustScan(&is, `SELECT state FROM sakuraops.enrollment_invites WHERE id=$1`, inv3)
	mustScan(&ist, `SELECT state FROM sakuraops.agent_identities WHERE id=$1`, ag3)
	if is != "approved" || ist != "active" {
		t.Errorf("the refused statement must change nothing: invite %s, identity %s", is, ist)
	}
}

// The real gateway role (no grant on invites, hosts or audit_events) inserts its connection row and moves the epoch to 1: the DEFINER
// enrollment_on_connection activates the approved invite and the host, running the INVOKER guard and host-change functions as the owner.
func TestEnrollmentGatewayActivatesThroughTheDefinerTrigger(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	ctx := context.Background()
	h, inv, _, _, cert := w.fullEnroll("lab-enr-gwdef")
	if s := w.state(inv.Id); s != "approved" {
		t.Fatalf("before the connection: %s", s)
	}
	gw := mustConnect(t, e.c.gatewayDSN(e.db))
	if _, err := gw.Exec(ctx, `INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES ($1, $2)`, cert.AgentId, h.Id); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := gw.Exec(ctx, `UPDATE sakuraops.agent_connections SET epoch = 1, state = 'connected', stream_open = true, gateway_instance_id = 'gw-test', connected_at = now(), last_heartbeat_at = now() WHERE agent_id = $1`, cert.AgentId); err != nil {
		t.Fatal(describe(err))
	}
	if s := w.state(inv.Id); s != "active" {
		t.Errorf("invite after the gateway's accepted stream: %s", s)
	}
	var hs string
	if err := e.c.superConn(t, e.db).QueryRow(ctx, `SELECT state FROM sakuraops.hosts WHERE id = $1`, h.Id).Scan(&hs); err != nil || hs != "active" {
		t.Errorf("host after the gateway's accepted stream: %q %v", hs, err)
	}
}
