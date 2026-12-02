//go:build integration

package integration

import (
	"context"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
)

// The state machine is the database's, for every role, a superuser included.
func TestEnrollmentStateMachineHoldsForEveryRole(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	conn := e.c.superConn(t, e.db)
	fails := func(name, q string, args ...any) {
		t.Helper()
		if _, err := conn.Exec(context.Background(), q, args...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	host := w.pendingHost("lab-enr-db")
	inv, tok := w.mustInvite(host.Id)
	fails("issued -> approved", `UPDATE sakuraops.enrollment_invites SET state='approved' WHERE id=$1`, inv.Id)
	fails("issued -> active", `UPDATE sakuraops.enrollment_invites SET state='active', activated_at=now() WHERE id=$1`, inv.Id)
	fails("issued -> pending", `UPDATE sakuraops.enrollment_invites SET state='pending_verification', pending_at=now() WHERE id=$1`, inv.Id)
	fails("expire before the deadline", `UPDATE sakuraops.enrollment_invites SET state='expired', closed_at=created_at, closed_reason='expired' WHERE id=$1`, inv.Id)
	fails("rewrite the token hash", `UPDATE sakuraops.enrollment_invites SET token_hash=sha256('x'::bytea) WHERE id=$1`, inv.Id)
	fails("move the host", `UPDATE sakuraops.enrollment_invites SET host_id=gen_random_uuid() WHERE id=$1`, inv.Id)
	fails("delete", `DELETE FROM sakuraops.enrollment_invites WHERE id=$1`, inv.Id)
	fails("truncate", `TRUNCATE sakuraops.enrollment_invites CASCADE`)
	fails("attempt for an unclaimed invite", `INSERT INTO sakuraops.enrollment_attempts (invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint)
		VALUES ($1, $2, sha256('c'::bytea), now(), now() + interval '1 minute', repeat('x', 200), 'sha256:' || repeat('a', 64))`, inv.Id, host.Id)
	fails("a second open invite for the host", `INSERT INTO sakuraops.enrollment_invites (host_id, token_hash, created_at, created_by, expires_at, updated_at)
		SELECT host_id, sha256('y'::bytea), now(), created_by, now() + interval '5 minutes', now() FROM sakuraops.enrollment_invites WHERE id=$1`, inv.Id)
	ag := newFakeAgent(t)
	att := w.mustClaim(inv.Id, tok, ag)
	fails("back to issued (the token cannot be un-consumed)", `UPDATE sakuraops.enrollment_invites SET state='issued' WHERE id=$1`, inv.Id)
	fails("pending back to claimed", `UPDATE sakuraops.enrollment_invites SET state='claimed' WHERE id=$1`, inv.Id)
	fails("a second attempt", `INSERT INTO sakuraops.enrollment_attempts (invite_id, host_id, credential_hash, created_at, credential_expires_at, csr_pem, key_fingerprint)
		VALUES ($1, $2, sha256('c2'::bytea), now(), now() + interval '1 minute', repeat('x', 200), 'sha256:' || repeat('b', 64))`, inv.Id, host.Id)
	fails("rebind the key", `UPDATE sakuraops.enrollment_attempts SET key_fingerprint='sha256:' || repeat('c', 64) WHERE id=$1`, att.AttemptId)
	fails("extend the credential", `UPDATE sakuraops.enrollment_attempts SET credential_expires_at = credential_expires_at + interval '1 minute' WHERE id=$1`, att.AttemptId)
	fails("delete an attempt", `DELETE FROM sakuraops.enrollment_attempts WHERE id=$1`, att.AttemptId)
	fails("rewrite a recorded step", `UPDATE sakuraops.enrollment_invites SET claimed_at = claimed_at - interval '1 second' WHERE id=$1`, inv.Id)
	fails("approve without an identity", `UPDATE sakuraops.enrollment_invites SET state='approved', approved_at=now(), approved_by=created_by, agent_id=gen_random_uuid() WHERE id=$1`, inv.Id)
	fails("approve after the attempt's deadline", `UPDATE sakuraops.enrollment_invites i SET state='approved', approved_at=a.credential_expires_at, approved_by=i.created_by,
		agent_id=(SELECT id FROM sakuraops.agent_identities LIMIT 1) FROM sakuraops.enrollment_attempts a WHERE a.invite_id=i.id AND i.id=$1`, inv.Id)
	fails("reject without three mismatches", `UPDATE sakuraops.enrollment_invites SET state='rejected', closed_at=now(), closed_reason='fingerprint_mismatch', closed_by=created_by WHERE id=$1`, inv.Id)
	// An approved enrollment cannot become active without an accepted connection, and cannot expire once its certificate exists.
	h2, inv2, _, att2, cert := w.fullEnroll("lab-enr-db2")
	_ = h2
	fails("active without a connection", `UPDATE sakuraops.enrollment_invites SET state='active', activated_at=now() WHERE id=$1`, inv2.Id)
	fails("expire after the certificate was issued", `UPDATE sakuraops.enrollment_invites SET state='expired', closed_at=now() + interval '5 hours', closed_reason='expired' WHERE id=$1`, inv2.Id)
	fails("record another certificate", `UPDATE sakuraops.enrollment_attempts SET cert_serial=repeat('0', 32) WHERE id=$1`, att2.AttemptId)
	w.connect(cert.AgentId, h2.Id)
	if s := w.state(inv2.Id); s != "active" {
		t.Fatal(s)
	}
	fails("leave active", `UPDATE sakuraops.enrollment_invites SET state='revoked', closed_at=now(), closed_reason='other', closed_by=created_by WHERE id=$1`, inv2.Id)
}

// Least privilege: only the hub has any grant on the tables, and not even it can activate or rewrite history.
func TestEnrollmentRoleGrants(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	_, inv, _, att, _ := w.fullEnroll("lab-enr-grants")
	for name, dsn := range map[string]string{"signer": e.c.signerDSN(e.db), "issuer": e.c.issuerDSN(e.db), "gateway": e.c.gatewayDSN(e.db), "worker": e.c.workerDSN(e.db)} {
		conn := mustConnect(t, dsn)
		for _, tbl := range []string{"enrollment_invites", "enrollment_attempts"} {
			if _, err := conn.Exec(context.Background(), `SELECT 1 FROM sakuraops.`+tbl+` LIMIT 1`); err == nil {
				t.Errorf("%s can read %s", name, tbl)
			}
			if _, err := conn.Exec(context.Background(), `UPDATE sakuraops.`+tbl+` SET host_id = host_id`); err == nil {
				t.Errorf("%s can update %s", name, tbl)
			}
		}
		conn.Close(context.Background())
	}
	app := mustConnect(t, e.c.appDSN(e.db))
	defer app.Close(context.Background())
	for name, q := range map[string]string{
		"activate":           `UPDATE sakuraops.enrollment_invites SET state='active', activated_at=now() WHERE id='` + inv.Id + `'`,
		"set activated_at":   `UPDATE sakuraops.enrollment_invites SET activated_at=now() WHERE id='` + inv.Id + `'`,
		"rewrite token":      `UPDATE sakuraops.enrollment_invites SET token_hash=sha256('x'::bytea)`,
		"rewrite expiry":     `UPDATE sakuraops.enrollment_invites SET expires_at=expires_at + interval '1 day'`,
		"rewrite key":        `UPDATE sakuraops.enrollment_attempts SET key_fingerprint='sha256:' || repeat('d', 64)`,
		"rewrite credential": `UPDATE sakuraops.enrollment_attempts SET credential_hash=sha256('x'::bytea)`,
		"delete invite":      `DELETE FROM sakuraops.enrollment_invites`,
		"delete attempt":     `DELETE FROM sakuraops.enrollment_attempts`,
		"truncate":           `TRUNCATE sakuraops.enrollment_attempts`,
		"mint a certificate": `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der) SELECT issuer_key_id, repeat('1', 32), agent_id, host_id, 'sha256:' || repeat('e', 64), not_before, not_after, cert_der FROM sakuraops.agent_certificates`,
	} {
		if _, err := app.Exec(context.Background(), q); err == nil {
			t.Errorf("the hub role can: %s", name)
		}
	}
	_ = att
}

// TestMigration00021Upgrade: a database at 00020 (with a host, an identity and a connection row) upgrades by applying only 00021,
// the new tables are empty and unreachable for every role but the hub, the audit vocabulary widens, and a second up is a no-op.
func TestMigration00021Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 20)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	conn := c.superConn(t, db)
	if _, err := conn.Exec(ctx, `SELECT 1 FROM sakuraops.enrollment_invites`); pgCode(err) != "42P01" {
		t.Fatalf("the tables must not exist before 00021: %v", err)
	}
	// Pre-existing data survives: a host with an active identity.
	var host string
	if err := conn.QueryRow(ctx, `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ('Lab-Up', 'lab-up', 'lab', 'active') RETURNING id::text`).Scan(&host); err != nil {
		t.Fatal(describe(err))
	}
	if _, err := conn.Exec(ctx, `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1)`, host); err != nil {
		t.Fatal(describe(err))
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 21)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 21 {
		t.Fatalf("the upgrade must apply only 00021: %v %v", applied, err)
	}
	for _, tbl := range []string{"enrollment_invites", "enrollment_attempts"} {
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM sakuraops.`+tbl).Scan(&n); err != nil || n != 0 {
			t.Fatalf("%s: %d %v", tbl, n, err)
		}
	}
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM sakuraops.agent_identities WHERE host_id = $1 AND state = 'active'`, host).Scan(&n); err != nil || n != 1 {
		t.Fatalf("identity lost: %d %v", n, err)
	}
	app := mustConnect(t, c.appDSN(db))
	for _, a := range []string{"enrollment.create", "enrollment.claim", "enrollment.approve", "enrollment.revoke", "enrollment.reject", "enrollment.expire", "enrollment.activate", "enrollment.cert_fetch", "run.create", "audit.prune", "agent.freeze_clear"} {
		if _, err := app.Exec(ctx, `INSERT INTO sakuraops.audit_events (occurred_at, action, result, code) VALUES (now(), $1, 'success', 'ok')`, a); err != nil {
			t.Errorf("audit action %s: %s", a, describe(err))
		}
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 21)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// F4: the deadlines are decided by the database's clock, not by the timestamps the writer supplies. Under the hub's own role, a
// back-dated claimed_at, approved_at or closed_at must not revive an expired invite or expire a live one.
func TestEnrollmentDeadlinesAreTheDatabasesClockNotTheCallers(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	app := mustConnect(t, e.c.appDSN(e.db))
	defer app.Close(context.Background())
	exec := func(q string, args ...any) error { _, err := app.Exec(context.Background(), q, args...); return err }

	// A claim of an invite whose deadline passed 2 h ago, with claimed_at back-dated into the window.
	h1 := w.pendingHost("lab-enr-bd1")
	inv1, _ := w.mustInvite(h1.Id)
	w.shiftDB(2 * time.Hour)
	if err := exec(`UPDATE sakuraops.enrollment_invites SET state='claimed', claimed_at = created_at + interval '1 second', updated_at = now() WHERE id = $1`, inv1.Id); err == nil {
		t.Error("an expired invite was claimed by back-dating claimed_at")
	}
	if s := w.state(inv1.Id); s != "issued" {
		t.Errorf("state %s", s)
	}

	// An approval after the attempt's deadline with approved_at back-dated.
	h2 := w.pendingHost("lab-enr-bd2")
	inv2, tok2 := w.mustInvite(h2.Id)
	w.mustClaim(inv2.Id, tok2, newFakeAgent(t))
	w.shiftDB(2 * time.Hour)
	var agent string
	if err := app.QueryRow(context.Background(), `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1) RETURNING id::text`, h2.Id).Scan(&agent); err != nil {
		t.Fatal(describe(err))
	}
	if err := exec(`UPDATE sakuraops.enrollment_invites SET state='approved', approved_at = pending_at, approved_by = created_by, agent_id = $2, updated_at = now() WHERE id = $1`, inv2.Id, agent); err == nil {
		t.Error("an expired attempt was approved by back-dating approved_at")
	}

	// A live invite expired early by forward-dating closed_at.
	h3 := w.pendingHost("lab-enr-bd3")
	inv3, _ := w.mustInvite(h3.Id)
	if err := exec(`UPDATE sakuraops.enrollment_invites SET state='expired', closed_at = expires_at + interval '1 hour', closed_reason='expired', updated_at = now() WHERE id = $1`, inv3.Id); err == nil {
		t.Error("a live invite was expired by forward-dating closed_at")
	}
	if s := w.state(inv3.Id); s != "issued" {
		t.Errorf("state %s", s)
	}
}
