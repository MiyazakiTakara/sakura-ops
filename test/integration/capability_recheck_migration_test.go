//go:build integration

package integration

import (
	"context"
	"testing"
)

// TestMigration00025Upgrade (issue #106): a database at 00024 upgrades by applying only 00025. Before it the worker cannot read the
// identity or the connection tables; after it the worker reads exactly the four connection columns and the three identity columns it
// needs (and nothing else, and writes nothing); the commands guard knows the capability transition; a second up is a no-op.
func TestMigration00025Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 24)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	guardKnows := func() bool {
		var b bool
		if err := su.QueryRow(ctx, `SELECT prosrc LIKE '%capability_missing%' FROM pg_proc WHERE proname = 'commands_guard'`).Scan(&b); err != nil {
			t.Fatal(describe(err))
		}
		return b
	}
	wk := mustConnect(t, c.workerDSN(db))
	defer wk.Close(ctx)
	if _, err := wk.Exec(ctx, `SELECT action_capabilities FROM sakuraops.agent_connections`); pgCode(err) != "42501" {
		t.Fatalf("before 00025 the worker has no grant on agent_connections: %v", err)
	}
	if guardKnows() {
		t.Fatal("before 00025 the commands guard must not know the capability transition")
	}

	applied, err := newRunner(t, c, db, migrationsUpTo(t, 25)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 25 {
		t.Fatalf("the upgrade must apply only 00025: %v %v", applied, err)
	}
	if !guardKnows() {
		t.Fatal("after 00025 the commands guard allows ready -> rejected with a capability reason")
	}
	for _, tc := range []struct {
		name, sql, want string
	}{
		{"connection set", `SELECT agent_id, host_id, action_capabilities, capabilities_reported_at FROM sakuraops.agent_connections`, ""},
		{"identity columns", `SELECT id, host_id, state FROM sakuraops.agent_identities`, ""},
		{"connection epoch is not readable", `SELECT epoch FROM sakuraops.agent_connections`, "42501"},
		{"connection nonce is not readable", `SELECT nonce_digest FROM sakuraops.agent_connections`, "42501"},
		{"identity revocation reason is not readable", `SELECT revoked_reason FROM sakuraops.agent_identities`, "42501"},
		{"no write to the set", `UPDATE sakuraops.agent_connections SET action_capabilities = '{a.b@1}'`, "42501"},
		{"no write to identities", `UPDATE sakuraops.agent_identities SET state = 'revoked'`, "42501"},
		{"no insert of connections", `INSERT INTO sakuraops.agent_connections (agent_id, host_id) VALUES (gen_random_uuid(), gen_random_uuid())`, "42501"},
	} {
		_, err := wk.Exec(ctx, tc.sql)
		if got := pgCode(err); got != tc.want {
			t.Errorf("%s: SQLSTATE %q, want %q (%v)", tc.name, got, tc.want, err)
		}
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 25)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}

// TestReadyCommandMayBeRejectedOnlyForACapabilityReason: the guard's new transition is as narrow as the migration says.
func TestReadyCommandMayBeRejectedOnlyForACapabilityReason(t *testing.T) {
	d := newDelWorld(t)
	_, cmd, _ := d.readyCommand(t)
	ctx := context.Background()
	su := d.e.c.superConn(t, d.e.db)
	for _, reason := range []string{"bad_signature", "action_not_allowed", "run_cancelled"} {
		_, err := su.Exec(ctx, `UPDATE sakuraops.commands SET status = 'rejected', reason = $2, finished_at = now() WHERE command_id = $1`, cmd, reason)
		if pgCode(err) != "23000" {
			t.Errorf("ready -> rejected with %q must be refused by the guard: %v", reason, err)
		}
	}
	if got := d.cmdRow(cmd); got != "ready/-/0/false" {
		t.Fatalf("command: %s", got)
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.commands SET status = 'rejected', reason = 'capability_unknown', finished_at = now() WHERE command_id = $1`, cmd); err != nil {
		t.Fatalf("ready -> rejected with a capability reason: %v", describe(err))
	}
	if _, err := su.Exec(ctx, `UPDATE sakuraops.commands SET status = 'offered' WHERE command_id = $1`, cmd); pgCode(err) != "23000" {
		t.Fatalf("a rejected command is final: %v", err)
	}
}
