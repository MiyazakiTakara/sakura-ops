//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"
)

// NEXT-027 review F2: the upgrade from 00028 (existing certificates, revoked ones, two agents) to 00029 and 00030: old rows unchanged, the key rule
// still applies to old keys with the same constraint name, the new columns are empty for old rows, a second `up` is a no-op.
func TestMigration00029Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 28)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	su := c.superConn(t, db)
	var hostA, hostB, agentA, agentB string
	for _, h := range []struct {
		alias string
		host  *string
		agent *string
	}{{"lab-up-a", &hostA, &agentA}, {"lab-up-b", &hostB, &agentB}} {
		if err := su.QueryRow(ctx, `INSERT INTO sakuraops.hosts (alias, alias_norm, env, state) VALUES ($1, $1, 'lab', 'active') RETURNING id::text`, h.alias).Scan(h.host); err != nil {
			t.Fatal(describe(err))
		}
		if err := su.QueryRow(ctx, `INSERT INTO sakuraops.agent_identities (host_id) VALUES ($1) RETURNING id::text`, *h.host).Scan(h.agent); err != nil {
			t.Fatal(describe(err))
		}
	}
	issuerKey := "sha256:" + strings.Repeat("1", 64)
	fp := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	ins := func(serial, agent, host, key string) {
		t.Helper()
		if _, err := su.Exec(ctx, `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der)
			VALUES ($1, $2, $3, $4, $5, now() - interval '1 hour', now() + interval '6 days', decode(repeat('ab', 150), 'hex'))`, issuerKey, strings.Repeat(serial, 32), agent, host, key); err != nil {
			t.Fatal(describe(err))
		}
	}
	ins("a", agentA, hostA, fp("a")) // valid
	ins("b", agentA, hostA, fp("b")) // to be revoked
	ins("c", agentB, hostB, fp("c")) // other agent
	if _, err := su.Exec(ctx, `UPDATE sakuraops.agent_certificates SET revoked_at = now(), revoked_reason = 'other' WHERE serial = $1`, strings.Repeat("b", 32)); err != nil {
		t.Fatal(describe(err))
	}
	snapshot := func() string {
		var s string
		if err := su.QueryRow(ctx, `SELECT string_agg(concat_ws('|', issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, issued_at, md5(cert_der), revoked_at, revoked_reason), ';' ORDER BY serial) FROM sakuraops.agent_certificates`).Scan(&s); err != nil {
			t.Fatal(describe(err))
		}
		return s
	}
	before := snapshot()

	applied, err := newRunner(t, c, db, migrationsUpTo(t, 30)).Up(ctx)
	if err != nil || len(applied) != 2 || applied[0].Version != 29 || applied[1].Version != 30 {
		t.Fatalf("the upgrade must apply exactly 00029 and 00030: %v %v", applied, err)
	}
	if snapshot() != before {
		t.Fatal("an old certificate row changed by the upgrade")
	}
	var nonNull string
	if err := su.QueryRow(ctx, `SELECT count(*)::text FROM sakuraops.agent_certificates WHERE renewed_from_serial IS NOT NULL OR renewed_from_issuer_key_id IS NOT NULL`).Scan(&nonNull); err != nil || nonNull != "0" {
		t.Fatalf("old rows must have no predecessor: %s %v", nonNull, err)
	}

	// The key rule still applies to OLD keys (also the revoked certificate's), with the same constraint name; a serial collision is still another error.
	iss := mustConnect(t, c.issuerDSN(db))
	defer iss.Close(ctx)
	plain := `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der)
		VALUES ($1, $2, $3, $4, $5, now(), now() + interval '1 day', decode(repeat('ab', 150), 'hex'))`
	for _, k := range []string{fp("a"), fp("b"), fp("c")} {
		_, err := iss.Exec(ctx, plain, issuerKey, strings.Repeat("9", 32), agentA, hostA, k)
		if pgCode(err) != "23505" || !strings.Contains(describe(err), "agent_certificates_key_fingerprint_key") && !strings.Contains(err.Error(), "agent_certificates_key_fingerprint_key") {
			t.Errorf("reusing an old key %s: %v", k[:12], err)
		}
	}
	if _, err := iss.Exec(ctx, plain, issuerKey, strings.Repeat("a", 32), agentA, hostA, fp("d")); pgCode(err) != "23505" {
		t.Errorf("a serial collision: %v", describe(err))
	}
	// A renewal of the valid old certificate works; of the revoked one it does not.
	renew := `INSERT INTO sakuraops.agent_certificates (issuer_key_id, serial, agent_id, host_id, key_fingerprint, not_before, not_after, cert_der, renewed_from_issuer_key_id, renewed_from_serial)
		VALUES ($1, $2, $3, $4, $5, now(), now() + interval '7 days', decode(repeat('ab', 150), 'hex'), $1, $6)`
	if _, err := iss.Exec(ctx, renew, issuerKey, strings.Repeat("e", 32), agentA, hostA, fp("a"), strings.Repeat("a", 32)); err != nil {
		t.Errorf("renewing an old certificate: %v", describe(err))
	}
	if _, err := iss.Exec(ctx, renew, issuerKey, strings.Repeat("f", 32), agentA, hostA, fp("b"), strings.Repeat("b", 32)); pgCode(err) != "23514" {
		t.Errorf("renewing a revoked old certificate: %v", describe(err))
	}
	if _, err := iss.Exec(ctx, renew, issuerKey, strings.Repeat("7", 32), agentA, hostA, fp("a"), strings.Repeat("a", 32)); pgCode(err) != "23505" {
		t.Errorf("a second successor: %v", describe(err))
	}
	// 00030: the gateway may call the host-state function and nothing else was granted for it.
	gw := mustConnect(t, c.gatewayDSN(db))
	defer gw.Close(ctx)
	var st string
	if err := gw.QueryRow(ctx, `SELECT sakuraops.gateway_host_state_for_offer($1::uuid)`, hostA).Scan(&st); err != nil || st != "active" {
		t.Errorf("gateway host state: %q %v", st, describe(err))
	}
	if _, err := iss.Exec(ctx, `SELECT sakuraops.gateway_host_state_for_offer($1::uuid)`, hostA); pgCode(err) != "42501" {
		t.Errorf("another role may not call it: %v", describe(err))
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 30)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}
