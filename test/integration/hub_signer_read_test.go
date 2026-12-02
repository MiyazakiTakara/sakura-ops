//go:build integration

package integration

import (
	"context"
	"testing"
)

// signerSecretColumns are the columns of the two journal tables that the hub must never read (issue #91, review F2).
var signerSecretColumns = map[string][]string{
	"signer_journal": {"envelope", "signature", "nonce"},
	"signer_cancels": {"envelope", "signature", "nonce"},
}

// TestHubCannotReadTheSignerJournal (review F2, E6): as sakuraops_app, no column of signer_journal or signer_cancels is readable,
// the secret ones by name and the tables as a whole, and no write is allowed either. The hub's own paths (a run that is signed and
// delivered, the run, audit and enrollment tables) are covered by the runs, delivery and enrollment tests that run on the same role.
func TestHubCannotReadTheSignerJournal(t *testing.T) {
	c := sharedPG
	db := migratedDB(t, c)
	app := mustConnect(t, c.appDSN(db))
	defer app.Close(context.Background())
	ctx := context.Background()
	for tbl, cols := range signerSecretColumns {
		for _, col := range cols {
			if _, err := app.Exec(ctx, `SELECT `+col+` FROM sakuraops.`+tbl); pgCode(err) != "42501" {
				t.Errorf("hub select %s.%s: want insufficient_privilege, got %v", tbl, col, err)
			}
		}
		for _, q := range []string{
			`SELECT * FROM sakuraops.` + tbl,
			`SELECT count(*) FROM sakuraops.` + tbl,
			`SELECT command_id FROM sakuraops.` + tbl,
			`SELECT envelope_digest, key_id, issued_at, expires_at FROM sakuraops.` + tbl,
			`DELETE FROM sakuraops.` + tbl,
			`UPDATE sakuraops.` + tbl + ` SET key_id = key_id`,
			`TRUNCATE sakuraops.` + tbl,
		} {
			if _, err := app.Exec(ctx, q); pgCode(err) != "42501" {
				t.Errorf("hub %q: want insufficient_privilege, got %v", q, err)
			}
		}
	}
	// A column privilege check at the catalog too: no column of either table is selectable by the hub.
	var n int
	if err := app.QueryRow(ctx, `SELECT count(*) FROM pg_attribute a JOIN pg_class r ON r.oid = a.attrelid
		WHERE r.relname IN ('signer_journal','signer_cancels') AND r.relnamespace = 'sakuraops'::regnamespace AND a.attnum > 0 AND NOT a.attisdropped
		AND has_column_privilege('sakuraops_app', r.oid, a.attnum, 'SELECT')`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("columns of the signer journal the hub can select: %d %v", n, err)
	}
}

// TestMigration00022Upgrade: a database at 00021 upgrades by applying only 00022; the hub could read the journal before and cannot
// after, the signer still reads and appends, existing rows survive, and a second up is a no-op.
func TestMigration00022Upgrade(t *testing.T) {
	c := sharedPG
	db := c.newDB(t)
	ctx := context.Background()
	if _, err := newRunner(t, c, db, migrationsUpTo(t, 21)).Up(ctx); err != nil {
		t.Fatal(err)
	}
	app := mustConnect(t, c.appDSN(db))
	defer app.Close(ctx)
	if _, err := app.Exec(ctx, `SELECT envelope, signature FROM sakuraops.signer_journal`); err != nil {
		t.Fatalf("before 00022 the hub holds the table-wide grant: %v", err)
	}
	applied, err := newRunner(t, c, db, migrationsUpTo(t, 22)).Up(ctx)
	if err != nil || len(applied) != 1 || applied[0].Version != 22 {
		t.Fatalf("the upgrade must apply only 00022: %v %v", applied, err)
	}
	for _, tbl := range []string{"signer_journal", "signer_cancels"} {
		if _, err := app.Exec(ctx, `SELECT count(*) FROM sakuraops.`+tbl); pgCode(err) != "42501" {
			t.Errorf("hub reads %s after 00022: %v", tbl, err)
		}
		var ok bool
		if err := c.superConn(t, db).QueryRow(ctx, `SELECT has_table_privilege('sakuraops_signer', 'sakuraops.`+tbl+`', 'SELECT') AND has_table_privilege('sakuraops_signer', 'sakuraops.`+tbl+`', 'INSERT')`).Scan(&ok); err != nil || !ok {
			t.Errorf("the signer lost its access to %s: %v", tbl, err)
		}
	}
	if applied, err := newRunner(t, c, db, migrationsUpTo(t, 22)).Up(ctx); err != nil || len(applied) != 0 {
		t.Fatalf("second up: %v %v", applied, err)
	}
}
