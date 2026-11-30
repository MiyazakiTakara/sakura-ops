//go:build integration

package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// NEXT-021: the consolidated privilege matrix. After every migration, the catalogue of a
// freshly migrated database is dumped as text (every role of the system, every relation,
// column-level where it applies, functions, schema, database, sequences, PUBLIC) and
// compared with test/integration/testdata/role_grants.golden. A migration that widens
// access by even one column fails here until the golden file is changed in the same pull
// request, so the widening is a reviewed line in a diff and never a side effect.
//
// Regenerate (then READ the diff): SAKURAOPS_UPDATE_GOLDEN=1 go test -tags integration -run TestRoleGrantMatrix ./test/integration/

const grantsGolden = "testdata/role_grants.golden"

func grantMatrix(t *testing.T, c *cluster, db string) string {
	t.Helper()
	conn := c.superConn(t, db)
	ctx := context.Background()
	var out []string
	add := func(s string) { out = append(out, s) }

	// Relations: table-wide and column-level privileges per role.
	rows, err := conn.Query(ctx, `
SELECT c.relname, c.relkind::text, pg_get_userbyid(c.relowner), r.rolname,
  (SELECT string_agg(p.priv, ' ' ORDER BY p.ord) FROM (VALUES
      (1,'SELECT'),(2,'INSERT'),(3,'UPDATE'),(4,'DELETE'),(5,'TRUNCATE'),(6,'REFERENCES'),(7,'TRIGGER')) p(ord, priv)
     WHERE has_table_privilege(r.oid, c.oid, p.priv)) AS tablewide,
  (SELECT string_agg(p.priv || '(' || cols.names || ')', ' ' ORDER BY p.ord) FROM (VALUES
      (1,'SELECT'),(2,'INSERT'),(3,'UPDATE'),(6,'REFERENCES')) p(ord, priv)
     CROSS JOIN LATERAL (SELECT string_agg(a.attname, ',' ORDER BY a.attname) AS names FROM pg_attribute a
        WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
          AND has_column_privilege(r.oid, c.oid, a.attnum, p.priv) AND NOT has_table_privilege(r.oid, c.oid, p.priv)) cols
     WHERE cols.names IS NOT NULL) AS columns
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN pg_roles r
WHERE n.nspname = 'sakuraops' AND c.relkind IN ('r','p','v','m','f')
  AND (r.rolname LIKE 'sakuraops\_%' OR r.rolname = 'postgres')
ORDER BY c.relname, r.rolname`)
	if err != nil {
		t.Fatalf("relations: %s", describe(err))
	}
	owners := map[string]string{}
	for rows.Next() {
		var rel, kind, owner, role string
		var tw, cols *string
		if err := rows.Scan(&rel, &kind, &owner, &role, &tw, &cols); err != nil {
			t.Fatal(err)
		}
		owners[rel] = owner
		var parts []string
		if tw != nil {
			parts = append(parts, *tw)
		}
		if cols != nil {
			parts = append(parts, *cols)
		}
		if role == "postgres" || len(parts) == 0 {
			continue // the superuser can do anything by definition; absent roles have nothing
		}
		add(fmt.Sprintf("relation %s [%s] %s: %s", rel, kind, role, strings.Join(parts, " ")))
	}
	rows.Close()
	for rel, owner := range owners {
		add(fmt.Sprintf("owner %s: %s", rel, owner))
	}

	// Sequences.
	rows, err = conn.Query(ctx, `
SELECT c.relname, r.rolname,
  (SELECT string_agg(p, ' ' ORDER BY p) FROM unnest(ARRAY['SELECT','UPDATE','USAGE']) p WHERE has_sequence_privilege(r.oid, c.oid, p))
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN pg_roles r
WHERE n.nspname = 'sakuraops' AND c.relkind = 'S' AND r.rolname LIKE 'sakuraops\_%'`)
	if err != nil {
		t.Fatalf("sequences: %s", describe(err))
	}
	for rows.Next() {
		var rel, role string
		var p *string
		if err := rows.Scan(&rel, &role, &p); err != nil {
			t.Fatal(err)
		}
		if p != nil {
			add(fmt.Sprintf("sequence %s %s: %s", rel, role, *p))
		}
	}
	rows.Close()

	// Functions: who may execute, and whether the function runs with its owner's rights.
	rows, err = conn.Query(ctx, `
SELECT p.oid::regprocedure::text, p.prosecdef, coalesce(array_to_string(p.proconfig, ';'), ''), pg_get_userbyid(p.proowner),
  (SELECT string_agg(r.rolname, ',' ORDER BY r.rolname) FROM pg_roles r
     WHERE r.rolname LIKE 'sakuraops\_%' AND has_function_privilege(r.oid, p.oid, 'EXECUTE')),
  p.proacl IS NULL OR EXISTS (SELECT 1 FROM aclexplode(p.proacl) a WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE')
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
LEFT JOIN pg_depend d ON d.objid = p.oid AND d.deptype = 'e'
WHERE n.nspname = 'sakuraops' AND d.objid IS NULL
ORDER BY 1`)
	if err != nil {
		t.Fatalf("functions: %s", describe(err))
	}
	for rows.Next() {
		var sig, cfg, owner string
		var secdef, public bool
		var execs *string
		if err := rows.Scan(&sig, &secdef, &cfg, &owner, &execs, &public); err != nil {
			t.Fatal(err)
		}
		e := ""
		if execs != nil {
			e = *execs
		}
		add(fmt.Sprintf("function %s owner=%s security_definer=%t config=[%s] public_execute=%t execute=[%s]", sig, owner, secdef, cfg, public, e))
	}
	rows.Close()

	// Schema, database, and anything granted to PUBLIC on relations or columns.
	for _, q := range []string{
		`SELECT 'schema sakuraops ' || r.rolname || ': ' || coalesce((SELECT string_agg(p, ' ' ORDER BY p) FROM unnest(ARRAY['USAGE','CREATE']) p WHERE has_schema_privilege(r.oid, 'sakuraops', p)), '')
		   FROM pg_roles r WHERE r.rolname LIKE 'sakuraops\_%'`,
		`SELECT 'schema public ' || r.rolname || ': ' || coalesce((SELECT string_agg(p, ' ' ORDER BY p) FROM unnest(ARRAY['USAGE','CREATE']) p WHERE has_schema_privilege(r.oid, 'public', p)), '')
		   FROM pg_roles r WHERE r.rolname LIKE 'sakuraops\_%'`,
		`SELECT 'database ' || r.rolname || ': ' || coalesce((SELECT string_agg(p, ' ' ORDER BY p) FROM unnest(ARRAY['CONNECT','CREATE','TEMPORARY']) p WHERE has_database_privilege(r.oid, current_database(), p)), '')
		   FROM pg_roles r WHERE r.rolname LIKE 'sakuraops\_%'`,
		`SELECT 'PUBLIC relation ' || c.relname || ': ' || a.privilege_type FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		   CROSS JOIN LATERAL aclexplode(c.relacl) a WHERE n.nspname = 'sakuraops' AND a.grantee = 0`,
		`SELECT 'PUBLIC column ' || c.relname || '.' || at.attname || ': ' || a.privilege_type FROM pg_attribute at JOIN pg_class c ON c.oid = at.attrelid
		   JOIN pg_namespace n ON n.oid = c.relnamespace CROSS JOIN LATERAL aclexplode(at.attacl) a WHERE n.nspname = 'sakuraops' AND a.grantee = 0`,
		`SELECT 'default ACL: ' || defaclobjtype::text || ' ' || pg_get_userbyid(defaclrole) FROM pg_default_acl`,
		`SELECT 'PUBLIC schema: ' || a.privilege_type FROM pg_namespace n CROSS JOIN LATERAL aclexplode(n.nspacl) a WHERE n.nspname = 'sakuraops' AND a.grantee = 0`,
		`SELECT 'PUBLIC database: ' || a.privilege_type FROM pg_database d CROSS JOIN LATERAL aclexplode(d.datacl) a WHERE d.datname = current_database() AND a.grantee = 0`,
		`SELECT 'row security: ' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'sakuraops' AND c.relrowsecurity`,
	} {
		rs, err := conn.Query(ctx, q)
		if err != nil {
			t.Fatalf("%.40s: %s", q, describe(err))
		}
		for rs.Next() {
			var s string
			if err := rs.Scan(&s); err != nil {
				t.Fatal(err)
			}
			add(s)
		}
		rs.Close()
	}
	sort.Strings(out)
	return strings.Join(out, "\n") + "\n"
}

func TestRoleGrantMatrix(t *testing.T) {
	c := sharedPG
	got := grantMatrix(t, c, migratedDB(t, c))
	if os.Getenv("SAKURAOPS_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Join(repoRoot, "test/integration/testdata"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoRoot, "test/integration", grantsGolden), []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "test/integration", grantsGolden))
	if err != nil {
		t.Fatal(err)
	}
	want := string(raw)
	if got == want {
		return
	}
	wl, gl := map[string]bool{}, map[string]bool{}
	for _, l := range strings.Split(want, "\n") {
		wl[l] = true
	}
	for _, l := range strings.Split(got, "\n") {
		gl[l] = true
	}
	for _, l := range strings.Split(got, "\n") {
		if !wl[l] {
			t.Errorf("UNREVIEWED privilege (not in the allow-list): %s", l)
		}
	}
	for _, l := range strings.Split(want, "\n") {
		if !gl[l] {
			t.Errorf("privilege in the allow-list that no longer exists (review, then update the golden file): %s", l)
		}
	}
}
