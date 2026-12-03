//go:build integration

package integration

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/servertls"
)

// Review F7: the role check also requires session_user = current_user. A login role that is a member of sakuraops_enroll and switches to it
// (`options=-c role=...`) has current_user sakuraops_enroll but is not it: the process refuses to run, and so does every binary that uses the
// shared check (store.CurrentUser: worker, signer, issuer, gateway, enrollment, audit prune).
func TestEnrollProcessRefusesASwitchedRole(t *testing.T) {
	w := newEnrollWorld(t, enrollment.RateConfig{})
	e := w.e
	ctx := context.Background()
	su := e.c.superConn(t, e.db)
	login := "it_sess_" + randHex(4)
	for _, q := range []string{`CREATE ROLE ` + login + ` LOGIN PASSWORD 'pw-` + login + `'`, `GRANT CONNECT ON DATABASE ` + e.db + ` TO ` + login, `GRANT sakuraops_enroll TO ` + login} {
		if _, err := su.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %s", q, describe(err))
		}
	}
	t.Cleanup(func() {
		admin := e.c.superConn(t, e.db)
		_, _ = admin.Exec(ctx, `DROP OWNED BY `+login)
		_, _ = admin.Exec(ctx, `DROP ROLE `+login)
	})
	dir := shortDir(t)
	if err := servertls.Generate(dir, []string{"127.0.0.1"}, servertls.DefaultValidity, time.Now()); err != nil {
		t.Fatal(err)
	}
	dsn := e.c.dsn(login, e.db, "pw-"+login)
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	dsn += sep + "options=-c%20role%3Dsakuraops_enroll"
	code, out := runCmd(t, 30*time.Second, enrollBin, w.enrollArgs(dir, freePort(t), dsn, w.ie.sock)...)
	if code != 3 || !strings.Contains(out, "database role must be sakuraops_enroll") {
		t.Fatalf("a switched role: exit %d: %s", code, out)
	}
}
