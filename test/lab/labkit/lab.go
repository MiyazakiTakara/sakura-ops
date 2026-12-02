// Package labkit is the Go side of the local lab (NEXT-020, scripts/lab.sh, docs/dev/lab.md): it reads the lab's state file, talks to
// the hub through its PUBLIC API like any client, creates the lab's fictional hosts and agent identities, starts in-process
// simulated agents (the real agent core and transport) and checks the network and privilege boundary of the running processes.
// It is test tooling: no binary of the product imports it, and it never prints a password, key or token.
package labkit

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Lab is the parsed lab.env of one lab directory.
type Lab struct {
	Dir     string
	HubPort int
	GWPort  int
	// EnrollPort is the hub's separate agent-facing enrollment listener (HTTPS).
	EnrollPort int
	PGBin      string
	PGSock     string
	DB         string
	UID        int
	Agents     int
	AdminUser  string
	GWName     string
	PGStat     bool
}

// Load reads <dir>/lab.env (written by scripts/lab.sh up).
func Load(dir string) (*Lab, error) {
	f, err := os.Open(filepath.Join(dir, "lab.env"))
	if err != nil {
		return nil, fmt.Errorf("no lab in %s (scripts/lab.sh up first): %w", dir, err)
	}
	defer f.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			kv[k] = v
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	num := func(k string) int { n, _ := strconv.Atoi(kv[k]); return n }
	l := &Lab{Dir: kv["LAB_DIR"], HubPort: num("HUB_PORT"), GWPort: num("GW_PORT"), EnrollPort: num("ENROLL_PORT"), PGBin: kv["PG_BIN"], PGSock: kv["PG_SOCK"], DB: kv["DB_NAME"],
		UID: num("UID"), Agents: num("AGENTS"), AdminUser: kv["ADMIN_USER"], GWName: kv["GW_NAME"], PGStat: kv["PG_STAT"] == "1"}
	if l.Dir == "" || l.HubPort == 0 || l.GWPort == 0 || l.EnrollPort == 0 || l.PGSock == "" || l.DB == "" {
		return nil, errors.New("lab.env is incomplete")
	}
	return l, nil
}

// Path joins elements under the lab directory.
func (l *Lab) Path(elem ...string) string { return filepath.Join(append([]string{l.Dir}, elem...)...) }

// HubURL is the hub's loopback origin.
func (l *Lab) HubURL() string { return "http://127.0.0.1:" + strconv.Itoa(l.HubPort) }

// GatewayAddr is the gateway's loopback address.
func (l *Lab) GatewayAddr() string { return "127.0.0.1:" + strconv.Itoa(l.GWPort) }

// Secret reads the first line of a file under secrets/. The value is returned to the caller and never logged here.
func (l *Lab) Secret(name string) (string, error) {
	b, err := os.ReadFile(l.Path("secrets", name))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// SuperConn connects as the lab cluster's superuser over the Unix socket (the lab's only stand-in for owner-level operations).
func (l *Lab) SuperConn(ctx context.Context) (*pgx.Conn, error) {
	pw, err := l.Secret("pg_super_password")
	if err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword("postgres", pw), Path: "/" + l.DB, RawQuery: url.Values{"host": {l.PGSock}, "sslmode": {"disable"}}.Encode()}
	return pgx.Connect(ctx, u.String())
}

// SQLInt runs a superuser query that returns one integer.
func (l *Lab) SQLInt(ctx context.Context, sql string, args ...any) (int64, error) {
	c, err := l.SuperConn(ctx)
	if err != nil {
		return 0, err
	}
	defer c.Close(ctx)
	var n int64
	err = c.QueryRow(ctx, sql, args...).Scan(&n)
	return n, err
}

// SQLString runs a superuser query that returns one string (empty for NULL).
func (l *Lab) SQLString(ctx context.Context, sql string, args ...any) (string, error) {
	c, err := l.SuperConn(ctx)
	if err != nil {
		return "", err
	}
	defer c.Close(ctx)
	var s *string
	if err := c.QueryRow(ctx, sql, args...).Scan(&s); err != nil {
		return "", err
	}
	if s == nil {
		return "", nil
	}
	return *s, nil
}

// SQLExec runs a superuser statement.
func (l *Lab) SQLExec(ctx context.Context, sql string, args ...any) error {
	c, err := l.SuperConn(ctx)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	_, err = c.Exec(ctx, sql, args...)
	return err
}

// Activate marks hosts active as the database owner.
//
// LAB ONLY, replaced by enrollment in P08: there is no API path from "pending" to "active" before enrollment exists.
func (l *Lab) Activate(ctx context.Context, hostIDs ...string) error {
	return l.SQLExec(ctx, `UPDATE sakuraops.hosts SET state = 'active', policy_rev = policy_rev + 1 WHERE id = ANY($1::uuid[]) AND state = 'pending'`, hostIDs)
}

// EnrollURL is the enrollment listener's URL; its CA file (the only trust anchor an agent is given) is EnrollCA.
func (l *Lab) EnrollURL() string { return "https://127.0.0.1:" + strconv.Itoa(l.EnrollPort) }

// EnrollCA is the CA certificate the enrollment listener's certificate chains to.
func (l *Lab) EnrollCA() string { return l.Path("enroll-tls", "server-ca.crt") }
