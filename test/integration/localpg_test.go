//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
)

// localPG is a throwaway PostgreSQL cluster started from a local binary set when
// SAKURAOPS_IT_LOCAL_PG_BIN names its bin directory (for machines without docker).
// It listens on a Unix socket only (listen_addresses = ”), in a private temp
// directory, with scram-sha-256 authentication, and is removed afterwards.
// The docker cluster stays the CI default.
type localPG struct {
	bin  string
	root string
	data string
	sock string
}

func startLocalCluster(bin string) (*cluster, error) {
	root, err := os.MkdirTemp("", "sakuraops-pg-")
	if err != nil {
		return nil, err
	}
	l := &localPG{bin: bin, root: root, data: filepath.Join(root, "data"), sock: filepath.Join(root, "s")}
	c := &cluster{name: "local", superPW: randHex(16), migPW: randHex(16), appPW: randHex(16), signPW: randHex(16), issuePW: randHex(16), gwPW: randHex(16), wkPW: randHex(16), enPW: randHex(16), local: l}
	fail := func(err error) (*cluster, error) { l.stop(); return nil, err }
	if err := os.Mkdir(l.sock, 0o700); err != nil {
		return fail(err)
	}
	pwf := filepath.Join(root, "pw")
	if err := os.WriteFile(pwf, []byte(c.superPW+"\n"), 0o600); err != nil {
		return fail(err)
	}
	if out, err := exec.Command(filepath.Join(bin, "initdb"), "-D", l.data, "-U", "postgres",
		"--auth=scram-sha-256", "--pwfile="+pwf, "-E", "UTF8", "--no-sync").CombinedOutput(); err != nil {
		return fail(fmt.Errorf("initdb: %w: %s", err, out))
	}
	opts := fmt.Sprintf("-c listen_addresses= -c unix_socket_directories=%s -c fsync=off -c full_page_writes=off -c max_connections=100", l.sock)
	if out, err := exec.Command(filepath.Join(bin, "pg_ctl"), "-D", l.data, "-w", "-t", "60", "-o", opts,
		"-l", filepath.Join(root, "log"), "start").CombinedOutput(); err != nil {
		return fail(fmt.Errorf("pg_ctl start: %w: %s", err, out))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, c.dsn("postgres", "postgres", c.superPW))
	if err != nil {
		return fail(fmt.Errorf("connect to local cluster: %s", describe(err)))
	}
	_ = conn.Close(ctx)
	return c, nil
}

func (l *localPG) stop() {
	_ = exec.Command(filepath.Join(l.bin, "pg_ctl"), "-D", l.data, "-m", "immediate", "-w", "stop").Run()
}

// psql runs the real roles.sql through the local psql; the superuser password is passed
// through the environment of the child only.
func (l *localPG) psql(superPW, db string, stdin []byte, env []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(l.bin, "psql"), "-X", "-q", "-v", "ON_ERROR_STOP=1", "-h", l.sock, "-U", "postgres", "-d", db, "-f", "-")
	cmd.Env = append([]string{"PGPASSWORD=" + superPW, "PATH=/usr/bin:/bin"}, env...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.Bytes(), err
}
