//go:build lab

// Package lab runs the NEXT-020 lab scenarios against the whole stack as separate processes on loopback (scripts/lab.sh): real
// PostgreSQL, migrator, signer, issuer, gateway, worker, hub and real agents, plus simulated agents in this process. Opt-in:
// `make lab-test` (needs PostgreSQL binaries, SAKURAOPS_LAB_PG_BIN; no docker, no root, nothing leaves 127.0.0.1).
package lab

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/test/lab/labkit"
)

var (
	repo   string
	lab    *labkit.Lab
	labDir string
)

func TestMain(m *testing.M) { os.Exit(runMain(m)) }

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func labsh(args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(repo, "scripts", "lab.sh"), args...)
	cmd.Dir = repo
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

func runMain(m *testing.M) int {
	var err error
	if repo, err = filepath.Abs("../.."); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	own := os.Getenv("SAKURAOPS_LAB_DIR") == ""
	labDir = os.Getenv("SAKURAOPS_LAB_DIR")
	if own {
		// A short path: Unix socket paths are limited to about 107 bytes. Under the repository's git-ignored bin/.
		labDir = filepath.Join(repo, "bin", "lab", "t"+strconv.Itoa(os.Getpid()%100000))
		hub, err1 := freePort()
		gw, err2 := freePort()
		enr, err3 := freePort()
		if err1 != nil || err2 != nil || err3 != nil {
			fmt.Fprintln(os.Stderr, "no free loopback port", err1, err2)
			return 1
		}
		args := []string{"up", "-dir", labDir, "-agents", "3", "-hub-port", strconv.Itoa(hub), "-gateway-port", strconv.Itoa(gw), "-enroll-port", strconv.Itoa(enr)}
		if bin := firstEnv("SAKURAOPS_LAB_PG_BIN", "SAKURAOPS_IT_LOCAL_PG_BIN"); bin != "" {
			args = append(args, "-pg-bin", bin)
		}
		start := time.Now()
		out, err := labsh(args...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "lab up failed: %v\n%s\n", err, out)
			_, _ = labsh("down", "-dir", labDir)
			return 1
		}
		fmt.Fprintf(os.Stderr, "lab up in %s (dir %s)\n", time.Since(start).Round(time.Millisecond), labDir)
	}
	if lab, err = labkit.Load(labDir); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	code := m.Run()
	if own {
		if os.Getenv("SAKURAOPS_LAB_KEEP") != "" {
			fmt.Fprintf(os.Stderr, "lab kept in %s (scripts/lab.sh down -dir %s -purge)\n", labDir, labDir)
		} else if out, err := labsh("down", "-dir", labDir, "-purge"); err != nil {
			fmt.Fprintf(os.Stderr, "lab down failed: %v\n%s\n", err, out)
			code = 1
		}
	}
	return code
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := os.Getenv(n); v != "" {
			return v
		}
	}
	return ""
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}
