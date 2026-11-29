// Package boundary holds tests of the architecture boundaries that must stay mechanically true (ADR 0001/0002).
package boundary

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const mod = "github.com/MiyazakiTakara/sakura-ops/"

func deps(t *testing.T, root, pkg string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", pkg)
	cmd.Dir = root
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -deps %s: %v: %s", pkg, err, errb.String())
	}
	return strings.Fields(out.String())
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(strings.TrimSpace(string(out)))
}

// TestHubLinksNoSigningCode: the hub (and the migrator) must not link the signer, the signing side of internal/signing
// (Signer, private key files) or the signer's database adapter. Verification code (internal/signing itself) is allowed:
// the hub may one day verify envelopes, but it can never produce one. Run in CI by `make test`.
func TestHubLinksNoSigningCode(t *testing.T) {
	root := moduleRoot(t)
	forbidden := []string{
		"internal/signer", "internal/signer/sqlstore", "internal/signing/signkey", "internal/signerclient", "cmd/sakuraops-signer",
	}
	for _, bin := range []string{"./cmd/sakuraops-server", "./cmd/sakuraops-migrate"} {
		ds := deps(t, root, bin)
		if len(ds) < 20 {
			t.Fatalf("suspiciously small dependency list for %s: %d", bin, len(ds))
		}
		set := map[string]bool{}
		for _, d := range ds {
			set[d] = true
		}
		for _, f := range forbidden {
			if set[mod+f] {
				t.Errorf("%s links %s: the hub must contain no signing code path", bin, f)
			}
		}
		t.Logf("%s: %d packages, none of %v", bin, len(ds), forbidden)
	}
	// The signer binary does link them (the guard is not vacuous).
	sd := strings.Join(deps(t, root, "./cmd/sakuraops-signer"), " ")
	for _, want := range []string{"internal/signer", "internal/signing/signkey", "internal/signer/sqlstore"} {
		if !strings.Contains(sd, mod+want) {
			t.Errorf("the signer binary no longer links %s: the guard is out of date", want)
		}
	}
}

// TestAgentLinksNoHubCode: the agent binary links only an explicit allow-list of SakuraOps packages (verification
// of signed commands, the shared action contracts, its own core), no hub-side code (store, HTTP server, database,
// signer, signing keys), no database driver, no os/exec (the agent has no way to start a process or a shell) and, in
// this release, no network package at all (NEXT-017 adds the gateway client and must update the last check on purpose).
func TestAgentLinksNoHubCode(t *testing.T) {
	root := moduleRoot(t)
	ds := deps(t, root, "./cmd/sakuraops-agent")
	if len(ds) < 20 {
		t.Fatalf("suspiciously small dependency list: %d", len(ds))
	}
	allowed := map[string]bool{}
	for _, p := range []string{"schemas", "internal/task", "internal/signing", "internal/buildinfo", "internal/agent/action",
		"internal/agent/config", "internal/agent/core", "internal/agent/journal", "cmd/sakuraops-agent"} {
		allowed[mod+p] = true
	}
	set := map[string]bool{}
	for _, d := range ds {
		set[d] = true
		switch {
		case strings.HasPrefix(d, mod) && !allowed[d]:
			t.Errorf("the agent links %s: not on the agent's allow-list (hub-side code must never reach a host)", strings.TrimPrefix(d, mod))
		case strings.HasPrefix(d, "github.com/jackc/pgx"), strings.HasPrefix(d, "github.com/pressly/goose"), d == "database/sql":
			t.Errorf("the agent links the database package %s", d)
		case d == "os/exec", d == "net/http", d == "net":
			t.Errorf("the agent links %s: no process execution, no network in this release", d)
		}
	}
	// Positive: the guard is not vacuous, and the agent really verifies with the shared library.
	for _, want := range []string{"internal/signing", "internal/task", "internal/agent/core"} {
		if !set[mod+want] {
			t.Errorf("the agent binary does not link %s: the guard is out of date", want)
		}
	}
	for _, bad := range []string{"internal/signing/signkey", "internal/signer", "internal/store"} {
		if set[mod+bad] {
			t.Errorf("the agent links %s", bad)
		}
	}
	t.Logf("sakuraops-agent: %d packages, SakuraOps packages limited to the allow-list", len(ds))
}
