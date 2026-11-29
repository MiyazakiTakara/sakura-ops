// Package boundary holds tests of the architecture boundaries that must stay mechanically true (ADR 0001/0002).
package boundary

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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

// importers returns the packages (of the dependency closure of pkg) that import path directly.
func importers(t *testing.T, root, pkg, path string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}} {{join .Imports \",\"}}", pkg)
	cmd.Dir = root
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -deps %s: %v: %s", pkg, err, errb.String())
	}
	var res []string
	for _, line := range strings.Split(out.String(), "\n") {
		name, imps, _ := strings.Cut(line, " ")
		for _, i := range strings.Split(imps, ",") {
			if i == path {
				res = append(res, name)
			}
		}
	}
	return res
}

func linked(ds []string) map[string]bool {
	set := map[string]bool{}
	for _, d := range ds {
		set[d] = true
	}
	return set
}

// TestHubLinksNoIssuerCode (NEXT-017a): the hub, the migrator and the signer must link no issuer code: not the CA key
// (internal/issuer/cakey), not the issuance policy and socket server (internal/issuer), not the issuer's database adapter,
// not the issuer binary. The wire protocol and client (internal/issuerwire, no key, no issuance logic) and the verification
// library (internal/agentident) are allowed: P08 will call the issuer, the gateway will verify. The issuer binary must link them
// (positive assertions, so the guard cannot pass vacuously).
func TestHubLinksNoIssuerCode(t *testing.T) {
	root := moduleRoot(t)
	forbidden := []string{"internal/issuer", "internal/issuer/cakey", "internal/issuer/sqlstore", "cmd/sakuraops-issuer"}
	for _, bin := range []string{"./cmd/sakuraops-server", "./cmd/sakuraops-migrate", "./cmd/sakuraops-signer"} {
		ds := deps(t, root, bin)
		if len(ds) < 20 {
			t.Fatalf("suspiciously small dependency list for %s: %d", bin, len(ds))
		}
		set := linked(ds)
		for _, f := range forbidden {
			if set[mod+f] {
				t.Errorf("%s links %s: only the issuer process may hold CA key code", bin, f)
			}
		}
	}
	// The hub does link the registry side (identity creation and the gateway's lookup read the database): the guard is about keys.
	hub := linked(deps(t, root, "./cmd/sakuraops-server"))
	for _, want := range []string{"internal/agents", "internal/gateway/revocation"} {
		if !hub[mod+want] {
			t.Errorf("the hub no longer links %s: the guard is out of date", want)
		}
	}
	iss := linked(deps(t, root, "./cmd/sakuraops-issuer"))
	for _, want := range append(forbidden[:3:3], "internal/agentident", "internal/issuerwire", "internal/agentident/secretfile") {
		if !iss[mod+want] {
			t.Errorf("the issuer binary no longer links %s: the guard is out of date", want)
		}
	}
}

// TestIssuerLinksNoSignerCode: the two privileged processes are separate (ADR 0001/0002): the issuer must link no signer code
// or signing key code, and the signer none of the issuer's (checked above with the hub).
func TestIssuerLinksNoSignerCode(t *testing.T) {
	root := moduleRoot(t)
	iss := linked(deps(t, root, "./cmd/sakuraops-issuer"))
	for _, f := range []string{"internal/signer", "internal/signer/sqlstore", "internal/signing/signkey", "internal/signerclient", "cmd/sakuraops-signer"} {
		if iss[mod+f] {
			t.Errorf("the issuer links %s: the issuer and the signer are separate privileged processes", f)
		}
	}
	if len(iss) < 20 {
		t.Fatalf("suspiciously small dependency list: %d", len(iss))
	}
}

// agentSourceDirs are scanned for network and process APIs that the dependency list cannot show (crypto/x509 imports net).
var agentSourceDirs = []string{"cmd/sakuraops-agent", "internal/agent", "internal/agentident"}

var forbiddenAgentCalls = regexp.MustCompile(`\bnet\.(Listen|Dial|ListenUnix|DialUnix|ListenPacket|Lookup|Resolver)|"net/http"|"os/exec"|"crypto/tls"|exec\.Command|os\.StartProcess`)

// TestAgentLinksNoHubCode: the agent binary links only an explicit allow-list of SakuraOps packages (verification
// of signed commands, the shared action contracts, its own core, the identity verification library and its key/CSR helpers),
// no hub-side code (store, HTTP server, database, signer, signing keys, issuer, gateway), no database driver, no os/exec
// (the agent has no way to start a process or a shell) and, until NEXT-017b adds the gateway client and updates this test on
// purpose, no network I/O: "net" is linked only because crypto/x509 imports it (checked to be its only importer), and
// the agent's own sources are scanned for any listen, dial, resolver, HTTP, TLS or process call.
func TestAgentLinksNoHubCode(t *testing.T) {
	root := moduleRoot(t)
	ds := deps(t, root, "./cmd/sakuraops-agent")
	if len(ds) < 20 {
		t.Fatalf("suspiciously small dependency list: %d", len(ds))
	}
	allowed := map[string]bool{}
	for _, p := range []string{"schemas", "internal/task", "internal/signing", "internal/buildinfo", "internal/agent/action",
		"internal/agent/config", "internal/agent/core", "internal/agent/journal", "cmd/sakuraops-agent",
		"internal/agentident", "internal/agentident/agentkey", "internal/agentident/secretfile"} {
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
		case d == "os/exec", d == "net/http", d == "crypto/tls", strings.HasPrefix(d, "google.golang.org/grpc"):
			t.Errorf("the agent links %s: no process execution and no network transport in this release", d)
		}
	}
	if set["net"] {
		for _, imp := range importers(t, root, "./cmd/sakuraops-agent", "net") {
			if imp != "crypto/x509" {
				t.Errorf("%s imports net: only crypto/x509 may (it is how the agent parses certificates)", imp)
			}
		}
	}
	// Positive: the guard is not vacuous, and the agent really verifies with the shared libraries.
	for _, want := range []string{"internal/signing", "internal/task", "internal/agent/core", "internal/agentident", "internal/agentident/agentkey"} {
		if !set[mod+want] {
			t.Errorf("the agent binary does not link %s: the guard is out of date", want)
		}
	}
	for _, bad := range []string{"internal/signing/signkey", "internal/signer", "internal/store", "internal/issuer", "internal/issuer/cakey",
		"internal/issuer/sqlstore", "internal/issuerwire", "internal/gateway/revocation", "internal/agents"} {
		if set[mod+bad] {
			t.Errorf("the agent links %s", bad)
		}
	}
	scanned := 0
	for _, dir := range agentSourceDirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			scanned++
			if m := forbiddenAgentCalls.Find(b); m != nil {
				t.Errorf("%s uses %q: the agent has no network or process API in this release", strings.TrimPrefix(path, root), m)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 10 {
		t.Fatalf("source scan looked at %d files: the guard is out of date", scanned)
	}
	t.Logf("sakuraops-agent: %d packages, SakuraOps packages limited to the allow-list; %d source files scanned", len(ds), scanned)
}
