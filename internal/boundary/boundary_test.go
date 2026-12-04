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
		"internal/signer", "internal/signer/sqlstore", "internal/signing/signkey", "internal/signerclient", "internal/signerwire", "cmd/sakuraops-signer",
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

// agentTransportDir is the ONLY place of the agent that may import gRPC and crypto/tls and dial out (NEXT-017b).
const agentTransportDir = "internal/agent/transport"

// agentEnrollDir is the agent's only OTHER outbound client (NEXT-023): the HTTPS enrollment client, pinned to an explicit CA file, no
// redirects, no proxy. It may import net/http and crypto/tls and nothing else of the network stack; listening and processes stay forbidden everywhere.
const agentEnrollDir = "internal/agent/enroll"

// forbiddenAgentCalls applies to every agent source file outside the transport: no network I/O, no TLS, no HTTP, no process.
var forbiddenAgentCalls = regexp.MustCompile(`\bnet\.(Listen|Dial|ListenUnix|DialUnix|ListenPacket|Lookup|Resolver)|"net/http"|"os/exec"|"crypto/tls"|exec\.Command|os\.StartProcess|google\.golang\.org/grpc`)

// forbiddenAgentEverywhere applies to ALL agent sources, the transport included: the agent has no inbound port and starts no
// process. Dialing out is the transport's, listening never.
var forbiddenAgentEverywhere = regexp.MustCompile(`\bnet\.(Listen|ListenUnix|ListenPacket)|tls\.Listen|grpc\.NewServer|\bhttp\.(ListenAndServe|Server\b|Serve\()|"os/exec"|exec\.Command|os\.StartProcess`)

// TestAgentLinksNoHubCode: the agent binary links only an explicit allow-list of SakuraOps packages (verification
// of signed commands, the shared action contracts, its own core, the identity verification library, its key/CSR helpers and, since
// NEXT-017b, its gateway transport and the generated protocol), no hub-side code (store, HTTP server, database, signer, signing
// keys, issuer, gateway), no database driver and no os/exec (the agent has no way to start a process or a shell). Network
// access is allowed ONLY through internal/agent/transport: it is the one agent package that imports gRPC and crypto/tls, no
// other SakuraOps package of the agent's closure may import crypto/tls, net/http or gRPC (the generated protocol package imports
// gRPC by construction), and the agent's own sources are scanned for any listener, server, resolver, HTTP, TLS (outside the transport)
// or process call. The agent never listens.
func TestAgentLinksNoHubCode(t *testing.T) {
	root := moduleRoot(t)
	ds := deps(t, root, "./cmd/sakuraops-agent")
	if len(ds) < 20 {
		t.Fatalf("suspiciously small dependency list: %d", len(ds))
	}
	allowed := map[string]bool{}
	for _, p := range []string{"schemas", "internal/task", "internal/signing", "internal/buildinfo", "internal/agent/action",
		"internal/agent/config", "internal/agent/core", "internal/agent/journal", "cmd/sakuraops-agent",
		"internal/agentident", "internal/agentident/agentkey", "internal/agentident/secretfile",
		"internal/agent/transport", "internal/agentproto/agentv1", "internal/agent/enroll", "internal/agent/enrolltoken"} {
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
		case d == "os/exec":
			t.Errorf("the agent links %s: no process execution", d)
		}
	}
	// Only the transport (and the generated protocol, for gRPC) may import the network stack directly.
	for _, path := range []string{"crypto/tls", "net/http", "google.golang.org/grpc", "net"} {
		for _, imp := range importers(t, root, "./cmd/sakuraops-agent", path) {
			if !strings.HasPrefix(imp, mod) {
				continue // the standard library and third parties import each other freely
			}
			if imp == mod+"internal/agent/transport" || (imp == mod+"internal/agent/enroll" && (path == "crypto/tls" || path == "net/http")) || (path == "google.golang.org/grpc" && imp == mod+"internal/agentproto/agentv1") {
				continue
			}
			t.Errorf("%s imports %s: only internal/agent/transport may (the agent's single network client)", strings.TrimPrefix(imp, mod), path)
		}
	}
	if set["net"] {
		for _, imp := range importers(t, root, "./cmd/sakuraops-agent", "net") {
			if strings.HasPrefix(imp, mod) && imp != mod+"internal/agent/transport" {
				t.Errorf("%s imports net", imp)
			}
		}
	}
	// Positive: the guard is not vacuous, the agent really verifies with the shared libraries and really has the transport.
	for _, want := range []string{"internal/signing", "internal/task", "internal/agent/core", "internal/agentident", "internal/agentident/agentkey", "internal/agent/transport"} {
		if !set[mod+want] {
			t.Errorf("the agent binary does not link %s: the guard is out of date", want)
		}
	}
	if len(importers(t, root, "./cmd/sakuraops-agent", "google.golang.org/grpc")) == 0 || len(importers(t, root, "./cmd/sakuraops-agent", "crypto/tls")) == 0 {
		t.Error("the importer probe found no gRPC or TLS importer: the guard is out of date")
	}
	for _, bad := range []string{"internal/signing/signkey", "internal/signer", "internal/store", "internal/issuer", "internal/issuer/cakey",
		"internal/issuer/sqlstore", "internal/issuerwire", "internal/gateway/revocation", "internal/gateway/server", "internal/gateway/sqlstore",
		"internal/gateway/servertls", "internal/gateway/testpki", "internal/gateway/gwtest", "internal/agents", "internal/httpserver"} {
		if set[mod+bad] {
			t.Errorf("the agent links %s", bad)
		}
	}
	scanned, transportScanned := 0, 0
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
			rel := strings.TrimPrefix(path, root+"/")
			inTransport := strings.HasPrefix(rel, agentTransportDir+"/")
			if inTransport {
				transportScanned++
			}
			if m := forbiddenAgentEverywhere.Find(b); m != nil {
				t.Errorf("%s uses %q: the agent has no listener, no server and no process API", rel, m)
			}
			if !inTransport && !strings.HasPrefix(rel, agentEnrollDir+"/") {
				if m := forbiddenAgentCalls.Find(b); m != nil {
					t.Errorf("%s uses %q: only %s may use the network stack", rel, m, agentTransportDir)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 10 || transportScanned < 2 {
		t.Fatalf("source scan looked at %d files (%d in the transport): the guard is out of date", scanned, transportScanned)
	}
	// The scan patterns are not vacuous: they match what they are meant to catch.
	for _, probe := range []string{"net.Listen(\"tcp\", a)", "grpc.NewServer()", "http.ListenAndServe(a, nil)", "exec.Command(\"sh\")", "tls.Listen(\"tcp\", a, c)"} {
		if !forbiddenAgentEverywhere.MatchString(probe) {
			t.Errorf("the listener/process pattern misses %q", probe)
		}
	}
	if !forbiddenAgentCalls.MatchString(`import "crypto/tls"`) || !forbiddenAgentCalls.MatchString(`net.Dial("tcp", a)`) {
		t.Error("the network pattern misses its probes")
	}
	t.Logf("sakuraops-agent: %d packages, SakuraOps packages limited to the allow-list; %d source files scanned (%d in the transport)", len(ds), scanned, transportScanned)
}

// TestHubLinksNoGatewayCode (NEXT-017b): the hub, the migrator, the signer and the issuer must link no gateway code (the agent
// endpoint, its connection-state adapter, the server certificate generator, the gateway binary), no agent transport and no
// gRPC at all: the hub cannot terminate agent connections. The read-only revocation lookup (internal/gateway/revocation) is shared
// by design. The gateway binary must link the gateway packages (positive assertions).
func TestHubLinksNoGatewayCode(t *testing.T) {
	root := moduleRoot(t)
	forbidden := []string{"internal/gateway/server", "internal/gateway/sqlstore", "internal/gateway/servertls", "internal/gateway/testpki",
		"internal/gateway/gwtest", "cmd/sakuraops-gateway", "internal/agent/transport", "internal/agent/core"}
	for _, bin := range []string{"./cmd/sakuraops-server", "./cmd/sakuraops-migrate", "./cmd/sakuraops-signer", "./cmd/sakuraops-issuer"} {
		set := linked(deps(t, root, bin))
		if len(set) < 20 {
			t.Fatalf("suspiciously small dependency list for %s: %d", bin, len(set))
		}
		for _, f := range forbidden {
			if set[mod+f] {
				t.Errorf("%s links %s: only the gateway process terminates agent connections", bin, f)
			}
		}
		for d := range set {
			if strings.HasPrefix(d, "google.golang.org/grpc") {
				t.Errorf("%s links %s: no gRPC server or client outside the gateway and the agent", bin, d)
				break
			}
		}
	}
	gw := linked(deps(t, root, "./cmd/sakuraops-gateway"))
	for _, want := range []string{"internal/gateway/server", "internal/gateway/sqlstore", "internal/gateway/servertls", "internal/gateway/revocation", "internal/agentident", "internal/agentproto/agentv1"} {
		if !gw[mod+want] {
			t.Errorf("the gateway binary no longer links %s: the guard is out of date", want)
		}
	}
}

// TestGatewayLinksNoHubOrKeyCode: the gateway process holds no key and serves no browser: it must not link the hub's HTTP server
// or UI, the signer, the issuer or any signing/CA key code, nor the agent's own core and transport. It shares internal/store with
// the hub (the typed queries); what it may do in the database is bounded by its role (migration 00013), not by this package list.
func TestGatewayLinksNoHubOrKeyCode(t *testing.T) {
	root := moduleRoot(t)
	gw := linked(deps(t, root, "./cmd/sakuraops-gateway"))
	if len(gw) < 20 {
		t.Fatalf("suspiciously small dependency list: %d", len(gw))
	}
	for _, f := range []string{"internal/httpserver", "internal/webui", "internal/signer", "internal/signer/sqlstore", "internal/signing/signkey", "internal/signerclient",
		"internal/signing", "internal/issuer", "internal/issuer/cakey", "internal/issuer/sqlstore", "internal/agentident/agentkey",
		"internal/agent/core", "internal/agent/transport", "internal/agent/action", "internal/agent/journal", "internal/agent/config",
		"cmd/sakuraops-server", "cmd/sakuraops-signer", "cmd/sakuraops-issuer", "cmd/sakuraops-agent", "internal/gateway/testpki", "internal/gateway/gwtest"} {
		if gw[mod+f] {
			t.Errorf("the gateway links %s", f)
		}
	}
	if gw["os/exec"] {
		t.Error("the gateway links os/exec")
	}
	// NEXT-027: the gateway relays a renewal to the issuer through the wire client (no key, no issuance logic), as the enrollment process does.
	if !gw[mod+"internal/issuerwire"] {
		t.Error("the gateway no longer links internal/issuerwire: renewal is out of date")
	}
}

// TestGatewayLabSeamNotInProduction: the lab push seam (internal/gateway/server/labseam.go, build tag gatewaylab) must not be part
// of any production build. Positive and negative: the tag selects the file, the default build does not, no untagged source refers to
// the seam, and the production gateway binary contains none of its strings.
func TestGatewayLabSeamNotInProduction(t *testing.T) {
	root := moduleRoot(t)
	files := func(tags string) string {
		args := []string{"list"}
		if tags != "" {
			args = append(args, "-tags", tags)
		}
		args = append(args, "-f", "{{join .GoFiles \" \"}}", "./internal/gateway/server")
		cmd := exec.Command("go", args...)
		cmd.Dir = root
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list: %v", err)
		}
		return string(out)
	}
	if strings.Contains(files(""), "labseam.go") {
		t.Fatal("labseam.go is part of the default (production) build of internal/gateway/server")
	}
	if !strings.Contains(files("gatewaylab"), "labseam.go") {
		t.Fatal("the gatewaylab tag no longer selects labseam.go: the guard is out of date")
	}
	// No untagged, non-test source may mention the seam: the only definitions are in labseam.go, the only users are tests.
	seam := regexp.MustCompile(`\bLab(PushOffer|PushOfferEpoch|PushCancel|PushDrain|PushRaw|SetSink|Epoch)\b|ErrLab(NoStream|Frozen|Host|Queue)`)
	scanned := 0
	for _, dir := range []string{"cmd", "internal"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, "/labseam.go") {
				return nil
			}
			b, _ := os.ReadFile(path)
			scanned++
			if m := seam.Find(b); m != nil {
				t.Errorf("%s refers to the lab seam (%q)", strings.TrimPrefix(path, root), m)
			}
			return nil
		})
	}
	if scanned < 50 {
		t.Fatalf("scanned only %d files", scanned)
	}
	// The production binary, built the way a release is built (no tags), carries none of the seam's strings.
	bin := filepath.Join(t.TempDir(), "sakuraops-gateway")
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, "./cmd/sakuraops-gateway")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("sakuraops_gateway")) {
		t.Fatal("the binary scan is vacuous: a known string is missing")
	}
	for _, s := range []string{"gateway lab seam", "LabPushOffer", "LabSetSink", "gatewaylab"} {
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("the production gateway binary contains %q", s)
		}
	}
	// Make-based builds must never pass the tag either.
	for _, f := range []string{"Makefile", "mk/db.mk", "mk/e2e.mk", "mk/compose.mk", "mk/supply-chain.mk"} {
		mb, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(mb), "\n") {
			if strings.Contains(line, "gatewaylab") && strings.Contains(line, "go build") {
				t.Errorf("%s builds with the lab tag: %s", f, line)
			}
		}
	}
}

// TestSignerClientLinksNoSignerLogic (NEXT-018a): the signer client imports only the wire package, so a process that calls the
// signer (the worker) links no signer policy, key code or database adapter.
func TestSignerClientLinksNoSignerLogic(t *testing.T) {
	root := moduleRoot(t)
	set := linked(deps(t, root, "./internal/signerclient"))
	if !set[mod+"internal/signerwire"] {
		t.Fatal("the signer client no longer links internal/signerwire: the guard is out of date")
	}
	for _, f := range []string{"internal/signer", "internal/signer/sqlstore", "internal/signing/signkey", "cmd/sakuraops-signer"} {
		if set[mod+f] {
			t.Errorf("internal/signerclient links %s", f)
		}
	}
}

// TestWorkerBoundaries (NEXT-018a, ADR 0001/0002): the run worker is its own process. It links the signer's wire types and client
// and the verification-only side of internal/signing, but no signer logic, key code, issuer code, gateway server code or HTTP
// server; and no other binary links the worker.
func TestWorkerBoundaries(t *testing.T) {
	root := moduleRoot(t)
	wk := linked(deps(t, root, "./cmd/sakuraops-worker"))
	if len(wk) < 20 {
		t.Fatalf("suspiciously small dependency list for the worker: %d", len(wk))
	}
	for _, f := range []string{
		"internal/signer", "internal/signer/sqlstore", "internal/signing/signkey", "cmd/sakuraops-signer",
		"internal/issuer", "internal/issuer/cakey", "internal/issuer/sqlstore", "cmd/sakuraops-issuer",
		"internal/gateway/server", "internal/gateway/sqlstore", "internal/gateway/servertls", "cmd/sakuraops-gateway",
		"internal/httpserver", "internal/webui", "cmd/sakuraops-server", "cmd/sakuraops-migrate", "cmd/sakuraops-agent",
		"internal/agent/core", "internal/agent/transport", "internal/agent/action",
	} {
		if wk[mod+f] {
			t.Errorf("the worker links %s", f)
		}
	}
	for _, want := range []string{"internal/signerwire", "internal/signerclient", "internal/worker", "internal/worker/sqlstore", "internal/signing", "internal/store"} {
		if !wk[mod+want] {
			t.Errorf("the worker no longer links %s: the guard is out of date", want)
		}
	}
	for _, bin := range []string{"./cmd/sakuraops-server", "./cmd/sakuraops-migrate", "./cmd/sakuraops-signer", "./cmd/sakuraops-issuer", "./cmd/sakuraops-gateway", "./cmd/sakuraops-agent"} {
		set := linked(deps(t, root, bin))
		for _, f := range []string{"internal/worker", "internal/worker/sqlstore", "cmd/sakuraops-worker"} {
			if set[mod+f] {
				t.Errorf("%s links %s: only the worker process may hold worker code", bin, f)
			}
		}
	}
	// The hub creates runs (internal/runs) and must still never sign or call the signer.
	hub := linked(deps(t, root, "./cmd/sakuraops-server"))
	if !hub[mod+"internal/runs"] {
		t.Error("the hub no longer links internal/runs: the guard is out of date")
	}
}

// TestEnrollmentListenerOnlyInTheEnrollProcess (issue #99): the agent-facing enrollment listener (internal/enrollhttp) lives in its own
// binary, sakuraops-enroll, with its own database role. The hub must NOT link it (it keeps the administrator side, internal/enrollment,
// and no issuer socket client at all), and no other binary may link it. The enroll process links the listener, the issuer SOCKET CLIENT
// and the shared store, and none of the hub's HTTP server, UI, administrator wiring, signer, issuer, gateway or worker code, and it
// cannot start a process or a shell.
func TestEnrollmentListenerOnlyInTheEnrollProcess(t *testing.T) {
	root := moduleRoot(t)
	hub := linked(deps(t, root, "./cmd/sakuraops-server"))
	if !hub[mod+"internal/enrollment"] || !hub[mod+"internal/httpserver"] {
		t.Fatal("the hub no longer links the administrator side of enrollment: the guard is out of date")
	}
	for _, bad := range []string{"internal/enrollhttp", "internal/issuerwire", "internal/issuer", "internal/issuer/cakey", "internal/issuer/sqlstore"} {
		if hub[mod+bad] {
			t.Errorf("the hub links %s: the agent-facing listener and the issuer client belong to sakuraops-enroll only", bad)
		}
	}
	for _, bin := range []string{"./cmd/sakuraops-agent", "./cmd/sakuraops-gateway", "./cmd/sakuraops-issuer", "./cmd/sakuraops-signer", "./cmd/sakuraops-worker", "./cmd/sakuraops-migrate", "./cmd/sakuraops-front"} {
		if linked(deps(t, root, bin))[mod+"internal/enrollhttp"] {
			t.Errorf("%s links internal/enrollhttp: only sakuraops-enroll serves the enrollment listener", bin)
		}
	}
	en := linked(deps(t, root, "./cmd/sakuraops-enroll"))
	for _, want := range []string{"internal/enrollhttp", "internal/enrollment", "internal/issuerwire", "internal/store", "internal/agentident"} {
		if !en[mod+want] {
			t.Errorf("the enroll binary no longer links %s: the guard is out of date", want)
		}
	}
	for _, bad := range []string{
		"internal/httpserver", "internal/webui", // internal/store pulls the admin-side packages in (shared store, like the gateway and the worker): the role is the control there
		"internal/signer", "internal/signer/sqlstore", "internal/signing/signkey", "internal/signerclient", "internal/signerwire", "cmd/sakuraops-signer",
		"internal/issuer", "internal/issuer/cakey", "internal/issuer/sqlstore", "cmd/sakuraops-issuer",
		"internal/gateway/server", "internal/gateway/sqlstore", "internal/gateway/servertls", "cmd/sakuraops-gateway", "internal/agent/transport", "internal/agent/core",
		"internal/worker", "internal/worker/sqlstore", "cmd/sakuraops-worker", "cmd/sakuraops-server", "cmd/sakuraops-migrate", "cmd/sakuraops-agent",
	} {
		if en[mod+bad] {
			t.Errorf("the enroll binary links %s: it runs the enrollment listener and nothing else", bad)
		}
	}
	if en["os/exec"] {
		t.Error("the enroll binary links os/exec")
	}
	if en["google.golang.org/grpc"] {
		t.Error("the enroll binary links grpc")
	}
}

// forbiddenEnrollClient: the enrollment client is allowed net/http and crypto/tls, but only in the pinned form it builds itself: no
// package-level client or helper (they use the default transport, which follows redirects and reads the proxy environment), no proxy
// from the environment, no switch that turns certificate verification off.
var forbiddenEnrollClient = regexp.MustCompile(`http\.DefaultClient|http\.DefaultTransport|\bhttp\.(Get|Post|PostForm|Head)\(|ProxyFromEnvironment|InsecureSkipVerify|VerifyPeerCertificate|VerifyConnection`)

func enrollClientViolations(src []byte) []string {
	var out []string
	for _, line := range strings.Split(string(src), "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "//") {
			continue // prose may name what it forbids
		}
		if m := forbiddenEnrollClient.FindString(line); m != "" {
			out = append(out, m)
		}
	}
	return out
}

// TestAgentEnrollClientIsPinnedAndHasNoDefaults (NEXT-023 review F7): internal/agent/enroll gets net/http and crypto/tls, so it is
// scanned for the ways a client quietly stops being pinned.
func TestAgentEnrollClientIsPinnedAndHasNoDefaults(t *testing.T) {
	// The scan is not vacuous: each of these must be reported.
	for _, probe := range []string{`resp, err := http.Get(u)`, `http.DefaultClient.Do(req)`, `http.Post(u, "x", nil)`, `http.Head(u)`, `Proxy: http.ProxyFromEnvironment,`,
		`&tls.Config{InsecureSkipVerify: true}`, `c := http.DefaultTransport`, `VerifyPeerCertificate: f,`} {
		if len(enrollClientViolations([]byte(probe))) == 0 {
			t.Errorf("the scan misses %q", probe)
		}
	}
	if v := enrollClientViolations([]byte("// no http.Get, no InsecureSkipVerify here\nx := 1")); len(v) != 0 {
		t.Errorf("a comment was reported: %v", v)
	}
	root := moduleRoot(t)
	scanned := 0
	err := filepath.WalkDir(filepath.Join(root, agentEnrollDir), func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		for _, v := range enrollClientViolations(b) {
			t.Errorf("%s uses %s: the enrollment client must stay pinned (no defaults, no environment proxy, no verification switch)", strings.TrimPrefix(path, root+"/"), v)
		}
		return nil
	})
	if err != nil || scanned < 2 {
		t.Fatalf("scanned %d files: %v", scanned, err)
	}
}
