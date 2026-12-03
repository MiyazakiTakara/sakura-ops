package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

func key() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("sakuraops/test-vector/agent-main/v1/never-use"))
	return ed25519.NewKeyFromSeed(seed[:])
}

const (
	host  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	agent = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
)

func setup(t *testing.T, agentID string) (cfgPath, state string) { return setupWith(t, agentID, "") }

// simOptIn is the explicit opt-in of the simulator (issue #105): the switch AND the allow-list entry.
const simOptIn = `,"simulator":true,"allow":[{"action_id":"sakura.simulator.echo","version":1}]`

func setupWith(t *testing.T, agentID, extra string) (cfgPath, state string) {
	d := t.TempDir()
	state = filepath.Join(d, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	p := key().Public().(ed25519.PublicKey)
	doc := fmt.Sprintf(`{"state_dir":%q,"host_id":%q,"agent_id":%q,"trust_keys":[{"key_id":%q,"public_key":%q}]%s}`,
		state, host, agentID, signing.KeyID(p), hex.EncodeToString(p), extra)
	cfgPath = filepath.Join(d, "agent.json")
	if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return
}

func testEnv(euid int) (env, *bytes.Buffer, *bytes.Buffer) {
	var o, e bytes.Buffer
	return env{euid: func() int { return euid }, uid: func() int { return euid }, clockSynced: func() bool { return true }, stdout: &o, stderr: &e}, &o, &e
}

func TestRootIsRefusedForEveryCommand(t *testing.T) {
	cfg, state := setup(t, agent)
	for _, cmd := range []string{"check", "run", "offer-file"} {
		e, _, errb := testEnv(0)
		if code := run([]string{cmd, "-config", cfg}, e); code != exitConfig || !strings.Contains(errb.String(), "root") {
			t.Errorf("%s as root: exit %d %q", cmd, code, errb.String())
		}
	}
	if _, err := os.Stat(filepath.Join(state, "journal.log")); err == nil {
		t.Error("root refusal must happen before the state dir is touched")
	}
}

func TestCheckSummary(t *testing.T) {
	cfg, state := setup(t, "")
	e, out, errb := testEnv(os.Geteuid())
	if code := run([]string{"check", "-config", cfg}, e); code != exitOK {
		t.Fatal(code, errb.String())
	}
	s := out.String()
	for _, want := range []string{"config: ok", "enrolled: false", "simulator: false", "allow: agent.ping@1", "allow: agent.version@1", "allow: linux.facts@1", "trusted_key: ed25519:", "not_enrolled"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in %q", want, s)
		}
	}
	if strings.Contains(s, "public_key") {
		t.Error("check must not print key material")
	}
	os.Chmod(state, 0o755)
	e, _, errb = testEnv(os.Geteuid())
	if code := run([]string{"check", "-config", cfg}, e); code != exitConfig || !strings.Contains(errb.String(), "0700") {
		t.Fatalf("0755 state dir: %d %q", code, errb.String())
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"check"}, {"run", "-config"}, {"check", "-config", "x", "extra"}} {
		e, _, _ := testEnv(1000)
		if code := run(args, e); code != exitUsage {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	e, out, _ := testEnv(1000)
	if code := run([]string{"version"}, e); code != exitOK || !strings.HasPrefix(out.String(), "sakuraops-agent ") {
		t.Error(out.String())
	}
}

func signedFiles(t *testing.T, agentID string) (envPath, sigPath string) {
	t.Helper()
	params := map[string]any{"message": "hi"}
	d, _ := signing.ParamsDigestOf(params)
	now := time.Now().UTC().Truncate(time.Second)
	var aid *string
	if agentID != "" {
		aid = &agentID
	}
	c := signing.Command{ProtocolVersion: 1, CommandID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", StepID: "one", AgentID: aid, HostID: host,
		ActionID: "sakura.simulator.echo", ActionVersion: 1, Params: params, ParamsDigest: d,
		PlanID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PlanDigest: "sha256:" + strings.Repeat("ab", 32), PolicyRevision: 1,
		IssuedAt: now, ExpiresAt: now.Add(100 * time.Second), Nonce: strings.Repeat("a1", 16), ApprovalClass: "D0", TimeoutSeconds: 5,
		KeyID: signing.KeyID(key().Public().(ed25519.PublicKey))}
	env, _ := c.Canonical()
	sig := ed25519.Sign(key(), signing.SignedBytes(signing.DomainCommand, env))
	dir := t.TempDir()
	envPath, sigPath = filepath.Join(dir, "e.json"), filepath.Join(dir, "e.sig")
	os.WriteFile(envPath, env, 0o600)
	os.WriteFile(sigPath, sig, 0o600)
	return
}

func TestOfferFileEndToEnd(t *testing.T) {
	cfg, state := setupWith(t, agent, simOptIn) // the simulator is opt-in (issue #105)
	envPath, sigPath := signedFiles(t, agent)
	e, out, errb := testEnv(os.Geteuid())
	if code := run([]string{"offer-file", "-config", cfg, "-envelope", envPath, "-signature", sigPath}, e); code != exitOK {
		t.Fatal(code, errb.String())
	}
	var o offerOut
	if err := json.Unmarshal(out.Bytes(), &o); err != nil || o.Status != "accepted" || o.State != "succeeded" || o.Result.Outputs["echo"] != "hi" {
		t.Fatalf("%s %v", out.String(), err)
	}
	// Second invocation: the same command is a duplicate and is not run again; the journal survived the process.
	e, out, _ = testEnv(os.Geteuid())
	run([]string{"offer-file", "-config", cfg, "-envelope", envPath, "-signature", sigPath}, e)
	if !strings.Contains(out.String(), `"duplicate"`) {
		t.Fatal(out.String())
	}
	st, _ := os.Stat(filepath.Join(state, "journal.log"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("journal mode %v", st.Mode().Perm())
	}
}

func TestOfferFileNotEnrolledRefuses(t *testing.T) {
	cfg, _ := setup(t, "")
	envPath, sigPath := signedFiles(t, agent)
	e, out, _ := testEnv(os.Geteuid())
	if code := run([]string{"offer-file", "-config", cfg, "-envelope", envPath, "-signature", sigPath}, e); code != exitFail || !strings.Contains(out.String(), "not_enrolled") {
		t.Fatal(code, out.String())
	}
}
