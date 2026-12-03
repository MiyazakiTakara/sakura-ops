package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/core"
)

// Issue #105: the simulator is off by default in the agent. These are the negative tests; main_test.go has the opted-in ones.

// With no "simulator" in the configuration the adapter is not registered: a correctly signed simulator command is refused as an
// unsupported action (not "not allowed": there is nothing to allow), and nothing is executed.
func TestSimulatorOffByDefaultRefusesASignedSimulatorCommand(t *testing.T) {
	cfg, _ := setup(t, agent)
	envPath, sigPath := signedFiles(t, agent)
	e, out, errb := testEnv(os.Geteuid())
	if code := run([]string{"offer-file", "-config", cfg, "-envelope", envPath, "-signature", sigPath}, e); code != exitFail {
		t.Fatalf("exit %d %s %s", code, out.String(), errb.String())
	}
	var o offerOut
	if err := json.Unmarshal(out.Bytes(), &o); err != nil {
		t.Fatal(err, out.String())
	}
	if o.Status != "rejected" || o.Code != core.CodeActionUnsupport || o.Result != nil || strings.Contains(out.String(), "echo") {
		t.Fatalf("simulator command must be refused as unsupported: %s", out.String())
	}
}

// Listing the simulator in "allow" does not turn it on: without "simulator": true the configuration is refused before anything starts.
func TestSimulatorInAllowWithoutTheSwitchIsAConfigurationError(t *testing.T) {
	cfg, _ := setupWith(t, agent, `,"allow":[{"action_id":"sakura.simulator.echo","version":1}]`)
	for _, cmd := range []string{"check", "run"} {
		e, _, errb := testEnv(os.Geteuid())
		if code := run([]string{cmd, "-config", cfg}, e); code != exitConfig || !strings.Contains(errb.String(), "simulator") {
			t.Errorf("%s: exit %d %q", cmd, code, errb.String())
		}
	}
}

// "simulator": false is the same as absent; an absent allow allows nothing at all (D0 included).
func TestCheckReportsTheSwitchAndNoSimulatorByDefault(t *testing.T) {
	cfg, _ := setupWith(t, agent, `,"simulator":false`)
	e, out, errb := testEnv(os.Geteuid())
	if code := run([]string{"check", "-config", cfg}, e); code != exitOK {
		t.Fatal(code, errb.String())
	}
	if s := out.String(); !strings.Contains(s, "simulator: false") || strings.Contains(s, "sakura.simulator") || strings.Contains(s, "allow:") {
		t.Errorf("check output: %q", s)
	}
	cfg, _ = setupWith(t, agent, simOptIn)
	e, out, errb = testEnv(os.Geteuid())
	if code := run([]string{"check", "-config", cfg}, e); code != exitOK || !strings.Contains(out.String(), "simulator: true") || !strings.Contains(out.String(), "allow: sakura.simulator.echo@1") {
		t.Errorf("opt-in: %d %q %q", code, out.String(), errb.String())
	}
}
