//go:build integration

package integration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollinfo"
)

func configKey() enrollinfo.TrustKey {
	pub := strings.Repeat("07", 32)
	raw, _ := hex.DecodeString(pub)
	sum := sha256.Sum256(raw)
	return enrollinfo.TrustKey{KeyID: "ed25519:" + hex.EncodeToString(sum[:])[:32], PublicKey: pub}
}

// NEXT-026: the read-only values of the Add server wizard. Authorization is the global enrollment.manage permission, it is session
// only, nothing that is not configured is invented, and the document carries no secret.
func TestEnrollmentConfigEndpoint(t *testing.T) {
	info := enrollinfo.Info{
		ControllerURL: "https://enroll.example.test:9444", ControllerCASHA: strings.Repeat("a", 64),
		GatewayAddress: "gw.example.test:8443", GatewayServerName: "gw.example.test", GatewayCASHA: strings.Repeat("b", 64),
		TrustKeys: []enrollinfo.TrustKey{configKey()}, MinVersion: "0.2.0",
	}
	e := newRBACEnv(t, authOpts{idle: 48 * time.Hour, abs: 72 * time.Hour, reauth: 15 * time.Minute, enrollInfo: info})
	a := e.adminSession()
	r := e.as(a, "GET", "/api/v1/enrollment-config", nil)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	got := decode[apitypes.EnrollmentConfig](t, r)
	if !got.CommandReady || len(got.Missing) != 0 || got.ControllerUrl == nil || *got.ControllerUrl != info.ControllerURL ||
		got.TrustKeys == nil || len(*got.TrustKeys) != 1 {
		t.Fatalf("unexpected answer: %s", r.body)
	}
	// The release key and the verifier pin were NOT configured: absent, not defaulted.
	if got.ReleaseKeyId != nil || got.VerifierSha256 != nil {
		t.Fatalf("a release key or verifier pin was invented: %s", r.body)
	}
	for _, bad := range []string{"password", "token", "private", "secret"} {
		if strings.Contains(strings.ToLower(string(r.body)), bad) {
			t.Fatalf("the answer mentions %q: %s", bad, r.body)
		}
	}
	// Anonymous: 401. An account without enrollment.manage: 403.
	if r := e.do("GET", "/api/v1/enrollment-config", nil); r.code != 401 {
		t.Fatalf("anonymous: %d", r.code)
	}
	e.give("bob", "viewer", "allow", "")
	bob := e.mustLogin("bob", bobPW)
	if r := e.as(bob, "GET", "/api/v1/enrollment-config", nil); r.code != 403 {
		t.Fatalf("viewer: %d", r.code)
	}
	// A token is refused (session only).
	tk, _ := e.mkToken(a, alicePW, "ci", 30, "host.read")
	if r := e.do("GET", "/api/v1/enrollment-config", nil, withHeader("Authorization", "Bearer "+tk)); r.code != 403 {
		t.Fatalf("token: %d %s", r.code, r.body)
	}
}

func TestEnrollmentConfigWithoutAFileInventsNothing(t *testing.T) {
	e := newRBACEnv(t, authOpts{idle: 48 * time.Hour, abs: 72 * time.Hour, reauth: 15 * time.Minute})
	r := e.as(e.adminSession(), "GET", "/api/v1/enrollment-config", nil)
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(r.body, &raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) != 2 || string(raw["command_ready"]) != "false" {
		t.Fatalf("expected only command_ready=false and missing, got %s", r.body)
	}
	got := decode[apitypes.EnrollmentConfig](t, r)
	if len(got.Missing) != 5 {
		t.Fatalf("missing %v", got.Missing)
	}
}
