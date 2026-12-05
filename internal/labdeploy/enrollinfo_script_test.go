package labdeploy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/enrollinfo"
)

// scripts/lab-enroll-info.sh writes the file the lab hub mounts for the "Dodaj serwer" wizard (NEXT-029b). These tests run the real script on a fake
// public/ directory and parse the result with the hub's own parser, so a file the hub would refuse at start (it refuses to start on a bad file) is a test failure.

func labCert(t *testing.T, dns []string, ips []net.IP) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: dns, IPAddresses: ips}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// publicDir makes <dir>/public like lab-secrets.sh does (public material only) and returns <dir> and the signer key it recorded.
func publicDir(t *testing.T, withKey bool) (dir string, keyID, keyHex string) {
	t.Helper()
	dir = t.TempDir()
	pub := filepath.Join(dir, "public")
	if err := os.Mkdir(pub, 0o755); err != nil {
		t.Fatal(err)
	}
	gw := labCert(t, []string{"lab-hub.example.internal", "other.example.internal"}, []net.IP{net.ParseIP("192.0.2.10")})
	for name, b := range map[string][]byte{"gateway-server.crt": gw, "gateway-server-ca.crt": gw, "enroll-server-ca.crt": labCert(t, []string{"enroll.example.internal"}, nil)} {
		if err := os.WriteFile(filepath.Join(pub, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if withKey {
		raw := bytes.Repeat([]byte{7}, 32)
		sum := sha256.Sum256(raw)
		keyID, keyHex = "ed25519:"+hex.EncodeToString(sum[:])[:32], hex.EncodeToString(raw)
		if err := os.WriteFile(filepath.Join(pub, "signer-public-key.txt"), []byte("key_id="+keyID+"\npublic_key_hex="+keyHex+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, keyID, keyHex
}

func runEnrollInfo(t *testing.T, dir string, env ...string) (int, string) {
	t.Helper()
	cmd := exec.Command("bash", "../../scripts/lab-enroll-info.sh", "--secrets-dir", dir)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, out.String()
}

func TestEnrollInfoScriptWritesWhatTheWizardNeedsAndTheHubAccepts(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is needed for the certificate names")
	}
	dir, keyID, keyHex := publicDir(t, true)
	code, out := runEnrollInfo(t, dir, "SAKURAOPS_LAB_GATEWAY_BIND=192.0.2.10", "SAKURAOPS_LAB_ENROLL_BIND=192.0.2.10", "SAKURAOPS_LAB_GATEWAY_PORT=18443", "SAKURAOPS_LAB_ENROLL_PORT=18444")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	path := filepath.Join(dir, "public", "enrollment-info.json")
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("file mode: %v %v", st, err)
	}
	info, err := enrollinfo.Load(path) // the hub's own strict parser
	if err != nil {
		t.Fatalf("the hub would refuse this file: %v", err)
	}
	if m := info.Missing(); len(m) != 0 {
		t.Errorf("the command is not ready, missing %v", m)
	}
	if info.ControllerURL != "https://192.0.2.10:18444" || info.GatewayAddress != "192.0.2.10:18443" || info.GatewayServerName != "lab-hub.example.internal" {
		t.Errorf("addresses: %+v", info)
	}
	if len(info.TrustKeys) != 1 || info.TrustKeys[0].KeyID != keyID || info.TrustKeys[0].PublicKey != keyHex {
		t.Errorf("trust key: %+v", info.TrustKeys)
	}
	if info.MinVersion == "" {
		t.Errorf("no minimum version")
	}
	if info.ControllerCASHA == "" || info.GatewayCASHA == "" {
		t.Errorf("CA fingerprints are missing")
	}
	// The file hash is what sha256sum prints for the CA file on the host (the wizard says so).
	b, _ := os.ReadFile(filepath.Join(dir, "public", "enroll-server-ca.crt"))
	if sum := sha256.Sum256(b); info.ControllerCASHA != hex.EncodeToString(sum[:]) {
		t.Errorf("controller_ca_sha256 is not the sha256 of the file")
	}
	body, _ := os.ReadFile(path)
	for _, bad := range []string{"PRIVATE", "token", "password", "secrets"} {
		if strings.Contains(strings.ToLower(string(body)), strings.ToLower(bad)) {
			t.Errorf("the public file mentions %q", bad)
		}
	}
}

func TestEnrollInfoScriptDefaultsAreTheLoopbackOfASingleHost(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl is needed for the certificate names")
	}
	dir, _, _ := publicDir(t, true)
	if code, out := runEnrollInfo(t, dir); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	info, err := enrollinfo.Load(filepath.Join(dir, "public", "enrollment-info.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.ControllerURL != "https://127.0.0.1:8444" || info.GatewayAddress != "127.0.0.1:8443" {
		t.Errorf("defaults: %+v", info)
	}
	// An explicit name wins, for both listeners.
	if code, out := runEnrollInfo(t, dir, "SAKURAOPS_LAB_AGENT_HOST=lab-hub.example.internal"); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	info, _ = enrollinfo.Load(filepath.Join(dir, "public", "enrollment-info.json"))
	if info.ControllerURL != "https://lab-hub.example.internal:8444" || info.GatewayAddress != "lab-hub.example.internal:8443" {
		t.Errorf("agent host: %+v", info)
	}
}

func TestEnrollInfoScriptLeavesOutWhatItCannotDeriveAndNeverWritesAValueTheHubRefuses(t *testing.T) {
	dir, _, _ := publicDir(t, false) // an existing install before signer-public-key.txt exists
	if code, out := runEnrollInfo(t, dir); code != 0 {
		t.Fatalf("a missing key must not fail the script: exit %d: %s", code, out)
	}
	info, err := enrollinfo.Load(filepath.Join(dir, "public", "enrollment-info.json"))
	if err != nil {
		t.Fatalf("the hub would refuse this file: %v", err)
	}
	if got := strings.Join(info.Missing(), ","); !strings.Contains(got, enrollinfo.MissingTrustKeys) {
		t.Errorf("without the signer key the file must say trust_keys is missing, got %q", got)
	}
	// Hostile values from the environment are dropped, never written (the file is interpolated into a root command line).
	hostile := []string{"SAKURAOPS_LAB_AGENT_HOST=x;rm -rf /", "SAKURAOPS_LAB_MIN_VERSION=1.0; reboot", "SAKURAOPS_LAB_RELEASE_KEY_ID=rel-ed25519:zz", "SAKURAOPS_LAB_VERIFIER_SHA256=abc", "SAKURAOPS_LAB_ENROLL_PORT=99999999"}
	if code, out := runEnrollInfo(t, dir, hostile...); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	path := filepath.Join(dir, "public", "enrollment-info.json")
	info, err = enrollinfo.Load(path)
	if err != nil {
		t.Fatalf("the hub would refuse this file: %v", err)
	}
	body, _ := os.ReadFile(path)
	for _, bad := range []string{"rm -rf", "reboot", "zz", `"abc"`} {
		if strings.Contains(string(body), bad) {
			t.Errorf("a hostile value reached the file: %q in %s", bad, body)
		}
	}
	if info.ControllerURL != "https://127.0.0.1:8444" || info.MinVersion != "" || info.ReleaseKeyID != "" || info.VerifierSHA != "" {
		t.Errorf("a bad host falls back to the loopback default (with a warning); a bad version, key id or hash is left out, not written or guessed: %+v", info)
	}
}

func TestEnrollInfoScriptKeepsTheValuesTheOwnerGaveOnce(t *testing.T) {
	dir, _, _ := publicDir(t, true)
	rk, vs := "rel-ed25519:"+strings.Repeat("c", 32), strings.Repeat("d", 64)
	if code, out := runEnrollInfo(t, dir, "SAKURAOPS_LAB_MIN_VERSION=0.3.1", "SAKURAOPS_LAB_RELEASE_KEY_ID="+rk, "SAKURAOPS_LAB_VERIFIER_SHA256="+vs); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	// An update in a shell without those variables regenerates the file and keeps them.
	if code, out := runEnrollInfo(t, dir); code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	info, err := enrollinfo.Load(filepath.Join(dir, "public", "enrollment-info.json"))
	if err != nil {
		t.Fatal(err)
	}
	if info.MinVersion != "0.3.1" || info.ReleaseKeyID != rk || info.VerifierSHA != vs {
		t.Errorf("owner values were lost: %+v", info)
	}
}

func TestEnrollInfoScriptRefusesWithoutThePublicDirectory(t *testing.T) {
	if code, _ := runEnrollInfo(t, t.TempDir()); code != 2 {
		t.Errorf("a directory without public/ must be a usage error, got %d", code)
	}
}

// lab-install.sh must write the file before every start of the hub, and update must do it after the migrations and before the services restart (a
// failing step there leaves the old release running). A static check of the order; the Lab Upgrade Drill proves it on a real stack.
func TestLabInstallPreparesTheEnrollmentInfoBeforeEveryStartOfTheHub(t *testing.T) {
	b, err := os.ReadFile("../../scripts/lab-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, fn := range []string{"cmd_install", "cmd_start", "cmd_update", "cmd_restore"} {
		start := strings.Index(s, "\n"+fn+"() {")
		if start < 0 {
			t.Fatalf("%s not found", fn)
		}
		body := s[start:]
		if end := strings.Index(body[1:], "\n}\n"); end > 0 {
			body = body[:end+1]
		}
		prep := strings.Index(body, "prepare_enrollment_info")
		up := strings.LastIndex(body, "compose up -d --no-build --wait --wait-timeout 300") // the one that starts the hub (the first of update/restore only starts postgres)
		if prep < 0 || up < 0 || prep > up {
			t.Errorf("%s: prepare_enrollment_info must come before the compose up that starts the hub (prepare=%d up=%d)", fn, prep, up)
		}
	}
	upd := s[strings.Index(s, "\ncmd_update() {"):]
	if mig, prep := strings.Index(upd, "compose run --rm --no-deps migrate"), strings.Index(upd, "prepare_enrollment_info"); mig < 0 || prep < mig {
		t.Errorf("update must prepare the file AFTER the migrations (migrate=%d prepare=%d)", mig, prep)
	}
	// The writability check comes first, so "Nothing was changed" is true: before the backup and the build.
	if chk, bk := strings.Index(upd, "enrollment_info_target_ok"), strings.Index(upd, "do_backup"); chk < 0 || bk < 0 || chk > bk {
		t.Errorf("update must check the public directory before the backup (check=%d backup=%d)", chk, bk)
	}
	// Never a key, certificate or secret: the only compose run it makes is the signer's public-key command.
	if !strings.Contains(s, "signer pubkey -key /run/secrets/signer_key") {
		t.Errorf("the public key must come from the signer's own pubkey command")
	}
}

// SAKURAOPS_LAB_AGENT_HOST is kept like the other owner values, and a change is announced (NEXT-029b review).
func TestEnrollInfoScriptKeepsTheAgentHostAndWarnsWhenItChanges(t *testing.T) {
	dir, _, _ := publicDir(t, true)
	load := func() enrollinfo.Info {
		t.Helper()
		info, err := enrollinfo.Load(filepath.Join(dir, "public", "enrollment-info.json"))
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	if code, out := runEnrollInfo(t, dir, "SAKURAOPS_LAB_AGENT_HOST=lab-hub.example.internal"); code != 0 || strings.Contains(out, "WARNING") {
		t.Fatalf("first value: exit %d, %s", code, out)
	}
	// An update in a shell that does not export it keeps the name; the bind address does not take over.
	if code, out := runEnrollInfo(t, dir, "SAKURAOPS_LAB_ENROLL_BIND=192.0.2.10"); code != 0 || strings.Contains(out, "WARNING") {
		t.Fatalf("kept value: exit %d, %s", code, out)
	}
	if got := load().ControllerURL; got != "https://lab-hub.example.internal:8444" {
		t.Errorf("the kept host was lost: %s", got)
	}
	// A different value replaces it and says so, naming both.
	code, out := runEnrollInfo(t, dir, "SAKURAOPS_LAB_AGENT_HOST=other.example.internal")
	if code != 0 || !strings.Contains(out, "WARNING") || !strings.Contains(out, "lab-hub.example.internal") || !strings.Contains(out, "other.example.internal") {
		t.Errorf("a changed host must be announced with both names: exit %d, %s", code, out)
	}
	if got := load().GatewayAddress; got != "other.example.internal:8443" {
		t.Errorf("the new host was not used: %s", got)
	}
	// A hostile value is ignored with a warning; the kept one is not overwritten by it.
	if code, out := runEnrollInfo(t, dir, "SAKURAOPS_LAB_AGENT_HOST=x;reboot"); code != 0 || !strings.Contains(out, "WARNING") {
		t.Errorf("a hostile host must be ignored with a warning: exit %d, %s", code, out)
	}
	side, _ := os.ReadFile(filepath.Join(dir, "public", "enrollment-agent-host.txt"))
	if strings.TrimSpace(string(side)) != "other.example.internal" {
		t.Errorf("the sidecar holds %q", side)
	}
}

// Ports are decimal: 08443 is 8443, never an octal error or a different number, and an overlong or out-of-range one falls back to the default.
func TestEnrollInfoScriptPortsAreBaseTenAndBounded(t *testing.T) {
	dir, _, _ := publicDir(t, true)
	for _, c := range []struct{ env, want string }{{"08443", "127.0.0.1:8443"}, {"09999", "127.0.0.1:9999"}, {"00000", "127.0.0.1:8443"}, {"70000", "127.0.0.1:8443"}, {"99999999999999999999", "127.0.0.1:8443"}, {"80a", "127.0.0.1:8443"}} {
		if code, out := runEnrollInfo(t, dir, "SAKURAOPS_LAB_GATEWAY_PORT="+c.env, "LC_ALL=tr_TR.UTF-8"); code != 0 {
			t.Fatalf("%s: exit %d: %s", c.env, code, out)
		}
		info, err := enrollinfo.Load(filepath.Join(dir, "public", "enrollment-info.json"))
		if err != nil {
			t.Fatalf("%s: the hub would refuse the file: %v", c.env, err)
		}
		if info.GatewayAddress != c.want {
			t.Errorf("port %q: gateway_address %q, want %q", c.env, info.GatewayAddress, c.want)
		}
	}
}
