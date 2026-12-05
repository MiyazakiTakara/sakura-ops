package labdeploy

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rekey-server-tls (NEXT-046L): new names in the gateway/enrollment/UI certificates. These tests run the real lab-install.sh and lab-secrets.sh with the
// fake docker of release_test.go and the real key tools; the real stack is covered by the Lab Compose job.

type rekeyEnv struct {
	*releaseEnv
	bin string // the key tools
	sec string // the secrets directory
}

func newRekeyEnv(t *testing.T, secretsArgs ...string) *rekeyEnv {
	t.Helper()
	e := newReleaseEnv(t)
	e.setCurrent(e.build(t))
	r := &rekeyEnv{releaseEnv: e, bin: toolBin(t), sec: filepath.Join(t.TempDir(), "secrets")}
	if code, out := runScript(t, append([]string{"--no-chown", "--bin-dir", r.bin}, append(secretsArgs, r.sec)...)...); code != 0 {
		t.Fatalf("lab-secrets: %d %s", code, out)
	}
	return r
}

func (r *rekeyEnv) rekey(env []string, args ...string) (int, string) {
	r.t.Helper()
	return r.run(env, append([]string{"rekey-server-tls", "--no-chown", "--bin-dir", r.bin, "--secrets-dir", r.sec}, args...)...)
}

// snapshot: every file under the secrets directory (including public/) by relative path.
func snapshot(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	m := map[string][]byte{}
	err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		m[rel] = b
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func sameSnapshot(t *testing.T, a, b map[string][]byte, except ...string) {
	t.Helper()
	skip := map[string]bool{}
	for _, e := range except {
		skip[e] = true
	}
	for k, v := range a {
		if skip[k] {
			continue
		}
		if w, ok := b[k]; !ok || !bytes.Equal(v, w) {
			t.Errorf("%s changed (or disappeared)", k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok && !skip[k] {
			t.Errorf("%s appeared", k)
		}
	}
}

func certNames(t *testing.T, b []byte) []string {
	t.Helper()
	blk, _ := pem.Decode(b)
	if blk == nil {
		t.Fatal("not a PEM certificate")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	n := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		n = append(n, ip.String())
	}
	return n
}

func hasName(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

func (r *rekeyEnv) backups() []string {
	m, _ := filepath.Glob(filepath.Join(r.state+".rekey-backups", "*"))
	return m
}

func TestRekeyReplacesOnlyTheGatewayAndEnrollCertificates(t *testing.T) {
	r := newRekeyEnv(t)
	before := snapshot(t, r.sec)
	code, out := r.rekey(nil, "--gateway-name", "gw.example.invalid", "--enroll-name", "en.example.invalid,192.0.2.7")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	after := snapshot(t, r.sec)
	replaced := []string{"gateway_tls_key", "gateway_tls_crt", "enroll_tls_key", "enroll_tls_crt", "public/gateway-server.crt", "public/gateway-server-ca.crt", "public/enroll-server-ca.crt"}
	for _, f := range replaced {
		if bytes.Equal(before[f], after[f]) {
			t.Errorf("%s was not replaced", f)
		}
	}
	// Everything else is byte-identical: the issuer CA and key, the signer key, the database secrets, the UI certificate and its CA.
	sameSnapshot(t, before, after, append(replaced, "public/enrollment-info.json")...)
	for _, f := range []string{"issuer_ca_key", "issuer_ca_crt", "signer_key", "migrator_password", "app_database_url", "postgres_pgpass", "front_tls_key", "front_tls_crt", "public/front-ca.crt", "public/issuer-ca.crt"} {
		if len(after[f]) == 0 || !bytes.Equal(before[f], after[f]) {
			t.Errorf("%s must be byte-identical", f)
		}
	}
	// The new names are in the certificates, the defaults stay.
	gw := certNames(t, after["gateway_tls_crt"])
	if !hasName(gw, "gw.example.invalid") || !hasName(gw, "gateway.lab.invalid") || !hasName(gw, "127.0.0.1") {
		t.Errorf("gateway names %v", gw)
	}
	if !bytes.Equal(after["gateway_tls_crt"], after["public/gateway-server.crt"]) {
		t.Error("public/gateway-server.crt is not the new leaf")
	}
	en := certNames(t, after["enroll_tls_crt"])
	if !hasName(en, "en.example.invalid") || !hasName(en, "192.0.2.7") || !hasName(en, "enroll.lab.invalid") {
		t.Errorf("enroll names %v", en)
	}
	// Modes, backup of the old files, atomic leftovers, output.
	for _, f := range []string{"gateway_tls_key", "gateway_tls_crt", "enroll_tls_key", "enroll_tls_crt"} {
		if st, err := os.Stat(filepath.Join(r.sec, f)); err != nil || st.Mode().Perm() != 0o400 {
			t.Errorf("%s: mode %v (%v), want 0400", f, st.Mode().Perm(), err)
		}
	}
	bk := r.backups()
	if len(bk) != 1 {
		t.Fatalf("backups %v", bk)
	}
	if st, err := os.Stat(bk[0]); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("backup directory mode (%v)", err)
	}
	for _, f := range []string{"gateway_tls_key", "gateway_tls_crt", "enroll_tls_key", "enroll_tls_crt", "gateway-server-ca.crt", "enroll-server-ca.crt"} {
		b, err := os.ReadFile(filepath.Join(bk[0], f))
		st, _ := os.Stat(filepath.Join(bk[0], f))
		key := f
		if strings.HasSuffix(f, ".crt") && strings.Contains(f, "-ca") {
			key = "public/" + f
		}
		if err != nil || !bytes.Equal(b, before[key]) || st.Mode().Perm() != 0o400 {
			t.Errorf("backup of %s is missing, differs or is not 0400", f)
		}
	}
	for _, f := range []string{"front_tls_key", "issuer_ca_key", "signer_key"} {
		if _, err := os.Stat(filepath.Join(bk[0], f)); err == nil {
			t.Errorf("%s must not be in the backup (it is not replaced)", f)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(r.sec, ".rekey*")); len(m) != 0 {
		t.Errorf("leftovers: %v", m)
	}
	for _, want := range []string{"re-enrolled/re-pinned", "gateway CA sha256", "enrollment CA sha256", "DNS:gw.example.invalid"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PRIVATE KEY") || strings.Contains(out, "front-ca.crt into the browser") {
		t.Errorf("unexpected output:\n%s", out)
	}
	if !strings.Contains(string(after["public/enrollment-info.json"]), fileSHA(t, filepath.Join(r.sec, "public/enroll-server-ca.crt"))) {
		t.Error("enrollment-info.json does not carry the new CA hash")
	}
	l := r.dockerLog()
	if !strings.Contains(l, "up -d --no-build --no-deps --force-recreate --wait --wait-timeout 300 gateway enroll hub") {
		t.Errorf("services not recreated as expected:\n%s", l)
	}
}

func TestRekeyWithFrontNameReplacesTheLabFrontCertificate(t *testing.T) {
	r := newRekeyEnv(t)
	before := snapshot(t, r.sec)
	code, out := r.rekey(nil, "--gateway-name", "gw.example.invalid", "--enroll-name", "en.example.invalid", "--front-name", "ui.example.invalid")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	after := snapshot(t, r.sec)
	for _, f := range []string{"front_tls_key", "front_tls_crt", "public/front-ca.crt"} {
		if bytes.Equal(before[f], after[f]) {
			t.Errorf("%s was not replaced", f)
		}
	}
	if !hasName(certNames(t, after["front_tls_crt"]), "ui.example.invalid") || !hasName(certNames(t, after["front_tls_crt"]), "localhost") {
		t.Error("front names")
	}
	for _, f := range []string{"issuer_ca_key", "signer_key", "app_password"} {
		if !bytes.Equal(before[f], after[f]) {
			t.Errorf("%s changed", f)
		}
	}
	if !strings.Contains(out, "front-ca.crt into the browser") || !strings.Contains(r.dockerLog(), "gateway enroll front hub") {
		t.Errorf("front: reminder or recreate missing:\n%s", out)
	}
}

func TestRekeyRefusesWhileAgentsAreActiveUnlessAcknowledged(t *testing.T) {
	r := newRekeyEnv(t)
	before := snapshot(t, r.sec)
	args := []string{"--gateway-name", "gw.example.invalid", "--enroll-name", "en.example.invalid"}
	code, out := r.rekey([]string{"FAKE_ACTIVE=2"}, args...)
	if code == 0 || !strings.Contains(out, "agent identity") || !strings.Contains(out, "Nothing was changed") {
		t.Fatalf("exit %d: %s", code, out)
	}
	sameSnapshot(t, before, snapshot(t, r.sec))
	if len(r.backups()) != 0 || strings.Contains(r.dockerLog(), "force-recreate") {
		t.Error("a refused run backed up or recreated something")
	}
	code, out = r.rekey([]string{"FAKE_ACTIVE=2"}, append(args, "--i-know-agents-must-repin")...)
	if code != 0 || !strings.Contains(out, "WARNING: 2 active agent") {
		t.Fatalf("with the flag: exit %d: %s", code, out)
	}
	if bytes.Equal(before["gateway_tls_crt"], snapshot(t, r.sec)["gateway_tls_crt"]) {
		t.Error("the acknowledged run did not replace the certificate")
	}
}

func TestRekeyLeavesAnOwnerProvidedFrontCertificateAlone(t *testing.T) {
	src := newRekeyEnv(t)
	r := newRekeyEnv(t, "--front-cert", filepath.Join(src.sec, "front_tls_crt"), "--front-key", filepath.Join(src.sec, "front_tls_key"))
	before := snapshot(t, r.sec)
	args := []string{"--gateway-name", "gw.example.invalid", "--enroll-name", "en.example.invalid"}
	code, out := r.rekey(nil, append(args, "--front-name", "ui.example.invalid")...)
	if code == 0 || !strings.Contains(out, "provided by its owner") {
		t.Fatalf("exit %d: %s", code, out)
	}
	sameSnapshot(t, before, snapshot(t, r.sec))
	if code, out = r.rekey(nil, args...); code != 0 {
		t.Fatalf("without --front-name: %d %s", code, out)
	}
	after := snapshot(t, r.sec)
	for _, f := range []string{"front_tls_key", "front_tls_crt"} {
		if !bytes.Equal(before[f], after[f]) {
			t.Errorf("%s changed", f)
		}
	}
}

func TestRekeyRefusesInvalidNamesAndMissingArguments(t *testing.T) {
	r := newRekeyEnv(t)
	before := snapshot(t, r.sec)
	good := []string{"--gateway-name", "gw.example.invalid", "--enroll-name", "en.example.invalid"}
	for _, bad := range []string{"a b", "x;y", "$(id)", "a/b", "é.example", ""} {
		for i, flag := range []string{"--gateway-name", "--enroll-name", "--front-name"} {
			args := append([]string{}, good...)
			if i == 2 {
				args = append(args, flag, bad)
			} else {
				args[i*2+1] = bad
			}
			if code, out := r.rekey(nil, args...); code == 0 {
				t.Errorf("%s %q accepted: %s", flag, bad, out)
			}
		}
	}
	if code, out := r.rekey(nil, "--gateway-name", "gw.example.invalid"); code == 0 || !strings.Contains(out, "usage") {
		t.Errorf("missing --enroll-name: %d %s", code, out)
	}
	sameSnapshot(t, before, snapshot(t, r.sec))
	if len(r.backups()) != 0 || strings.Contains(r.dockerLog(), "force-recreate") {
		t.Error("a refused run changed something")
	}
}

func TestRekeyRefusesWhenARunningImageIsNotTheManifestsOne(t *testing.T) {
	r := newRekeyEnv(t)
	before := snapshot(t, r.sec)
	code, out := r.rekey([]string{"FAKE_MISMATCH=hub"}, "--gateway-name", "gw.example.invalid", "--enroll-name", "en.example.invalid")
	if code == 0 || !strings.Contains(out, "do not match the manifest") {
		t.Fatalf("exit %d: %s", code, out)
	}
	sameSnapshot(t, before, snapshot(t, r.sec))
}
