package labdeploy

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Values that appear in test fixtures, in examples or in the development tooling. The lab script must never produce or contain one.
var knownFixtureValues = []string{
	"hunter2", "s3cretpassword", "correct horse battery", "sakuraops-e2e-secret-", "wrong wrong wrong", "changeme", "password123",
	"sakuraops_admin_password", "postgres:postgres", "example-password",
}

var expectedFiles = []string{
	"app_database_url", "app_password", "enroll_database_url", "enroll_password", "enroll_tls_crt", "enroll_tls_key", "front_tls_crt", "front_tls_key", "gateway_client_ca", "gateway_database_url", "gateway_password", "gateway_tls_crt", "gateway_tls_key",
	"issuer_ca_crt", "issuer_ca_key", "issuer_database_url", "issuer_password", "migrator_database_url", "migrator_password", "postgres_password",
	"postgres_pgpass", "signer_database_url", "signer_key", "signer_password", "worker_database_url", "worker_password",
}

// toolBin builds the three key tools once for the tests of this package.
func toolBin(t *testing.T) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("the go tool is not in PATH (go test needs it to build the key tools): %v", err)
	}
	dir := t.TempDir()
	for _, n := range []string{"signer", "issuer", "gateway"} {
		cmd := exec.Command(goBin, "build", "-o", filepath.Join(dir, "sakuraops-"+n), "../../cmd/sakuraops-"+n)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building sakuraops-%s: %v\n%s", n, err, out)
		}
	}
	return dir
}

// keyBody is the first base64 line of a PEM private key: material that identifies the key and is in no header.
func keyBody(pem []byte) []byte {
	lines := bytes.Split(pem, []byte("\n"))
	if len(lines) < 2 {
		return []byte("no-key")
	}
	return bytes.TrimSpace(lines[1])
}

func runScript(t *testing.T, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{scriptPath}, args...)...)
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

func readAll(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	got := map[string][]byte{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		got[e.Name()] = b
	}
	return got
}

func TestLabSecretsScript(t *testing.T) {
	bin := toolBin(t)
	root := t.TempDir()
	dir := filepath.Join(root, "lab-secrets")
	code, out := runScript(t, "--no-chown", "--bin-dir", bin, dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}

	// The set of files, their modes, the directory mode, nothing group or world readable.
	files := readAll(t, dir)
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	if strings.Join(names, ",") != strings.Join(expectedFiles, ",") {
		t.Fatalf("files %v, want %v", names, expectedFiles)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v (%v), want 0700", st.Mode().Perm(), err)
	}
	for _, n := range names {
		st, err := os.Stat(filepath.Join(dir, n))
		if err != nil || st.Mode().Perm() != 0o400 {
			t.Errorf("%s: mode %v (%v), want 0400", n, st.Mode().Perm(), err)
		}
		if len(bytes.TrimSpace(files[n])) == 0 {
			t.Errorf("%s is empty", n)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ".stage")); err == nil {
		t.Error("the staging directory with copies of the private keys was left behind")
	}

	// The script never prints a secret: neither a password nor key or certificate material nor a DSN.
	for n, b := range files {
		if strings.Contains(n, "crt") || strings.Contains(n, "client_ca") {
			continue // public certificates: still not printed, but not secret; checked below with the PEM marker
		}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if len(line) >= 16 && strings.Contains(out, line) {
				t.Errorf("the script output contains a line of %s", n)
			}
		}
	}
	for _, marker := range []string{"PRIVATE KEY", "BEGIN CERTIFICATE", "postgres://", "sakuraops_admin:"} {
		if strings.Contains(out, marker) {
			t.Errorf("the script output contains %q", marker)
		}
	}

	// Fresh random values: all 8 plain passwords differ from each other, and no known fixture value is anywhere (files or output).
	seen := map[string]string{}
	for _, n := range names {
		if strings.HasSuffix(n, "_password") {
			v := strings.TrimSpace(string(files[n]))
			if len(v) != 64 {
				t.Errorf("%s: %d characters, want 64 hex characters", n, len(v))
			}
			if prev, dup := seen[v]; dup {
				t.Errorf("%s and %s share a password", n, prev)
			}
			seen[v] = n
		}
	}
	all := out
	for _, b := range files {
		all += string(b)
	}
	for _, b := range readAll(t, filepath.Join(dir, "public")) {
		all += string(b)
	}
	for _, f := range knownFixtureValues {
		if strings.Contains(all, f) {
			t.Errorf("a known fixture value %q appears in the generated secrets or the output", f)
		}
	}

	// Each DSN names its own role, and its password is the one in that role's password file.
	for _, role := range []string{"migrator", "app", "signer", "issuer", "gateway", "worker", "enroll"} {
		dsn := strings.TrimSpace(string(files[role+"_database_url"]))
		pw := strings.TrimSpace(string(files[role+"_password"]))
		want := "postgres://sakuraops_" + role + ":" + pw + "@postgres:5432/sakuraops?sslmode=disable"
		if dsn != want {
			t.Errorf("%s_database_url does not match its role and password file", role)
		}
	}
	if !strings.HasPrefix(string(files["postgres_pgpass"]), "postgres:5432:sakuraops:sakuraops_admin:"+strings.TrimSpace(string(files["postgres_password"]))) {
		t.Error("postgres_pgpass does not carry the admin password")
	}

	// Key ownership: the signer key only in signer_key, the CA key only in issuer_ca_key; the gateway files hold no private CA or signer key.
	if !bytes.Contains(files["signer_key"], []byte("PRIVATE KEY")) || !bytes.Contains(files["issuer_ca_key"], []byte("PRIVATE KEY")) {
		t.Error("signer_key or issuer_ca_key is not a private key")
	}
	for _, n := range []string{"gateway_client_ca", "gateway_tls_crt", "enroll_tls_crt", "issuer_ca_crt"} {
		if bytes.Contains(files[n], []byte("PRIVATE KEY")) {
			t.Errorf("%s contains a private key", n)
		}
	}
	if !bytes.Equal(files["gateway_client_ca"], files["issuer_ca_crt"]) {
		t.Error("the gateway must pin exactly the issuer's CA certificate")
	}
	sk := keyBody(files["signer_key"])
	for _, n := range names {
		if n != "signer_key" && bytes.Contains(files[n], sk) {
			t.Errorf("%s repeats the signer key", n)
		}
	}
	ck := keyBody(files["issuer_ca_key"])
	for _, n := range names {
		if n != "issuer_ca_key" && bytes.Contains(files[n], ck) {
			t.Errorf("%s repeats the issuer CA key", n)
		}
	}
	pub := readAll(t, filepath.Join(dir, "public"))
	for _, n := range []string{"issuer-ca.crt", "gateway-server-ca.crt", "enroll-server-ca.crt", "gateway-server.crt", "front-ca.crt", "signer-key-id.txt", "signer-public-key.txt", "LAB-ONLY.txt"} {
		if len(pub[n]) == 0 {
			t.Errorf("public/%s is missing", n)
		}
	}
	// The command-signing key a host pins (--trust-key ID=HEX): exactly the two public lines, and the id matches the id file.
	if got, want := string(pub["signer-public-key.txt"]), "key_id="+strings.TrimSpace(string(pub["signer-key-id.txt"]))+"\npublic_key_hex="; !strings.HasPrefix(got, want) || len(strings.TrimSpace(strings.TrimPrefix(got, want))) != 64 {
		t.Errorf("public/signer-public-key.txt is not key_id=<id of signer-key-id.txt> and a 64-digit public_key_hex")
	}
	for n, b := range pub {
		if bytes.Contains(b, []byte("PRIVATE KEY")) {
			t.Errorf("public/%s contains a private key", n)
		}
	}
	for n, b := range pub {
		for _, k := range []string{"signer_key", "issuer_ca_key", "gateway_tls_key", "enroll_tls_key"} {
			if bytes.Contains(b, keyBody(files[k])) {
				t.Errorf("public/%s holds the material of %s", n, k)
			}
		}
	}

	// A second run on the same directory refuses and changes nothing.
	before := readAll(t, dir)
	code, out = runScript(t, "--no-chown", "--bin-dir", bin, dir)
	if code == 0 || !strings.Contains(out, "refusing to overwrite") {
		t.Fatalf("second run: exit %d, %q; want a refusal", code, out)
	}
	for n, b := range readAll(t, dir) {
		if !bytes.Equal(b, before[n]) {
			t.Errorf("%s changed on the refused second run", n)
		}
	}

	// A second, new directory gets different values (fresh randomness, no reuse).
	dir2 := filepath.Join(root, "lab-secrets-2")
	if code, out := runScript(t, "--no-chown", "--bin-dir", bin, dir2); code != 0 {
		t.Fatalf("second directory: exit %d: %s", code, out)
	}
	for n, b := range readAll(t, dir2) {
		if bytes.Equal(b, before[n]) && !strings.HasSuffix(n, "gateway_client_ca") {
			t.Errorf("%s is identical in two runs", n)
		}
	}
}

func TestLabSecretsScriptRefusals(t *testing.T) {
	bin := toolBin(t)
	root := t.TempDir()
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"inside the repository", []string{"--no-chown", "--bin-dir", bin, filepath.Join(repo, "lab-secrets-test")}, "inside the repository"},
		{"relative path", []string{"--no-chown", "--bin-dir", bin, "lab-secrets"}, "absolute"},
		{"missing parent", []string{"--no-chown", "--bin-dir", bin, filepath.Join(root, "no", "such", "dir")}, "does not exist"},
		{"no directory", []string{"--no-chown", "--bin-dir", bin}, "usage"},
		{"two directories", []string{"--no-chown", "--bin-dir", bin, filepath.Join(root, "a"), filepath.Join(root, "b")}, "usage"},
		{"bad gateway name", []string{"--no-chown", "--bin-dir", bin, "--gateway-name", "a b;rm", filepath.Join(root, "g")}, "--gateway-name"},
		{"relative bin dir", []string{"--no-chown", "--bin-dir", "bin", filepath.Join(root, "h")}, "--bin-dir"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out := runScript(t, c.args...)
			if code == 0 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, %q; want a refusal mentioning %q", code, out, c.want)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(repo, "lab-secrets-test")); err == nil {
		t.Fatal("the refused run created a directory inside the repository")
	}

	// An existing directory (even an empty one) and a symlink are never reused.
	existing := filepath.Join(root, "exists")
	if err := os.Mkdir(existing, 0o700); err != nil {
		t.Fatal(err)
	}
	if code, out := runScript(t, "--no-chown", "--bin-dir", bin, existing); code == 0 || !strings.Contains(out, "refusing") {
		t.Errorf("existing directory: exit %d, %q", code, out)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(existing, link); err != nil {
		t.Fatal(err)
	}
	if code, out := runScript(t, "--no-chown", "--bin-dir", bin, link); code == 0 || !strings.Contains(out, "refusing") {
		t.Errorf("symlink: exit %d, %q", code, out)
	}
	if entries, _ := os.ReadDir(existing); len(entries) != 0 {
		t.Errorf("the pre-existing directory was written to: %v", entries)
	}

	// Without --no-chown the script needs root (to give every file to its service uid); as a normal user it refuses and writes nothing.
	if os.Geteuid() != 0 {
		d := filepath.Join(root, "needs-root")
		if code, out := runScript(t, "--bin-dir", bin, d); code == 0 || !strings.Contains(out, "run as root") {
			t.Errorf("non-root without --no-chown: exit %d, %q", code, out)
		}
		if _, err := os.Stat(d); err == nil {
			t.Error("the refused run created the directory")
		}
	}

	// A failing tool leaves nothing behind (no partial secret directory).
	broken := t.TempDir()
	for _, n := range []string{"signer", "issuer", "gateway"} {
		if err := os.WriteFile(filepath.Join(broken, "sakuraops-"+n), []byte("#!/bin/sh\nexit 3\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	d := filepath.Join(root, "partial")
	if code, _ := runScript(t, "--no-chown", "--bin-dir", broken, d); code == 0 {
		t.Error("a failing key tool did not fail the script")
	}
	if _, err := os.Stat(d); err == nil {
		t.Error("a partial secret directory was left behind after a failure")
	}
}

// Nothing in the repository's lab deployment files may contain a known fixture value or a literal credential.
func TestDeploymentFilesCarryNoFixtureSecrets(t *testing.T) {
	for _, p := range []string{composePath, dockerfilePath, scriptPath} {
		text := strings.ToLower(read(t, p))
		for _, f := range knownFixtureValues {
			if strings.Contains(text, strings.ToLower(f)) {
				t.Errorf("%s contains the fixture value %q", p, f)
			}
		}
	}
}
