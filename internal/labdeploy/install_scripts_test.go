package labdeploy

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const (
	installPath   = "../../scripts/lab-install.sh"
	bootstrapPath = "../../scripts/lab-bootstrap-admin.sh"
)

// buildCheckRemoval is the ONE line the "no docker rm" guards exempt: the removal, by its own id, of the temporary container
// verify_build_identity creates to read a binary's build identity. The whole trimmed line must match, not a substring.
const buildCheckRemoval = `docker rm -f "${build_check_cx}" >/dev/null 2>&1 || true`

// The temporary build-check container is removed once (a single site) and an interrupt removes it too (NEXT-036 backlog from NEXT-033).
func TestBuildCheckContainerIsRemovedOnInterrupt(t *testing.T) {
	text := read(t, installPath)
	n := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == buildCheckRemoval {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the exempt removal line appears %d times, want exactly 1", n)
	}
	for _, want := range []string{"trap 'remove_build_check; trap - INT TERM; exit 130' INT", "trap 'remove_build_check; trap - INT TERM; exit 143' TERM"} {
		if !strings.Contains(text, want) {
			t.Errorf("lab-install.sh has no %q", want)
		}
	}
}

// pathWithoutDocker is a PATH that has the basic tools the scripts use and never a docker binary, whatever this machine has.
func pathWithoutDocker(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, tool := range []string{"dirname", "basename", "sort", "head", "tr", "awk", "sed", "stat", "mkdir", "cat", "date", "id", "sha256sum", "find", "getent", "mktemp", "rm", "install", "chmod"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runBash(t *testing.T, env []string, script string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Env = env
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

// The install script checks the secret files against its own table; it must be the table of scripts/lab-secrets.sh, file for file.
func TestInstallScriptOwnerTableMatchesTheSecretsScript(t *testing.T) {
	want := owners(t)
	got := map[string]int{}
	for _, m := range regexp.MustCompile(`\[([a-z_]+)\]=([0-9]+)`).FindAllStringSubmatch(read(t, installPath), -1) {
		n, _ := strconv.Atoi(m[2])
		got[m[1]] = n
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("lab-install.sh: owner of %s = %d, lab-secrets.sh says %d", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && k != "signer_run" && k != "issuer_run" {
			t.Errorf("lab-install.sh lists %s, which lab-secrets.sh does not create", k)
		}
	}
}

// Review F3: the first update to part C has no enroll container, hence no ':previous' image for it and no image_enroll in the backup's
// manifest. `restore --tag previous` of that backup must leave the service out (and not need or fake an image), start only the other services
// and not wait for it. A static check of the script (the restore itself needs docker; the Lab Compose job covers the normal restore drill).
func TestRestoreSkipsTheEnrollServiceOfAnOlderBackup(t *testing.T) {
	s := read(t, installPath)
	for _, want := range []string{
		"s/^image_enroll=//p",
		`skip_enroll=1`,
		`if [[ "${b}" == enroll && "${skip_enroll}" == 1 ]]; then continue; fi`,
		"up -d --no-build --wait --wait-timeout 300 postgres hub front signer issuer gateway worker",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("lab-install.sh lacks %q", want)
		}
	}
	// Only the enrollment service may be skipped: the loops over the images keep every core service mandatory.
	if strings.Count(s, "== enroll && \"${skip_enroll}\" == 1") < 3 {
		t.Error("the skip is not applied to the image checks, the warning loop and the health wait")
	}
}

func TestInstallScriptRefusalsWithoutDocker(t *testing.T) {
	env := []string{"PATH=" + pathWithoutDocker(t), "HOME=" + t.TempDir()}
	repo, _ := filepath.Abs("../..")
	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no subcommand", nil, 2, "usage"},
		{"unknown subcommand", []string{"destroy"}, 2, "usage"},
		{"preflight without docker", []string{"preflight"}, 1, "docker is not installed"},
		{"backup without a directory", []string{"backup"}, 1, "--backup-dir"},
		{"relative backup directory", []string{"backup", "--backup-dir", "backups"}, 1, "absolute"},
		{"backup inside the repository", []string{"backup", "--backup-dir", filepath.Join(repo, "backups-test")}, 1, "outside the repository"},
		{"restore without arguments", []string{"restore"}, 1, "usage: restore"},
		{"restore bad project name", []string{"restore", "--from", "/x", "--project", "Bad_Name"}, 1, "--project"},
		{"restore bad tag", []string{"restore", "--from", "/x", "--project", "lab-restore", "--tag", "latest"}, 1, "--tag"},
		{"restore from a non-backup", []string{"restore", "--from", t.TempDir(), "--project", "lab-restore"}, 1, "not a backup directory"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, out := runBash(t, env, installPath, c.args...)
			if code != c.code || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, %q; want exit %d mentioning %q", code, out, c.code, c.want)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(repo, "backups-test")); err == nil {
		t.Fatal("a refused backup created a directory inside the repository")
	}
}

func TestInstallScriptsNeverTouchFirewallsPackagesOrData(t *testing.T) {
	for _, f := range []string{installPath, bootstrapPath} {
		for i, line := range strings.Split(read(t, f), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, banned := range []string{"iptables", "nft ", "ufw ", "firewall-cmd", "apt-get", "apt install", "yum ", "dnf ", "systemctl", "volume rm", "volume prune", "down -v", "--volumes", "system prune", "docker rm -f", "docker rmi"} {
				// the one temporary container verify_build_identity creates itself (to read a binary's build identity) and removes by its own id
				if banned == "docker rm -f" && strings.TrimSpace(line) == buildCheckRemoval {
					continue
				}
				if strings.Contains(line, banned) {
					t.Errorf("%s:%d contains %q: %s", f, i+1, banned, strings.TrimSpace(line))
				}
			}
		}
	}
}

func TestBootstrapScriptRefusals(t *testing.T) {
	dir := t.TempDir()
	env := []string{"PATH=" + pathWithoutDocker(t), "HOME=" + dir, "SAKURAOPS_LAB_SECRETS_DIR=" + dir}
	pw := filepath.Join(dir, "pw")
	if err := os.WriteFile(pw, []byte("a-long-enough-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		env  []string
		args []string
		code int
		want string
	}{
		{"no username", env, nil, 2, "usage"},
		{"bad username", env, []string{"--username", "a b"}, 2, "username"},
		{"username with a slash", env, []string{"--username", "../x"}, 2, "username"},
		{"unknown flag", env, []string{"--username", "alice", "--password", "x"}, 2, "usage"},
		{"no secrets directory", []string{"PATH=" + pathWithoutDocker(t)}, []string{"--username", "alice"}, 1, "--secrets-dir"},
		{"password file needs root", env, []string{"--username", "alice", "--password-file", pw}, 3, "needs root"},
		{"no terminal", env, []string{"--username", "alice"}, 3, "no terminal"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "password file needs root" && os.Geteuid() == 0 {
				t.Fatal("this test must run as a normal user")
			}
			code, out := runBash(t, c.env, bootstrapPath, c.args...)
			if code != c.code || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, %q; want exit %d mentioning %q", code, out, c.code, c.want)
			}
			if strings.Contains(out, "a-long-enough-password") {
				t.Fatal("the output holds the password")
			}
		})
	}
	// The script itself never takes a password through argv or the environment.
	text := read(t, bootstrapPath)
	for _, banned := range []string{"--password ", "PASSWORD=", "SAKURAOPS_ADMIN_PASSWORD", "echo \"${pw", "cat \"${pwfile}\""} {
		if strings.Contains(text, banned) {
			t.Errorf("lab-bootstrap-admin.sh contains %q", banned)
		}
	}
}

// An owner-provided UI certificate is installed as given (no lab CA, no generated pair), owned by the front's uid.
func TestOwnerProvidedFrontCertificate(t *testing.T) {
	bin := toolBin(t)
	root := t.TempDir()
	a := filepath.Join(root, "a")
	if code, out := runScript(t, "--no-chown", "--bin-dir", bin, a); code != 0 {
		t.Fatalf("first run: %d %s", code, out)
	}
	b := filepath.Join(root, "b")
	code, out := runScript(t, "--no-chown", "--bin-dir", bin, "--front-cert", filepath.Join(a, "front_tls_crt"), "--front-key", filepath.Join(a, "front_tls_key"), b)
	if code != 0 || !strings.Contains(out, "owner-provided") {
		t.Fatalf("second run: %d %s", code, out)
	}
	for _, n := range []string{"front_tls_crt", "front_tls_key"} {
		x, _ := os.ReadFile(filepath.Join(a, n))
		y, _ := os.ReadFile(filepath.Join(b, n))
		if len(x) == 0 || !bytes.Equal(x, y) {
			t.Errorf("%s was not installed as given", n)
		}
	}
	if _, err := os.Stat(filepath.Join(b, "public", "front-ca.crt")); err == nil {
		t.Error("a lab CA file was published for an owner-provided certificate")
	}
	for _, args := range [][]string{{"--front-cert", filepath.Join(a, "front_tls_crt")}, {"--front-cert", "/nonexistent", "--front-key", "/nonexistent"}} {
		c := filepath.Join(root, "c"+strconv.Itoa(len(args)))
		if code, out := runScript(t, append(append([]string{"--no-chown", "--bin-dir", bin}, args...), c)...); code == 0 || !strings.Contains(out, "together") {
			t.Errorf("%v: exit %d %q", args, code, out)
		}
		if _, err := os.Stat(c); err == nil {
			t.Errorf("%v created a directory", args)
		}
	}
}
