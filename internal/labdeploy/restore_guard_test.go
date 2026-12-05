package labdeploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// makeBackup writes the files restore checks before it looks at the release (contents are irrelevant: only their hashes are compared).
func makeBackup(t *testing.T, dir string) string {
	t.Helper()
	backup := filepath.Join(dir, "backup")
	if err := os.Mkdir(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	var man strings.Builder
	for _, f := range []string{"db.dump", "signer_run.tar", "issuer_run.tar"} {
		p := filepath.Join(backup, f)
		if err := os.WriteFile(p, []byte("data "+f), 0o600); err != nil {
			t.Fatal(err)
		}
		man.WriteString("sha256_" + f + "=" + fileSHA(t, p) + "\n")
	}
	if err := os.WriteFile(filepath.Join(backup, "manifest.txt"), []byte(man.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return backup
}

// A rollback starts the OLD images with the compose file of the checkout: it must be the file the release was built with. A checkout with another
// compose file is refused before anything is created; the same content at another commit is fine; a release whose commit is not in the clone cannot be
// checked and is refused unless the owner says --skip-commit-check.
func TestRestoreComparesTheComposeFileWithTheReleaseCommit(t *testing.T) {
	const guard = "Check out that commit first"
	e := newReleaseEnv(t)
	sha := e.build(t)
	backup := makeBackup(t, filepath.Dir(e.repo))
	args := func(extra ...string) []string {
		return append([]string{"restore", "--from", backup, "--project", "lab-restore", "--release", sha}, extra...)
	}
	noStart := func(env *releaseEnv, name string) {
		t.Helper()
		l := env.dockerLog()
		for _, forbidden := range []string{" up", " run", "pg_restore"} {
			if strings.Contains(l, forbidden) {
				t.Errorf("%s: a refused restore ran docker %q: %s", name, forbidden, l)
			}
		}
	}
	// Same content at another commit: the guard lets it through (the restore then stops later, at the preflight, which this fake environment cannot pass).
	e.git("commit", "-q", "--allow-empty", "-m", "same files, another commit")
	_ = os.Remove(e.log)
	if _, out := e.run(nil, args()...); strings.Contains(out, guard) || strings.Contains(out, "cannot check this checkout") {
		t.Errorf("identical files at another commit were refused by the guard: %s", out)
	}
	// Another compose file: refused, nothing started.
	compose := filepath.Join(e.repo, "deployment/compose/compose.lab.yaml")
	orig, _ := os.ReadFile(compose)
	if err := os.WriteFile(compose, append(append([]byte{}, orig...), []byte("# a newer compose file\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	e.git("commit", "-q", "-a", "-m", "newer compose file")
	_ = os.Remove(e.log)
	code, out := e.run(nil, args()...)
	if code == 0 || !strings.Contains(out, guard) {
		t.Errorf("a different compose file was not refused: %d %s", code, out)
	}
	noStart(e, "different compose file")
	// roles.sql counts too.
	if err := os.WriteFile(compose, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	e.git("commit", "-q", "-a", "-m", "compose file back")
	roles := filepath.Join(e.repo, "db/bootstrap/roles.sql")
	rb, _ := os.ReadFile(roles)
	if err := os.WriteFile(roles, append(append([]byte{}, rb...), []byte("-- newer\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	e.git("commit", "-q", "-a", "-m", "newer roles")
	_ = os.Remove(e.log)
	if code, out = e.run(nil, args()...); code == 0 || !strings.Contains(out, guard) {
		t.Errorf("a different roles.sql was not refused: %d %s", code, out)
	}
	noStart(e, "different roles.sql")

	// The release's commit is not in this clone: refused (fails closed), allowed with the explicit override.
	e2 := newReleaseEnv(t)
	e2.git("commit", "-q", "--amend", "--allow-empty", "-m", "a different first commit")
	// e2 has the same files as e: created within the same second its first commit has the SAME id as the release commit, and the amend keeps the
	// old object (reflog). Drop it, so the release commit is really absent from this clone.
	e2.git("reflog", "expire", "--expire=now", "--all")
	e2.git("gc", "-q", "--prune=now")
	if c := exec.Command("git", "-C", e2.repo, "cat-file", "-e", sha+"^{commit}"); c.Run() == nil {
		t.Fatalf("test setup: release commit %s is still in the second clone", sha)
	}
	if err := os.MkdirAll(e2.state, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"lab-release." + sha + ".json", "lab-release.sha256"} {
		b, err := os.ReadFile(filepath.Join(e.state, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(e2.state, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Remove(e2.log)
	env2 := []string{"FAKE_RUN_TAG=" + sha}
	code, out = e2.run(env2, args()...)
	if code == 0 || !strings.Contains(out, "cannot check this checkout") {
		t.Errorf("a release whose commit is absent was not refused: %d %s", code, out)
	}
	noStart(e2, "absent commit")
	if _, out = e2.run(env2, args("--skip-commit-check")...); strings.Contains(out, "cannot check this checkout") || !strings.Contains(out, "WARNING: --skip-commit-check") {
		t.Errorf("--skip-commit-check did not override (or did not warn): %s", out)
	}
}
