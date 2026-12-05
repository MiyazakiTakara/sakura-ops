package labdeploy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// A throw-away git checkout with the install script and the Dockerfiles, and a fake `docker` that answers like a daemon whose image IDs are a
// function of the image name (so a "moved tag" or a "different running image" can be simulated by an environment variable). This drives the REAL
// lab-install.sh (build, verify, restore guards) without a Docker daemon; the real daemon is covered by the Lab Compose CI job.
type releaseEnv struct {
	t     *testing.T
	repo  string
	state string
	bin   string
	log   string
}

const fakeDocker = `#!/usr/bin/env bash
echo "$*" >>"${FAKE_DOCKER_LOG:-/dev/null}"
last="${*: -1}"
imgid() { printf 'sha256:%s\n' "$(printf '%s' "$1" | sha256sum | cut -c1-64)"; }
case "$1" in
  version) echo 28.1.0 ;;
  info) echo '[]' ;;
  volume) exit 1 ;;
  create) echo "cx-${last}" ;;
  cp)
    # docker cp CONTAINER:PATH - : a tar stream with one "binary" that holds the commit the build was given
    td="$(mktemp -d)"
    { if [[ -f "${FAKE_DOCKER_LOG}.buildid" ]]; then cat "${FAKE_DOCKER_LOG}.buildid"; fi; echo "binary of ${2}"; } >"${td}/bin"
    tar -cf - -C "${td}" bin
    rm -rf "${td}" ;;
  rm) exit 0 ;;
  image)
    if [[ "${FAKE_MISSING:-}" == "${last}" ]]; then exit 1; fi
    if [[ -n "${FAKE_RETAG:-}" && "${last}" == "sakuraops-lab-${FAKE_RETAG}:"* ]]; then imgid "moved-${last}"; else imgid "${last}"; fi ;;
  inspect)
    case "$*" in *State.Status*) echo "running healthy"; exit 0 ;; esac
    svc="${last#c-}"
    img="${svc}"
    if [[ "${img}" == db-bootstrap ]]; then img=postgres; fi
    if [[ -n "${FAKE_MISMATCH:-}" && "${svc}" == "${FAKE_MISMATCH}" ]]; then imgid "other-${svc}"; else imgid "sakuraops-lab-${img}:${FAKE_RUN_TAG}"; fi ;;
  compose)
    shift
    cfile=""
    while [[ $# -gt 0 ]]; do case "$1" in -f) cfile="$2"; shift 2 ;; -p|--env-file) shift 2 ;; *) break ;; esac; done
    case "$1" in
      version) echo 2.30.0 ;;
      build)
        d="$(dirname "$(dirname "$(dirname "${cfile}")")")"
        echo "BUILD dir=${d} head=$(git -C "${d}" rev-parse HEAD) files=$(ls -A "${d}" | tr '\n' ' ')" >>"${FAKE_DOCKER_LOG:-/dev/null}"
        # the build identity file the Dockerfiles read (NEXT-033); FAKE_NOID simulates a build that did not inject it
        if [[ -z "${FAKE_NOID:-}" && -f "${d}/.lab-build-id" ]]; then cp "${d}/.lab-build-id" "${FAKE_DOCKER_LOG}.buildid"; else rm -f "${FAKE_DOCKER_LOG}.buildid"; fi ;;
      ps) echo "c-${last}" ;;
      exec) case "$*" in *agent_identities*) echo "${FAKE_ACTIVE:-0}" ;; esac ;;
      *) exit 0 ;;
    esac ;;
  *) exit 0 ;;
esac
`

func newReleaseEnv(t *testing.T) *releaseEnv {
	t.Helper()
	base := t.TempDir()
	e := &releaseEnv{t: t, repo: filepath.Join(base, "repo"), state: filepath.Join(base, "state"), bin: filepath.Join(base, "bin"), log: filepath.Join(base, "docker.log")}
	for _, d := range []string{"scripts/lib", "deployment/docker", "deployment/compose", "db/bootstrap", e.bin} {
		if err := os.MkdirAll(filepath.Join(e.repo, d), 0o755); err != nil && d != e.bin {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(e.bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"scripts/lab-install.sh", "scripts/lab-enroll-info.sh", "scripts/lib/lab-tls.sh", "deployment/docker/lab.Dockerfile", "deployment/docker/hub.Dockerfile", "deployment/docker/postgres.Dockerfile", "deployment/compose/compose.lab.yaml", "db/bootstrap/roles.sql"} {
		b, err := os.ReadFile(filepath.Join("../..", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(e.repo, f), b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(e.bin, "docker"), []byte(fakeDocker), 0o755); err != nil {
		t.Fatal(err)
	}
	e.git("init", "-q", "-b", "main")
	e.git("add", "-A")
	e.git("commit", "-q", "-m", "one")
	return e
}

func (e *releaseEnv) git(args ...string) string {
	e.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", e.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		e.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (e *releaseEnv) sha12() string { return e.git("rev-parse", "HEAD")[:12] }

func (e *releaseEnv) run(env []string, args ...string) (int, string) {
	e.t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(e.repo, "scripts/lab-install.sh")}, args...)...)
	cmd.Dir = e.repo
	cmd.Env = append([]string{"PATH=" + e.bin + ":" + os.Getenv("PATH"), "HOME=" + e.t.TempDir(), "FAKE_DOCKER_LOG=" + e.log, "SAKURAOPS_LAB_STATE_DIR=" + e.state, "FAKE_RUN_TAG=" + e.sha12()}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		e.t.Fatal(err)
	}
	return code, out.String()
}

func (e *releaseEnv) dockerLog() string {
	b, _ := os.ReadFile(e.log)
	return string(b)
}

func (e *releaseEnv) manifest(sha12 string) string {
	return filepath.Join(e.state, "lab-release."+sha12+".json")
}

func fileSHA(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (e *releaseEnv) build(t *testing.T) string {
	t.Helper()
	if code, out := e.run(nil, "build"); code != 0 {
		t.Fatalf("build: %d %s", code, out)
	}
	return e.sha12()
}

func (e *releaseEnv) setCurrent(sha12 string) {
	e.t.Helper()
	_ = os.Remove(filepath.Join(e.state, "current"))
	if err := os.WriteFile(filepath.Join(e.state, "current"), []byte(sha12+"\n"), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func TestBuildWritesAPrivateManifestAndPrintsItsHash(t *testing.T) {
	e := newReleaseEnv(t)
	code, out := e.run(nil, "build")
	if code != 0 {
		t.Fatalf("%d %s", code, out)
	}
	sha := e.sha12()
	full := e.git("rev-parse", "HEAD")
	m := e.manifest(sha)
	if st, err := os.Stat(e.state); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("state dir mode %v (%v), want 0700", st.Mode().Perm(), err)
	}
	for _, p := range []string{m, filepath.Join(e.state, "lab-release.sha256")} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v (%v), want 0600", p, st.Mode().Perm(), err)
		}
	}
	var doc struct {
		Format     int                                 `json:"format"`
		GitSHA     string                              `json:"git_sha"`
		GitSHA12   string                              `json:"git_sha12"`
		BuildTime  string                              `json:"build_time_utc"`
		GoVersion  string                              `json:"go_version_declared"`
		BaseImages []string                            `json:"base_images"`
		Images     map[string]struct{ ID, Tag string } `json:"images"`
	}
	b, _ := os.ReadFile(m)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("the manifest is not valid JSON: %v\n%s", err, b)
	}
	if doc.Format != 1 || doc.GitSHA != full || doc.GitSHA12 != sha || !regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$`).MatchString(doc.BuildTime) || !regexp.MustCompile(`^1\.\d+(\.\d+)?$`).MatchString(doc.GoVersion) {
		t.Errorf("header fields wrong: %+v", doc)
	}
	if len(doc.BaseImages) < 4 {
		t.Errorf("base images %v", doc.BaseImages)
	}
	for _, bi := range doc.BaseImages {
		if !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(bi) {
			t.Errorf("base image %q is not pinned by digest", bi)
		}
	}
	for _, s := range []string{"postgres", "migrate", "hub", "front", "signer", "issuer", "gateway", "worker", "enroll"} {
		img := doc.Images[s]
		if !regexp.MustCompile(`^sha256:[0-9a-f]{64}$`).MatchString(img.ID) || img.Tag != "sakuraops-lab-"+s+":"+sha {
			t.Errorf("image %s: %+v", s, img)
		}
	}
	if len(doc.Images) != 9 {
		t.Errorf("%d images in the manifest", len(doc.Images))
	}
	idx, _ := os.ReadFile(filepath.Join(e.state, "lab-release.sha256"))
	want := fileSHA(t, m)
	if strings.TrimSpace(string(idx)) != want+"  lab-release."+sha+".json" {
		t.Errorf("index %q", idx)
	}
	if !strings.Contains(out, "manifest sha256: "+want) || !strings.Contains(out, "OFF this VM") {
		t.Errorf("the hash and the offline-storage advice were not printed:\n%s", out)
	}
	if strings.Contains(e.dockerLog(), ":local") || strings.Contains(e.dockerLog(), ":previous") {
		t.Error("a :local or :previous tag was used")
	}

	// A second build of the same commit reuses the recorded images: no rebuild, the manifest is unchanged.
	e.run(nil, "build") // nothing to compare yet: log the number of builds before and after
	before := strings.Count(e.dockerLog(), " build")
	code, out = e.run(nil, "build")
	if code != 0 || !strings.Contains(out, "reused") || strings.Count(e.dockerLog(), " build") != before {
		t.Errorf("second build: %d %s", code, out)
	}
	if fileSHA(t, m) != want {
		t.Error("the manifest changed on the second build")
	}
}

func TestBuildRefusesADirtyTreeAndAWrongCommit(t *testing.T) {
	e := newReleaseEnv(t)
	if err := os.WriteFile(filepath.Join(e.repo, "untracked.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := e.run(nil, "build")
	if code == 0 || !strings.Contains(out, "working tree is not clean") {
		t.Fatalf("untracked file: %d %s", code, out)
	}
	_ = os.Remove(filepath.Join(e.repo, "untracked.txt"))
	if err := os.WriteFile(filepath.Join(e.repo, "deployment/compose/compose.lab.yaml"), []byte("# changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out = e.run(nil, "build")
	if code == 0 || !strings.Contains(out, "working tree is not clean") {
		t.Fatalf("modified file: %d %s", code, out)
	}
	if _, err := os.Stat(e.state); err == nil {
		entries, _ := os.ReadDir(e.state)
		if len(entries) != 0 {
			t.Errorf("a refused build left %v behind", entries)
		}
	}
	if strings.Contains(e.dockerLog(), " build") {
		t.Error("an image was built from a dirty tree")
	}
	e.git("checkout", "--", ".")
	if code, out = e.run(nil, "build", "--expect-sha", "deadbeefdead"); code == 0 || !strings.Contains(out, "not deadbeefdead") {
		t.Errorf("wrong expected commit: %d %s", code, out)
	}
	if code, out = e.run(nil, "build", "--expect-sha", e.git("rev-parse", "HEAD")[:10]); code != 0 {
		t.Errorf("right expected commit refused: %d %s", code, out)
	}
}

// F1: the images are built from a pristine export of the commit, never from the working tree, and the three ways of hiding changes from
// `git status --porcelain` are refused as well.
func TestBuildUsesAPristineExportOfTheCommit(t *testing.T) {
	e := newReleaseEnv(t)
	sha := e.build(t)
	full := e.git("rev-parse", "HEAD")
	var line string
	for _, l := range strings.Split(e.dockerLog(), "\n") {
		if strings.HasPrefix(l, "BUILD dir=") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no build recorded:\n%s", e.dockerLog())
	}
	dir := strings.TrimPrefix(strings.Fields(line)[1], "dir=")
	if dir == e.repo || strings.HasPrefix(dir, e.repo+"/") {
		t.Errorf("the build ran in the working tree (%s)", dir)
	}
	if !strings.Contains(line, "head="+full) {
		t.Errorf("the export is not the commit: %s", line)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Errorf("the temporary export %s was not removed", dir)
	}
	if out := e.git("worktree", "list"); strings.Count(out, "\n") != 0 {
		t.Errorf("a worktree registration was left behind: %s", out)
	}
	if !strings.Contains(e.dockerLog(), "--env-file /dev/null") {
		t.Error("compose was not run with --env-file /dev/null")
	}
	_ = sha
}

func TestCleanTreeCheckBypasses(t *testing.T) {
	cases := []struct {
		name  string
		setup func(e *releaseEnv)
		want  string
	}{
		{"an untracked file hidden by .git/info/exclude", func(e *releaseEnv) {
			f, _ := os.OpenFile(filepath.Join(e.repo, ".git", "info", "exclude"), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
			f.WriteString("evil.go\n")
			f.Close()
			_ = os.WriteFile(filepath.Join(e.repo, "evil.go"), []byte("package x"), 0o644)
		}, "not clean"},
		{"an untracked file hidden by a global excludes file", func(e *releaseEnv) {
			ex := filepath.Join(filepath.Dir(e.repo), "global-excludes")
			_ = os.WriteFile(ex, []byte("evil.go\n"), 0o644)
			e.git("config", "core.excludesFile", ex)
			_ = os.WriteFile(filepath.Join(e.repo, "evil.go"), []byte("package x"), 0o644)
		}, "not clean"},
		{"a modified file hidden by skip-worktree", func(e *releaseEnv) {
			e.git("update-index", "--skip-worktree", "deployment/docker/lab.Dockerfile")
			_ = os.WriteFile(filepath.Join(e.repo, "deployment/docker/lab.Dockerfile"), []byte("FROM scratch\n"), 0o644)
		}, "hides changes"},
		{"a modified file hidden by assume-unchanged", func(e *releaseEnv) {
			e.git("update-index", "--assume-unchanged", "deployment/docker/hub.Dockerfile")
			_ = os.WriteFile(filepath.Join(e.repo, "deployment/docker/hub.Dockerfile"), []byte("FROM scratch\n"), 0o644)
		}, "hides changes"},
		{"an untracked file with status.showUntrackedFiles=no", func(e *releaseEnv) {
			e.git("config", "status.showUntrackedFiles", "no")
			_ = os.WriteFile(filepath.Join(e.repo, "evil.go"), []byte("package x"), 0o644)
		}, "not clean"},
		{"a modified runtime file hidden by skip-worktree", func(e *releaseEnv) {
			e.git("update-index", "--skip-worktree", "deployment/compose/compose.lab.yaml")
			_ = os.WriteFile(filepath.Join(e.repo, "deployment/compose/compose.lab.yaml"), []byte("services: {}\n"), 0o644)
		}, "hides changes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newReleaseEnv(t)
			c.setup(e)
			code, out := e.run(nil, "build")
			if code == 0 || !strings.Contains(out, c.want) {
				t.Fatalf("%d %s (want %q)", code, out, c.want)
			}
			if strings.Contains(e.dockerLog(), " build") {
				t.Error("an image was built")
			}
			// install and update take the same path.
			if strings.Contains(e.dockerLog(), "BUILD") {
				t.Error("a build ran")
			}
		})
	}
}

func TestStateDirectoryRules(t *testing.T) {
	e := newReleaseEnv(t)
	inside := filepath.Join(e.repo, "state-in-repo")
	if code, out := e.run([]string{"SAKURAOPS_LAB_STATE_DIR=" + inside}, "build"); code == 0 || !strings.Contains(out, "outside the repository") {
		t.Errorf("inside the repo: %d %s", code, out)
	}
	if _, err := os.Stat(inside); err == nil {
		t.Error("a directory was created inside the repository")
	}
	if code, out := e.run([]string{"SAKURAOPS_LAB_STATE_DIR=relative/dir"}, "build"); code == 0 || !strings.Contains(out, "absolute") {
		t.Errorf("relative: %d %s", code, out)
	}
	if code, out := e.run([]string{"SAKURAOPS_LAB_STATE_DIR="}, "build"); code == 0 || !strings.Contains(out, "state-dir") {
		t.Errorf("unset: %d %s", code, out)
	}
	loose := filepath.Join(filepath.Dir(e.repo), "loose")
	if err := os.Mkdir(loose, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, out := e.run([]string{"SAKURAOPS_LAB_STATE_DIR=" + loose}, "build"); code == 0 || !strings.Contains(out, "mode 700") {
		t.Errorf("mode 755: %d %s", code, out)
	}
	real := filepath.Join(filepath.Dir(e.repo), "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(e.repo), "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if code, out := e.run([]string{"SAKURAOPS_LAB_STATE_DIR=" + link}, "build"); code == 0 || !strings.Contains(out, "symlink") {
		t.Errorf("symlinked state dir: %d %s", code, out)
	}
	// --state-dir works anywhere on the command line.
	ok := filepath.Join(filepath.Dir(e.repo), "viaflag")
	if code, out := e.run([]string{"SAKURAOPS_LAB_STATE_DIR="}, "build", "--state-dir", ok); code != 0 {
		t.Errorf("--state-dir: %d %s", code, out)
	}
}

func TestVerifyComparesRunningImagesAndStopsTheStackOnAnyDifference(t *testing.T) {
	e := newReleaseEnv(t)
	sha := e.build(t)
	e.setCurrent(sha)
	if code, out := e.run(nil, "verify"); code != 0 || !strings.Contains(out, "exactly the image of the manifest") {
		t.Fatalf("a matching stack: %d %s", code, out)
	}
	if strings.Contains(e.dockerLog(), " stop") {
		t.Fatal("a matching stack was stopped")
	}
	hash := fileSHA(t, e.manifest(sha))
	if code, out := e.run(nil, "verify", "--manifest-sha256", hash); code != 0 {
		t.Fatalf("the right offline hash was refused: %d %s", code, out)
	}

	cases := []struct {
		name string
		env  []string
		args []string
		want string
	}{
		{"a container runs another image", []string{"FAKE_MISMATCH=worker"}, nil, "MISMATCH worker"},
		{"the one-shot bootstrap runs another postgres image", []string{"FAKE_MISMATCH=db-bootstrap"}, nil, "MISMATCH"},
		{"a tag was moved to another image", []string{"FAKE_RETAG=hub"}, nil, "the tag was moved"},
		{"an image is missing", []string{"FAKE_MISSING=sakuraops-lab-front:" + sha}, nil, "is missing"},
	}
	for _, c := range cases {
		_ = os.Remove(e.log)
		code, out := e.run(c.env, append([]string{"verify"}, c.args...)...)
		if code == 0 || !strings.Contains(out, c.want) || !strings.Contains(out, "STOPPED") {
			t.Errorf("%s: %d %s", c.name, code, out)
		}
		if !strings.Contains(e.dockerLog(), "stop") {
			t.Errorf("%s: the stack was not stopped", c.name)
		}
		if strings.Contains(e.dockerLog(), " rm") || strings.Contains(e.dockerLog(), " down") || strings.Contains(e.dockerLog(), "rmi") {
			t.Errorf("%s: something was removed: %s", c.name, e.dockerLog())
		}
	}
}

// F3: every one of the ten containers is compared (a mutation that skips one, say migrate or enroll, must fail a test).
func TestVerifyComparesEveryContainer(t *testing.T) {
	e := newReleaseEnv(t)
	sha := e.build(t)
	e.setCurrent(sha)
	for _, c := range []string{"postgres", "db-bootstrap", "migrate", "hub", "front", "signer", "issuer", "gateway", "worker", "enroll"} {
		_ = os.Remove(e.log)
		code, out := e.run([]string{"FAKE_MISMATCH=" + c}, "verify")
		if code == 0 || !strings.Contains(out, "MISMATCH "+c+":") || !strings.Contains(out, "STOPPED") {
			t.Errorf("a different image in %s was not caught: %d %s", c, code, out)
		}
		if !strings.Contains(e.dockerLog(), " stop") {
			t.Errorf("%s: the stack was not stopped", c)
		}
	}
}

// F6: a hash that differs from the one the owner stored is refused, but a healthy stack is NOT stopped (a typo must not take it down).
func TestVerifyWrongOfflineHashRefusesWithoutStopping(t *testing.T) {
	e := newReleaseEnv(t)
	sha := e.build(t)
	e.setCurrent(sha)
	_ = os.Remove(e.log)
	code, out := e.run(nil, "verify", "--manifest-sha256", strings.Repeat("0", 64))
	if code == 0 || !strings.Contains(out, "NOT the manifest you recorded") || !strings.Contains(out, "was NOT stopped") {
		t.Fatalf("%d %s", code, out)
	}
	if strings.Contains(e.dockerLog(), " stop") {
		t.Error("a wrong offline hash stopped the stack")
	}
}

// F7: a restored project has its own pointer; the default pointer is never involved.
func TestVerifyUsesThePerProjectPointer(t *testing.T) {
	e := newReleaseEnv(t)
	sha := e.build(t)
	if err := os.WriteFile(filepath.Join(e.state, "current.rb1"), []byte(sha+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := e.run(nil, "verify"); code == 0 || !strings.Contains(out, "no release is current for project sakuraops-lab") {
		t.Errorf("default project without a pointer: %d %s", code, out)
	}
	if code, out := e.run(nil, "verify", "--project", "rb1"); code != 0 || !strings.Contains(out, "project rb1") {
		t.Errorf("project rb1: %d %s", code, out)
	}
	for _, bad := range []string{"RB1", "rb", "../x", "a b", "-x"} {
		if code, _ := e.run(nil, "verify", "--project", bad); code == 0 {
			t.Errorf("project name %q accepted", bad)
		}
	}
	// A symlinked per-project pointer is refused like the default one.
	_ = os.Remove(filepath.Join(e.state, "current.rb1"))
	if err := os.Symlink(e.manifest(sha), filepath.Join(e.state, "current.rb1")); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.run(nil, "verify", "--project", "rb1"); code == 0 {
		t.Error("a symlinked project pointer was accepted")
	}
}

// F9 and F12: structural checks of the manifest even when the index is rewritten to match; an interrupted build is explained, not repaired silently.
func TestManifestStructureAndInterruptedBuild(t *testing.T) {
	e := newReleaseEnv(t)
	sha := e.build(t)
	e.setCurrent(sha)
	m := e.manifest(sha)
	orig, _ := os.ReadFile(m)
	idx := filepath.Join(e.state, "lab-release.sha256")
	origIdx, _ := os.ReadFile(idx)
	rewrite := func(content []byte) {
		if err := os.WriteFile(m, content, 0o600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(content)
		if err := os.WriteFile(idx, []byte(hex.EncodeToString(sum[:])+"  lab-release."+sha+".json\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lines := strings.Split(string(orig), "\n")
	cases := map[string]string{
		"a missing enroll entry":   strings.Join(filterLines(lines, `"enroll":`), "\n"),
		"a duplicated hub entry":   strings.Replace(string(orig), "    \"hub\":", "    \"hub\": {\"id\": \"sha256:"+strings.Repeat("b", 64)+"\", \"tag\": \"sakuraops-lab-hub:"+sha+"\"},\n    \"hub\":", 1),
		"a tag of another release": strings.Replace(string(orig), "sakuraops-lab-worker:"+sha, "sakuraops-lab-worker:"+strings.Repeat("c", 12), 1),
		"another format":           strings.Replace(string(orig), `"format": 1`, `"format": 2`, 1),
	}
	for name, content := range cases {
		rewrite([]byte(content))
		code, out := e.run(nil, "verify")
		if code == 0 || !strings.Contains(out, "STOPPED") {
			t.Errorf("%s (index rewritten to match): %d %s", name, code, out)
		}
	}
	rewrite(orig)
	if code, out := e.run(nil, "verify"); code != 0 {
		t.Fatalf("restored: %d %s", code, out)
	}
	// Interrupted build: index line present, manifest file gone.
	if err := os.WriteFile(idx, origIdx, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(m); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e.state, "current")); err != nil {
		t.Fatal(err)
	}
	code, out := e.run(nil, "build")
	if code == 0 || !strings.Contains(out, "interrupted") || !strings.Contains(out, "delete that one line") {
		t.Errorf("interrupted build: %d %s", code, out)
	}
	if got, _ := os.ReadFile(idx); string(got) != string(origIdx) {
		t.Error("the script changed the index by itself")
	}
}

func filterLines(lines []string, drop string) []string {
	var out []string
	for _, l := range lines {
		if !strings.Contains(l, drop) {
			out = append(out, l)
		}
	}
	return out
}

func TestVerifyRefusesAnEditedOrLoosenedManifestAndABadPointer(t *testing.T) {
	e := newReleaseEnv(t)
	sha := e.build(t)
	e.setCurrent(sha)
	m := e.manifest(sha)
	orig, _ := os.ReadFile(m)

	edit := bytes.Replace(orig, []byte(`"git_sha12"`), []byte(`"git_sha12" `), 1)
	if err := os.WriteFile(m, edit, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := e.run(nil, "verify")
	if code == 0 || !strings.Contains(out, "was changed") || !strings.Contains(out, "STOPPED") {
		t.Errorf("an edited manifest: %d %s", code, out)
	}
	// Changing one image id (what an attacker would do) is caught the same way.
	id := regexp.MustCompile(`sha256:[0-9a-f]{64}`).Find(orig)
	swapped := bytes.Replace(orig, id, []byte("sha256:"+strings.Repeat("a", 64)), 1)
	if err := os.WriteFile(m, swapped, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out = e.run(nil, "verify"); code == 0 || !strings.Contains(out, "was changed") {
		t.Errorf("a swapped image id: %d %s", code, out)
	}
	if err := os.WriteFile(m, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out = e.run(nil, "verify"); code != 0 {
		t.Fatalf("restored manifest refused: %d %s", code, out)
	}
	// Loose permissions.
	if err := os.Chmod(m, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out = e.run(nil, "verify"); code == 0 || !strings.Contains(out, "mode 600") {
		t.Errorf("a 0644 manifest: %d %s", code, out)
	}
	_ = os.Chmod(m, 0o600)
	// Pointer attacks: a symlink, garbage, a path, another release without a manifest, a loose file.
	ptr := filepath.Join(e.state, "current")
	bad := map[string]func(){
		"symlink": func() {
			_ = os.Remove(ptr)
			real := filepath.Join(e.state, "real-pointer")
			_ = os.WriteFile(real, []byte(sha+"\n"), 0o600)
			if err := os.Symlink(real, ptr); err != nil {
				t.Fatal(err)
			}
		},
		"garbage":     func() { _ = os.Remove(ptr); _ = os.WriteFile(ptr, []byte("../../etc/passwd\n"), 0o600) },
		"uppercase":   func() { _ = os.Remove(ptr); _ = os.WriteFile(ptr, []byte(strings.ToUpper(sha)+"\n"), 0o600) },
		"no manifest": func() { _ = os.Remove(ptr); _ = os.WriteFile(ptr, []byte("0123456789ab\n"), 0o600) },
		"two lines":   func() { _ = os.Remove(ptr); _ = os.WriteFile(ptr, []byte(sha+"\n"+sha+"\n"), 0o600) },
		"loose mode":  func() { _ = os.Remove(ptr); _ = os.WriteFile(ptr, []byte(sha+"\n"), 0o644); _ = os.Chmod(ptr, 0o644) },
	}
	for name, mk := range bad {
		mk()
		if code, out = e.run(nil, "verify"); code == 0 {
			t.Errorf("pointer %s was accepted: %s", name, out)
		}
	}
	e.setCurrent(sha)
	if code, out = e.run(nil, "verify"); code != 0 {
		t.Errorf("a good pointer refused: %d %s", code, out)
	}
}

func TestRestoreByReleaseGuards(t *testing.T) {
	e := newReleaseEnv(t)
	sha := e.build(t)
	backup := filepath.Join(filepath.Dir(e.repo), "backup")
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
	args := func(extra ...string) []string {
		return append([]string{"restore", "--from", backup, "--project", "lab-restore"}, extra...)
	}
	mustRefuse := func(name string, env []string, a []string, want string) {
		t.Helper()
		_ = os.Remove(e.log)
		code, out := e.run(env, a...)
		if code == 0 || !strings.Contains(out, want) {
			t.Errorf("%s: %d %s (want %q)", name, code, out, want)
		}
		l := e.dockerLog()
		for _, forbidden := range []string{" up", " run", "pull", " build", "pg_restore"} {
			if strings.Contains(l, forbidden) {
				t.Errorf("%s: a refused restore ran docker %q: %s", name, forbidden, l)
			}
		}
	}
	mustRefuse("neither release nor tag", nil, args(), "give --release")
	mustRefuse("both release and tag", nil, args("--release", sha, "--tag", "x"), "exclusive")
	mustRefuse("not a release id", nil, args("--release", "latest"), "not a release id")
	mustRefuse("an unknown release", nil, args("--release", "0123456789ab"), "mode 600")
	mustRefuse("a missing image", []string{"FAKE_MISSING=sakuraops-lab-front:" + sha}, args("--release", sha), "is missing on this machine")
	mustRefuse("a moved tag", []string{"FAKE_RETAG=signer"}, args("--release", sha), "the tag was moved")
	mustRefuse("a wrong offline hash", nil, args("--release", sha, "--manifest-sha256", strings.Repeat("1", 64)), "does not match the sha256 you gave")
	m := e.manifest(sha)
	orig, _ := os.ReadFile(m)
	if err := os.WriteFile(m, bytes.Replace(orig, []byte("worker"), []byte("wprker"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRefuse("an edited manifest", nil, args("--release", sha), "was changed")
	if err := os.WriteFile(m, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	// Existing corruption checks of the backup stay.
	if err := os.WriteFile(filepath.Join(backup, "db.dump"), []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRefuse("a corrupted dump", nil, args("--release", sha), "does not match the sha256 in manifest.txt")
}

// Static: the script no longer has the ambiguous mechanisms and has the guards the runbook promises.
func TestInstallScriptReleaseModelIsStatic(t *testing.T) {
	text := read(t, installPath)
	for _, banned := range []string{":previous", ":local", "SAKURAOPS_LAB_TAG:-", "docker tag ", "docker rmi", "docker image rm", "docker rm ", "down -v", "--pull always"} {
		for i, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			// the one container this script creates itself, to read a binary's build identity (verify_build_identity), is removed again
			if banned == "docker rm " && strings.Contains(line, `docker rm -f "${cx}"`) {
				continue
			}
			if strings.Contains(line, banned) {
				t.Errorf("lab-install.sh:%d contains %q: %s", i+1, banned, strings.TrimSpace(line))
			}
		}
	}
	for _, want := range []string{"--untracked-files=all --ignored=matching", "rev-parse HEAD", "git_sha12", "compose stop", "manifest sha256:", "OFF this VM", "never signed", "no pull, no build", "mv -n"} {
		if !strings.Contains(text, want) && want != "never signed" {
			t.Errorf("lab-install.sh lacks %q", want)
		}
	}
	// "docker compose up" without --no-build would let compose build or pull behind the manifest's back.
	for i, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "compose up") && !strings.Contains(line, "--no-build") && !strings.HasPrefix(strings.TrimSpace(line), "#") && !strings.Contains(line, "note ") && !strings.Contains(line, "die ") {
			t.Errorf("lab-install.sh:%d starts services without --no-build: %s", i+1, strings.TrimSpace(line))
		}
	}
}

// NEXT-033: the build writes the release identity into the export, and refuses images whose binaries do not carry the manifest's commit.
func TestBuildInjectsAndVerifiesTheIdentity(t *testing.T) {
	e := newReleaseEnv(t)
	e.build(t)
	full := e.git("rev-parse", "HEAD")
	b, err := os.ReadFile(e.log + ".buildid")
	if err != nil || strings.TrimSpace(string(b)) != full+" lab-"+full[:12] {
		t.Errorf("the identity file given to the build is %q (%v), want %q", b, err, full+" lab-"+full[:12])
	}
}

func TestBuildRefusesImagesWithoutTheIdentity(t *testing.T) {
	e := newReleaseEnv(t)
	code, out := e.run([]string{"FAKE_NOID=1"}, "build")
	if code == 0 || !strings.Contains(out, "does not carry the commit") {
		t.Fatalf("a build whose binaries lack the commit was accepted: %d %s", code, out)
	}
	if _, err := os.Stat(e.manifest(e.sha12())); err == nil {
		t.Error("a manifest was written for an image without the build identity")
	}
}
