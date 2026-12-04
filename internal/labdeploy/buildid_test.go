package labdeploy

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const buildinfoPkg = "github.com/MiyazakiTakara/sakura-ops/internal/buildinfo"

// NEXT-033: the lab images carry the commit and the release id of the manifest. The Dockerfiles and lab-install.sh must agree on the
// file name and the package path of the -X flags; a rename of either side would silently give "dev" again. The positive control builds
// the gateway with exactly the flags the Dockerfile composes and asks it for its version.
func TestLabBuildIdentityIsInjected(t *testing.T) {
	for _, f := range []string{dockerfilePath, "../../deployment/docker/hub.Dockerfile"} {
		txt := read(t, f)
		for _, want := range []string{
			"COPY go.mod .lab-build-id* /buildid/",
			"-X " + buildinfoPkg + ".Version=${bversion}",
			"-X " + buildinfoPkg + ".Commit=${bcommit}",
			"'^[0-9a-f]{40}$'",
			"'^lab-[0-9a-f]{12}$'",
		} {
			if !strings.Contains(txt, want) {
				t.Errorf("%s does not contain %q", f, want)
			}
		}
	}
	if !strings.Contains(read(t, "../../scripts/lab-install.sh"), `>"${export_dir}/.lab-build-id"`) {
		t.Error("scripts/lab-install.sh does not write .lab-build-id into the export")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go not in PATH: %v", err)
	}
	sha := "0123456789abcdef0123456789abcdef01234567"
	out := filepath.Join(t.TempDir(), "gw")
	flags := "-s -w -X " + buildinfoPkg + ".Version=lab-" + sha[:12] + " -X " + buildinfoPkg + ".Commit=" + sha
	if b, err := exec.Command(goBin, "build", "-trimpath", "-ldflags="+flags, "-o", out, "../../cmd/sakuraops-gateway").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	got, err := exec.Command(out, "version").Output()
	if err != nil {
		t.Fatalf("version: %v", err)
	}
	if !strings.Contains(string(got), "lab-"+sha[:12]) || !strings.Contains(string(got), "commit="+sha[:12]) {
		t.Errorf("version output %q does not show the injected release", got)
	}
}
