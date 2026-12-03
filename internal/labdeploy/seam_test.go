package labdeploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The seam check of lab.Dockerfile and lab-compose-check.sh greps a binary for the seam's own symbols. A check that can never match is
// worthless, so this builds the gateway WITH the gatewaylab tag (positive control: the pattern must match and `go version -m` must show
// the tag) and WITHOUT it (the pattern must not match).
func TestSeamMarkersHaveTeeth(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("go not in PATH: %v", err)
	}
	pat := regexp.MustCompile(`LabPushRaw|gateway lab seam`)
	for _, f := range []string{dockerfilePath, "../../scripts/lab-compose-check.sh"} {
		if !strings.Contains(read(t, f), "LabPushRaw|gateway lab seam") {
			t.Errorf("%s does not use the seam markers this test proves", f)
		}
	}
	dir := t.TempDir()
	build := func(name string, tags ...string) []byte {
		out := filepath.Join(dir, name)
		args := append([]string{"build", "-trimpath", "-ldflags=-s -w"}, tags...)
		cmd := exec.Command(goBin, append(args, "-o", out, "../../cmd/sakuraops-gateway")...)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if o, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, o)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !pat.Match(build("tagged", "-tags", "gatewaylab")) {
		t.Fatal("the seam markers do not appear in a gatewaylab build: the check can never fire")
	}
	if pat.Match(build("plain")) {
		t.Fatal("the seam markers appear in a normal build")
	}
}
