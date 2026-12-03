package labdeploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The front-hub prefix must be three canonical decimal octets (no leading zeros: bash would read 099 as a bad octal number and skip the range check).
func TestPreflightPrefixRegexRefusesLeadingZeros(t *testing.T) {
	if !strings.Contains(read(t, installPath), `^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`) {
		t.Error("lab-install.sh does not require canonical octets for SAKURAOPS_LAB_FRONT_HUB_PREFIX")
	}
}

// Without --bin-dir the key tools run from the lab images, which are named by the release tag: no tag, no `:local` fallback.
func TestSecretsScriptNeedsTheReleaseTagForTheImages(t *testing.T) {
	root := t.TempDir()
	for _, tag := range []string{"", "local", "latest", "ABCDEF123456", "0123456789a", "0123456789abc"} {
		args := []string{"--no-chown"}
		if tag != "" {
			args = append(args, "--tag", tag)
		}
		dir := filepath.Join(root, "d"+tag)
		args = append(args, dir)
		code, out := runScript(t, args...)
		if code == 0 || !strings.Contains(out, "--tag RELEASE") {
			t.Errorf("tag %q: exit %d %q", tag, code, out)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("tag %q: a directory was created", tag)
		}
	}
}
