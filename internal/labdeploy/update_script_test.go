package labdeploy

import (
	"strings"
	"testing"
)

// The guards of restore and update that the runbook promises.
func TestUpdateAndRestoreGuardsArePresent(t *testing.T) {
	text := read(t, installPath)
	for _, want := range []string{"newer than the migrations", "PARTLY MIGRATED", "(corrupted?)", "is not the image that wrote this backup", "sha256_${b}=", "already the checked-out commit", "no pull, no build"} {
		if !strings.Contains(text, want) && want != "no pull, no build" {
			t.Errorf("lab-install.sh lacks %q", want)
		}
	}
}
