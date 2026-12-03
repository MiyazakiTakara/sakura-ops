package labdeploy

import (
	"regexp"
	"strings"
	"testing"
)

// ':previous' must come from what the running containers use, never from the ':local' tag (which may already be a newer build).
func TestPreviousImagesAreTaggedFromRunningContainers(t *testing.T) {
	text := read(t, installPath)
	if !strings.Contains(text, `docker tag "${id}" "sakuraops-lab-${svc}:previous"`) || !strings.Contains(text, "running_image") {
		t.Error("update must tag :previous from the image id of the running container")
	}
	if regexp.MustCompile(`docker tag "sakuraops-lab-[^"]*:local"`).MatchString(text) {
		t.Error("update tags :previous from the :local tag")
	}
	for _, want := range []string{"newer than the migrations", "PARTLY MIGRATED", "(corrupted?)", "is not the image that wrote this backup", "sha256_${b}="} {
		if !strings.Contains(text, want) {
			t.Errorf("lab-install.sh lacks %q", want)
		}
	}
}
