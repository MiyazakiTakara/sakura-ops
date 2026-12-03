package labdeploy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F4: no `compose up` / `compose run` starts work before the images of the release were compared with the manifest (guard_images on the line before).
func TestEveryComposeStartIsPrecededByTheImageGuard(t *testing.T) {
	lines := strings.Split(read(t, installPath), "\n")
	starts := 0
	for i, l := range lines {
		tl := strings.TrimSpace(l)
		if strings.HasPrefix(tl, "#") || !(strings.Contains(tl, "compose up ") || strings.Contains(tl, "compose run ")) {
			continue
		}
		if strings.Contains(tl, "note ") || strings.Contains(tl, "die ") || strings.HasPrefix(tl, "wait_healthy") {
			continue
		}
		starts++
		prev := ""
		for j := i - 1; j >= 0; j-- {
			if p := strings.TrimSpace(lines[j]); p != "" && !strings.HasPrefix(p, "#") {
				prev = p
				break
			}
		}
		if !strings.Contains(prev, "guard_images") {
			t.Errorf("lab-install.sh:%d starts compose without guard_images right before it: %s (previous: %s)", i+1, tl, prev)
		}
	}
	if starts < 8 {
		t.Errorf("only %d compose up/run lines found: the check no longer sees them", starts)
	}
}

// F8: compose never reads a deployment/compose/.env or an ambient environment; the scripts refuse when .env exists.
func TestComposeIgnoresDotEnv(t *testing.T) {
	for _, f := range []string{installPath, bootstrapPath} {
		text := read(t, f)
		if !strings.Contains(text, "--env-file /dev/null") || !strings.Contains(text, "COMPOSE_PROJECT_NAME") || !strings.Contains(text, "deployment/compose/.env") {
			t.Errorf("%s does not neutralise .env and the ambient compose environment", f)
		}
	}
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	for _, d := range []string{"scripts", "deployment/compose"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(bootstrapPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "scripts/lab-bootstrap-admin.sh"), b, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "deployment/compose/.env"), []byte("SAKURAOPS_LAB_FRONT_BIND=0.0.0.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := runBash(t, []string{"PATH=" + pathWithoutDocker(t), "HOME=" + dir, "SAKURAOPS_LAB_SECRETS_DIR=" + dir}, filepath.Join(repo, "scripts/lab-bootstrap-admin.sh"), "--username", "alice")
	if code != 3 || !strings.Contains(out, ".env exists") {
		t.Errorf("bootstrap with a .env: exit %d %q", code, out)
	}
}

// F10 and F11 (static): install refuses an unmanaged existing stack; the key tools and the bootstrap compare their image with the manifest.
func TestInstallRefusesAnUnmanagedStackAndToolsCheckTheirImage(t *testing.T) {
	text := read(t, installPath)
	for _, want := range []string{"already has containers or a database volume", "label=com.docker.compose.project="} {
		if !strings.Contains(text, want) {
			t.Errorf("lab-install.sh lacks %q", want)
		}
	}
	for _, f := range []string{"../../scripts/lab-secrets.sh", bootstrapPath} {
		if !strings.Contains(read(t, f), "release manifest recorded") {
			t.Errorf("%s does not compare its image with the manifest", f)
		}
	}
}
