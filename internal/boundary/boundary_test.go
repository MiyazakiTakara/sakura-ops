// Package boundary holds tests of the architecture boundaries that must stay mechanically true (ADR 0001/0002).
package boundary

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const mod = "github.com/MiyazakiTakara/sakura-ops/"

func deps(t *testing.T, root, pkg string) []string {
	t.Helper()
	cmd := exec.Command("go", "list", "-deps", pkg)
	cmd.Dir = root
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -deps %s: %v: %s", pkg, err, errb.String())
	}
	return strings.Fields(out.String())
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Dir(strings.TrimSpace(string(out)))
}

// TestHubLinksNoSigningCode: the hub (and the migrator) must not link the signer, the signing side of internal/signing
// (Signer, private key files) or the signer's database adapter. Verification code (internal/signing itself) is allowed:
// the hub may one day verify envelopes, but it can never produce one. Run in CI by `make test`.
func TestHubLinksNoSigningCode(t *testing.T) {
	root := moduleRoot(t)
	forbidden := []string{
		"internal/signer", "internal/signer/sqlstore", "internal/signing/signkey", "internal/signerclient", "cmd/sakuraops-signer",
	}
	for _, bin := range []string{"./cmd/sakuraops-server", "./cmd/sakuraops-migrate"} {
		ds := deps(t, root, bin)
		if len(ds) < 20 {
			t.Fatalf("suspiciously small dependency list for %s: %d", bin, len(ds))
		}
		set := map[string]bool{}
		for _, d := range ds {
			set[d] = true
		}
		for _, f := range forbidden {
			if set[mod+f] {
				t.Errorf("%s links %s: the hub must contain no signing code path", bin, f)
			}
		}
		t.Logf("%s: %d packages, none of %v", bin, len(ds), forbidden)
	}
	// The signer binary does link them (the guard is not vacuous).
	sd := strings.Join(deps(t, root, "./cmd/sakuraops-signer"), " ")
	for _, want := range []string{"internal/signer", "internal/signing/signkey", "internal/signer/sqlstore"} {
		if !strings.Contains(sd, mod+want) {
			t.Errorf("the signer binary no longer links %s: the guard is out of date", want)
		}
	}
}
