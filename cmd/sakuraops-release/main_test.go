package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/release"
)

func do(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := run(context.Background(), args, &o, &e)
	return c, o.String(), e.String()
}

// releaseDir writes one fake deb, a valid canonical manifest and key files; it returns the directory and the key paths.
func releaseDir(t *testing.T) (dir, priv, pub string) {
	t.Helper()
	pk, sk, _ := ed25519.GenerateKey(rand.Reader)
	root := t.TempDir()
	dir = filepath.Join(root, "dist")
	os.Mkdir(dir, 0o755)
	body := []byte("fake deb")
	name := "sakuraops-agent_0.2.0_amd64.deb"
	os.WriteFile(filepath.Join(dir, name), body, 0o644)
	h := sha256.Sum256(body)
	m := &release.Manifest{Schema: release.SchemaV1, Product: release.ProductAgent, Version: "0.2.0", SourceDateEpoch: 1700000000, Commit: "0123456789ab", GoVersion: "go1.27.4", KeyID: release.KeyID(pk),
		Artefacts: []release.Artefact{{File: name, Format: "deb", OSFamily: "debian", Arch: "amd64", Size: int64(len(body)), SHA256: hex.EncodeToString(h[:]), MinProtocol: release.Protocol{Major: 1}, Maturity: release.MaturityLab}}}
	b, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, release.ManifestName), b, 0o644)
	pp, _ := release.MarshalPrivateKeyPEM(sk)
	pb, _ := release.MarshalPublicKeyPEM(pk)
	priv, pub = filepath.Join(root, "k.key"), filepath.Join(root, "k.pub")
	os.WriteFile(priv, pp, 0o600)
	os.WriteFile(pub, pb, 0o644)
	return dir, priv, pub
}

func TestUsageErrorsExitTwo(t *testing.T) {
	for _, args := range [][]string{nil, {"bogus"}, {"sign"}, {"sign", "-dir", "x"}, {"verify"}, {"verify", "-dir", "x", "-public-key", "y"}, {"manifest"}, {"sign", "-dir", "x", "-key", "y", "extra"}, {"verify", "-nope"}} {
		if c, _, e := do(args...); c != 2 || !strings.Contains(e, "usage") {
			t.Errorf("%v: exit %d, stderr %q", args, c, e)
		}
	}
}

func TestSignVerifyExitCodes(t *testing.T) {
	dir, priv, pub := releaseDir(t)
	if c, _, e := do("verify", "-dir", dir, "-public-key", pub, "-min-version", "0.0.0-0"); c != 1 || e == "" {
		t.Fatalf("unsigned directory: exit %d %q", c, e)
	}
	if c, o, e := do("sign", "-dir", dir, "-key", priv); c != 0 || !strings.Contains(o, "signed") {
		t.Fatalf("sign: exit %d %q %q", c, o, e)
	}
	if c, _, e := do("sign", "-dir", dir, "-key", priv); c != 1 || !strings.Contains(e, "refusing to overwrite") {
		t.Fatalf("second sign: exit %d %q", c, e)
	}
	if c, o, e := do("verify", "-dir", dir, "-public-key", pub, "-min-version", "0.2.0", "-arch", "amd64"); c != 0 || !strings.Contains(o, "verified") {
		t.Fatalf("verify: exit %d %q %q", c, o, e)
	}
	if c, _, e := do("verify", "-dir", dir, "-public-key", pub, "-min-version", "0.3.0"); c != 1 || !strings.Contains(e, "lower than") {
		t.Fatalf("downgrade: exit %d %q", c, e)
	}
	if c, _, _ := do("verify", "-dir", dir, "-public-key", pub, "-min-version", "0.0.0-0", "-arch", "arm64"); c != 1 {
		t.Fatalf("missing arch: exit %d", c)
	}
	if c, _, _ := do("verify", "-dir", dir, "-public-key", filepath.Join(dir, "missing"), "-min-version", "0.0.0-0"); c != 1 {
		t.Fatalf("missing key file: exit %d", c)
	}
	p := filepath.Join(dir, "sakuraops-agent_0.2.0_amd64.deb")
	os.WriteFile(p, []byte("fake deX"), 0o644)
	if c, _, e := do("verify", "-dir", dir, "-public-key", pub, "-min-version", "0.0.0-0"); c != 1 || !strings.Contains(e, "SHA-256") {
		t.Fatalf("tampered artefact: exit %d %q", c, e)
	}
}

func TestSignRefusesLooseKeyAndNeverPrintsIt(t *testing.T) {
	dir, priv, _ := releaseDir(t)
	os.Chmod(priv, 0o644)
	c, o, e := do("sign", "-dir", dir, "-key", priv)
	if c != 1 || !strings.Contains(e, "too open") {
		t.Fatalf("exit %d %q", c, e)
	}
	b, _ := os.ReadFile(priv)
	body := strings.Split(strings.TrimSpace(string(b)), "\n")[1]
	if strings.Contains(o+e, body) {
		t.Fatal("key material in the output")
	}
	if _, err := os.Stat(filepath.Join(dir, release.SignatureName)); err == nil {
		t.Fatal("a signature was written")
	}
}
