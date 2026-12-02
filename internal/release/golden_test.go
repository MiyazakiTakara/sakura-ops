package release

import (
	"bytes"
	"crypto/ed25519"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update-golden", false, "rewrite testdata/manifest.golden.json and its signature")

// goldenManifest is the manifest whose exact bytes and signature are pinned in testdata: a change to the canonical form or the
// signing operation changes these bytes, and every installed verifier would change with it, so the change has to be deliberate.
func goldenManifest() *Manifest {
	pub := vectorKey().Public().(ed25519.PublicKey)
	return goodManifest(pub, fakeFiles())
}

func TestGoldenCanonicalBytes(t *testing.T) {
	canon, err := goldenManifest().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join("testdata", "manifest.golden.json")
	sp := p + ".sig"
	if *update {
		if err := os.WriteFile(p, canon, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sp, ed25519.Sign(vectorKey(), canon), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(canon, want) {
		t.Fatalf("canonical bytes changed:\n got %s\nwant %s", canon, want)
	}
	// The pinned signature is a known answer: Ed25519 is deterministic, so signing the pinned bytes reproduces it exactly, and it
	// verifies against the public half of the test vector.
	sig, err := os.ReadFile(sp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, ed25519.Sign(vectorKey(), want)) {
		t.Fatal("golden signature differs from the deterministic signature of the golden bytes")
	}
	if !ed25519.Verify(vectorKey().Public().(ed25519.PublicKey), want, sig) {
		t.Fatal("golden signature does not verify")
	}
	m, err := ParseManifest(want)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := m.Canonical(); !bytes.Equal(again, want) {
		t.Fatal("parse then canonical is not the identity")
	}
}

// The pinned files are what a whole directory verifies against, through the real Verify path.
func TestGoldenDirectoryVerifies(t *testing.T) {
	dir := t.TempDir()
	for n, b := range fakeFiles() {
		os.WriteFile(filepath.Join(dir, n), b, 0o644)
	}
	for _, n := range []string{ManifestName, SignatureName} {
		b, err := os.ReadFile(filepath.Join("testdata", "manifest.golden.json"+map[string]string{ManifestName: "", SignatureName: ".sig"}[n]))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(dir, n), b, 0o644)
	}
	if _, err := Verify(VerifyOptions{Dir: dir, PublicKey: vectorKey().Public().(ed25519.PublicKey), MinVersion: "0.2.0", Arch: ArchAMD64}); err != nil {
		t.Fatal(err)
	}
}

// The duplicate-key scan is a second line of defence behind the canonical-form comparison; test it on its own so that removing it
// cannot hide behind the other check.
func TestRejectDuplicateKeys(t *testing.T) {
	bad := []string{`{"a":1,"a":2}`, `{"a":{"b":1,"b":2}}`, `{"x":[{"k":1,"k":2}]}`, `{"a":1,"b":{"c":1},"a":3}`}
	for _, s := range bad {
		if err := rejectDuplicateKeys([]byte(s)); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
	for _, s := range []string{`{"a":1,"b":2}`, `{"a":{"x":1},"b":{"x":2}}`, `{"a":[{"k":1},{"k":2}]}`, `[]`, `{}`} {
		if err := rejectDuplicateKeys([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}
