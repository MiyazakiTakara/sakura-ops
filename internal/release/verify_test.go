package release

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyGood(t *testing.T) {
	f := newFixture(t)
	v, err := f.verify("0.1.0", ArchAMD64)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Paths) != 4 || v.Manifest.Version != "0.2.0" {
		t.Fatalf("verified = %+v", v)
	}
	// Equal to the minimum is fine (a reinstall); 0.0.0 has to be asked for.
	if _, err := f.verify("0.2.0", ""); err != nil {
		t.Fatalf("equal to the minimum: %v", err)
	}
	if _, err := f.verify("", ""); err == nil {
		t.Fatal("an empty minimum version must be refused, not defaulted")
	}
}

func TestVerifyWrongKey(t *testing.T) {
	f := newFixture(t)
	_, other := newKey(t)
	f.pub = other
	if _, err := f.verify("0.0.0", ""); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v", err)
	}
}

// A key id inside a manifest that names another key than the one that signed it is refused even though the signature is valid.
func TestVerifyKeyIDMustBeThePinnedKey(t *testing.T) {
	f := newFixture(t)
	_, other := newKey(t)
	m := *f.m
	m.KeyID = KeyID(other)
	f.writeManifest(t, &m, true)
	if _, err := f.verify("0.0.0", ""); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v", err)
	}
}

func TestVerifyTamperedArtefactByte(t *testing.T) {
	f := newFixture(t)
	p := filepath.Join(f.dir, "sakuraops-agent_0.2.0_amd64.deb")
	b, _ := os.ReadFile(p)
	b[0] ^= 1 // same size, one bit
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify("0.0.0", ""); !errors.Is(err, ErrDigest) {
		t.Fatalf("err = %v", err)
	}
	// Size change is caught as well.
	if err := os.WriteFile(p, append(b, 'x'), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify("0.0.0", ""); !errors.Is(err, ErrDigest) {
		t.Fatalf("err = %v", err)
	}
}

func TestVerifyTamperedManifestByte(t *testing.T) {
	f := newFixture(t)
	p := filepath.Join(f.dir, ManifestName)
	b, _ := os.ReadFile(p)
	for _, i := range []int{0, len(b) / 2, len(b) - 1} {
		c := bytes.Clone(b)
		c[i] ^= 1
		if err := os.WriteFile(p, c, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := f.verify("0.0.0", ""); !errors.Is(err, ErrSignature) {
			t.Fatalf("flip at %d: err = %v", i, err)
		}
	}
}

// Swapping architectures: an amd64 package passed off as the arm64 one, and a signed manifest that lacks the requested arch.
func TestVerifySwappedArch(t *testing.T) {
	f := newFixture(t)
	files := fakeFiles()
	if err := os.WriteFile(filepath.Join(f.dir, "sakuraops-agent_0.2.0_arm64.deb"), files["sakuraops-agent_0.2.0_amd64.deb"], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify("0.0.0", ArchARM64); !errors.Is(err, ErrDigest) {
		t.Fatalf("swapped file: err = %v", err)
	}
	g := newFixture(t)
	m := *g.m
	m.Artefacts = []Artefact{g.m.Artefacts[2]} // amd64 deb only
	g.writeManifest(t, &m, true)
	if _, err := g.verify("0.0.0", ArchARM64); !errors.Is(err, ErrArch) {
		t.Fatalf("missing arch: err = %v", err)
	}
	if _, err := g.verify("0.0.0", "riscv64"); err == nil {
		t.Fatal("an unknown architecture must be refused")
	}
}

func TestVerifyDowngrade(t *testing.T) {
	f := newFixture(t)
	for _, min := range []string{"0.2.1", "0.3.0", "1.0.0"} {
		if _, err := f.verify(min, ""); !errors.Is(err, ErrDowngrade) {
			t.Fatalf("min %s: err = %v", min, err)
		}
	}
	// A prerelease of the minimum is lower than the minimum.
	m := *f.m
	m.Version = "0.2.0-alpha.1"
	f.writeManifest(t, &m, true)
	if _, err := f.verify("0.2.0", ""); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("prerelease: err = %v", err)
	}
}

// Validly signed but malformed manifests: the signature does not make bad bytes acceptable.
func TestVerifySignedButMalformedManifest(t *testing.T) {
	f := newFixture(t)
	good, _ := f.m.Canonical()
	cases := map[string][]byte{
		"unknown field":      bytes.Replace(good, []byte(`"product"`), []byte(`"extra":1,"product"`), 1),
		"duplicate key":      bytes.Replace(good, []byte(`"version":"0.2.0",`), []byte(`"version":"0.2.0","version":"9.9.9",`), 1),
		"duplicate nested":   bytes.Replace(good, []byte(`"major":1,"minor":1`), []byte(`"major":1,"major":2,"minor":1`), 1),
		"upper-case member":  bytes.Replace(good, []byte(`"version"`), []byte(`"Version"`), 1),
		"whitespace":         bytes.Replace(good, []byte(`{"schema"`), []byte(`{ "schema"`), 1),
		"trailing newline":   append(bytes.Clone(good), '\n'),
		"trailing value":     append(bytes.Clone(good), []byte(`{}`)...),
		"member order":       bytes.Replace(good, []byte(`"schema":"sakuraops.release-manifest/v1","product":"sakuraops-agent"`), []byte(`"product":"sakuraops-agent","schema":"sakuraops.release-manifest/v1"`), 1),
		"missing member":     bytes.Replace(good, []byte(`"commit":"0123456789ab",`), nil, 1),
		"html escape":        bytes.Replace(good, []byte(`"go_version":"go1.27.4"`), []byte(`"go_version":"go1.27.4<"`), 1),
		"not json":           []byte("not json"),
		"empty":              {},
		"null":               []byte("null"),
		"array":              []byte("[]"),
		"unsorted artefacts": nil,
	}
	{
		m := *f.m
		m.Artefacts = []Artefact{f.m.Artefacts[1], f.m.Artefacts[0], f.m.Artefacts[2], f.m.Artefacts[3]}
		b, err := encode(&m)
		if err != nil {
			t.Fatal(err)
		}
		cases["unsorted artefacts"] = b
	}
	for name, b := range cases {
		f.writeRaw(t, b, true)
		_, err := f.verify("0.0.0", "")
		if err == nil || errors.Is(err, ErrSignature) {
			t.Errorf("%s: err = %v, want a manifest error after a valid signature", name, err)
		}
	}
}

func TestVerifyInvalidFieldValues(t *testing.T) {
	f := newFixture(t)
	mut := map[string]func(m *Manifest){
		"schema":            func(m *Manifest) { m.Schema = "sakuraops.release-manifest/v2" },
		"product":           func(m *Manifest) { m.Product = "other" },
		"version build":     func(m *Manifest) { m.Version = "0.2.0+build5" },
		"version leading 0": func(m *Manifest) { m.Version = "0.02.0" },
		"epoch zero":        func(m *Manifest) { m.SourceDateEpoch = 0 },
		"commit upper":      func(m *Manifest) { m.Commit = "0123456789AB" },
		"go version":        func(m *Manifest) { m.GoVersion = "devel +abc" },
		"key id":            func(m *Manifest) { m.KeyID = "ed25519:00000000000000000000000000000000" },
		"no artefacts":      func(m *Manifest) { m.Artefacts = nil },
		"path in file":      func(m *Manifest) { m.Artefacts[2].File = "../sakuraops-agent_0.2.0_amd64.deb" },
		"slash in file":     func(m *Manifest) { m.Artefacts[2].File = "x/sakuraops-agent_0.2.0_amd64.deb" },
		"format family":     func(m *Manifest) { m.Artefacts[2].OSFamily = FamilyRHEL },
		"format suffix":     func(m *Manifest) { m.Artefacts[2].File = "sakuraops-agent_0.2.0_amd64.rpm" },
		"arch":              func(m *Manifest) { m.Artefacts[2].Arch = "riscv64" },
		"arm64 claims lab":  func(m *Manifest) { m.Artefacts[3].Maturity = MaturityLab },
		"maturity":          func(m *Manifest) { m.Artefacts[2].Maturity = "supported" },
		"size zero":         func(m *Manifest) { m.Artefacts[2].Size = 0 },
		"size over limit":   func(m *Manifest) { m.Artefacts[2].Size = MaxArtefactBytes + 1 },
		"sha upper":         func(m *Manifest) { m.Artefacts[2].SHA256 = strings.ToUpper(m.Artefacts[2].SHA256) },
		"protocol zero":     func(m *Manifest) { m.Artefacts[2].MinProtocol.Major = 0 },
		"duplicate kind": func(m *Manifest) {
			m.Artefacts[3].Arch, m.Artefacts[3].File = ArchAMD64, "sakuraops-agent_0.2.0_zzz.deb"
		},
	}
	for name, fn := range mut {
		m := goodManifest(f.pub, fakeFiles())
		fn(m)
		b, err := encode(m)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		f.writeRaw(t, b, true)
		if _, err := f.verify("0.0.0", ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := m.Canonical(); err == nil {
			t.Errorf("%s: Canonical accepted an invalid manifest", name)
		}
	}
}

func TestVerifyOversizedInputs(t *testing.T) {
	f := newFixture(t)
	big := bytes.Repeat([]byte("a"), MaxManifestBytes+1)
	f.writeRaw(t, big, true)
	if _, err := f.verify("0.0.0", ""); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized manifest: %v", err)
	}
	g := newFixture(t)
	if err := os.WriteFile(filepath.Join(g.dir, SignatureName), make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := g.verify("0.0.0", ""); err == nil {
		t.Fatal("oversized signature accepted")
	}
	// An artefact whose real size differs from the signed size is refused without hashing an unbounded file.
	h := newFixture(t)
	if err := os.WriteFile(filepath.Join(h.dir, "sakuraops-agent_0.2.0_amd64.deb"), make([]byte, 1<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := h.verify("0.0.0", ""); !errors.Is(err, ErrDigest) {
		t.Fatalf("oversized artefact: %v", err)
	}
}

func TestVerifyTruncatedAndMissingSignature(t *testing.T) {
	f := newFixture(t)
	p := filepath.Join(f.dir, SignatureName)
	sig, _ := os.ReadFile(p)
	for _, n := range []int{0, 1, 32, 63} {
		if err := os.WriteFile(p, sig[:n], 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := f.verify("0.0.0", ""); err == nil || !strings.Contains(err.Error(), "signature is") {
			t.Fatalf("truncated to %d: %v", n, err)
		}
	}
	if err := os.WriteFile(p, append(sig, 0), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify("0.0.0", ""); err == nil {
		t.Fatal("a signature with a trailing byte was accepted")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify("0.0.0", ""); err == nil {
		t.Fatal("a missing signature was accepted")
	}
}

// A valid signature of another manifest (same key) must not carry over.
func TestVerifySignatureOfAnotherManifest(t *testing.T) {
	f := newFixture(t)
	other := *f.m
	other.Version = "0.1.0"
	ob, err := other.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, SignatureName), ed25519.Sign(f.priv, ob), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify("0.0.0", ""); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v", err)
	}
}

func TestVerifyRefusesUnlistedPackageAndSymlinks(t *testing.T) {
	f := newFixture(t)
	if err := os.WriteFile(filepath.Join(f.dir, "evil_9.9.9_amd64.deb"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verify("0.0.0", ""); !errors.Is(err, ErrDigest) {
		t.Fatalf("unlisted package: %v", err)
	}
	for _, name := range []string{"evil.rpm", "evil.DEB", "Evil.Rpm", "x.dEb"} {
		g := newFixture(t)
		if err := os.WriteFile(filepath.Join(g.dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := g.verify("0.0.0", ""); !errors.Is(err, ErrDigest) {
			t.Errorf("unlisted %s: %v", name, err)
		}
	}
	g := newFixture(t)
	p := filepath.Join(g.dir, "sakuraops-agent_0.2.0_amd64.deb")
	other := filepath.Join(t.TempDir(), "same-bytes")
	if err := os.WriteFile(other, fakeFiles()["sakuraops-agent_0.2.0_amd64.deb"], 0o644); err != nil {
		t.Fatal(err)
	}
	os.Remove(p)
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if _, err := g.verify("0.0.0", ""); err == nil {
		t.Fatal("an artefact reached through a symlink was accepted")
	}
	h := newFixture(t)
	mp := filepath.Join(h.dir, ManifestName)
	b, _ := os.ReadFile(mp)
	os.Remove(mp)
	real := filepath.Join(t.TempDir(), "m.json")
	os.WriteFile(real, b, 0o644)
	os.Symlink(real, mp)
	if _, err := h.verify("0.0.0", ""); err == nil {
		t.Fatal("a manifest reached through a symlink was accepted")
	}
}

func TestSignDirRefusals(t *testing.T) {
	f := newFixture(t)
	os.Remove(filepath.Join(f.dir, SignatureName))
	_, other := newKey(t)
	_ = other
	otherPriv, _ := newKey(t)
	if _, err := SignDir(f.dir, otherPriv); err == nil || !strings.Contains(err.Error(), "key_id") {
		t.Fatalf("signing with another key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, SignatureName)); err == nil {
		t.Fatal("a signature was written despite the refusal")
	}
	// A mismatching artefact is never blessed.
	if err := os.WriteFile(filepath.Join(f.dir, "sakuraops-agent_0.2.0_amd64.deb"), []byte("deb amd64 PAYLOAD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SignDir(f.dir, f.priv); !errors.Is(err, ErrDigest) {
		t.Fatalf("signing a mismatching directory: %v", err)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "sakuraops-agent_0.2.0_amd64.deb"), fakeFiles()["sakuraops-agent_0.2.0_amd64.deb"], 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := SignDir(f.dir, f.priv); err != nil {
		t.Fatal(err)
	}
	if _, err := SignDir(f.dir, f.priv); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("second signature: %v", err)
	}
	if _, err := f.verify("0.0.0", ""); err != nil {
		t.Fatalf("a directory signed by SignDir does not verify: %v", err)
	}
}

func TestVerifyNeedsAPinnedKeyOfTheRightSize(t *testing.T) {
	f := newFixture(t)
	for _, k := range []ed25519.PublicKey{nil, make(ed25519.PublicKey, 31), make(ed25519.PublicKey, 33)} {
		if _, err := Verify(VerifyOptions{Dir: f.dir, PublicKey: k, MinVersion: "0.0.0"}); err == nil || !strings.Contains(err.Error(), "pinned public key") {
			t.Errorf("key of %d bytes: %v", len(k), err)
		}
	}
}

func TestParseManifestLimitsAndStrictness(t *testing.T) {
	f := newFixture(t)
	good, _ := f.m.Canonical()
	if _, err := ParseManifest(good); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseManifest(append(bytes.Clone(good), bytes.Repeat([]byte(" "), MaxManifestBytes)...)); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized input: %v", err)
	}
}
