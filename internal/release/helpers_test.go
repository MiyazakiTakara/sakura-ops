package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

// vectorKey is a fixed test key for the golden files. It is a published test vector, never a release key: the seed is a hash of a
// public string, and nothing but the tests in this package trusts its public half.
func vectorKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("sakuraops release test vector 1 (not a secret, not a release key)"))
	return ed25519.NewKeyFromSeed(seed[:])
}

func newKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// fixture is a signed release directory made of fake artefacts.
type fixture struct {
	dir  string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	m    *Manifest
}

func goodManifest(pub ed25519.PublicKey, files map[string][]byte) *Manifest {
	m := &Manifest{Schema: SchemaV1, Product: ProductAgent, Version: "0.2.0", SourceDateEpoch: 1700000000, Commit: "0123456789ab", GoVersion: "go1.27.4", KeyID: KeyID(pub)}
	add := func(name, format, family, arch, mat string) {
		b := files[name]
		m.Artefacts = append(m.Artefacts, Artefact{File: name, Format: format, OSFamily: family, Arch: arch, Size: int64(len(b)), SHA256: sum(b), MinProtocol: Protocol{Major: 1, Minor: 1}, Maturity: mat})
	}
	add("sakuraops-agent-0.2.0.aarch64.rpm", FormatRPM, FamilyRHEL, ArchARM64, MaturityUntested)
	add("sakuraops-agent-0.2.0.x86_64.rpm", FormatRPM, FamilyRHEL, ArchAMD64, MaturityLab)
	add("sakuraops-agent_0.2.0_amd64.deb", FormatDeb, FamilyDebian, ArchAMD64, MaturityLab)
	add("sakuraops-agent_0.2.0_arm64.deb", FormatDeb, FamilyDebian, ArchARM64, MaturityUntested)
	return m
}

func fakeFiles() map[string][]byte {
	return map[string][]byte{
		"sakuraops-agent-0.2.0.aarch64.rpm": []byte("rpm arm64 payload"),
		"sakuraops-agent-0.2.0.x86_64.rpm":  []byte("rpm amd64 payload"),
		"sakuraops-agent_0.2.0_amd64.deb":   []byte("deb amd64 payload"),
		"sakuraops-agent_0.2.0_arm64.deb":   []byte("deb arm64 payload"),
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	priv, pub := newKey(t)
	f := &fixture{dir: t.TempDir(), priv: priv, pub: pub}
	files := fakeFiles()
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(f.dir, n), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.m = goodManifest(pub, files)
	f.writeManifest(t, f.m, true)
	return f
}

// writeManifest writes the canonical manifest and, when sign is set, a valid signature over it.
func (f *fixture) writeManifest(t *testing.T, m *Manifest, sign bool) []byte {
	t.Helper()
	b, err := m.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	f.writeRaw(t, b, sign)
	return b
}

// writeRaw writes arbitrary manifest bytes, signed with the fixture key when sign is set (so a test reaches the parser).
func (f *fixture) writeRaw(t *testing.T, b []byte, sign bool) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, ManifestName), b, 0o644); err != nil {
		t.Fatal(err)
	}
	if sign {
		if err := os.WriteFile(filepath.Join(f.dir, SignatureName), ed25519.Sign(f.priv, b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func (f *fixture) verify(minVersion, arch string) (*Verified, error) {
	return Verify(VerifyOptions{Dir: f.dir, PublicKey: f.pub, MinVersion: minVersion, Arch: arch})
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }
