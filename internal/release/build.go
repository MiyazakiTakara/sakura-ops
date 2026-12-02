package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
)

// ManifestOptions describes the manifest of a directory of freshly built packages. Building the packages (the Go compiler, the pinned
// nfpm, the fixed file times) is scripts/release-build.sh; this package never starts a process (internal/boundary forbids os/exec
// in shipped code), it only measures what the script produced and writes the manifest. It never signs.
type ManifestOptions struct {
	Dir             string // holds only the packages; manifest.json is created here
	Version         string
	Commit          string
	SourceDateEpoch int64
	PublicKey       ed25519.PublicKey // only its key id is used
	MinProtocol     Protocol
	AgentBinary     string // one of the compiled agent binaries; its embedded Go version goes into the manifest
}

// WriteManifest lists every .deb and .rpm in o.Dir (and refuses any other entry), measures them and writes the canonical
// manifest.json. File names must be exactly sakuraops-agent_<version>_<arch>.deb or sakuraops-agent-<version>.<rpm arch>.rpm.
func WriteManifest(o ManifestOptions) (*Manifest, error) {
	if _, err := ParseVersion(o.Version); err != nil {
		return nil, err
	}
	if !commitRE.MatchString(o.Commit) {
		return nil, errors.New("release: commit must be 7..40 lower-case hex digits")
	}
	if len(o.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("release: a public key is needed to name the key id in the manifest")
	}
	bi, err := buildinfo.ReadFile(o.AgentBinary)
	if err != nil {
		return nil, fmt.Errorf("release: reading the compiled agent: %w", err)
	}
	ents, err := os.ReadDir(o.Dir)
	if err != nil {
		return nil, err
	}
	v := regexp.QuoteMeta(o.Version)
	deb := regexp.MustCompile(`^sakuraops-agent_` + v + `_(amd64|arm64)\.deb$`)
	rpm := regexp.MustCompile(`^sakuraops-agent-` + v + `\.(x86_64|aarch64)\.rpm$`)
	m := &Manifest{Schema: SchemaV1, Product: ProductAgent, Version: o.Version, SourceDateEpoch: o.SourceDateEpoch, Commit: o.Commit, GoVersion: bi.GoVersion, KeyID: KeyID(o.PublicKey)}
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("release: %s is not a regular file", n)
		}
		a := Artefact{File: n, MinProtocol: o.MinProtocol}
		switch {
		case deb.MatchString(n):
			a.Format, a.OSFamily, a.Arch = FormatDeb, FamilyDebian, deb.FindStringSubmatch(n)[1]
		case rpm.MatchString(n):
			a.Format, a.OSFamily, a.Arch = FormatRPM, FamilyRHEL, map[string]string{"x86_64": ArchAMD64, "aarch64": ArchARM64}[rpm.FindStringSubmatch(n)[1]]
		default:
			return nil, fmt.Errorf("release: unexpected file %s in the output directory", n)
		}
		a.Maturity = MaturityLab
		if a.Arch == ArchARM64 {
			a.Maturity = MaturityUntested
		}
		if a.SHA256, a.Size, err = digestFile(filepath.Join(o.Dir, n)); err != nil {
			return nil, err
		}
		m.Artefacts = append(m.Artefacts, a)
	}
	sort.Slice(m.Artefacts, func(i, j int) bool { return m.Artefacts[i].File < m.Artefacts[j].File })
	canon, err := m.Canonical()
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(o.Dir, ManifestName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(canon); err != nil {
		f.Close()
		return nil, err
	}
	return m, f.Close()
}

func digestFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}
