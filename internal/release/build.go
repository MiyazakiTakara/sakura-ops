package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	packageSrcDir = "deployment/package/agent"
	nfpmModfile   = "tools/nfpm/go.mod"
	agentPkg      = "./cmd/sakuraops-agent"
	buildinfoPkg  = "github.com/MiyazakiTakara/sakura-ops/internal/buildinfo"
)

// BuildOptions describes one release build. Nothing here is a secret; the signing key is not needed to build.
type BuildOptions struct {
	RepoDir         string
	OutDir          string // must not exist or must be empty
	Version         string
	Commit          string
	SourceDateEpoch int64
	Arches          []string // amd64 (lab) and/or arm64 (build-only, untested)
	PublicKey       ed25519.PublicKey
	MinProtocol     Protocol
}

// Build compiles the agent for every architecture and packs each into a deb and an rpm with the pinned nfpm
// (tools/nfpm), then writes manifest.json. The output is a pure function of the source tree, the Go toolchain, the pinned nfpm
// and these options: -trimpath, no VCS stamping, empty build id, every file's mtime is SOURCE_DATE_EPOCH, a fixed file order.
// It never signs and never uploads anything.
func Build(ctx context.Context, o BuildOptions) (*Manifest, error) {
	if _, err := ParseVersion(o.Version); err != nil {
		return nil, err
	}
	if !commitRE.MatchString(o.Commit) {
		return nil, errors.New("release: commit must be 7..40 lower-case hex digits")
	}
	if o.SourceDateEpoch < 1 || o.SourceDateEpoch > maxSourceDateEpoch {
		return nil, errors.New("release: source date epoch out of range")
	}
	if len(o.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("release: a public key is needed to name the key id in the manifest")
	}
	arches := append([]string(nil), o.Arches...)
	sort.Strings(arches)
	for i, a := range arches {
		if a != ArchAMD64 && a != ArchARM64 || (i > 0 && arches[i-1] == a) {
			return nil, fmt.Errorf("release: architecture %q is unknown or repeated", a)
		}
	}
	if len(arches) == 0 {
		return nil, errors.New("release: no architecture requested")
	}
	repo, err := filepath.Abs(o.RepoDir)
	if err != nil {
		return nil, err
	}
	for _, p := range []string{packageSrcDir, nfpmModfile} {
		if _, err := os.Stat(filepath.Join(repo, p)); err != nil {
			return nil, fmt.Errorf("release: %s is not a SakuraOps checkout: %w", repo, err)
		}
	}
	if err := prepareOut(o.OutDir); err != nil {
		return nil, err
	}
	out, err := filepath.Abs(o.OutDir)
	if err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp("", "sakuraops-release-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	nfpm := filepath.Join(work, "nfpm")
	if err := buildNfpm(ctx, repo, nfpm); err != nil {
		return nil, err
	}
	sde := time.Unix(o.SourceDateEpoch, 0).UTC()
	m := &Manifest{Schema: SchemaV1, Product: ProductAgent, Version: o.Version, SourceDateEpoch: o.SourceDateEpoch, Commit: o.Commit, KeyID: KeyID(o.PublicKey)}
	for _, arch := range arches {
		stage := filepath.Join(work, arch)
		if err := stageFiles(repo, stage, sde); err != nil {
			return nil, err
		}
		bin := filepath.Join(stage, "sakuraops-agent.bin")
		if err := goBuild(ctx, repo, bin, arch, o); err != nil {
			return nil, err
		}
		if err := os.Chtimes(bin, sde, sde); err != nil {
			return nil, err
		}
		bi, err := buildinfo.ReadFile(bin)
		if err != nil {
			return nil, fmt.Errorf("release: reading the built binary: %w", err)
		}
		if m.GoVersion != "" && m.GoVersion != bi.GoVersion {
			return nil, errors.New("release: two architectures built with different Go versions")
		}
		m.GoVersion = bi.GoVersion
		for _, f := range []struct{ format, family, name string }{
			{FormatDeb, FamilyDebian, fmt.Sprintf("sakuraops-agent_%s_%s.deb", o.Version, arch)},
			{FormatRPM, FamilyRHEL, fmt.Sprintf("sakuraops-agent-%s.%s.rpm", o.Version, rpmArch(arch))},
		} {
			dst := filepath.Join(out, f.name)
			if err := runNfpm(ctx, nfpm, stage, dst, f.format, arch, o); err != nil {
				return nil, err
			}
			sum, size, err := digestFile(dst)
			if err != nil {
				return nil, err
			}
			mat := MaturityLab
			if arch == ArchARM64 {
				mat = MaturityUntested
			}
			m.Artefacts = append(m.Artefacts, Artefact{File: f.name, Format: f.format, OSFamily: f.family, Arch: arch, Size: size, SHA256: sum, MinProtocol: o.MinProtocol, Maturity: mat})
		}
	}
	sort.Slice(m.Artefacts, func(i, j int) bool { return m.Artefacts[i].File < m.Artefacts[j].File })
	canon, err := m.Canonical()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(out, ManifestName), canon, 0o644); err != nil {
		return nil, err
	}
	return m, nil
}

func rpmArch(a string) string {
	if a == ArchARM64 {
		return "aarch64"
	}
	return "x86_64"
}

func prepareOut(dir string) error {
	ents, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return os.MkdirAll(dir, 0o755)
	case err != nil:
		return err
	case len(ents) != 0:
		return fmt.Errorf("release: output directory %s is not empty", dir)
	}
	return nil
}

// stageFiles copies the package sources into stage (no symlinks) and gives every file and directory the fixed mtime.
func stageFiles(repo, stage string, sde time.Time) error {
	src := filepath.Join(repo, packageSrcDir)
	var dirs []string
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		dst := filepath.Join(stage, rel)
		switch {
		case d.IsDir():
			dirs = append(dirs, dst)
			return os.MkdirAll(dst, 0o755)
		case !d.Type().IsRegular():
			return fmt.Errorf("release: %s is not a regular file", p)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o644)
		if strings.HasSuffix(p, ".sh") {
			mode = 0o755
		}
		if err := os.WriteFile(dst, b, mode); err != nil {
			return err
		}
		return os.Chtimes(dst, sde, sde)
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chtimes(dirs[i], sde, sde); err != nil {
			return err
		}
	}
	return nil
}

// toolEnv is the inherited environment without anything that changes what a build produces, plus the fixed values.
func toolEnv(extra ...string) []string {
	drop := map[string]bool{"GOFLAGS": true, "GOOS": true, "GOARCH": true, "CGO_ENABLED": true, "GOAMD64": true, "GOARM64": true, "GOEXPERIMENT": true, "SOURCE_DATE_EPOCH": true, "GOTOOLCHAIN": true, "GOWORK": true, "GOFIPS140": true}
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[k] {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

func goBuild(ctx context.Context, repo, out, arch string, o BuildOptions) error {
	ld := fmt.Sprintf("-s -w -buildid= -X %s.Version=%s -X %s.Commit=%s", buildinfoPkg, o.Version, buildinfoPkg, o.Commit)
	// The values were validated (SemVer, lower-case hex) so they carry no space or quote into -ldflags.
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-mod=readonly", "-ldflags", ld, "-o", out, agentPkg)
	cmd.Dir = repo
	cmd.Env = toolEnv("CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOAMD64=v1", "GOARM64=v8.0", "GOTOOLCHAIN=local")
	return runCmd(cmd, "go build "+arch)
}

// buildNfpm compiles the pinned packager (tools/nfpm/go.mod and go.sum, a module of its own) into out.
func buildNfpm(ctx context.Context, repo, out string) error {
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", out, "github.com/goreleaser/nfpm/v2/cmd/nfpm")
	cmd.Dir = filepath.Join(repo, filepath.Dir(nfpmModfile))
	cmd.Env = toolEnv("CGO_ENABLED=0", "GOTOOLCHAIN=local")
	return runCmd(cmd, "go build nfpm")
}

func runNfpm(ctx context.Context, nfpm, stage, dst, format, arch string, o BuildOptions) error {
	cmd := exec.CommandContext(ctx, nfpm, "package", "-f", "nfpm.yaml", "-p", format, "-t", dst)
	cmd.Dir = stage
	cmd.Env = toolEnv("SAKURA_ARCH="+arch, "SAKURA_VERSION="+o.Version, fmt.Sprintf("SOURCE_DATE_EPOCH=%d", o.SourceDateEpoch), "TZ=UTC")
	return runCmd(cmd, "nfpm "+format+" "+arch)
}

// runCmd runs a command with fixed arguments (no shell) and reports only the tail of its stderr.
func runCmd(cmd *exec.Cmd, what string) error {
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &tailBuffer{max: 4096, buf: &stderr}
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("release: %s: %w\n%s", what, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

type tailBuffer struct {
	max int
	buf *bytes.Buffer
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.buf.Write(p)
	if t.buf.Len() > t.max {
		b := append([]byte(nil), t.buf.Bytes()[t.buf.Len()-t.max:]...)
		t.buf.Reset()
		t.buf.Write(b)
	}
	return len(p), nil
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
