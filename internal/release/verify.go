package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Errors a caller (the installer, NEXT-025) may want to tell apart. Every refusal wraps one of them or is a plain error; none of
// them carries a secret.
var (
	ErrSignature = errors.New("release: signature does not verify with the pinned key")
	ErrDowngrade = errors.New("release: version is lower than the required minimum")
	ErrDigest    = errors.New("release: artefact does not match the signed manifest")
	ErrArch      = errors.New("release: no artefact for the requested architecture")
)

// SignManifestBytes signs the exact manifest bytes with a raw Ed25519 signature (RFC 8032, no prehash, no context): the same
// operation `openssl pkeyutl -verify -rawin` performs. The bytes must already be valid canonical manifest bytes.
func SignManifestBytes(priv ed25519.PrivateKey, manifest []byte) ([]byte, error) {
	m, err := ParseManifest(manifest)
	if err != nil {
		return nil, err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || m.KeyID != KeyID(pub) {
		return nil, errors.New("release: the manifest names another key_id than the signing key")
	}
	return ed25519.Sign(priv, manifest), nil
}

// VerifyOptions is what the verifier is given. All of it comes from outside the downloaded directory.
type VerifyOptions struct {
	Dir        string
	PublicKey  ed25519.PublicKey // pinned: from the panel or an independent channel, never from Dir
	MinVersion string            // required: the installed version, or the panel's floor. "0.0.0" must be asked for explicitly
	Arch       string            // optional: at least one artefact for it must exist
}

// Verified is the result of a successful Verify.
type Verified struct {
	Manifest *Manifest
	Paths    map[string]string // artefact file name -> absolute path of the verified file
}

// Verify checks, in this order: the signature over the exact manifest bytes (nothing is parsed before it verifies), then the
// strict manifest, the key id, the version against the minimum (anti-downgrade), the architecture, and the size and SHA-256 of
// every listed file. A .deb or .rpm in the directory that the manifest does not list is refused, so that nobody installs
// "whatever matches a glob". Nothing is modified.
func Verify(o VerifyOptions) (*Verified, error) {
	if len(o.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("release: no pinned public key")
	}
	min, err := ParseVersion(o.MinVersion)
	if err != nil {
		return nil, fmt.Errorf("release: minimum version: %w", err)
	}
	if o.Arch != "" && o.Arch != ArchAMD64 && o.Arch != ArchARM64 {
		return nil, fmt.Errorf("release: architecture %q is not amd64 or arm64", o.Arch)
	}
	mb, err := readRegular(filepath.Join(o.Dir, ManifestName), MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	sig, err := readRegular(filepath.Join(o.Dir, SignatureName), SignatureLen+1)
	if err != nil {
		return nil, err
	}
	if len(sig) != SignatureLen {
		return nil, fmt.Errorf("release: signature is %d bytes, want %d (truncated or not a raw Ed25519 signature)", len(sig), SignatureLen)
	}
	if !ed25519.Verify(o.PublicKey, mb, sig) {
		return nil, ErrSignature
	}
	m, err := ParseManifest(mb)
	if err != nil {
		return nil, err
	}
	if m.KeyID != KeyID(o.PublicKey) {
		return nil, fmt.Errorf("%w: key_id in the manifest is not the pinned key", ErrSignature)
	}
	v, _ := ParseVersion(m.Version)
	if v.Compare(min) < 0 {
		return nil, fmt.Errorf("%w: %s < %s", ErrDowngrade, m.Version, o.MinVersion)
	}
	if o.Arch != "" {
		found := false
		for _, a := range m.Artefacts {
			found = found || a.Arch == o.Arch
		}
		if !found {
			return nil, fmt.Errorf("%w: %s", ErrArch, o.Arch)
		}
	}
	paths, err := checkArtefacts(o.Dir, m)
	if err != nil {
		return nil, err
	}
	return &Verified{Manifest: m, Paths: paths}, nil
}

// checkArtefacts verifies size and digest of every listed file and refuses unlisted packages.
func checkArtefacts(dir string, m *Manifest) (map[string]string, error) {
	listed := map[string]bool{}
	paths := map[string]string{}
	for _, a := range m.Artefacts {
		listed[a.File] = true
		p, err := filepath.Abs(filepath.Join(dir, a.File))
		if err != nil {
			return nil, err
		}
		f, st, err := openRegular(p)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDigest, err)
		}
		if st.Size() != a.Size {
			f.Close()
			return nil, fmt.Errorf("%w: %s is %d bytes, the manifest says %d", ErrDigest, a.File, st.Size(), a.Size)
		}
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(f, a.Size+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		if n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
			return nil, fmt.Errorf("%w: SHA-256 of %s differs", ErrDigest, a.File)
		}
		paths[a.File] = p
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		n := e.Name()
		if l := strings.ToLower(n); (strings.HasSuffix(l, ".deb") || strings.HasSuffix(l, ".rpm")) && !listed[n] {
			return nil, fmt.Errorf("%w: %s is in the directory but not in the signed manifest", ErrDigest, n)
		}
	}
	return paths, nil
}

// readRegular reads a regular file (never through a symlink) of at most max bytes; a larger file is an error, not a truncation.
func readRegular(path string, max int64) ([]byte, error) {
	f, st, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st.Size() > max {
		return nil, fmt.Errorf("release: %s is larger than %d bytes", filepath.Base(path), max)
	}
	return readLimited(f, max)
}
