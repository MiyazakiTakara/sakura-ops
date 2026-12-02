package release

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// SignDir signs <dir>/manifest.json with priv and writes <dir>/manifest.json.sig (64 raw bytes). It refuses to sign a manifest
// that is not strictly valid and canonical, that names another key id than priv, or whose listed files are missing or differ;
// signing is the one step that must never bless a mismatch. An existing signature file is never overwritten.
func SignDir(dir string, priv ed25519.PrivateKey) (*Manifest, error) {
	mb, err := readRegular(filepath.Join(dir, ManifestName), MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	m, err := ParseManifest(mb)
	if err != nil {
		return nil, err
	}
	if _, err := checkArtefacts(dir, m); err != nil {
		return nil, err
	}
	sig, err := SignManifestBytes(priv, mb)
	if err != nil {
		return nil, err
	}
	p := filepath.Join(dir, SignatureName)
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("release: %s already exists; refusing to overwrite a signature", SignatureName)
		}
		return nil, err
	}
	if _, err := f.Write(sig); err != nil {
		f.Close()
		os.Remove(p)
		return nil, err
	}
	if err := f.Close(); err != nil {
		os.Remove(p)
		return nil, err
	}
	return m, nil
}
