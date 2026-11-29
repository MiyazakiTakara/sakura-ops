package signing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// The private key file is one PKCS#8 PEM block ("PRIVATE KEY", RFC 8410 Ed25519), the format of
// `openssl genpkey -algorithm ed25519`. It is written with mode 0600 and read only when it is a regular file
// owned by the current uid with no group or world access; the signer refuses to start otherwise.

const maxKeyFile = 4096

// Key file errors (messages never contain key material).
var (
	ErrKeyFileMode  = errors.New("signing: key file must be a regular file, mode 0600 or stricter, owned by the current user")
	ErrKeyFileExist = errors.New("signing: key file already exists (refusing to overwrite)")
	ErrKeyFormat    = errors.New("signing: key file is not a PKCS#8 PEM Ed25519 private key")
)

// GenerateKeyFile creates a new Ed25519 key at path atomically and without ever overwriting: the PEM is written to
// a private temporary file (0600, O_EXCL) in the same directory, synced, and hard-linked to path (link fails when
// path exists), then the temporary name is removed. The parent directory must exist and must not be
// group- or world-writable. It returns the public key.
func GenerateKeyFile(path string) (ed25519.PublicKey, error) {
	dir := filepath.Dir(path)
	di, err := os.Stat(dir)
	if err != nil || !di.IsDir() {
		return nil, fmt.Errorf("signing: key directory %q is not usable", dir)
	}
	if di.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("signing: key directory %q is group- or world-writable", dir)
	}
	if _, err := os.Lstat(path); err == nil {
		return nil, ErrKeyFileExist
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	var tmp string
	var f *os.File
	for i := 0; i < 8; i++ {
		var rnd [6]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, err
		}
		tmp = filepath.Join(dir, fmt.Sprintf(".key-%x.tmp", rnd))
		f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("signing: create key file: %w", err)
		}
	}
	if f == nil {
		return nil, errors.New("signing: cannot create a temporary key file")
	}
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, ErrKeyFileExist
		}
		return nil, fmt.Errorf("signing: install key file: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return pub, nil
}

// LoadKeyFile reads and checks a private key file. The checks run on the opened descriptor (not the path), the
// path itself must not be a symbolic link, and the file must be owned by the current uid with mode 0600 or
// stricter (no group or world bits at all).
func LoadKeyFile(path string) (ed25519.PrivateKey, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("signing: open key file: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 || int(sys.Uid) != os.Getuid() {
		return nil, ErrKeyFileMode
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil || len(b) > maxKeyFile {
		return nil, ErrKeyFormat
	}
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(bytesTrim(rest)) != 0 {
		return nil, ErrKeyFormat
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, ErrKeyFormat
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, ErrKeyFormat
	}
	return priv, nil
}

func bytesTrim(b []byte) []byte {
	for len(b) > 0 && (b[0] == '\n' || b[0] == '\r' || b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}
