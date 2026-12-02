package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5" // #nosec G401 -- dpkg's md5sums member is a corruption check by format definition, not a security control (the manifest signs SHA-256)
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// DebOptions describes one deb to write. The writer is a small reproducible replacement for the nfpm packager (removed: its
// dependency github.com/blakesmith/ar carries GHSA-8r27-mm5g-38ww and the owner ruled out any exception). dpkg-deb cannot be used
// instead because it cannot record the non-root owner names (sakuraops-agent) the layout needs without a real account on the build
// machine; this writer records names only, with numeric ids 0, exactly like a tar built with --owner=NAME.
type DebOptions struct {
	StageDir        string // the files named by Layout (Src) and the scripts
	Version         string // SemVer, as in the manifest
	Arch            string // amd64 or arm64
	SourceDateEpoch int64
	Meta            PackageMeta
	Layout          []LayoutEntry
	Scriptlets      []Scriptlet
}

const (
	maxPackagedFile = 256 << 20
	debBinary       = "2.0\n"
)

// WriteDeb writes the package to w. Same inputs give the same bytes: every time stamp is SourceDateEpoch, every ordering is fixed,
// gzip carries no name or time, and nothing depends on the host (user, umask, locale, directory order).
func WriteDeb(w io.Writer, o DebOptions) error {
	if err := ValidateLayout(o.Layout); err != nil {
		return err
	}
	if err := ValidateMeta(o.Meta); err != nil {
		return err
	}
	if err := ValidateScriptlets(o.Scriptlets); err != nil {
		return err
	}
	if _, err := ParseVersion(o.Version); err != nil {
		return err
	}
	debArch, _, err := archNames(o.Arch)
	if err != nil {
		return err
	}
	if o.SourceDateEpoch <= 0 {
		return errors.New("release: SourceDateEpoch must be positive")
	}
	mtime := time.Unix(o.SourceDateEpoch, 0).UTC()

	type file struct {
		e    LayoutEntry
		data []byte
	}
	var files []file
	installed := int64(0)
	for _, e := range o.Layout {
		f := file{e: e}
		if e.Kind != kindDir {
			b, err := readStageFile(o.StageDir, e.Src)
			if err != nil {
				return err
			}
			f.data = b
			installed += int64(len(b))
		}
		files = append(files, f)
	}

	// data.tar.gz: implicit parents (root:root 0755), then the owned entries, sorted by path.
	owned := map[string]file{}
	for _, f := range files {
		owned[f.e.Path] = f
	}
	all := map[string]bool{}
	for p := range owned {
		for d := path.Dir(p); d != "/"; d = path.Dir(d) {
			all[d] = true
		}
		all[p] = true
	}
	var paths []string
	for p := range all {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var md5s bytes.Buffer
	var conffiles bytes.Buffer
	data, err := tarGz(func(tw *tar.Writer) error {
		if err := tw.WriteHeader(tarHeader("./", tar.TypeDir, 0o755, "root", "root", 0, mtime)); err != nil {
			return err
		}
		for _, p := range paths {
			f, isOwned := owned[p]
			if !isOwned {
				if err := tw.WriteHeader(tarHeader("."+p+"/", tar.TypeDir, 0o755, "root", "root", 0, mtime)); err != nil {
					return err
				}
				continue
			}
			if f.e.Kind == kindDir {
				if err := tw.WriteHeader(tarHeader("."+p+"/", tar.TypeDir, f.e.Mode, f.e.Owner, f.e.Group, 0, mtime)); err != nil {
					return err
				}
				continue
			}
			if err := tw.WriteHeader(tarHeader("."+p, tar.TypeReg, f.e.Mode, f.e.Owner, f.e.Group, int64(len(f.data)), mtime)); err != nil {
				return err
			}
			if _, err := tw.Write(f.data); err != nil {
				return err
			}
			fmt.Fprintf(&md5s, "%x  %s\n", md5.Sum(f.data), strings.TrimPrefix(p, "/")) // #nosec G401
			if f.e.Kind == kindConfig {
				fmt.Fprintf(&conffiles, "%s\n", p)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// control.tar.gz
	type member struct {
		name string
		mode uint32
		body []byte
	}
	control := debControl(o, debArch, (installed+1023)/1024)
	members := []member{{"control", 0o644, []byte(control)}}
	if conffiles.Len() > 0 {
		members = append(members, member{"conffiles", 0o644, conffiles.Bytes()})
	}
	members = append(members, member{"md5sums", 0o644, md5s.Bytes()})
	for _, s := range o.Scriptlets {
		b, err := readStageFile(o.StageDir, s.Src)
		if err != nil {
			return err
		}
		members = append(members, member{s.Deb, 0o755, b})
	}
	ctl, err := tarGz(func(tw *tar.Writer) error {
		if err := tw.WriteHeader(tarHeader("./", tar.TypeDir, 0o755, "root", "root", 0, mtime)); err != nil {
			return err
		}
		for _, m := range members {
			if err := tw.WriteHeader(tarHeader("./"+m.name, tar.TypeReg, m.mode, "root", "root", int64(len(m.body)), mtime)); err != nil {
				return err
			}
			if _, err := tw.Write(m.body); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}

	// The ar container: debian-binary, control.tar.gz, data.tar.gz, in this order (dpkg requires it).
	if _, err := io.WriteString(w, "!<arch>\n"); err != nil {
		return err
	}
	for _, m := range []struct {
		name string
		body []byte
	}{{"debian-binary", []byte(debBinary)}, {"control.tar.gz", ctl}, {"data.tar.gz", data}} {
		if err := arMember(w, m.name, m.body, o.SourceDateEpoch); err != nil {
			return err
		}
	}
	return nil
}

func debControl(o DebOptions, debArch string, sizeKB int64) string {
	m := o.Meta
	var b strings.Builder
	fmt.Fprintf(&b, "Package: %s\n", m.Name)
	fmt.Fprintf(&b, "Version: %s\n", debVersion(o.Version, m.Release))
	fmt.Fprintf(&b, "Section: %s\n", m.Section)
	fmt.Fprintf(&b, "Priority: %s\n", m.Priority)
	fmt.Fprintf(&b, "Architecture: %s\n", debArch)
	if len(m.DebDepends) > 0 {
		fmt.Fprintf(&b, "Depends: %s\n", strings.Join(m.DebDepends, ", "))
	}
	fmt.Fprintf(&b, "Installed-Size: %d\n", sizeKB)
	fmt.Fprintf(&b, "Maintainer: %s\n", m.Maintainer)
	fmt.Fprintf(&b, "Homepage: %s\n", m.Homepage)
	fmt.Fprintf(&b, "License: %s\n", m.License)
	fmt.Fprintf(&b, "Description: %s\n", m.Summary)
	for _, l := range m.Description {
		fmt.Fprintf(&b, " %s\n", l)
	}
	return b.String()
}

// readStageFile reads a regular, non-symlink, size-bounded file directly under the stage directory (or scripts/ in it).
func readStageFile(dir, rel string) ([]byte, error) {
	if dir == "" || rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel || strings.HasPrefix(rel, "..") {
		return nil, fmt.Errorf("release: bad stage path %q", rel)
	}
	p := filepath.Join(dir, filepath.FromSlash(rel))
	st, err := os.Lstat(p)
	if err != nil {
		return nil, fmt.Errorf("release: stage file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("release: stage file %s is not a regular file", rel)
	}
	if st.Size() > maxPackagedFile {
		return nil, fmt.Errorf("release: stage file %s is larger than %d bytes", rel, maxPackagedFile)
	}
	return os.ReadFile(p) // #nosec G304 -- the path is the validated join above
}

func tarHeader(name string, typ byte, mode uint32, owner, group string, size int64, mtime time.Time) *tar.Header {
	return &tar.Header{
		Typeflag: typ, Name: name, Mode: int64(mode), Size: size,
		Uid: 0, Gid: 0, Uname: owner, Gname: group, ModTime: mtime, Format: tar.FormatGNU,
	}
}

// tarGz writes a tar through fn and gzips it with no name, no comment and a zero time stamp.
func tarGz(fn func(tw *tar.Writer) error) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	tw := tar.NewWriter(zw)
	if err := fn(tw); err != nil {
		return nil, err
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// arMember writes one ar member: 16-byte name, 12 mtime, 6 uid, 6 gid, 8 mode, 10 size, "`\n", data, padding to an even offset.
func arMember(w io.Writer, name string, body []byte, mtime int64) error {
	if len(name) > 16 {
		return fmt.Errorf("release: ar member name %q too long", name)
	}
	hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n", name, mtime, 0, 0, "100644", len(body))
	if len(hdr) != 60 {
		return fmt.Errorf("release: ar header is %d bytes", len(hdr))
	}
	if _, err := io.WriteString(w, hdr); err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		return err
	}
	if len(body)%2 == 1 {
		_, err := io.WriteString(w, "\n")
		return err
	}
	return nil
}
