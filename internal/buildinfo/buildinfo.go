// Package buildinfo reports what this binary is, from data the Go toolchain embeds. It never
// invents a value: a field that the build did not record is empty.
package buildinfo

import "runtime/debug"

// Version is the release version. It stays "dev" unless the release build sets it with
// -ldflags "-X github.com/MiyazakiTakara/sakura-ops/internal/buildinfo.Version=...".
var Version = "dev"

// Info is the identity of the running binary.
type Info struct {
	Version   string
	Commit    string // VCS revision (at most 12 characters) or empty when the build had none
	Modified  bool   // the working tree had uncommitted changes at build time
	GoVersion string
}

// Get reads the embedded build information.
func Get() Info {
	info := Info{Version: Version}
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return info
	}
	info.GoVersion = bi.GoVersion
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			info.Commit = s.Value
			if len(info.Commit) > 12 {
				info.Commit = info.Commit[:12]
			}
		case "vcs.modified":
			info.Modified = s.Value == "true"
		}
	}
	return info
}
