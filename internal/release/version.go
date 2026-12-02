// Package release builds, signs and verifies the SakuraOps agent release artefacts (NEXT-024, ADR-0004,
// docs/dev/release.md). It is used by cmd/sakuraops-release only; no agent, hub or gateway binary links it.
package release

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Version is a SemVer 2.0.0 version without build metadata ("+..." is refused: two versions that compare equal must be the
// same release).
type Version struct {
	Major, Minor, Patch uint64
	Pre                 []string
}

var (
	versionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-([0-9A-Za-z]+(\.[0-9A-Za-z]+)*))?$`)
	numericRE = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

const maxVersionLen = 64

// ParseVersion parses "MAJOR.MINOR.PATCH[-prerelease]".
func ParseVersion(s string) (Version, error) {
	if len(s) > maxVersionLen {
		return Version{}, errors.New("version: too long")
	}
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("version: %q is not MAJOR.MINOR.PATCH[-prerelease] (no build metadata, no leading zeros, no hyphen inside a pre-release identifier: rpm would refuse it)", s)
	}
	var v Version
	v.Major, _ = strconv.ParseUint(m[1], 10, 64)
	v.Minor, _ = strconv.ParseUint(m[2], 10, 64)
	v.Patch, _ = strconv.ParseUint(m[3], 10, 64)
	if m[5] != "" {
		v.Pre = strings.Split(m[5], ".")
		for _, id := range v.Pre {
			if numericRE.MatchString(id) && len(id) > 9 {
				return Version{}, errors.New("version: numeric prerelease identifier too long")
			}
			if len(id) > 1 && id[0] == '0' && allDigits(id) {
				return Version{}, errors.New("version: numeric prerelease identifier with a leading zero")
			}
		}
	}
	return v, nil
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}

// Compare returns -1, 0 or 1 following SemVer precedence (a prerelease is lower than its release).
func (v Version) Compare(o Version) int {
	for _, p := range [][2]uint64{{v.Major, o.Major}, {v.Minor, o.Minor}, {v.Patch, o.Patch}} {
		if p[0] != p[1] {
			if p[0] < p[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(v.Pre) == 0 && len(o.Pre) == 0:
		return 0
	case len(v.Pre) == 0:
		return 1
	case len(o.Pre) == 0:
		return -1
	}
	for i := 0; i < len(v.Pre) && i < len(o.Pre); i++ {
		a, b := v.Pre[i], o.Pre[i]
		an, bn := allDigits(a), allDigits(b)
		switch {
		case an && bn:
			x, _ := strconv.ParseUint(a, 10, 64)
			y, _ := strconv.ParseUint(b, 10, 64)
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		case an:
			return -1
		case bn:
			return 1
		case a != b:
			if a < b {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(v.Pre) < len(o.Pre):
		return -1
	case len(v.Pre) > len(o.Pre):
		return 1
	}
	return 0
}
