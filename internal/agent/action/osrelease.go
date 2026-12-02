package action

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// Limits of os-release parsing. A real file is a few hundred bytes (Ubuntu 24.04 about 650, Oracle Linux 8 about 1 KiB); the bounds are
// generous for that and small enough that a hostile or broken file cannot cost the agent anything.
const (
	maxOSReleaseBytes = 16 << 10
	maxOSReleaseLine  = 2 << 10
	maxOSReleaseLines = 256
)

// Stable error codes of the facts adapter. They are the `error_code` output and the reason of a refused fact; never raw host error text.
const (
	CodeOSReleaseMissing   = "os_release_missing"
	CodeOSReleaseUnread    = "os_release_unreadable"
	CodeOSReleaseNotFile   = "os_release_not_regular"
	CodeOSReleaseEmpty     = "os_release_empty"
	CodeOSReleaseTooLarge  = "os_release_too_large"
	CodeOSReleaseMalformed = "os_release_malformed"
	CodeOSIDMissing        = "os_id_missing"
	CodeOSIDInvalid        = "os_id_invalid"
	CodeOSVersionMissing   = "os_version_missing"
	CodeOSVersionInvalid   = "os_version_invalid"
)

// FactError is a failure with a stable code. Its text carries no host data.
type FactError struct{ Code string }

// Error implements error.
func (e *FactError) Error() string { return "facts: " + e.Code }

func factErr(code string) error { return &FactError{Code: code} }

// CodeOf returns the stable code of an error produced by this package, or "".
func CodeOf(err error) string {
	var fe *FactError
	if errors.As(err, &fe) {
		return fe.Code
	}
	return ""
}

// OSRelease holds the only two members the agent reads from os-release(5).
type OSRelease struct {
	ID        string // lower case identifier, e.g. "ubuntu", "ol"
	VersionID string // e.g. "24.04", "8.10"; empty when the file does not define it (rolling releases)
}

// ParseOSRelease parses the bytes of an os-release file AS DATA. Nothing is executed or expanded: the file is never sourced, `$`, backticks and
// command substitutions have no meaning, and only the two members ID and VERSION_ID are extracted; every other key is checked for syntax and
// then ignored.
//
// Accepted grammar (a strict subset of what os-release(5) allows):
//   - blank lines and lines whose first non-blank character is '#';
//   - KEY=VALUE with KEY = [A-Z_][A-Z0-9_]*; no spaces around '=';
//   - VALUE is either unquoted ([A-Za-z0-9._+~/:@%,=-] and nothing else, possibly empty), single-quoted (literal, no escapes) or
//     double-quoted (the escapes \" \\ \$ \` are decoded; any other backslash stays literal; `$` and backticks are plain characters);
//   - nothing after the closing quote; no NUL or other control character, valid UTF-8, no CR;
//   - each key at most once.
//
// Anything else is FactError os_release_malformed. Size and line limits: 16 KiB, 2 KiB per line, 256 lines (os_release_too_large).
func ParseOSRelease(data []byte) (OSRelease, error) {
	if len(data) > maxOSReleaseBytes {
		return OSRelease{}, factErr(CodeOSReleaseTooLarge)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return OSRelease{}, factErr(CodeOSReleaseEmpty)
	}
	if !utf8.Valid(data) {
		return OSRelease{}, factErr(CodeOSReleaseMalformed)
	}
	seen := map[string]bool{}
	var out OSRelease
	var hasID, hasVer bool
	lines := strings.Split(string(data), "\n")
	if len(lines) > maxOSReleaseLines+1 {
		return OSRelease{}, factErr(CodeOSReleaseTooLarge)
	}
	for _, raw := range lines {
		if len(raw) > maxOSReleaseLine {
			return OSRelease{}, factErr(CodeOSReleaseTooLarge)
		}
		for _, r := range raw {
			if r < 0x20 && r != '\t' || r == 0x7f {
				return OSRelease{}, factErr(CodeOSReleaseMalformed)
			}
		}
		line := strings.TrimLeft(raw, " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || !validKey(key) || seen[key] {
			return OSRelease{}, factErr(CodeOSReleaseMalformed)
		}
		seen[key] = true
		v, err := parseValue(val)
		if err != nil {
			return OSRelease{}, err
		}
		switch key {
		case "ID":
			out.ID, hasID = v, true
		case "VERSION_ID":
			out.VersionID, hasVer = v, true
		}
	}
	if !hasID || out.ID == "" {
		return OSRelease{}, factErr(CodeOSIDMissing)
	}
	if !validID(out.ID) {
		return OSRelease{}, factErr(CodeOSIDInvalid)
	}
	if !hasVer || out.VersionID == "" {
		return out, factErr(CodeOSVersionMissing)
	}
	if !validVersionID(out.VersionID) {
		return out, factErr(CodeOSVersionInvalid)
	}
	return out, nil
}

func validKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !(c >= 'A' && c <= 'Z' || c == '_' || i > 0 && c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func parseValue(v string) (string, error) {
	bad := factErr(CodeOSReleaseMalformed)
	if v == "" {
		return "", nil
	}
	switch v[0] {
	case '\'':
		end := strings.IndexByte(v[1:], '\'')
		if end < 0 || len(strings.TrimSpace(v[end+2:])) != 0 {
			return "", bad
		}
		return v[1 : end+1], nil
	case '"':
		var b strings.Builder
		i := 1
		for i < len(v) {
			c := v[i]
			switch {
			case c == '"':
				if len(strings.TrimSpace(v[i+1:])) != 0 {
					return "", bad
				}
				return b.String(), nil
			case c == '\\' && i+1 < len(v) && strings.IndexByte("\"\\$`", v[i+1]) >= 0:
				b.WriteByte(v[i+1])
				i += 2
			default:
				b.WriteByte(c)
				i++
			}
		}
		return "", bad // unterminated
	}
	v = strings.TrimRight(v, " \t")
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._+~/:@%,=-", c) >= 0) {
			return "", bad
		}
	}
	return v, nil
}

// validID: os-release(5) says lower case, no spaces, only a-z 0-9 . _ -. Anything else is refused rather than normalised.
func validID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || i > 0 && strings.IndexByte("._-", c) >= 0) {
			return false
		}
	}
	return true
}

// validVersionID: a version token, not a sentence: letters, digits and . _ + ~ -, starting with an alphanumeric.
func validVersionID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !(alnum || i > 0 && strings.IndexByte("._+~-", c) >= 0) {
			return false
		}
	}
	return true
}
