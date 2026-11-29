package task

import (
	"bytes"
	"strings"
	"unicode/utf8"
)

// Format selects the source syntax. FormatAuto treats a document whose first
// non-whitespace byte is '{' as JSON and everything else as YAML.
type Format int

const (
	FormatAuto Format = iota
	FormatYAML
	FormatJSON
)

// tree values are exactly: nil, bool, int64, string, []any, map[string]any.
type decoded struct {
	root any
	locs map[string]pos // JSON pointer -> position of the key (map members) or element
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// decode is the strict front end. It either returns a complete tree or an error; there is no
// partial result. A leading UTF-8 byte order mark is rejected (bom_not_allowed): the
// definition is byte-exact data and an invisible prefix is more often an editor accident than
// intent, so the author is told to save without BOM.
func decode(data []byte, f Format) (*decoded, *Error) {
	if len(data) > MaxInputBytes {
		return nil, fail(CodeInputTooLarge, "", pos{}, "input is %d bytes; the limit is %d", len(data), MaxInputBytes)
	}
	if bytes.HasPrefix(data, utf8BOM) {
		return nil, fail(CodeBOMNotAllowed, "", pos{1, 1}, "UTF-8 byte order mark is not allowed; save the file without BOM")
	}
	if !utf8.Valid(data) {
		return nil, fail(CodeInvalidUTF8, "", newLineIndex(data).at(firstInvalidUTF8(data)), "input is not valid UTF-8")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fail(CodeEmptyDocument, "", pos{}, "document is empty")
	}
	switch f {
	case FormatAuto:
		if t := bytes.TrimLeft(data, " \t\r\n"); len(t) > 0 && t[0] == '{' {
			return decodeJSON(data)
		}
		return decodeYAML(data)
	case FormatJSON:
		return decodeJSON(data)
	case FormatYAML:
		return decodeYAML(data)
	default:
		return nil, fail(CodeUnknownFormat, "", pos{}, "unknown format %d", int(f))
	}
}

func firstInvalidUTF8(b []byte) int {
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n == 1 {
			return i
		}
		i += n
	}
	return 0
}

// lineIndex converts byte offsets to 1-based line:column (column counts runes).
type lineIndex struct {
	data   []byte
	starts []int
}

func newLineIndex(data []byte) *lineIndex {
	li := &lineIndex{data: data, starts: []int{0}}
	for i, c := range data {
		if c == '\n' {
			li.starts = append(li.starts, i+1)
		}
	}
	return li
}

func (li *lineIndex) at(off int) pos {
	if off > len(li.data) {
		off = len(li.data)
	}
	lo, hi := 0, len(li.starts)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if li.starts[mid] <= off {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return pos{line: lo + 1, col: utf8.RuneCount(li.data[li.starts[lo]:off]) + 1}
}

// ptr appends one escaped reference token to a JSON pointer (RFC 6901).
func ptr(parent, token string) string {
	token = strings.ReplaceAll(token, "~", "~0")
	token = strings.ReplaceAll(token, "/", "~1")
	return parent + "/" + token
}

func validString(s string) (Code, string, bool) {
	if !utf8.ValidString(s) {
		return CodeInvalidUTF8, "string is not valid UTF-8", false
	}
	if strings.ContainsRune(s, 0) {
		return CodeInvalidString, "string contains U+0000", false
	}
	return "", "", true
}
