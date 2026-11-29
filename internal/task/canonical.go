package task

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// canonicalJSON implements the subset of RFC 8785 (JSON Canonicalization Scheme) that the
// Sakura Task model can contain: objects, arrays, strings, safe integers, booleans and null.
// There are no floats in the model, so number serialization is plain decimal. Object members
// are sorted by the UTF-16 code units of their names (section 3.2.3); strings use the
// minimal JSON escaping of section 3.2.2.2 and are otherwise emitted as UTF-8 without any
// Unicode normalization. No insignificant whitespace.
func canonicalJSON(v any) ([]byte, error) {
	var b strings.Builder
	if err := writeCanonical(&b, v); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func writeCanonical(b *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int64:
		if x > MaxSafeInteger || x < -MaxSafeInteger {
			return fmt.Errorf("task: integer %d outside the safe range", x)
		}
		b.WriteString(strconv.FormatInt(x, 10))
	case string:
		return writeCanonicalString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		type member struct {
			key   string
			units []uint16
		}
		ms := make([]member, 0, len(x))
		for k := range x {
			ms = append(ms, member{k, utf16.Encode([]rune(k))})
		}
		sort.Slice(ms, func(i, j int) bool { return lessUnits(ms[i].units, ms[j].units) })
		b.WriteByte('{')
		for i, m := range ms {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonicalString(b, m.key); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeCanonical(b, x[m.key]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("task: type %T is not allowed in the canonical model", v)
	}
	return nil
}

func lessUnits(a, b []uint16) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

const hexDigits = "0123456789abcdef"

func writeCanonicalString(b *strings.Builder, s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("task: string is not valid UTF-8")
	}
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte(hexDigits[r>>4])
			b.WriteByte(hexDigits[r&0xF])
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return nil
}

// digestOf returns "sha256:" + lower-case hex SHA-256 of the canonical bytes. The digest is
// over the canonical JSON model, never over the YAML or JSON source text.
func digestOf(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// normalize applies the only normalization of the model, in place on a validated tree:
// an absent `inputs` becomes {} and an absent step `with` becomes {}. Defaults are never
// injected.
func normalize(root map[string]any) {
	if _, ok := root["inputs"]; !ok {
		root["inputs"] = map[string]any{}
	}
	steps, _ := root["steps"].([]any)
	for _, s := range steps {
		if m, ok := s.(map[string]any); ok {
			if _, ok := m["with"]; !ok {
				m["with"] = map[string]any{}
			}
		}
	}
}

// Canonicalize returns the RFC 8785 canonical bytes of a document built from map[string]any,
// []any, string, int64, bool and nil, and their digest ("sha256:" + hex). It is the one
// canonicalisation of the hub: other typed documents (profiles, NEXT-013c) reuse it instead of
// duplicating it. Any other value type, or an integer outside the safe range, is an error.
func Canonicalize(v any) (canonical []byte, digest string, err error) {
	canonical, err = canonicalJSON(v)
	if err != nil {
		return nil, "", err
	}
	return canonical, digestOf(canonical), nil
}
