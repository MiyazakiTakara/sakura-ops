package task

import (
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// decodeJSON is a purpose-built strict JSON reader (RFC 8259 grammar). encoding/json cannot be
// used because it accepts duplicate keys, replaces lone surrogates silently and turns numbers
// into floats. Numbers must be plain base-10 integers within +/-(2^53-1); anything with a
// fraction or exponent, "-0", leading zeros, NaN or Infinity is rejected.
func decodeJSON(data []byte) (*decoded, *Error) {
	p := &jsonParser{data: data, li: newLineIndex(data), locs: map[string]pos{}}
	p.skipWS()
	p.locs[""] = p.here()
	v, err := p.value("", 0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.i < len(p.data) {
		if c := p.data[p.i]; c == '{' || c == '[' {
			return nil, p.errf(CodeMultipleDocuments, "", "more than one JSON value in the input")
		}
		return nil, p.errf(CodeTrailingData, "", "unexpected data after the JSON value")
	}
	return &decoded{root: v, locs: p.locs}, nil
}

type jsonParser struct {
	data []byte
	i    int
	li   *lineIndex
	locs map[string]pos
}

func (p *jsonParser) here() pos { return p.li.at(p.i) }

func (p *jsonParser) errf(code Code, path, format string, args ...any) *Error {
	return fail(code, path, p.here(), format, args...)
}

func (p *jsonParser) skipWS() {
	for p.i < len(p.data) {
		switch p.data[p.i] {
		case ' ', '\t', '\r', '\n':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) value(path string, depth int) (any, *Error) {
	if p.i >= len(p.data) {
		return nil, p.errf(CodeSyntaxError, path, "unexpected end of input")
	}
	switch c := p.data[p.i]; {
	case c == '{':
		return p.object(path, depth+1)
	case c == '[':
		return p.array(path, depth+1)
	case c == '"':
		return p.str(path)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number(path)
	case p.lit("true"):
		return true, nil
	case p.lit("false"):
		return false, nil
	case p.lit("null"):
		return nil, nil
	case p.hasPrefix("NaN") || p.hasPrefix("Infinity"):
		return nil, p.errf(CodeNaNInfNotAllowed, path, "NaN and Infinity are not allowed")
	default:
		return nil, p.errf(CodeSyntaxError, path, "unexpected character %q", rune(c))
	}
}

func (p *jsonParser) hasPrefix(s string) bool {
	return len(p.data)-p.i >= len(s) && string(p.data[p.i:p.i+len(s)]) == s
}

func (p *jsonParser) lit(s string) bool {
	if p.hasPrefix(s) {
		p.i += len(s)
		return true
	}
	return false
}

func (p *jsonParser) object(path string, depth int) (any, *Error) {
	if depth > MaxDepth {
		return nil, p.errf(CodeMaxDepthExceeded, path, "nesting deeper than %d", MaxDepth)
	}
	p.i++ // {
	m := map[string]any{}
	p.skipWS()
	if p.i < len(p.data) && p.data[p.i] == '}' {
		p.i++
		return m, nil
	}
	for {
		p.skipWS()
		if p.i >= len(p.data) || p.data[p.i] != '"' {
			return nil, p.errf(CodeSyntaxError, path, "object key must be a string")
		}
		kpos := p.here()
		key, err := p.str(path)
		if err != nil {
			return nil, err
		}
		k := key.(string)
		child := ptr(path, k)
		if _, dup := m[k]; dup {
			return nil, fail(CodeDuplicateKey, child, kpos, "duplicate key %q", k)
		}
		p.skipWS()
		if p.i >= len(p.data) || p.data[p.i] != ':' {
			return nil, p.errf(CodeSyntaxError, child, "expected ':' after object key")
		}
		p.i++
		p.skipWS()
		p.locs[child] = kpos
		v, err := p.value(child, depth)
		if err != nil {
			return nil, err
		}
		m[k] = v
		p.skipWS()
		if p.i >= len(p.data) {
			return nil, p.errf(CodeSyntaxError, path, "unexpected end of input in object")
		}
		switch p.data[p.i] {
		case ',':
			p.i++
		case '}':
			p.i++
			return m, nil
		default:
			return nil, p.errf(CodeSyntaxError, path, "expected ',' or '}' in object")
		}
	}
}

func (p *jsonParser) array(path string, depth int) (any, *Error) {
	if depth > MaxDepth {
		return nil, p.errf(CodeMaxDepthExceeded, path, "nesting deeper than %d", MaxDepth)
	}
	p.i++ // [
	a := []any{}
	p.skipWS()
	if p.i < len(p.data) && p.data[p.i] == ']' {
		p.i++
		return a, nil
	}
	for {
		p.skipWS()
		child := path + "/" + strconv.Itoa(len(a))
		p.locs[child] = p.here()
		v, err := p.value(child, depth)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
		p.skipWS()
		if p.i >= len(p.data) {
			return nil, p.errf(CodeSyntaxError, path, "unexpected end of input in array")
		}
		switch p.data[p.i] {
		case ',':
			p.i++
		case ']':
			p.i++
			return a, nil
		default:
			return nil, p.errf(CodeSyntaxError, path, "expected ',' or ']' in array")
		}
	}
}

func (p *jsonParser) number(path string) (any, *Error) {
	start := p.i
	if p.data[p.i] == '-' {
		p.i++
		if p.hasPrefix("Infinity") {
			return nil, p.errf(CodeNaNInfNotAllowed, path, "NaN and Infinity are not allowed")
		}
	}
	digits := p.i
	for p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
		p.i++
	}
	if p.i == digits {
		return nil, p.errf(CodeSyntaxError, path, "invalid number")
	}
	if p.i < len(p.data) {
		if c := p.data[p.i]; c == '.' || c == 'e' || c == 'E' {
			return nil, fail(CodeFloatNotAllowed, path, p.li.at(start), "only integers are allowed; fractions and exponents are rejected")
		}
	}
	text := string(p.data[start:p.i])
	if (p.i-digits > 1 && p.data[digits] == '0') || text == "-0" {
		return nil, fail(CodeInvalidNumber, path, p.li.at(start), "invalid integer %q (leading zero or negative zero)", text)
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n > MaxSafeInteger || n < -MaxSafeInteger {
		return nil, fail(CodeIntegerOutOfRange, path, p.li.at(start), "integer outside +/-(2^53-1)")
	}
	return n, nil
}

func (p *jsonParser) hex4(path string) (rune, *Error) {
	if len(p.data)-p.i < 4 {
		return 0, p.errf(CodeSyntaxError, path, "truncated \\u escape")
	}
	n, err := strconv.ParseUint(string(p.data[p.i:p.i+4]), 16, 32)
	if err != nil {
		return 0, p.errf(CodeSyntaxError, path, "invalid \\u escape")
	}
	p.i += 4
	return rune(n), nil
}

func (p *jsonParser) str(path string) (any, *Error) {
	start := p.here()
	p.i++ // opening quote
	var out []byte
	for {
		if p.i >= len(p.data) {
			return nil, p.errf(CodeSyntaxError, path, "unterminated string")
		}
		c := p.data[p.i]
		switch {
		case c == '"':
			p.i++
			s := string(out)
			if code, msg, ok := validString(s); !ok {
				return nil, fail(code, path, start, "%s", msg)
			}
			return s, nil
		case c < 0x20:
			return nil, p.errf(CodeSyntaxError, path, "unescaped control character in string")
		case c != '\\':
			out = append(out, c)
			p.i++
		default:
			p.i++
			if p.i >= len(p.data) {
				return nil, p.errf(CodeSyntaxError, path, "unterminated escape")
			}
			e := p.data[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, err := p.hex4(path)
				if err != nil {
					return nil, err
				}
				if utf16.IsSurrogate(r) {
					if r < 0xDC00 && p.hasPrefix("\\u") {
						save := p.i
						p.i += 2
						r2, err := p.hex4(path)
						if err != nil {
							return nil, err
						}
						if c := utf16.DecodeRune(r, r2); c != utf8.RuneError {
							out = utf8.AppendRune(out, c)
							continue
						}
						p.i = save
					}
					return nil, fail(CodeInvalidString, path, start, "lone surrogate in \\u escape")
				}
				out = utf8.AppendRune(out, r)
			default:
				return nil, p.errf(CodeSyntaxError, path, "invalid escape \\%c", rune(e))
			}
		}
	}
}

// DecodeStrictJSON is the strict JSON reader for other documents of the hub that must be byte-exact data
// (signed envelopes, NEXT-015b). It applies exactly the rules of the task parser: UTF-8 without BOM, no
// duplicate keys, no floats, fractions, exponents or NaN, integers within +/-(2^53-1), no lone surrogates,
// one value only, nesting and size limits (MaxInputBytes, MaxDepth). The result consists of nil, bool,
// int64, string, []any and map[string]any only. The error, when not nil, is an *Error with a stable Code.
func DecodeStrictJSON(data []byte) (any, error) {
	d, err := decode(data, FormatJSON)
	if err != nil {
		return nil, err
	}
	return d.root, nil
}
