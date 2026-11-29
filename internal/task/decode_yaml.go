package task

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

var (
	decimalDigits = regexp.MustCompile(`^[-+]?[0-9]+$`)
	decimalInt    = regexp.MustCompile(`^(0|-?[1-9][0-9]*)$`)
	sexagesimal   = regexp.MustCompile(`^[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?$`)
	yamlLineRe    = regexp.MustCompile(`line (\d+)`)
)

// decodeYAML reads exactly one YAML document at the yaml.Node level and converts it to the
// restricted tree. Accepted: mappings with string keys, sequences, quoted and block strings,
// plain strings, plain true/false/null, plain base-10 integers within +/-(2^53-1).
//
// Ambiguous-scalar rule (documented decision): YAML 1.1 style booleans and nulls are never
// silently coerced and never silently kept as strings either. A plain y, yes, n, no, on, off
// (any case), a plain true/false/null that is not exactly lower case, "~", an empty value and
// sexagesimal-looking numbers (1:30) are rejected with ambiguous_scalar; quote them to get a
// string. This keeps one document meaning the same thing in every YAML implementation.
func decodeYAML(data []byte) (*decoded, *Error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fail(CodeEmptyDocument, "", pos{}, "document is empty")
		}
		return nil, yamlSyntaxError(err)
	}
	var second yaml.Node
	switch err := dec.Decode(&second); {
	case err == nil:
		return nil, fail(CodeMultipleDocuments, "", pos{second.Line, second.Column}, "more than one YAML document in the input")
	case !errors.Is(err, io.EOF):
		return nil, yamlSyntaxError(err)
	}
	w := &yamlWalker{locs: map[string]pos{}}
	root := &doc
	if root.Kind == yaml.DocumentNode {
		if len(root.Content) != 1 {
			return nil, fail(CodeEmptyDocument, "", pos{}, "document is empty")
		}
		root = root.Content[0]
	}
	w.locs[""] = pos{root.Line, root.Column}
	v, err := w.node(root, "", 0)
	if err != nil {
		return nil, err
	}
	return &decoded{root: v, locs: w.locs}, nil
}

func yamlSyntaxError(err error) *Error {
	var p pos
	if m := yamlLineRe.FindStringSubmatch(err.Error()); m != nil {
		p.line, _ = strconv.Atoi(m[1])
	}
	return fail(CodeSyntaxError, "", p, "invalid YAML: %s", strings.TrimPrefix(err.Error(), "yaml: "))
}

type yamlWalker struct {
	locs map[string]pos
}

func at(n *yaml.Node) pos { return pos{n.Line, n.Column} }

const plainStyleMask = yaml.TaggedStyle | yaml.DoubleQuotedStyle | yaml.SingleQuotedStyle | yaml.LiteralStyle | yaml.FoldedStyle

// checkCommon rejects the YAML features that are never allowed on any node.
func checkCommon(n *yaml.Node, path string) *Error {
	switch {
	case n.Kind == yaml.AliasNode:
		return fail(CodeYAMLAlias, path, at(n), "aliases are not allowed")
	case n.Anchor != "":
		return fail(CodeYAMLAnchor, path, at(n), "anchors are not allowed")
	case n.Style&yaml.TaggedStyle != 0:
		return fail(CodeYAMLTagNotAllowed, path, at(n), "explicit tags are not allowed (found %q)", n.Tag)
	}
	return nil
}

func (w *yamlWalker) node(n *yaml.Node, path string, depth int) (any, *Error) {
	if err := checkCommon(n, path); err != nil {
		return nil, err
	}
	switch n.Kind {
	case yaml.MappingNode:
		return w.mapping(n, path, depth+1)
	case yaml.SequenceNode:
		if depth+1 > MaxDepth {
			return nil, fail(CodeMaxDepthExceeded, path, at(n), "nesting deeper than %d", MaxDepth)
		}
		out := make([]any, 0, len(n.Content))
		for i, c := range n.Content {
			child := path + "/" + strconv.Itoa(i)
			w.locs[child] = at(c)
			v, err := w.node(c, child, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.ScalarNode:
		return scalar(n, path)
	default:
		return nil, fail(CodeUnsupportedYAMLNode, path, at(n), "unsupported YAML node kind %d", n.Kind)
	}
}

func (w *yamlWalker) mapping(n *yaml.Node, path string, depth int) (any, *Error) {
	if depth > MaxDepth {
		return nil, fail(CodeMaxDepthExceeded, path, at(n), "nesting deeper than %d", MaxDepth)
	}
	out := make(map[string]any, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if err := checkCommon(k, path); err != nil {
			return nil, err
		}
		if k.Kind != yaml.ScalarNode {
			return nil, fail(CodeNonStringKey, path, at(k), "mapping keys must be strings")
		}
		if k.Style&plainStyleMask == 0 && k.Tag == "!!merge" {
			return nil, fail(CodeYAMLMergeKey, path, at(k), "merge keys are not allowed")
		}
		sv, err := scalar(k, path)
		if err != nil {
			if err.Issues[0].Code == CodeTimestampNotAllow || err.Issues[0].Code == CodeFloatNotAllowed ||
				err.Issues[0].Code == CodeNaNInfNotAllowed || err.Issues[0].Code == CodeInvalidInteger ||
				err.Issues[0].Code == CodeIntegerOutOfRange {
				return nil, fail(CodeNonStringKey, path, at(k), "mapping keys must be strings")
			}
			return nil, err
		}
		key, ok := sv.(string)
		if !ok {
			return nil, fail(CodeNonStringKey, path, at(k), "mapping keys must be strings")
		}
		child := ptr(path, key)
		if _, dup := out[key]; dup {
			return nil, fail(CodeDuplicateKey, child, at(k), "duplicate key %q", key)
		}
		w.locs[child] = at(k)
		val, err := w.node(v, child, depth)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	return out, nil
}

func scalar(n *yaml.Node, path string) (any, *Error) {
	if n.Style&plainStyleMask != 0 {
		// quoted or block scalar: always a string
		if code, msg, ok := validString(n.Value); !ok {
			return nil, fail(code, path, at(n), "%s", msg)
		}
		return n.Value, nil
	}
	v := n.Value
	switch n.Tag {
	case "!!merge":
		return nil, fail(CodeYAMLMergeKey, path, at(n), "merge keys are not allowed")
	case "!!timestamp":
		return nil, fail(CodeTimestampNotAllow, path, at(n), "timestamps are not allowed; quote the value to use a string")
	case "!!float":
		l := strings.ToLower(strings.TrimLeft(v, "+-"))
		if l == ".nan" || l == ".inf" {
			return nil, fail(CodeNaNInfNotAllowed, path, at(n), "NaN and Inf are not allowed")
		}
		if decimalDigits.MatchString(v) { // too large for int64: the library resolves it as float
			return nil, fail(CodeIntegerOutOfRange, path, at(n), "integer outside +/-(2^53-1)")
		}
		return nil, fail(CodeFloatNotAllowed, path, at(n), "only integers are allowed; floats are rejected")
	case "!!int":
		if !decimalInt.MatchString(v) {
			return nil, fail(CodeInvalidInteger, path, at(n), "integers must be plain base 10 without sign, separators or prefixes")
		}
		i, err := strconv.ParseInt(v, 10, 64)
		if err != nil || i > MaxSafeInteger || i < -MaxSafeInteger {
			return nil, fail(CodeIntegerOutOfRange, path, at(n), "integer outside +/-(2^53-1)")
		}
		return i, nil
	case "!!bool":
		if v == "true" {
			return true, nil
		}
		if v == "false" {
			return false, nil
		}
		return nil, ambiguous(n, path)
	case "!!null":
		if v == "null" {
			return nil, nil
		}
		return nil, ambiguous(n, path)
	case "!!str":
		switch strings.ToLower(v) {
		case "y", "yes", "n", "no", "on", "off":
			return nil, ambiguous(n, path)
		}
		if sexagesimal.MatchString(v) {
			return nil, ambiguous(n, path)
		}
		if code, msg, ok := validString(v); !ok {
			return nil, fail(code, path, at(n), "%s", msg)
		}
		return v, nil
	default:
		return nil, fail(CodeYAMLTagNotAllowed, path, at(n), "unsupported scalar type %q", n.Tag)
	}
}

func ambiguous(n *yaml.Node, path string) *Error {
	return fail(CodeAmbiguousScalar, path, at(n), "scalar %q is ambiguous across YAML versions; quote it, or use exactly true, false or null", n.Value)
}
