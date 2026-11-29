package task

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"unicode/utf8"
)

// Limits of bound input values. They hold for every input regardless of the actions that use it; an action
// contract may be stricter (checked below with the same constraint function the compiler uses).
const (
	MaxBoundStringRunes = 1024
	MaxBoundListItems   = 64
	MaxBoundBytes       = 16 << 10 // canonical bytes of all bound inputs
)

// Bound is the result of BindInputs: every declared input with its value, in the canonical model's types
// (string, int64, bool, []any of strings), serialized as RFC 8785 bytes with a digest.
type Bound struct {
	Values    map[string]any
	Canonical []byte
	Digest    string
}

// BindInputs binds the values supplied for a plan to the declared inputs of t. This is the ONE place where
// defaults are applied (the canonical task document never carries them). Every value is checked for type,
// enum and the secret heuristics, and then - for every step - against the ActionContract constraints of each
// parameter that references the input (`{input: x}`), with the BOUND value, so a value the compiler could not
// know is still refused before anything is planned. Steps behind a `when` are checked as well (conservative).
// supplied holds JSON-decoded values (string, float64 or json.Number, bool, []any). On failure the issues are
// sorted by path; nothing is returned.
func (c *Compiler) BindInputs(t Task, supplied map[string]any) (*Bound, []Issue) {
	var issues []Issue
	add := func(code Code, path, format string, args ...any) {
		issues = append(issues, Issue{Code: code, Path: path, Message: fmt.Sprintf(format, args...)})
	}
	names := make([]string, 0, len(t.Inputs))
	for n := range t.Inputs {
		names = append(names, n)
	}
	sort.Strings(names)

	unknown := make([]string, 0)
	for n := range supplied {
		if _, ok := t.Inputs[n]; !ok {
			unknown = append(unknown, n)
		}
	}
	sort.Strings(unknown)
	for _, n := range unknown {
		add(CodeUnknownInput, "/inputs/"+ptrTok(n), "input is not declared by the task")
	}

	values := make(map[string]any, len(names))
	for _, n := range names {
		in := t.Inputs[n]
		p := "/inputs/" + ptrTok(n)
		raw, given := supplied[n]
		if !given {
			if !in.HasDefault {
				add(CodeMissingInput, p, "input is required")
				continue
			}
			raw = in.Default // already typed by the compiler
		}
		v, msg := bindValue(in, raw)
		if msg != "" {
			code := CodeTypeMismatch
			switch {
			case msg == msgSecret:
				code, msg = CodeSecretLikeValue, "value looks like a secret"
			case msg == msgEnum:
				code, msg = CodeNotInEnum, "value is not one of the allowed values"
			case msg == msgLimit:
				code, msg = CodeLimitExceeded, "value is too long"
			}
			add(code, p, "%s", msg)
			continue
		}
		values[n] = v
	}
	if len(issues) > 0 {
		return nil, issues
	}

	// Each step parameter that references an input is re-checked against the contract with the bound value.
	for i, s := range t.Steps {
		pnames := make([]string, 0, len(s.With))
		for pn := range s.With {
			pnames = append(pnames, pn)
		}
		sort.Strings(pnames)
		contract, ok := c.reg.Lookup(s.Action, s.Version)
		for _, pn := range pnames {
			v := s.With[pn]
			if v.Ref == nil || v.Ref.IsOutput() {
				continue
			}
			if !ok {
				add(CodeUnknownAction, fmt.Sprintf("/steps/%d/action", i), "action %q is not in the registry", s.Action)
				break
			}
			spec, found := contract.param(pn)
			if !found {
				continue
			}
			if msg := constraint(spec, values[v.Ref.Input]); msg != "" {
				add(CodeParamConstraint, "/inputs/"+ptrTok(v.Ref.Input), "step %q parameter %q: %s", s.ID, pn, msg)
			}
		}
	}
	if len(issues) > 0 {
		sort.SliceStable(issues, func(a, b int) bool { return issues[a].Path < issues[b].Path })
		return nil, issues
	}

	canon, digest, err := Canonicalize(toAny(values))
	if err != nil {
		add(CodeInternal, "/inputs", "canonicalization failed")
		return nil, issues
	}
	if len(canon) > MaxBoundBytes {
		add(CodeLimitExceeded, "/inputs", "the bound inputs are larger than %d bytes", MaxBoundBytes)
		return nil, issues
	}
	return &Bound{Values: values, Canonical: canon, Digest: digest}, nil
}

const (
	msgSecret = "\x00secret"
	msgEnum   = "\x00enum"
	msgLimit  = "\x00limit"
)

// bindValue converts raw to the canonical Go type of the input and checks type, bounds, enum and secrets.
// It returns a message ("" when fine).
func bindValue(in Input, raw any) (any, string) {
	switch in.Type {
	case TypeString:
		s, ok := raw.(string)
		if !ok {
			return nil, "value must be a string"
		}
		if !utf8.ValidString(s) {
			return nil, "value must be valid UTF-8"
		}
		if utf8.RuneCountInString(s) > MaxBoundStringRunes {
			return nil, msgLimit
		}
		if secretLikeString(s) {
			return nil, msgSecret
		}
		if len(in.Enum) > 0 && !enumHas(in.Enum, s) {
			return nil, msgEnum
		}
		return s, ""
	case TypeInteger:
		n, ok := toInt64(raw)
		if !ok {
			return nil, "value must be an integer within the safe range"
		}
		if len(in.Enum) > 0 && !enumHas(in.Enum, n) {
			return nil, msgEnum
		}
		return n, ""
	case TypeBoolean:
		b, ok := raw.(bool)
		if !ok {
			return nil, "value must be a boolean"
		}
		if len(in.Enum) > 0 && !enumHas(in.Enum, b) {
			return nil, msgEnum
		}
		return b, ""
	case TypeStringList:
		var items []string
		switch x := raw.(type) {
		case []string:
			items = x
		case []any:
			items = make([]string, 0, len(x))
			for _, e := range x {
				s, ok := e.(string)
				if !ok {
					return nil, "every item must be a string"
				}
				items = append(items, s)
			}
		default:
			return nil, "value must be a list of strings"
		}
		if len(items) > MaxBoundListItems {
			return nil, msgLimit
		}
		out := make([]string, 0, len(items))
		for _, s := range items {
			if !utf8.ValidString(s) {
				return nil, "every item must be valid UTF-8"
			}
			if utf8.RuneCountInString(s) > MaxBoundStringRunes {
				return nil, msgLimit
			}
			out = append(out, s)
		}
		if secretLikeValue(out) {
			return nil, msgSecret
		}
		return out, ""
	}
	return nil, "unknown input type"
}

func toInt64(raw any) (int64, bool) {
	switch x := raw.(type) {
	case int64:
		return x, x <= MaxSafeInteger && x >= -MaxSafeInteger
	case int:
		return int64(x), int64(x) <= MaxSafeInteger && int64(x) >= -MaxSafeInteger
	case float64:
		if x != math.Trunc(x) || math.IsInf(x, 0) || math.IsNaN(x) || math.Abs(x) > float64(MaxSafeInteger) {
			return 0, false
		}
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil && n <= MaxSafeInteger && n >= -MaxSafeInteger
	}
	return 0, false
}

// toAny converts the typed values to the model types canonicalJSON accepts ([]string becomes []any).
func toAny(values map[string]any) map[string]any {
	out := make(map[string]any, len(values))
	for k, v := range values {
		if l, ok := v.([]string); ok {
			a := make([]any, len(l))
			for i, s := range l {
				a[i] = s
			}
			out[k] = a
			continue
		}
		out[k] = v
	}
	return out
}
