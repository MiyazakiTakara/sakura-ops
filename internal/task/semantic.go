package task

import (
	"fmt"
	"sort"
	"strconv"
	"unicode/utf8"
)

// litType returns the model type of a literal, or "" when it has none (null, mixed list).
func litType(v any) Type {
	switch v.(type) {
	case string:
		return TypeString
	case int64:
		return TypeInteger
	case bool:
		return TypeBoolean
	case []string:
		return TypeStringList
	}
	return ""
}

func describe(t Type) string {
	if t == "" {
		return "null or mixed"
	}
	return string(t)
}

// semantics checks everything the JSON Schema cannot: identifiers, the action registry,
// parameter types and constraints, reference validity and ordering, condition typing and the
// secret heuristics. It returns the aggregate risk and capabilities over ALL steps.
func semantics(reg Registry, t Task, col *collector) (Risk, []string) {
	checkInputs(t, col)

	index := map[string]int{}
	for i, s := range t.Steps {
		if first, dup := index[s.ID]; dup {
			col.add(CodeDuplicateStepID, fmt.Sprintf("/steps/%d/id", i), "step id %q already used by step %d", s.ID, first)
			continue
		}
		index[s.ID] = i
	}

	contracts := make([]*ActionContract, len(t.Steps))
	risk := RiskD0
	caps := map[string]bool{}
	for i, s := range t.Steps {
		base := fmt.Sprintf("/steps/%d", i)
		c, ok := reg.Lookup(s.Action, s.Version)
		switch {
		case !ok && !reg.Has(s.Action):
			col.add(CodeUnknownAction, base+"/action", "action %q is not in the registry", s.Action)
		case !ok:
			col.add(CodeUnknownActionVersion, base+"/version", "action %q has no contract version %d", s.Action, s.Version)
		default:
			contracts[i] = &c
			if c.Risk.Rank() > risk.Rank() {
				risk = c.Risk
			}
			for _, cp := range c.Capabilities {
				caps[cp] = true
			}
		}
		r := &refResolver{t: t, index: index, contracts: contracts, step: i, col: col}
		if contracts[i] != nil {
			checkWith(r, s, *contracts[i], base)
		} else {
			// still validate references so that every problem is reported at once
			for name, v := range s.With {
				if v.Ref != nil {
					r.resolve(*v.Ref, base+"/with/"+ptrTok(name))
				}
			}
		}
		if s.When != nil {
			checkWhen(r, *s.When, base+"/when")
		}
	}
	out := make([]string, 0, len(caps))
	for c := range caps {
		out = append(out, c)
	}
	sort.Strings(out)
	return risk, out
}

func ptrTok(s string) string { return ptr("", s)[1:] }

func checkInputs(t Task, col *collector) {
	names := make([]string, 0, len(t.Inputs))
	for n := range t.Inputs {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		in := t.Inputs[n]
		p := "/inputs/" + ptrTok(n)
		if secretLikeName(n) {
			col.add(CodeSecretLikeInput, p, "input name %q looks like a secret; definitions must not carry secrets", n)
		}
		if in.Type == TypeStringList && len(in.Enum) > 0 {
			col.add(CodeEnumNotAllowedForList, p+"/enum", "enum is not allowed for string_list inputs")
		}
		if in.Type != TypeStringList {
			for i, e := range in.Enum {
				if litType(e) != in.Type {
					col.add(CodeTypeMismatch, fmt.Sprintf("%s/enum/%d", p, i), "enum value is %s but the input is %s", describe(litType(e)), in.Type)
				} else if secretLikeValue(e) {
					col.add(CodeSecretLikeValue, fmt.Sprintf("%s/enum/%d", p, i), "value looks like a secret")
				}
			}
		}
		if in.HasDefault {
			if lt := litType(in.Default); lt != in.Type {
				col.add(CodeTypeMismatch, p+"/default", "default is %s but the input is %s", describe(lt), in.Type)
			} else {
				if secretLikeValue(in.Default) {
					col.add(CodeSecretLikeValue, p+"/default", "value looks like a secret")
				}
				if len(in.Enum) > 0 && !enumHas(in.Enum, in.Default) {
					col.add(CodeDefaultNotInEnum, p+"/default", "default is not one of the enum values")
				}
			}
		}
	}
}

func enumHas(enum []any, v any) bool {
	for _, e := range enum {
		if e == v {
			return true
		}
	}
	return false
}

// refResolver resolves references from the point of view of step `step`.
type refResolver struct {
	t         Task
	index     map[string]int
	contracts []*ActionContract
	step      int
	col       *collector
}

// resolve returns the type a reference yields, or ok=false after reporting why not.
func (r *refResolver) resolve(ref Ref, path string) (Type, bool) {
	if !ref.IsOutput() {
		in, ok := r.t.Inputs[ref.Input]
		if !ok {
			r.col.add(CodeUnknownInput, path, "input %q is not declared", ref.Input)
			return "", false
		}
		return in.Type, true
	}
	idx, ok := r.index[ref.Step]
	if !ok {
		r.col.add(CodeUnknownStep, path, "step %q does not exist", ref.Step)
		return "", false
	}
	if idx >= r.step {
		what := "a later step"
		if idx == r.step {
			what = "the step itself"
		}
		r.col.add(CodeForwardReference, path, "output of %q refers to %s; only earlier steps may be referenced", ref.Step, what)
		return "", false
	}
	c := r.contracts[idx]
	if c == nil {
		return "", false // the unknown action was already reported
	}
	o, ok := c.output(ref.Field)
	if !ok {
		r.col.add(CodeUnknownOutputField, path, "action %s v%d has no output field %q", c.ID, c.Version, ref.Field)
		return "", false
	}
	return o.Type, true
}

func checkWith(r *refResolver, s Step, c ActionContract, base string) {
	names := make([]string, 0, len(s.With))
	for n := range s.With {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		v := s.With[name]
		p := base + "/with/" + ptrTok(name)
		spec, ok := c.param(name)
		if !ok {
			r.col.add(CodeUnknownParam, p, "action %s v%d has no parameter %q", c.ID, c.Version, name)
			if v.Ref != nil {
				r.resolve(*v.Ref, p)
			}
			continue
		}
		if v.Ref == nil {
			if lt := litType(v.Literal); lt != spec.Type {
				r.col.add(CodeTypeMismatch, p, "parameter %q is %s but the value is %s", name, spec.Type, describe(lt))
				continue
			}
			if secretLikeValue(v.Literal) {
				r.col.add(CodeSecretLikeValue, p, "value looks like a secret")
			}
			if msg := constraint(spec, v.Literal); msg != "" {
				r.col.add(CodeParamConstraint, p, "parameter %q: %s", name, msg)
			}
			continue
		}
		rt, ok := r.resolve(*v.Ref, p)
		if !ok {
			continue
		}
		if rt != spec.Type {
			r.col.add(CodeTypeMismatch, p, "parameter %q is %s but the reference yields %s", name, spec.Type, rt)
			continue
		}
		if v.Ref.IsOutput() {
			continue // runtime values are checked by the agent against the same contract
		}
		// Static checks on the declared input against the contract. Values supplied at plan
		// time are checked again when the plan binds them.
		in := r.t.Inputs[v.Ref.Input]
		for _, e := range in.Enum {
			if s, ok := e.(string); ok && len(spec.Enum) > 0 && !contains(spec.Enum, s) {
				r.col.add(CodeInputEnumNotAllowed, p, "input %q allows %q which parameter %q does not accept", v.Ref.Input, s, name)
			}
		}
		if in.HasDefault {
			if msg := constraint(spec, in.Default); msg != "" {
				r.col.add(CodeParamConstraint, p, "default of input %q: %s", v.Ref.Input, msg)
			}
		}
	}
	for _, spec := range c.Params {
		if spec.Required {
			if _, ok := s.With[spec.Name]; !ok {
				r.col.add(CodeMissingParam, base+"/with", "required parameter %q of %s v%d is missing", spec.Name, c.ID, c.Version)
			}
		}
	}
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// constraint checks a literal of the right type against the parameter's bounds. It returns a
// message, or "" when the value is acceptable.
func constraint(p ParamSpec, v any) string {
	switch x := v.(type) {
	case string:
		if n := utf8.RuneCountInString(x); p.MaxLen > 0 && n > p.MaxLen {
			return "longer than " + strconv.Itoa(p.MaxLen) + " characters"
		}
		if len(p.Enum) > 0 && !contains(p.Enum, x) {
			return "value is not one of the allowed values"
		}
	case int64:
		if p.MinInt != nil && x < *p.MinInt {
			return "below the minimum " + strconv.FormatInt(*p.MinInt, 10)
		}
		if p.MaxInt != nil && x > *p.MaxInt {
			return "above the maximum " + strconv.FormatInt(*p.MaxInt, 10)
		}
	case []string:
		if p.MaxItems > 0 && len(x) > p.MaxItems {
			return "more than " + strconv.Itoa(p.MaxItems) + " items"
		}
		for _, e := range x {
			if utf8.RuneCountInString(e) > p.MaxLen {
				return "an item is longer than " + strconv.Itoa(p.MaxLen) + " characters"
			}
		}
	}
	return ""
}

func checkWhen(r *refResolver, w Condition, base string) {
	lt, ok := r.resolve(w.Left, base+"/left")
	rt := litType(w.Right)
	if secretLikeValue(w.Right) {
		r.col.add(CodeSecretLikeValue, base+"/right", "value looks like a secret")
	}
	if !ok {
		return
	}
	switch {
	case w.Op.ordering() && lt != TypeInteger:
		r.col.add(CodeOrderingNeedsInteger, base+"/op", "operator %q needs an integer left side, got %s", w.Op, lt)
	case lt == TypeStringList:
		r.col.add(CodeTypeMismatch, base+"/left", "lists cannot be compared")
	case rt != lt:
		r.col.add(CodeTypeMismatch, base+"/right", "left side is %s but the right side is %s; no type conversion", lt, describe(rt))
	}
}
