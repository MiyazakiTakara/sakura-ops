package task

import (
	"fmt"
	"regexp"
	"sort"
	"time"
)

// ParamSpec describes one typed parameter of an action. The contract, not the task author,
// defines what is acceptable.
type ParamSpec struct {
	Name     string
	Type     Type
	Required bool
	Enum     []string // string params only; empty means any value
	MinInt   *int64   // integer params only
	MaxInt   *int64
	// MaxLen bounds string length in runes; for string_list it bounds each item.
	MaxLen int
	// MaxItems bounds string_list length.
	MaxItems int
}

// OutputSpec is a typed output field that later steps may reference.
type OutputSpec struct {
	Name string
	Type Type
}

// ActionContract is a trusted, compiled-in, versioned description of an action: parameters,
// outputs, effect class, capabilities, timeout and the adapters it may use. Registering a
// contract does NOT make the action runnable; execution is gated by later layers (policy,
// agent capability, adapter selection, approval).
type ActionContract struct {
	ID           string
	Version      int
	Title        string
	Risk         Risk
	Params       []ParamSpec
	Outputs      []OutputSpec
	Capabilities []string
	Timeout      time.Duration
	Adapters     []string
}

func (c ActionContract) param(name string) (ParamSpec, bool) {
	for _, p := range c.Params {
		if p.Name == name {
			return p, true
		}
	}
	return ParamSpec{}, false
}

func (c ActionContract) output(name string) (OutputSpec, bool) {
	for _, o := range c.Outputs {
		if o.Name == name {
			return o, true
		}
	}
	return OutputSpec{}, false
}

func (c ActionContract) clone() ActionContract {
	out := c
	out.Params = make([]ParamSpec, len(c.Params))
	for i, p := range c.Params {
		p.Enum = append([]string(nil), p.Enum...)
		if p.MinInt != nil {
			v := *p.MinInt
			p.MinInt = &v
		}
		if p.MaxInt != nil {
			v := *p.MaxInt
			p.MaxInt = &v
		}
		out.Params[i] = p
	}
	out.Outputs = append([]OutputSpec(nil), c.Outputs...)
	out.Capabilities = append([]string(nil), c.Capabilities...)
	out.Adapters = append([]string(nil), c.Adapters...)
	return out
}

type actionKey struct {
	id      string
	version int
}

// Registry is an immutable set of ActionContracts. The zero value is an empty registry.
// Lookup returns copies, so callers cannot alter a registered contract.
type Registry struct {
	contracts map[actionKey]ActionContract
	ids       map[string]bool
}

var (
	actionIDRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	fieldRe    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
)

// NewRegistry validates and copies the contracts. It fails on duplicate (ID, version), on a
// malformed ID, name or type, on an unknown risk class and on enum/bounds that do not fit the
// parameter type.
func NewRegistry(contracts ...ActionContract) (Registry, error) {
	r := Registry{contracts: map[actionKey]ActionContract{}, ids: map[string]bool{}}
	for _, c := range contracts {
		if err := validateContract(c); err != nil {
			return Registry{}, fmt.Errorf("task: contract %s v%d: %w", c.ID, c.Version, err)
		}
		k := actionKey{c.ID, c.Version}
		if _, dup := r.contracts[k]; dup {
			return Registry{}, fmt.Errorf("task: duplicate contract %s v%d", c.ID, c.Version)
		}
		r.contracts[k] = c.clone()
		r.ids[c.ID] = true
	}
	return r, nil
}

func validType(t Type) bool {
	return t == TypeString || t == TypeInteger || t == TypeBoolean || t == TypeStringList
}

func validateContract(c ActionContract) error {
	if !actionIDRe.MatchString(c.ID) || len(c.ID) > 128 {
		return fmt.Errorf("invalid action id")
	}
	if c.Version < 1 {
		return fmt.Errorf("version must be positive")
	}
	if c.Risk.Rank() > RiskZ2.Rank() {
		return fmt.Errorf("unknown risk class %q", c.Risk)
	}
	if c.Timeout <= 0 {
		return fmt.Errorf("timeout must be positive")
	}
	if len(c.Adapters) == 0 || len(c.Capabilities) == 0 {
		return fmt.Errorf("adapters and capabilities must not be empty")
	}
	seen := map[string]bool{}
	for _, p := range c.Params {
		if !fieldRe.MatchString(p.Name) || seen[p.Name] {
			return fmt.Errorf("invalid or duplicate param %q", p.Name)
		}
		seen[p.Name] = true
		if !validType(p.Type) {
			return fmt.Errorf("param %q: invalid type", p.Name)
		}
		if len(p.Enum) > 0 && p.Type != TypeString {
			return fmt.Errorf("param %q: enum only for string params", p.Name)
		}
		if (p.MinInt != nil || p.MaxInt != nil) && p.Type != TypeInteger {
			return fmt.Errorf("param %q: bounds only for integer params", p.Name)
		}
		if (p.MaxLen > 0) != (p.Type == TypeString || p.Type == TypeStringList) {
			return fmt.Errorf("param %q: MaxLen is required for string and string_list params only", p.Name)
		}
		if p.MaxItems > 0 && p.Type != TypeStringList {
			return fmt.Errorf("param %q: MaxItems only for string_list params", p.Name)
		}
		if p.Type == TypeStringList && p.MaxItems <= 0 {
			return fmt.Errorf("param %q: MaxItems is required for string_list params", p.Name)
		}
	}
	seen = map[string]bool{}
	for _, o := range c.Outputs {
		if !fieldRe.MatchString(o.Name) || seen[o.Name] || !validType(o.Type) {
			return fmt.Errorf("invalid or duplicate output %q", o.Name)
		}
		seen[o.Name] = true
	}
	return nil
}

// Lookup returns a copy of the contract for the exact (id, version).
func (r Registry) Lookup(id string, version int) (ActionContract, bool) {
	c, ok := r.contracts[actionKey{id, version}]
	if !ok {
		return ActionContract{}, false
	}
	return c.clone(), true
}

// Has reports whether any version of id is registered.
func (r Registry) Has(id string) bool { return r.ids[id] }

// List returns copies of all contracts ordered by ID then version.
func (r Registry) List() []ActionContract {
	out := make([]ActionContract, 0, len(r.contracts))
	for _, c := range r.contracts {
		out = append(out, c.clone())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// CheckParams validates a concrete parameter object (typed scalars as produced by the strict JSON decoder:
// string, int64, bool, []string) against the contract: no unknown name, every required name present, the type
// of each value and the same constraint() semantics the compiler applies to literals. It returns the offending
// parameter name and a neutral reason, or "", "" when the object is acceptable. The agent uses it so that hub
// and agent share one definition of a valid parameter.
func (c ActionContract) CheckParams(params map[string]any) (param, problem string) {
	names := make([]string, 0, len(params))
	for n := range params {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		spec, ok := c.param(n)
		if !ok {
			return n, "unknown parameter"
		}
		v := params[n]
		if litType(v) != spec.Type {
			return n, "wrong type, expected " + string(spec.Type)
		}
		if msg := constraint(spec, v); msg != "" {
			return n, msg
		}
	}
	for _, spec := range c.Params {
		if _, ok := params[spec.Name]; spec.Required && !ok {
			return spec.Name, "required parameter is missing"
		}
	}
	return "", ""
}
