package task

// Type is the type of an input, an action parameter or an action output field.
type Type string

const (
	TypeString     Type = "string"
	TypeInteger    Type = "integer"
	TypeBoolean    Type = "boolean"
	TypeStringList Type = "string_list"
)

// Risk is the effect class of an action (docs/04-task-catalog.md). Order matters: D0 < D1 <
// Z1 < Z2. The class comes from the trusted registry, never from the task text.
type Risk string

const (
	RiskD0 Risk = "D0" // non-root diagnostics
	RiskD1 Risk = "D1" // privileged read or explicit cache change
	RiskZ1 Risk = "Z1" // bounded change without planned downtime
	RiskZ2 Risk = "Z2" // possible downtime or large impact
)

// Rank returns the ordering of the class; unknown classes rank above Z2 so that they
// always win an aggregation.
func (r Risk) Rank() int {
	switch r {
	case RiskD0:
		return 0
	case RiskD1:
		return 1
	case RiskZ1:
		return 2
	case RiskZ2:
		return 3
	default:
		return 4
	}
}

// Op is a comparison operator of a `when` condition.
type Op string

const (
	OpEq  Op = "eq"
	OpNe  Op = "ne"
	OpGt  Op = "gt"
	OpGte Op = "gte"
	OpLt  Op = "lt"
	OpLte Op = "lte"
)

func (o Op) ordering() bool { return o == OpGt || o == OpGte || o == OpLt || o == OpLte }

// Task is the typed form of a validated Sakura Task v1 document. Values of a Task obtained
// from Compile are validated; do not build one by hand and expect it to be accepted.
type Task struct {
	Metadata Metadata
	Inputs   map[string]Input // never nil
	Steps    []Step           // 1..32, in document order
}

type Metadata struct {
	ID          string
	Version     int
	Name        string
	Description string // empty when absent
}

// Input is a typed task parameter. Default is nil when HasDefault is false (a required
// input). Defaults are NOT injected into the canonical form; binding happens once, in the plan.
type Input struct {
	Type       Type
	Label      string
	HasDefault bool
	Default    any   // string, int64, bool or []string
	Enum       []any // string, int64 or bool values; empty for string_list
}

type Step struct {
	ID      string
	Action  string
	Version int
	With    map[string]Value // never nil
	When    *Condition
}

// Value is a literal or a reference. Exactly one of Literal (string, int64, bool, []string)
// and Ref is set.
type Value struct {
	Literal any
	Ref     *Ref
}

// Ref is {input: name} (Step and Field empty) or {output: {step, field}}.
type Ref struct {
	Input string
	Step  string
	Field string
}

func (r Ref) IsOutput() bool { return r.Step != "" }

// Condition is `when`. Right is a string, int64 or bool.
type Condition struct {
	Left  Ref
	Op    Op
	Right any
}

// Definition is the result of a successful Compile. It is immutable by convention.
type Definition struct {
	Task Task
	// Canonical is the RFC 8785 (JCS) form of the normalized document model.
	Canonical []byte
	// Digest is "sha256:" + hex(SHA-256(Canonical)).
	Digest string
	// Risk is the highest risk class of all steps, conditional ones included.
	Risk Risk
	// Capabilities is the sorted union of the capabilities of all steps.
	Capabilities []string
}
