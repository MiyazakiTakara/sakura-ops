package task

import (
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Compiler validates and canonicalizes task documents against one Registry. It holds only
// immutable state and is safe for concurrent use.
type Compiler struct {
	reg    Registry
	schema *jsonschema.Schema
}

// NewCompiler compiles the embedded JSON Schema (no remote references are ever loaded).
func NewCompiler(reg Registry) (*Compiler, error) {
	s, err := compileSchema()
	if err != nil {
		return nil, err
	}
	return &Compiler{reg: reg, schema: s}, nil
}

// Compile runs the whole pipeline: strict decode, JSON Schema, semantic validation,
// normalization, RFC 8785 canonicalization and digest. It returns a Definition only when
// every stage passed; on any rejection the error is an *Error and nothing is returned.
// Compile never executes or plans anything.
func (c *Compiler) Compile(data []byte, f Format) (*Definition, error) {
	d, derr := decode(data, f)
	if derr != nil {
		return nil, derr
	}
	col := newCollector(d.locs)
	schemaIssues(c.schema, d.root, col)
	if err := col.err(); err != nil {
		return nil, err
	}
	t, ok := toTask(d.root)
	if !ok {
		return nil, fail(CodeInternal, "", pos{}, "document passed the schema but could not be converted")
	}
	risk, caps := semantics(c.reg, t, col)
	if err := col.err(); err != nil {
		return nil, err
	}
	root := d.root.(map[string]any)
	normalize(root)
	canon, err := canonicalJSON(root)
	if err != nil {
		return nil, fail(CodeInternal, "", pos{}, "canonicalization failed: %v", err)
	}
	return &Definition{Task: t, Canonical: canon, Digest: digestOf(canon), Risk: risk, Capabilities: caps}, nil
}
