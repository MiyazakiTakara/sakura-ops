package task

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/MiyazakiTakara/sakura-ops/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

const schemaURL = "https://sakuraops.example/schemas/sakura-task-v1.schema.json"

// forbiddenFields are keys the contract explicitly refuses (docs/14-workflow-engine.md):
// targets, risk, approvals and execution detail come from the plan and the registry, never
// from the manifest. additionalProperties:false already rejects them; this list only gives
// them a dedicated code.
var forbiddenFields = map[string]bool{
	"hosts": true, "risk": true, "sudo": true, "become": true, "command": true, "executable": true,
	"adapter": true, "credential": true, "approval": true, "disable_validation": true,
}

// noRemote makes sure that compiling the schema can never fetch anything.
type noRemote struct{}

func (noRemote) Load(url string) (any, error) {
	return nil, fmt.Errorf("remote schema loading is disabled (%s)", url)
}

func compileSchema() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemas.TaskV1))
	if err != nil {
		return nil, fmt.Errorf("task: embedded schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	c.UseLoader(noRemote{})
	if err := c.AddResource(schemaURL, doc); err != nil {
		return nil, fmt.Errorf("task: embedded schema: %w", err)
	}
	s, err := c.Compile(schemaURL)
	if err != nil {
		return nil, fmt.Errorf("task: embedded schema: %w", err)
	}
	return s, nil
}

// schemaIssues validates the tree and flattens the validator's cause tree into issues.
func schemaIssues(s *jsonschema.Schema, root any, col *collector) {
	err := s.Validate(root)
	if err == nil {
		return
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		col.add(CodeInternal, "", "schema validation failed: %v", err)
		return
	}
	flatten(ve, col)
}

func flatten(e *jsonschema.ValidationError, col *collector) {
	path := ""
	for _, tok := range e.InstanceLocation {
		path = ptr(path, tok)
	}
	switch k := e.ErrorKind.(type) {
	case *kind.AdditionalProperties:
		for _, p := range k.Properties {
			code, what := CodeUnknownField, "unknown field"
			if forbiddenFields[p] {
				code, what = CodeForbiddenField, "forbidden field"
			}
			col.add(code, ptr(path, p), "%s %q", what, p)
		}
		return
	case *kind.Required:
		for _, p := range k.Missing {
			col.add(CodeMissingField, path, "missing required field %q", p)
		}
		return
	case *kind.Type:
		col.add(CodeInvalidType, path, "wrong type")
		return
	case *kind.MaxItems, *kind.MaxProperties:
		col.add(CodeLimitExceeded, path, "%s", kindText(k))
		return
	case *kind.OneOf, *kind.AnyOf, *kind.Not, *kind.AllOf:
		// Alternatives produce noise; one issue at the instance is clearer.
		col.add(CodeSchemaViolation, path, "value does not match any allowed form")
		return
	}
	if len(e.Causes) > 0 {
		for _, c := range e.Causes {
			flatten(c, col)
		}
		return
	}
	col.add(CodeSchemaViolation, path, "%s", kindText(e.ErrorKind))
}

func kindText(k jsonschema.ErrorKind) string {
	switch x := k.(type) {
	case *kind.MaxItems:
		return fmt.Sprintf("at most %d items are allowed", x.Want)
	case *kind.MaxProperties:
		return fmt.Sprintf("at most %d entries are allowed", x.Want)
	}
	return "violates schema keyword /" + strings.Join(k.KeywordPath(), "/")
}
