// Package task implements the Sakura Task v1 definition language (docs/14-workflow-engine.md):
// a strict parser for YAML (strict JSON-compatible subset) and JSON, JSON Schema validation,
// semantic validation against a trusted ActionContract registry, and a canonical form with a
// SHA-256 digest. It is a pure library: no I/O, no database, no execution. Describing an
// action in the registry does not make it runnable.
package task

import (
	"fmt"
	"strings"
)

// Code is a stable, machine-readable error code. The UI translates codes; messages are
// neutral English for logs and developers. Codes are part of the contract: do not rename.
type Code string

// Input and decoding errors (nothing was accepted).
const (
	CodeInputTooLarge       Code = "input_too_large"
	CodeEmptyDocument       Code = "empty_document"
	CodeInvalidUTF8         Code = "invalid_utf8"
	CodeBOMNotAllowed       Code = "bom_not_allowed"
	CodeUnknownFormat       Code = "unknown_format"
	CodeSyntaxError         Code = "syntax_error"
	CodeMultipleDocuments   Code = "multiple_documents"
	CodeTrailingData        Code = "trailing_data"
	CodeMaxDepthExceeded    Code = "max_depth_exceeded"
	CodeDuplicateKey        Code = "duplicate_key"
	CodeYAMLAlias           Code = "yaml_alias"
	CodeYAMLAnchor          Code = "yaml_anchor"
	CodeYAMLMergeKey        Code = "yaml_merge_key"
	CodeYAMLTagNotAllowed   Code = "yaml_tag_not_allowed"
	CodeNonStringKey        Code = "non_string_key"
	CodeFloatNotAllowed     Code = "float_not_allowed"
	CodeNaNInfNotAllowed    Code = "nan_inf_not_allowed"
	CodeTimestampNotAllow   Code = "timestamp_not_allowed"
	CodeAmbiguousScalar     Code = "ambiguous_scalar"
	CodeInvalidInteger      Code = "invalid_integer"
	CodeInvalidNumber       Code = "invalid_number"
	CodeIntegerOutOfRange   Code = "integer_out_of_range"
	CodeInvalidString       Code = "invalid_string"
	CodeUnsupportedYAMLNode Code = "unsupported_yaml_node"
)

// Structural (JSON Schema) errors.
const (
	CodeSchemaViolation Code = "schema_violation"
	CodeInvalidType     Code = "invalid_type"
	CodeMissingField    Code = "missing_field"
	CodeUnknownField    Code = "unknown_field"
	CodeForbiddenField  Code = "forbidden_field"
	CodeLimitExceeded   Code = "limit_exceeded"
)

// Semantic errors.
const (
	CodeDuplicateStepID       Code = "duplicate_step_id"
	CodeUnknownAction         Code = "unknown_action"
	CodeUnknownActionVersion  Code = "unknown_action_version"
	CodeUnknownParam          Code = "unknown_param"
	CodeMissingParam          Code = "missing_param"
	CodeTypeMismatch          Code = "type_mismatch"
	CodeParamConstraint       Code = "param_constraint"
	CodeUnknownInput          Code = "unknown_input"
	CodeUnknownStep           Code = "unknown_step"
	CodeForwardReference      Code = "forward_reference"
	CodeUnknownOutputField    Code = "unknown_output_field"
	CodeOrderingNeedsInteger  Code = "ordering_requires_integer"
	CodeEnumNotAllowedForList Code = "enum_not_allowed_for_list"
	CodeDefaultNotInEnum      Code = "default_not_in_enum"
	CodeInputEnumNotAllowed   Code = "input_enum_not_allowed"
	CodeSecretLikeInput       Code = "secret_like_input"
	CodeSecretLikeValue       Code = "secret_like_value"
	CodeTooManyIssues         Code = "too_many_issues"
	CodeMissingInput          Code = "missing_input"
	CodeNotInEnum             Code = "not_in_enum"
	CodeInternal              Code = "internal_error"
)

// Issue is one rejection reason. Path is an RFC 6901 JSON pointer into the document ("" is
// the root). Line and Column are 1-based positions in the source text (0 when unknown);
// they point at the offending key or value.
type Issue struct {
	Code    Code   `json:"code"`
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
	Message string `json:"message"`
}

func (i Issue) String() string {
	var b strings.Builder
	b.WriteString(string(i.Code))
	if i.Line > 0 {
		fmt.Fprintf(&b, " at %d:%d", i.Line, i.Column)
	}
	if i.Path != "" {
		fmt.Fprintf(&b, " (%s)", i.Path)
	}
	b.WriteString(": ")
	b.WriteString(i.Message)
	return b.String()
}

// Error is returned for every rejected document. A rejected document yields no Definition.
type Error struct {
	Issues []Issue
}

func (e *Error) Error() string {
	if len(e.Issues) == 0 {
		return "task: rejected"
	}
	s := "task: " + e.Issues[0].String()
	if n := len(e.Issues) - 1; n > 0 {
		s += fmt.Sprintf(" (and %d more)", n)
	}
	return s
}

// HasCode reports whether any issue carries code.
func (e *Error) HasCode(code Code) bool {
	for _, i := range e.Issues {
		if i.Code == code {
			return true
		}
	}
	return false
}

func fail(code Code, path string, p pos, format string, args ...any) *Error {
	return &Error{Issues: []Issue{{Code: code, Path: path, Line: p.line, Column: p.col, Message: fmt.Sprintf(format, args...)}}}
}

// pos is a 1-based source position; the zero value means unknown.
type pos struct{ line, col int }
