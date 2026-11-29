package task

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

const head = "apiVersion: sakuraops/v1\nkind: Task\nmetadata: {id: t, version: 1, name: T}\n"
const facts = "steps:\n  - {id: a, action: linux.facts, version: 1}\n"

// steps joins step lines (each already a "  - ..." item) under "steps:".
func steps(items ...string) string { return head + "steps:\n" + strings.Join(items, "\n") + "\n" }

func jsonDoc(rest string) string {
	return `{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":"t","version":1,"name":"T"},` + rest + `}`
}

type negCase struct {
	name   string
	src    string
	format Format
	code   Code
	path   string // expected JSON pointer, "" = not checked
	line   int    // expected 1-based line, 0 = not checked
}

func check(t *testing.T, c *Compiler, tc negCase) {
	t.Helper()
	d, err := c.Compile([]byte(tc.src), tc.format)
	if err == nil {
		t.Fatalf("expected %s, but the document was accepted", tc.code)
	}
	if d != nil {
		t.Fatalf("a rejected document must not return a definition")
	}
	var te *Error
	if !errors.As(err, &te) {
		t.Fatalf("error is %T, want *Error: %v", err, err)
	}
	for _, i := range te.Issues {
		if i.Code != tc.code {
			continue
		}
		if tc.path != "" && i.Path != tc.path {
			continue
		}
		if tc.line != 0 && i.Line != tc.line {
			t.Errorf("code %s: line %d, want %d (%v)", tc.code, i.Line, tc.line, i)
		}
		return
	}
	t.Fatalf("no issue with code %s path %q in: %v", tc.code, tc.path, te.Issues)
}

func TestRejectsDecodingViolations(t *testing.T) {
	c := newTestCompiler(t)
	big := head + "steps:\n  - {id: a, action: linux.facts, version: 1}\n" + "# " + strings.Repeat("x", MaxInputBytes) + "\n"
	deep := head + "steps:\n  - id: a\n    action: linux.facts\n    version: 1\n    with:\n      x: " + strings.Repeat("[", 20) + strings.Repeat("]", 20) + "\n"
	deepJSON := jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":1,"with":{"x":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}}]`)
	cases := []negCase{
		{name: "yaml duplicate key", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1}\nmetadata: {id: u, version: 1, name: U}\n", code: CodeDuplicateKey, path: "/metadata", line: 6},
		{name: "yaml duplicate key quoted vs plain", src: "apiVersion: sakuraops/v1\n\"apiVersion\": sakuraops/v1\n", code: CodeDuplicateKey, line: 2},
		{name: "yaml nested duplicate key", src: head + "steps:\n  - id: a\n    id: b\n    action: linux.facts\n    version: 1\n", code: CodeDuplicateKey, path: "/steps/0/id", line: 6},
		{name: "json duplicate key", src: jsonDoc(`"steps":[],"steps":[]`), code: CodeDuplicateKey, path: "/steps", line: 1},
		{name: "json nested duplicate key", src: jsonDoc(`"steps":[{"id":"a","id":"b"}]`), code: CodeDuplicateKey, path: "/steps/0/id"},
		{name: "json escaped duplicate key", src: `{"a":1,"a":2}`, format: FormatJSON, code: CodeDuplicateKey, path: "/a"},
		{name: "yaml alias", src: head + "steps:\n  - &s {id: a, action: linux.facts, version: 1}\n  - *s\n", code: CodeYAMLAnchor},
		{name: "yaml alias only", src: head + "inputs:\n  x: &d {type: string, label: L}\n  y: *d\n" + facts, code: CodeYAMLAnchor},
		{name: "yaml merge key", src: head + "steps:\n  - id: a\n    <<: {action: linux.facts}\n    version: 1\n", code: CodeYAMLMergeKey, line: 6},
		{name: "yaml custom tag", src: head + "steps:\n  - {id: a, action: !foo linux.facts, version: 1}\n", code: CodeYAMLTagNotAllowed},
		{name: "yaml python tag", src: head + "steps:\n  - {id: a, action: !!python/object/apply:os.system [x], version: 1}\n", code: CodeYAMLTagNotAllowed},
		{name: "yaml explicit standard tag", src: head + "steps:\n  - {id: a, action: !!str linux.facts, version: 1}\n", code: CodeYAMLTagNotAllowed},
		{name: "yaml tag on key", src: "!!str apiVersion: sakuraops/v1\n", code: CodeYAMLTagNotAllowed},
		{name: "yaml float", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1.0}\n", code: CodeFloatNotAllowed, path: "/steps/0/version"},
		{name: "yaml exponent", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1e3}\n", code: CodeFloatNotAllowed},
		{name: "yaml nan", src: head + "steps:\n  - {id: a, action: linux.facts, version: .nan}\n", code: CodeNaNInfNotAllowed},
		{name: "yaml inf", src: head + "steps:\n  - {id: a, action: linux.facts, version: -.inf}\n", code: CodeNaNInfNotAllowed},
		{name: "yaml timestamp", src: head + "inputs:\n  d: {type: string, label: L, default: 2001-12-14}\n" + facts, code: CodeTimestampNotAllow},
		{name: "yaml yes", src: head + "inputs:\n  d: {type: boolean, label: L, default: yes}\n" + facts, code: CodeAmbiguousScalar, path: "/inputs/d/default"},
		{name: "yaml no", src: head + "inputs:\n  d: {type: boolean, label: L, default: No}\n" + facts, code: CodeAmbiguousScalar},
		{name: "yaml on", src: head + "inputs:\n  d: {type: string, label: L, default: on}\n" + facts, code: CodeAmbiguousScalar},
		{name: "yaml off", src: head + "inputs:\n  d: {type: string, label: L, default: OFF}\n" + facts, code: CodeAmbiguousScalar},
		{name: "yaml key y", src: head + "inputs:\n  y: {type: string, label: L}\n" + facts, code: CodeAmbiguousScalar},
		{name: "yaml capitalised True", src: head + "inputs:\n  d: {type: boolean, label: L, default: True}\n" + facts, code: CodeAmbiguousScalar},
		{name: "yaml tilde null", src: head + "inputs:\n  d: {type: string, label: L, default: ~}\n" + facts, code: CodeAmbiguousScalar},
		{name: "yaml empty value", src: head + "inputs:\n  d: {type: string, label: L, default: }\n" + facts, code: CodeAmbiguousScalar},
		{name: "yaml sexagesimal", src: head + "inputs:\n  d: {type: string, label: L, default: 1:30}\n" + facts, code: CodeAmbiguousScalar},
		{name: "yaml octal", src: head + "steps:\n  - {id: a, action: linux.facts, version: 0o17}\n", code: CodeInvalidInteger},
		{name: "yaml leading zero", src: head + "steps:\n  - {id: a, action: linux.facts, version: 017}\n", code: CodeInvalidInteger},
		{name: "yaml hex", src: head + "steps:\n  - {id: a, action: linux.facts, version: 0x1F}\n", code: CodeInvalidInteger},
		{name: "yaml underscore int", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1_0}\n", code: CodeInvalidInteger},
		{name: "yaml plus int", src: head + "steps:\n  - {id: a, action: linux.facts, version: +1}\n", code: CodeInvalidInteger},
		{name: "yaml int too large", src: head + "steps:\n  - {id: a, action: linux.facts, version: 9007199254740992}\n", code: CodeIntegerOutOfRange},
		{name: "yaml int far too large", src: head + "steps:\n  - {id: a, action: linux.facts, version: 99999999999999999999999}\n", code: CodeIntegerOutOfRange},
		{name: "yaml int too small", src: head + "inputs:\n  num: {type: integer, label: L, default: -9007199254740992}\n" + facts, code: CodeIntegerOutOfRange},
		{name: "yaml int key", src: "1: a\n", code: CodeNonStringKey},
		{name: "yaml bool key", src: "true: a\n", code: CodeNonStringKey},
		{name: "yaml null key", src: "null: a\n", code: CodeNonStringKey},
		{name: "yaml complex key", src: "? [a, b]\n: c\n", code: CodeNonStringKey},
		{name: "yaml multi document", src: head + facts + "---\n" + head + facts, code: CodeMultipleDocuments, line: 6},
		{name: "yaml empty", src: "", code: CodeEmptyDocument},
		{name: "yaml only comment", src: "# nothing\n", code: CodeEmptyDocument},
		{name: "whitespace only", src: " \n\t\n", code: CodeEmptyDocument},
		{name: "yaml syntax", src: "a: [1, 2\nb: c\n", code: CodeSyntaxError},
		{name: "yaml bom", src: "\xef\xbb\xbf" + head + facts, code: CodeBOMNotAllowed, line: 1},
		{name: "json bom", src: "\xef\xbb\xbf" + jsonDoc(`"steps":[]`), code: CodeBOMNotAllowed},
		{name: "invalid utf8 yaml", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, with: {x: \"\xff\"}}\n", code: CodeInvalidUTF8, line: 5},
		{name: "invalid utf8 json", src: jsonDoc(`"steps":[],"x":"` + "\xc3\x28" + `"`), code: CodeInvalidUTF8},
		{name: "oversize", src: big, code: CodeInputTooLarge},
		{name: "yaml too deep", src: deep, code: CodeMaxDepthExceeded},
		{name: "json too deep", src: deepJSON, code: CodeMaxDepthExceeded},
		{name: "yaml NUL escape", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, with: {x: \"a\\0b\"}}\n", code: CodeInvalidString},
		{name: "json float", src: jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":1.0}]`), code: CodeFloatNotAllowed, path: "/steps/0/version"},
		{name: "json exponent", src: jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":1e3}]`), code: CodeFloatNotAllowed},
		{name: "json NaN", src: jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":NaN}]`), code: CodeNaNInfNotAllowed},
		{name: "json -Infinity", src: jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":-Infinity}]`), code: CodeNaNInfNotAllowed},
		{name: "json leading zero", src: jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":01}]`), code: CodeInvalidNumber},
		{name: "json negative zero", src: jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":-0}]`), code: CodeInvalidNumber},
		{name: "json int out of range", src: jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":9007199254740992}]`), code: CodeIntegerOutOfRange},
		{name: "json lone surrogate", src: jsonDoc(`"steps":[],"x":"\ud800"`), code: CodeInvalidString},
		{name: "json NUL escape", src: jsonDoc(`"steps":[],"x":"\u0000"`), code: CodeInvalidString},
		{name: "json control char", src: jsonDoc(`"steps":[],"x":"a` + "\n" + `b"`), code: CodeSyntaxError},
		{name: "json trailing comma", src: jsonDoc(`"steps":[],`), code: CodeSyntaxError},
		{name: "json single quotes", src: `{'a':1}`, format: FormatJSON, code: CodeSyntaxError},
		{name: "json comment", src: `{"a":1} // x`, format: FormatJSON, code: CodeTrailingData},
		{name: "json two documents", src: `{"a":1}{"b":2}`, format: FormatJSON, code: CodeMultipleDocuments},
		{name: "json truncated", src: `{"a":`, format: FormatJSON, code: CodeSyntaxError},
		{name: "unknown format", src: "{}", format: Format(99), code: CodeUnknownFormat},
		{name: "json forced on yaml text", src: head + facts, format: FormatJSON, code: CodeSyntaxError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { check(t, c, tc) })
	}
}

func TestRejectsStructuralViolations(t *testing.T) {
	c := newTestCompiler(t)
	var many strings.Builder
	for i := 0; i < 33; i++ {
		fmt.Fprintf(&many, "  - {id: s%d, action: linux.facts, version: 1}\n", i)
	}
	var inputs strings.Builder
	for i := 0; i < 33; i++ {
		fmt.Fprintf(&inputs, "  i%d: {type: string, label: L}\n", i)
	}
	cases := []negCase{
		{name: "33 steps", src: head + "steps:\n" + many.String(), code: CodeLimitExceeded, path: "/steps"},
		{name: "33 inputs", src: head + "inputs:\n" + inputs.String() + facts, code: CodeLimitExceeded, path: "/inputs"},
		{name: "no steps", src: head + "steps: []\n", code: CodeSchemaViolation, path: "/steps"},
		{name: "missing steps", src: head, code: CodeMissingField},
		{name: "wrong apiVersion", src: strings.Replace(head, "sakuraops/v1", "sakuraops/v2", 1) + facts, code: CodeSchemaViolation, path: "/apiVersion"},
		{name: "wrong kind", src: strings.Replace(head, "Task", "Job", 1) + facts, code: CodeSchemaViolation, path: "/kind"},
		{name: "root not a mapping", src: "- a\n", code: CodeInvalidType},
		{name: "unknown top key", src: head + facts + "extra: 1\n", code: CodeUnknownField, path: "/extra", line: 6},
		{name: "unknown step key", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, retries: 3}\n", code: CodeUnknownField, path: "/steps/0/retries"},
		{name: "bad step id", src: head + "steps:\n  - {id: A, action: linux.facts, version: 1}\n", code: CodeSchemaViolation, path: "/steps/0/id"},
		{name: "bad action id", src: head + "steps:\n  - {id: a, action: linux, version: 1}\n", code: CodeSchemaViolation, path: "/steps/0/action"},
		{name: "version zero", src: head + "steps:\n  - {id: a, action: linux.facts, version: 0}\n", code: CodeSchemaViolation, path: "/steps/0/version"},
		{name: "version as string", src: head + "steps:\n  - {id: a, action: linux.facts, version: \"1\"}\n", code: CodeInvalidType},
		{name: "with value object", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, with: {x: {z: 1}}}\n", code: CodeSchemaViolation, path: "/steps/0/with/x"},
		{name: "with nested list", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, with: {x: [[1]]}}\n", code: CodeSchemaViolation},
		{name: "unknown op", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1}\n  - {id: b, action: linux.facts, version: 1, when: {left: {output: {step: a, field: uptime_seconds}}, op: contains, right: 1}}\n", code: CodeSchemaViolation},
		{name: "when left literal", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, when: {left: 5, op: eq, right: 1}}\n", code: CodeSchemaViolation},
		{name: "input enum on integer wrong type", src: head + "inputs:\n  x: {type: float, label: L}\n" + facts, code: CodeSchemaViolation},
		{name: "input without label", src: head + "inputs:\n  x: {type: string}\n" + facts, code: CodeMissingField},
		{name: "name too long", src: strings.Replace(head, "name: T", "name: "+strings.Repeat("n", 121), 1) + facts, code: CodeSchemaViolation, path: "/metadata/name"},
		{name: "empty name", src: strings.Replace(head, "name: T", `name: ""`, 1) + facts, code: CodeSchemaViolation, path: "/metadata/name"},
		{name: "description too long", src: strings.Replace(head, "name: T", "name: T, description: "+strings.Repeat("d", 2001), 1) + facts, code: CodeSchemaViolation, path: "/metadata/description"},
		{name: "literal string too long", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, with: {x: " + strings.Repeat("y", 4097) + "}}\n", code: CodeSchemaViolation, path: "/steps/0/with/x"},
		{name: "list too long", src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, with: {x: [" + strings.Repeat("1, ", 128) + "1]}}\n", code: CodeSchemaViolation, path: "/steps/0/with/x"},
		{name: "bad input name", src: head + "inputs:\n  X: {type: string, label: L}\n" + facts, code: CodeSchemaViolation},
	}
	for _, key := range []string{"hosts", "risk", "sudo", "become", "command", "executable", "adapter", "credential", "approval", "disable_validation"} {
		cases = append(cases,
			negCase{name: "forbidden top-level " + key, src: head + facts + key + ": x\n", code: CodeForbiddenField, path: "/" + key},
			negCase{name: "forbidden metadata " + key, src: strings.Replace(head, "name: T}", "name: T, "+key+": x}", 1) + facts, code: CodeForbiddenField, path: "/metadata/" + key},
			negCase{name: "forbidden step " + key, src: head + "steps:\n  - {id: a, action: linux.facts, version: 1, " + key + ": x}\n", code: CodeForbiddenField, path: "/steps/0/" + key},
			negCase{name: "forbidden json step " + key, src: jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":1,"` + key + `":"x"}]`), code: CodeForbiddenField, path: "/steps/0/" + key},
		)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { check(t, c, tc) })
	}
}

func TestRejectsSemanticViolations(t *testing.T) {
	c := newTestCompiler(t)
	echo := func(id, with string) string {
		return "  - {id: " + id + ", action: sakura.simulator.echo, version: 1, with: {" + with + "}}"
	}
	facts1 := "  - {id: a, action: linux.facts, version: 1}"
	whenStep := func(when string) string {
		return facts1 + "\n  - {id: b, action: linux.facts, version: 1, when: " + when + "}"
	}
	cases := []negCase{
		{name: "duplicate step id", src: steps(facts1, facts1), code: CodeDuplicateStepID, path: "/steps/1/id"},
		{name: "unknown action", src: steps("  - {id: a, action: linux.nothing, version: 1}"), code: CodeUnknownAction, path: "/steps/0/action"},
		{name: "unknown version", src: steps("  - {id: a, action: linux.facts, version: 2}"), code: CodeUnknownActionVersion, path: "/steps/0/version"},
		{name: "missing required param", src: steps("  - {id: a, action: sakura.simulator.echo, version: 1}"), code: CodeMissingParam, path: "/steps/0/with"},
		{name: "unknown param", src: steps(echo("a", "message: hi, extra: 1")), code: CodeUnknownParam, path: "/steps/0/with/extra"},
		{name: "param wrong type integer for string", src: steps(echo("a", "message: 5")), code: CodeTypeMismatch},
		{name: "param wrong type string for list", src: steps("  - {id: a, action: linux.packages.info, version: 1, with: {packages: nginx}}"), code: CodeTypeMismatch},
		{name: "param list of integers", src: steps("  - {id: a, action: linux.packages.info, version: 1, with: {packages: [1, 2]}}"), code: CodeTypeMismatch},
		{name: "param null", src: steps(echo("a", "message: null")), code: CodeTypeMismatch},
		{name: "param too long", src: steps(echo("a", "message: \""+strings.Repeat("x", 257)+"\"")), code: CodeParamConstraint},
		{name: "param enum", src: steps("  - {id: a, action: linux.updates.audit, version: 1, with: {scope: weekly}}"), code: CodeParamConstraint},
		{name: "param list too long", src: steps("  - {id: a, action: linux.packages.info, version: 1, with: {packages: [" + strings.TrimSuffix(strings.Repeat("p, ", 65), ", ") + "]}}"), code: CodeParamConstraint},
		{name: "unknown input", src: steps(echo("a", "message: {input: nope}")), code: CodeUnknownInput},
		{name: "input type mismatch", src: head + "inputs:\n  num: {type: integer, label: L}\nsteps:\n" + echo("a", "message: {input: num}") + "\n", code: CodeTypeMismatch},
		{name: "unknown step ref", src: steps(facts1, echo("b", "message: {output: {step: zz, field: os_id}}")), code: CodeUnknownStep},
		{name: "forward output ref", src: steps(echo("a", "message: {output: {step: b, field: os_id}}"), "  - {id: b, action: linux.facts, version: 1}"), code: CodeForwardReference, path: "/steps/0/with/message"},
		{name: "self output ref", src: steps(facts1, echo("b", "message: {output: {step: b, field: echo}}")), code: CodeForwardReference},
		{name: "unknown output field", src: steps(facts1, echo("b", "message: {output: {step: a, field: nope}}")), code: CodeUnknownOutputField},
		{name: "output type mismatch", src: steps(facts1, echo("b", "message: {output: {step: a, field: uptime_seconds}}")), code: CodeTypeMismatch},
		{name: "when ordering on string", src: steps(whenStep("{left: {output: {step: a, field: os_id}}, op: gt, right: x}")), code: CodeOrderingNeedsInteger},
		{name: "when ordering on boolean", src: steps(whenStep("{left: {output: {step: a, field: changed}}, op: lt, right: true}")), code: CodeOrderingNeedsInteger},
		{name: "when eq type mismatch", src: steps(whenStep("{left: {output: {step: a, field: uptime_seconds}}, op: eq, right: \"5\"}")), code: CodeTypeMismatch},
		{name: "when right null", src: steps(whenStep("{left: {output: {step: a, field: uptime_seconds}}, op: eq, right: null}")), code: CodeTypeMismatch},
		{name: "when on list input", src: head + "inputs:\n  l: {type: string_list, label: L}\nsteps:\n" + whenStep("{left: {input: l}, op: eq, right: x}") + "\n", code: CodeTypeMismatch},
		{name: "when forward ref", src: steps("  - {id: a, action: linux.facts, version: 1, when: {left: {output: {step: b, field: uptime_seconds}}, op: gt, right: 1}}", "  - {id: b, action: linux.facts, version: 1}"), code: CodeForwardReference, path: "/steps/0/when/left"},
		{name: "when unknown input", src: steps(whenStep("{left: {input: nope}, op: eq, right: 1}")), code: CodeUnknownInput},
		{name: "when unknown field", src: steps(whenStep("{left: {output: {step: a, field: nope}}, op: eq, right: 1}")), code: CodeUnknownOutputField},
		{name: "input default wrong type", src: head + "inputs:\n  num: {type: integer, label: L, default: x}\n" + facts, code: CodeTypeMismatch, path: "/inputs/num/default"},
		{name: "input default list for string", src: head + "inputs:\n  num: {type: string, label: L, default: [a]}\n" + facts, code: CodeTypeMismatch},
		{name: "input default string for list", src: head + "inputs:\n  num: {type: string_list, label: L, default: a}\n" + facts, code: CodeTypeMismatch},
		{name: "input enum wrong type", src: head + "inputs:\n  num: {type: integer, label: L, enum: [1, a]}\n" + facts, code: CodeTypeMismatch, path: "/inputs/num/enum/1"},
		{name: "input enum on string_list", src: head + "inputs:\n  num: {type: string_list, label: L, enum: [a]}\n" + facts, code: CodeEnumNotAllowedForList},
		{name: "input default not in enum", src: head + "inputs:\n  num: {type: string, label: L, enum: [a, b], default: c}\n" + facts, code: CodeDefaultNotInEnum},
		{name: "input enum wider than param", src: head + "inputs:\n  s: {type: string, label: L, enum: [all, weekly]}\nsteps:\n  - {id: a, action: linux.updates.audit, version: 1, with: {scope: {input: s}}}\n", code: CodeInputEnumNotAllowed},
		{name: "input default violates param", src: head + "inputs:\n  s: {type: string, label: L, default: weekly}\nsteps:\n  - {id: a, action: linux.updates.audit, version: 1, with: {scope: {input: s}}}\n", code: CodeParamConstraint},
		{name: "secret-like input name", src: head + "inputs:\n  db_password: {type: string, label: L}\n" + facts, code: CodeSecretLikeInput, path: "/inputs/db_password"},
		{name: "secret-like input token", src: head + "inputs:\n  api-token: {type: string, label: L}\n" + facts, code: CodeSecretLikeInput},
		{name: "secret-like input key", src: head + "inputs:\n  ssh_key: {type: string, label: L}\n" + facts, code: CodeSecretLikeInput},
		{name: "secret-like literal pem", src: steps(echo("a", "message: \"-----BEGIN "+"PRIVATE KEY-----\"")), code: CodeSecretLikeValue},
		{name: "secret-like literal jwt", src: steps(echo("a", "message: \"eyJhbGciOiJI"+"."+"eyJzdWIiOiIx"+"."+"c2lnbmF0dXJl\"")), code: CodeSecretLikeValue},
		{name: "secret-like default", src: head + "inputs:\n  s: {type: string, label: L, default: \"AKIA" + "ABCDEFGHIJKLMNOP\"}\n" + facts, code: CodeSecretLikeValue},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { check(t, c, tc) })
	}
}

func TestSecretHeuristicDoesNotOverreach(t *testing.T) {
	c := newTestCompiler(t)
	for _, name := range []string{"monkey", "keyboard", "service_id", "tokenizer_mode", "turkey"} {
		src := head + "inputs:\n  " + name + ": {type: string, label: L, default: x}\n" + facts
		if _, err := c.Compile([]byte(src), FormatAuto); err != nil {
			t.Errorf("input %q must be accepted: %v", name, err)
		}
	}
}

func TestNeverPartiallyAccepts(t *testing.T) {
	c := newTestCompiler(t)
	// One valid and one invalid step: no definition at all, and every problem reported.
	src := steps("  - {id: a, action: linux.facts, version: 1}", "  - {id: b, action: linux.nothing, version: 1}", "  - {id: c, action: linux.facts, version: 9}")
	d, err := c.Compile([]byte(src), FormatAuto)
	if d != nil || err == nil {
		t.Fatal("must reject")
	}
	var te *Error
	if !errors.As(err, &te) || len(te.Issues) != 2 {
		t.Fatalf("expected 2 issues, got %v", err)
	}
}

func TestIssuesAreCapped(t *testing.T) {
	c := newTestCompiler(t)
	var b strings.Builder
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&b, "  - {id: s%d, action: linux.nothing, version: 1}\n", i)
	}
	_, err := c.Compile([]byte(head+"steps:\n"+b.String()), FormatAuto)
	var te *Error
	if !errors.As(err, &te) || len(te.Issues) != MaxIssues+1 || te.Issues[MaxIssues].Code != CodeTooManyIssues {
		t.Fatalf("issues not capped: %v", err)
	}
}

func TestErrorPositionsAndPointers(t *testing.T) {
	c := newTestCompiler(t)
	src := head + "steps:\n  - id: a\n    action: linux.facts\n    version: 1\n    sudo: true\n"
	_, err := c.Compile([]byte(src), FormatAuto)
	var te *Error
	if !errors.As(err, &te) {
		t.Fatal(err)
	}
	i := te.Issues[0]
	if i.Code != CodeForbiddenField || i.Path != "/steps/0/sudo" || i.Line != 8 || i.Column != 5 {
		t.Errorf("unexpected issue: %+v", i)
	}
	// JSON pointer escaping of keys with / and ~ in the path
	_, err = c.Compile([]byte(jsonDoc(`"steps":[{"id":"a","action":"linux.facts","version":1,"a/b~c":1}]`)), FormatAuto)
	if !errors.As(err, &te) || te.Issues[0].Path != "/steps/0/a~1b~0c" {
		t.Errorf("pointer escaping: %v", err)
	}
}
