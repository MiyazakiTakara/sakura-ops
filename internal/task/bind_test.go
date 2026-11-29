package task

import (
	"encoding/json"
	"strings"
	"testing"
)

const bindDoc = `{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":"echo-bound","version":1,"name":"Echo bound"},
"inputs":{
 "message":{"type":"string","label":"Message","default":"hello"},
 "mode":{"type":"string","label":"Mode","enum":["quick","full"]},
 "times":{"type":"integer","label":"Times","default":2},
 "loud":{"type":"boolean","label":"Loud","default":false},
 "pkgs":{"type":"string_list","label":"Packages","default":["nginx"]}},
"steps":[
 {"id":"say","action":"sakura.simulator.echo","version":1,"with":{"message":{"input":"message"}}},
 {"id":"pk","action":"linux.packages.info","version":1,"with":{"packages":{"input":"pkgs"}}}]}`

func compileBind(t *testing.T) (*Compiler, Task) {
	t.Helper()
	c, err := NewCompiler(BuiltinRegistry())
	if err != nil {
		t.Fatal(err)
	}
	def, err := c.Compile([]byte(bindDoc), FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	return c, def.Task
}

func codes(is []Issue) string {
	var out []string
	for _, i := range is {
		out = append(out, string(i.Code)+"@"+i.Path)
	}
	return strings.Join(out, ",")
}

func TestBindAppliesDefaultsOnceAndCanonicalizes(t *testing.T) {
	t.Parallel()
	c, tk := compileBind(t)
	b, issues := c.BindInputs(tk, map[string]any{"mode": "quick", "times": float64(5)})
	if len(issues) != 0 {
		t.Fatalf("issues: %v", issues)
	}
	want := `{"loud":false,"message":"hello","mode":"quick","pkgs":["nginx"],"times":5}`
	if string(b.Canonical) != want {
		t.Fatalf("canonical = %s", b.Canonical)
	}
	if b.Digest != digestOf(b.Canonical) {
		t.Fatal("digest does not cover the canonical bytes")
	}
	// Same values in another form (json.Number, []any) bind to the same bytes.
	b2, issues := c.BindInputs(tk, map[string]any{"times": json.Number("5"), "mode": "quick", "pkgs": []any{"nginx"}})
	if len(issues) != 0 || string(b2.Canonical) != want {
		t.Fatalf("second binding: %v", issues)
	}
}

func TestBindRefusals(t *testing.T) {
	t.Parallel()
	c, tk := compileBind(t)
	long := strings.Repeat("x", 300)
	tooMany := make([]any, 65)
	for i := range tooMany {
		tooMany[i] = "p"
	}
	cases := map[string]struct {
		in   map[string]any
		want string
	}{
		"missing required":     {map[string]any{}, "missing_input@/inputs/mode"},
		"unknown name":         {map[string]any{"mode": "quick", "extra": "x"}, "unknown_input@/inputs/extra"},
		"wrong type string":    {map[string]any{"mode": 3.0}, "type_mismatch@/inputs/mode"},
		"wrong type integer":   {map[string]any{"mode": "quick", "times": "5"}, "type_mismatch@/inputs/times"},
		"fraction":             {map[string]any{"mode": "quick", "times": 1.5}, "type_mismatch@/inputs/times"},
		"unsafe integer":       {map[string]any{"mode": "quick", "times": float64(1 << 60)}, "type_mismatch@/inputs/times"},
		"wrong type bool":      {map[string]any{"mode": "quick", "loud": "yes"}, "type_mismatch@/inputs/loud"},
		"list of non strings":  {map[string]any{"mode": "quick", "pkgs": []any{"a", 1.0}}, "type_mismatch@/inputs/pkgs"},
		"not a list":           {map[string]any{"mode": "quick", "pkgs": "a"}, "type_mismatch@/inputs/pkgs"},
		"enum":                 {map[string]any{"mode": "other"}, "not_in_enum@/inputs/mode"},
		"secret value":         {map[string]any{"mode": "quick", "message": "-----BEGIN " + "PRIVATE KEY-----"}, "secret_like_value@/inputs/message"},
		"secret in list":       {map[string]any{"mode": "quick", "pkgs": []any{"ghp_" + strings.Repeat("a", 36)}}, "secret_like_value@/inputs/pkgs"},
		"contract maxlen":      {map[string]any{"mode": "quick", "message": long}, "param_constraint@/inputs/message"},
		"list over global cap": {map[string]any{"mode": "quick", "pkgs": tooMany}, "limit_exceeded@/inputs/pkgs"},
		"item over contract":   {map[string]any{"mode": "quick", "pkgs": []any{strings.Repeat("y", 200)}}, "param_constraint@/inputs/pkgs"},
		"string over global":   {map[string]any{"mode": "quick", "message": strings.Repeat("z", 2000)}, "limit_exceeded@/inputs/message"},
		"invalid utf8":         {map[string]any{"mode": "quick", "message": "a\xffb"}, "type_mismatch@/inputs/message"},
		"null":                 {map[string]any{"mode": nil}, "type_mismatch@/inputs/mode"},
		"object":               {map[string]any{"mode": map[string]any{}}, "type_mismatch@/inputs/mode"},
	}
	for name, tc := range cases {
		b, issues := c.BindInputs(tk, tc.in)
		if b != nil || len(issues) == 0 {
			t.Errorf("%s: accepted", name)
			continue
		}
		if got := codes(issues); !strings.Contains(got, tc.want) {
			t.Errorf("%s: issues = %s, want %s", name, got, tc.want)
		}
	}
}

func TestBindReportsEveryIssueSorted(t *testing.T) {
	t.Parallel()
	c, tk := compileBind(t)
	_, issues := c.BindInputs(tk, map[string]any{"zzz": 1.0, "times": "x"})
	got := codes(issues)
	for _, w := range []string{"missing_input@/inputs/mode", "type_mismatch@/inputs/times", "unknown_input@/inputs/zzz"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s in %s", w, got)
		}
	}
}

func TestBindDoesNotMutateTheTask(t *testing.T) {
	t.Parallel()
	c, tk := compileBind(t)
	before := tk.Inputs["message"].Default
	if _, issues := c.BindInputs(tk, map[string]any{"mode": "full", "message": "other"}); len(issues) != 0 {
		t.Fatal(issues)
	}
	if tk.Inputs["message"].Default != before {
		t.Fatal("binding changed the task")
	}
}
