package task

import (
	"strings"
	"testing"
)

func TestCanonicalJSONRFC8785(t *testing.T) {
	// RFC 8785 section 3.2.3: member names are sorted by UTF-16 code units, so U+1F600
	// (surrogates D83D DE00) sorts before U+FB33.
	rfcSort := `{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`
	d, err := decodeJSON([]byte(rfcSort))
	if err != nil {
		t.Fatal(err)
	}
	got, cerr := canonicalJSON(d.root)
	if cerr != nil {
		t.Fatal(cerr)
	}
	want := "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}"
	if string(got) != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}

	// RFC 8785 section 3.2.2.2 string escaping: control characters use \b \t \n \f \r or
	// \u00xx (lower-case hex); solidus, DEL, U+2028 and non-ASCII stay literal.
	cases := []struct{ in, want string }{
		{`"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/"`, "\"\u20ac$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\""},
		{`"\b\f\n\r\t"`, `"\b\f\n\r\t"`},
		{`"\u0001\u001f\u007f\u2028"`, "\"\\u0001\\u001f\u007f\u2028\""},
		{`"<>&'"`, `"<>&'"`},
	}
	for _, tc := range cases {
		d, err := decodeJSON([]byte(tc.in))
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		got, _ := canonicalJSON(d.root)
		if string(got) != tc.want {
			t.Errorf("%s: got %s want %s", tc.in, got, tc.want)
		}
	}

	// Whitespace-free output, integers in decimal, nesting, null and booleans.
	d, _ = decodeJSON([]byte(` { "b" : [ 1 , -0 ] } `))
	if d != nil {
		t.Fatal("-0 must be rejected")
	}
	d, err = decodeJSON([]byte(`{"z":[true,false,null,-9007199254740991,9007199254740991,0],"a":{"y":1,"x":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	got, _ = canonicalJSON(d.root)
	if string(got) != `{"a":{"x":[],"y":1},"z":[true,false,null,-9007199254740991,9007199254740991,0]}` {
		t.Errorf("got %s", got)
	}
}

func TestCanonicalRejectsForeignTypes(t *testing.T) {
	for _, v := range []any{1.5, int(1), []string{"a"}, map[string]any{"a": int64(1 << 60)}} {
		if _, err := canonicalJSON(v); err == nil {
			t.Errorf("%T %v must be rejected", v, v)
		}
	}
	if _, err := canonicalJSON("\xff"); err == nil {
		t.Error("invalid UTF-8 must be rejected")
	}
}

func TestCanonicalBytesOfSystemHealth(t *testing.T) {
	c := newTestCompiler(t)
	y := mustCompile(t, c, head+"steps:\n  - {id: system, action: linux.facts, version: 1}\n  - {id: updates, action: linux.updates.audit, version: 1, with: {scope: security}}\n")
	want := `{"apiVersion":"sakuraops/v1","inputs":{},"kind":"Task","metadata":{"id":"t","name":"T","version":1},` +
		`"steps":[{"action":"linux.facts","id":"system","version":1,"with":{}},` +
		`{"action":"linux.updates.audit","id":"updates","version":1,"with":{"scope":"security"}}]}`
	if string(y.Canonical) != want {
		t.Errorf("canonical bytes changed:\n%s\n%s", y.Canonical, want)
	}
	if !strings.HasPrefix(y.Digest, "sha256:") || len(y.Digest) != len("sha256:")+64 {
		t.Errorf("digest format: %s", y.Digest)
	}
}

func TestEquivalentDocumentsShareADigest(t *testing.T) {
	c := newTestCompiler(t)
	base := mustCompile(t, c, "apiVersion: sakuraops/v1\nkind: Task\nmetadata: {id: t, version: 1, name: T}\ninputs: {}\nsteps:\n  - {id: a, action: linux.facts, version: 1, with: {}}\n")
	variants := map[string]string{
		"absent inputs and with":  head + "steps:\n  - {id: a, action: linux.facts, version: 1}\n",
		"block style":             "kind: Task\napiVersion: sakuraops/v1\nmetadata:\n  name: T\n  version: 1\n  id: t\nsteps:\n  - id: a\n    version: 1\n    action: linux.facts\n",
		"quoted scalars":          "apiVersion: \"sakuraops/v1\"\nkind: 'Task'\nmetadata: {id: \"t\", version: 1, name: \"T\"}\nsteps:\n  - {id: a, action: linux.facts, version: 1}\n",
		"comments and whitespace": "# a comment\n" + head + "\n\nsteps:   # steps\n  - {id: a,    action: linux.facts, version: 1}\n",
		"json with escapes":       `{"steps":[{"version":1,"id":"\u0061","action":"linux.facts"}],"metadata":{"name":"\u0054","version":1,"id":"t"},"kind":"Task","apiVersion":"sakuraops/v1"}`,
		"json pretty":             "{\n  \"apiVersion\": \"sakuraops/v1\",\n  \"kind\": \"Task\",\n  \"metadata\": {\"id\": \"t\", \"version\": 1, \"name\": \"T\"},\n  \"inputs\": {},\n  \"steps\": [{\"id\": \"a\", \"action\": \"linux.facts\", \"version\": 1, \"with\": {}}]\n}\n",
		"explicit yaml format":    head + "steps:\n  - {id: a, action: linux.facts, version: 1}\n",
	}
	for name, src := range variants {
		d, err := c.Compile([]byte(src), FormatAuto)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if d.Digest != base.Digest {
			t.Errorf("%s: digest differs\n%s\n%s", name, d.Canonical, base.Canonical)
		}
	}
	if d, err := c.Compile([]byte(variants["explicit yaml format"]), FormatYAML); err != nil || d.Digest != base.Digest {
		t.Errorf("explicit YAML format: %v", err)
	}
}

func TestDigestChangesWithMeaning(t *testing.T) {
	c := newTestCompiler(t)
	two := func(first, second, ver string) string {
		return "apiVersion: sakuraops/v1\nkind: Task\nmetadata: {id: t, version: " + ver + ", name: T}\nsteps:\n" + first + "\n" + second + "\n"
	}
	a := "  - {id: a, action: linux.facts, version: 1}"
	b := "  - {id: b, action: linux.resources, version: 1}"
	ref := mustCompile(t, c, two(a, b, "1")).Digest
	for name, src := range map[string]string{
		"step order":           two(b, a, "1"),
		"definition version":   two(a, b, "2"),
		"step id":              two(strings.Replace(a, "id: a", "id: z", 1), b, "1"),
		"name":                 strings.Replace(two(a, b, "1"), "name: T", "name: U", 1),
		"description":          strings.Replace(two(a, b, "1"), "name: T", "name: T, description: d", 1),
		"param value":          two("  - {id: a, action: linux.updates.audit, version: 1, with: {scope: all}}", b, "1"),
		"unicode normal form":  strings.Replace(two(a, b, "1"), "name: T", "name: \"\u00e9\"", 1),
		"unicode decomposed":   strings.Replace(two(a, b, "1"), "name: T", "name: \"e\u0301\"", 1),
		"default not injected": strings.Replace(two(a, b, "1"), "metadata:", "inputs: {x: {type: string, label: L, default: d}}\nmetadata:", 1),
	} {
		if d := mustCompile(t, c, src).Digest; d == ref {
			t.Errorf("%s: digest must change", name)
		}
	}
	nfc := mustCompile(t, c, strings.Replace(two(a, b, "1"), "name: T", "name: \"\u00e9\"", 1))
	nfd := mustCompile(t, c, strings.Replace(two(a, b, "1"), "name: T", "name: \"e\u0301\"", 1))
	if nfc.Digest == nfd.Digest || nfc.Task.Metadata.Name != "\u00e9" || nfd.Task.Metadata.Name != "e\u0301" {
		t.Error("Unicode strings must stay byte-exact, without normalization")
	}
}

func TestDepthBoundary(t *testing.T) {
	ok := strings.Repeat("[", MaxDepth-1) + strings.Repeat("]", MaxDepth-1)
	if _, err := decodeJSON([]byte(`{"a":` + ok + `}`)); err != nil {
		t.Errorf("depth %d must be accepted: %v", MaxDepth, err)
	}
	if _, err := decodeJSON([]byte(`{"a":[` + ok + `]}`)); err == nil || !err.HasCode(CodeMaxDepthExceeded) {
		t.Errorf("depth %d must be rejected: %v", MaxDepth+1, err)
	}
	if _, err := decodeYAML([]byte("a: " + ok)); err != nil {
		t.Errorf("yaml depth %d must be accepted: %v", MaxDepth, err)
	}
	if _, err := decodeYAML([]byte("a: [" + ok + "]")); err == nil || !err.HasCode(CodeMaxDepthExceeded) {
		t.Errorf("yaml depth %d must be rejected: %v", MaxDepth+1, err)
	}
	// a huge flat nesting must fail cleanly, not exhaust the stack
	hostile := strings.Repeat("[", 30000)
	if _, err := decodeYAML([]byte(hostile)); err == nil {
		t.Error("hostile nesting must be rejected")
	}
	if _, err := decodeJSON([]byte(hostile)); err == nil {
		t.Error("hostile nesting must be rejected")
	}
}

func TestSizeBoundary(t *testing.T) {
	pad := "# " + strings.Repeat("x", MaxInputBytes) + "\n"
	doc := head + facts
	exact := doc + pad[:MaxInputBytes-len(doc)-1] + "\n"
	if len(exact) != MaxInputBytes {
		t.Fatalf("test setup: %d", len(exact))
	}
	c := newTestCompiler(t)
	if _, err := c.Compile([]byte(exact), FormatAuto); err != nil {
		t.Errorf("exactly %d bytes must be accepted: %v", MaxInputBytes, err)
	}
	if _, err := c.Compile([]byte(exact+"#"), FormatAuto); err == nil {
		t.Error("one byte more must be rejected")
	}
}
