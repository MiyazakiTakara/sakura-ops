package task

import (
	"os"
	"testing"
)

// FuzzParse feeds arbitrary bytes to the whole pipeline in both formats. The invariants are:
// no panic, no hang, a rejection never carries a Definition, and an accepted document has a
// stable canonical form (compiling the canonical JSON again yields the same digest).
func FuzzParse(f *testing.F) {
	for _, p := range []string{"../../examples/tasks/system-health.yaml", "../../examples/tasks/system-health.json",
		"../../examples/tasks/conditional-audit.yaml", "../../examples/tasks/package-audit.yaml",
		"../../builtin/tasks/linux-services-start-stop.yaml"} {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
	for _, s := range []string{"", "{", "a: &x 1\nb: *x\n", "<<: {a: 1}", "!!python/object {}", "a: 1.0", "a: yes", "[[[[", "---\n---\n", "\xef\xbb\xbf{}", `{"a":"\ud800"}`} {
		f.Add([]byte(s))
	}
	c, err := NewCompiler(BuiltinRegistry())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, format := range []Format{FormatAuto, FormatYAML, FormatJSON} {
			d, err := c.Compile(data, format)
			if err != nil {
				if d != nil {
					t.Fatal("rejected document returned a definition")
				}
				continue
			}
			again, err := c.Compile(d.Canonical, FormatJSON)
			if err != nil {
				t.Fatalf("canonical form does not compile: %v\n%s", err, d.Canonical)
			}
			if again.Digest != d.Digest || string(again.Canonical) != string(d.Canonical) {
				t.Fatalf("canonical form is not a fixed point:\n%s\n%s", d.Canonical, again.Canonical)
			}
		}
	})
}
