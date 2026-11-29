package hosts

import (
	"errors"
	"strings"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
)

func TestNormalizeAlias(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"lab-web-01": "lab-web-01", "Lab-Web.01": "lab-web.01", "a": "a", strings.Repeat("a", 63): strings.Repeat("a", 63)} {
		if got, err := NormalizeAlias(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "-lab", ".lab", "lab web", "lab_web", "lab/web", "łab", "lab\n", strings.Repeat("a", 64), "lab@01"} {
		_, err := NormalizeAlias(in)
		var v *admin.ValidationError
		if !errors.As(err, &v) || v.Path != "alias" {
			t.Errorf("%q must be refused, got %v", in, err)
		}
	}
}

func TestValidateDescription(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"", "plain text", "Zażółć gęślą jaźń", strings.Repeat("x", 500)} {
		if err := ValidateDescription(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for name, bad := range map[string]string{"too long": strings.Repeat("x", 501), "newline": "a\nb", "nul": "a\x00b", "del": "a\x7fb", "c1": "a\u0085b", "bad utf8": "a\xffb", "tab": "a\tb"} {
		if err := ValidateDescription(bad); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

func TestNormalizeTags(t *testing.T) {
	t.Parallel()
	got, err := NormalizeTags([]string{"Web", "web", "db_1", "a.b-c"})
	if err != nil || strings.Join(got, ",") != "a.b-c,db_1,web" {
		t.Fatalf("%v %v", got, err)
	}
	if got, err := NormalizeTags(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty: %v %v", got, err)
	}
	for _, bad := range []string{"", "-x", "_x", "has space", "ü", strings.Repeat("a", 33)} {
		if _, err := NormalizeTags([]string{bad}); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
	var many []string
	for i := 0; i < MaxTags; i++ {
		many = append(many, "t"+strings.Repeat("a", i))
	}
	if _, err := NormalizeTags(many); err != nil {
		t.Fatalf("exactly %d tags: %v", MaxTags, err)
	}
	if _, err := NormalizeTags(append(many, "extra")); err == nil {
		t.Fatalf("%d tags must be refused", MaxTags+1)
	}
	if _, err := NormalizeTags(make([]string, 1000)); err == nil {
		t.Fatal("an oversized input must be refused before it is scanned")
	}
}

func TestETagRoundTripAndParse(t *testing.T) {
	t.Parallel()
	r := Rev{Metadata: 3, Policy: 12}
	if r.ETag() != `"m3-p12"` {
		t.Fatalf("%s", r.ETag())
	}
	if got, ok := ParseETag(r.ETag()); !ok || got != r {
		t.Fatalf("%v %v", got, ok)
	}
	for _, bad := range []string{"", `"m3-p12`, `m3-p12`, `W/"m3-p12"`, `*`, `"m3-p12", "m4-p1"`, `"m0-p1"`, `"m1-p0"`, `"m01-p1"`, `"m-1-p1"`, `"x1-p1"`, `"m1-p1x"`, `"m99999999999999999999-p1"`, `"m1-p"`} {
		if _, ok := ParseETag(bad); ok {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestFilterValues(t *testing.T) {
	t.Parallel()
	if n, ok := NormalizePrefix("Lab-"); !ok || n != "lab-" {
		t.Fatalf("%q %v", n, ok)
	}
	for _, bad := range []string{"%", "a%", "a_b", "a b", "-a", ""} {
		if _, ok := NormalizePrefix(bad); ok {
			t.Errorf("prefix %q must be refused (LIKE wildcards in particular)", bad)
		}
	}
	if !ValidEnv("lab") || !ValidEnv("prod") || ValidEnv("dev") || ValidEnv("") {
		t.Fatal("env vocabulary")
	}
	if !ValidState("pending") || ValidState("deleted") {
		t.Fatal("state vocabulary")
	}
	if !validReason("maintenance") || validReason("because I said so") || validReason("") {
		t.Fatal("reason vocabulary")
	}
}
