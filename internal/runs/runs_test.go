package runs

import (
	"strings"
	"testing"
)

func TestRequestDigestIsStableAndPerPlan(t *testing.T) {
	t.Parallel()
	a := RequestDigest("11111111-1111-4111-8111-111111111111")
	if a != RequestDigest("11111111-1111-4111-8111-111111111111") || a == RequestDigest("22222222-2222-4222-8222-222222222222") {
		t.Fatal("the digest must be stable and differ per plan")
	}
	if RequestDigest("AAAAAAAA-1111-4111-8111-111111111111") != RequestDigest("aaaaaaaa-1111-4111-8111-111111111111") {
		t.Fatal("case is normalised")
	}
	if !strings.HasPrefix(a, "sha256:") || len(a) != 71 {
		t.Fatal(a)
	}
}

func TestKeyForm(t *testing.T) {
	t.Parallel()
	for _, k := range []string{"abcdefgh", "A.b_c~d:e-1234", strings.Repeat("k", 128)} {
		if !keyForm.MatchString(k) {
			t.Errorf("%q must be valid", k)
		}
	}
	for _, k := range []string{"", "short", "has space 123", "new\nline1234", strings.Repeat("k", 129), "ключ-ключ-ключ"} {
		if keyForm.MatchString(k) {
			t.Errorf("%q must be invalid", k)
		}
	}
}
