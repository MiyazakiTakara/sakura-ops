package release

import "testing"

func TestVersionOrder(t *testing.T) {
	// The SemVer 2.0.0 precedence example, in ascending order.
	order := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "2.0.0"}
	for i, a := range order {
		va, err := ParseVersion(a)
		if err != nil {
			t.Fatal(a, err)
		}
		for j, b := range order {
			vb, _ := ParseVersion(b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := va.Compare(vb); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", a, b, got, want)
			}
		}
	}
}

func TestVersionRefusals(t *testing.T) {
	for _, s := range []string{"", "1", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "v1.2.3", "1.2.3+build", "1.2.3-", "1.2.3-01", "1.2.3-a..b", "1.2.3-a_b", "1.0.0-rc-1", "1.0.0-x-y.z", "1.2.3-a.b-c", " 1.2.3", "1.2.3\n",
		"1.2.3-1234567890", "9999999999.0.0", "1.2.3-" + string(make([]byte, 70))} {
		if _, err := ParseVersion(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	for _, s := range []string{"0.0.0", "0.2.0-alpha.1", "1.0.0-0", "1.0.0-rc.1x"} {
		if _, err := ParseVersion(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}
