package auth

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckNewPassword(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, newPW, user, current, code string
	}{
		{"ok", "a long enough passphrase", "bob", "an older passphrase", ""},
		{"too short", "tiny-pw", "bob", "", "too_short"},
		{"eleven runes", "elevenchars", "bob", "", "too_short"},
		{"twelve runes", "twelvechars!", "bob", "", ""},
		{"too long", strings.Repeat("x", 257), "bob", "", "too_long"},
		{"nul", "valid prefix\x00 and more", "bob", "", "nul"},
		{"not utf8", "valid prefix \xff\xfe and more", "bob", "", "not_utf8"},
		{"the username", "Alice.Example", "alice.example", "", "same_as_username"},
		{"long username", "alice.example.user", "ALICE.EXAMPLE.USER", "", "same_as_username"},
		{"same as current", "a long enough passphrase", "bob", "a long enough passphrase", "same_as_current"},
		{"no current known", "a long enough passphrase", "bob", "", ""},
	}
	for _, c := range cases {
		err := CheckNewPassword(c.newPW, c.user, c.current)
		if c.code == "" {
			if err != nil {
				t.Errorf("%s: unexpected %v", c.name, err)
			}
			continue
		}
		var pe *PasswordPolicyError
		if !errors.As(err, &pe) || pe.Code != c.code {
			t.Errorf("%s: got %v, want code %s", c.name, err, c.code)
			continue
		}
		if strings.Contains(pe.Message, c.newPW) || strings.Contains(pe.Error(), c.newPW) {
			t.Errorf("%s: the error repeats the password", c.name)
		}
	}
}
