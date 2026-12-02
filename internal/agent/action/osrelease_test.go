package action

import (
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/osrelease/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseOSReleaseRealisticFiles(t *testing.T) {
	for _, c := range []struct{ file, id, ver string }{
		{"ubuntu-24.04", "ubuntu", "24.04"},
		{"oracle-8", "ol", "8.10"},
	} {
		got, err := ParseOSRelease(fixture(t, c.file))
		if err != nil || got.ID != c.id || got.VersionID != c.ver {
			t.Errorf("%s: got %+v, %v; want %s %s", c.file, got, err, c.id, c.ver)
		}
	}
}

func TestParseOSReleaseNegatives(t *testing.T) {
	long := "ID=ubuntu\nNAME=\"" + strings.Repeat("a", maxOSReleaseLine) + "\"\n"
	many := strings.Repeat("# c\n", maxOSReleaseLines+10) + "ID=ubuntu\nVERSION_ID=1\n"
	for _, c := range []struct{ name, in, code string }{
		{"empty", "", CodeOSReleaseEmpty},
		{"blank only", " \n\t\n", CodeOSReleaseEmpty},
		{"oversized", "ID=ubuntu\n#" + strings.Repeat("x", maxOSReleaseBytes), CodeOSReleaseTooLarge},
		{"line too long", long, CodeOSReleaseTooLarge},
		{"too many lines", many, CodeOSReleaseTooLarge},
		{"binary garbage", "\x00\x01\x02\xff\xfe garbage", CodeOSReleaseMalformed},
		{"invalid utf8", "ID=ubuntu\nNAME=\"\xff\"\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"nul byte", "ID=ubuntu\x00\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"CR", "ID=ubuntu\r\nVERSION_ID=1\r\n", CodeOSReleaseMalformed},
		{"no equals", "ID\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"lower case key", "id=ubuntu\n", CodeOSReleaseMalformed},
		{"key with space", "I D=ubuntu\n", CodeOSReleaseMalformed},
		{"space around equals", "ID = ubuntu\n", CodeOSReleaseMalformed},
		{"unterminated quote", "ID=\"ubuntu\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"unterminated single", "ID='ubuntu\n", CodeOSReleaseMalformed},
		{"trailing garbage after quote", "ID=\"ubuntu\" x\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"trailing comment unquoted", "ID=ubuntu # c\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"unquoted command substitution", "ID=$(rm -rf /)\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"unquoted backtick", "NAME=`id`\nID=x\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"unquoted semicolon", "NAME=a;b\nID=x\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"duplicate key", "ID=ubuntu\nID=debian\nVERSION_ID=1\n", CodeOSReleaseMalformed},
		{"no ID", "NAME=\"X\"\nVERSION_ID=1\n", CodeOSIDMissing},
		{"empty ID", "ID=\nVERSION_ID=1\n", CodeOSIDMissing},
		{"upper case ID", "ID=Ubuntu\nVERSION_ID=1\n", CodeOSIDInvalid},
		{"substitution ID quoted", "ID=\"$(rm -rf /)\"\nVERSION_ID=1\n", CodeOSIDInvalid},
		{"backtick ID quoted", "ID=\"`id`\"\nVERSION_ID=1\n", CodeOSIDInvalid},
		{"ID with space", "ID=\"ub untu\"\nVERSION_ID=1\n", CodeOSIDInvalid},
		{"ID too long", "ID=" + strings.Repeat("a", 65) + "\nVERSION_ID=1\n", CodeOSIDInvalid},
		{"no VERSION_ID", "ID=arch\n", CodeOSVersionMissing},
		{"empty VERSION_ID", "ID=arch\nVERSION_ID=\n", CodeOSVersionMissing},
		{"substitution VERSION_ID", "ID=ubuntu\nVERSION_ID=\"$(id)\"\n", CodeOSVersionInvalid},
		{"VERSION_ID sentence", "ID=ubuntu\nVERSION_ID=\"24.04 LTS\"\n", CodeOSVersionInvalid},
	} {
		got, err := ParseOSRelease([]byte(c.in))
		if CodeOf(err) != c.code {
			t.Errorf("%s: code %q (err %v), want %q", c.name, CodeOf(err), err, c.code)
		}
		if strings.Contains(c.in, "$(") && err == nil {
			t.Errorf("%s: injection-looking value accepted: %+v", c.name, got)
		}
	}
}

// Values that look like shell syntax inside double quotes of keys the agent does not use are plain data: the file is not rejected and nothing
// is expanded (there is no shell here to expand anything).
func TestParseOSReleaseInjectionLookingDataIsInert(t *testing.T) {
	in := "ID=ubuntu\nVERSION_ID=\"24.04\"\nNAME=\"$(rm -rf /)\"\nPRETTY_NAME=\"`id` ${HOME} \\$x \\\"q\\\"\"\nHOME_URL='$(touch /x)'\nUNKNOWN_KEY=\"a;b|c&d\"\n"
	got, err := ParseOSRelease([]byte(in))
	if err != nil || got.ID != "ubuntu" || got.VersionID != "24.04" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestParseOSReleaseQuoting(t *testing.T) {
	got, err := ParseOSRelease([]byte("ID='ol'\nVERSION_ID=\"8.10\"   \n  # comment\n\tNAME=x\n"))
	if err != nil || got.ID != "ol" || got.VersionID != "8.10" {
		t.Fatalf("got %+v, %v", got, err)
	}
	// An error never carries host data.
	_, err = ParseOSRelease([]byte("ID=\"secret-token-123\"\"\n"))
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzParseOSRelease(f *testing.F) {
	f.Add([]byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"))
	f.Add([]byte("ID=\"$(x)\"\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := ParseOSRelease(b)
		if err == nil && (!validID(got.ID) || !validVersionID(got.VersionID)) {
			t.Fatalf("accepted %+v", got)
		}
	})
}
