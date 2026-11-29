package settings

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
)

func TestValidateTimezone(t *testing.T) {
	for _, ok := range []string{"UTC", "Europe/Warsaw", "America/Argentina/Buenos_Aires", "Etc/GMT+2", "Asia/Kolkata"} {
		if got, err := ValidateTimezone(ok); err != nil || got != ok {
			t.Errorf("ValidateTimezone(%q) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"", "Local", "Mars/Olympus", "europe/warsaw ", "../etc/passwd", "/etc/localtime", "Europe\\Warsaw",
		"UTC\x00", strings.Repeat("A", 65), "Europe/War saw", "Zone;DROP", "Ünicode/Zone"} {
		if _, err := ValidateTimezone(bad); err == nil {
			t.Errorf("ValidateTimezone(%q) accepted", bad)
		}
	}
}

func TestNormalizePublicURL(t *testing.T) {
	good := map[string]string{
		"":                               "",
		"https://hub.example.test":       "https://hub.example.test",
		"https://Hub.Example.TEST/":      "https://hub.example.test",
		"HTTPS://hub.example.test:8443":  "https://hub.example.test:8443",
		"https://hub.example.test/ops":   "https://hub.example.test/ops",
		"https://[2001:db8::1]:8443/Ops": "https://[2001:db8::1]:8443/Ops",
	}
	for in, want := range good {
		if got, err := NormalizePublicURL(in); err != nil || got != want {
			t.Errorf("NormalizePublicURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"http://hub.example.test", "ftp://hub.example.test", "hub.example.test", "//hub.example.test", "https://",
		"https:///path", "https://user:pw@hub.example.test", "https://user@hub.example.test", "https://hub.example.test/a@b",
		"https://hub.example.test?x=1", "https://hub.example.test/#frag", "https://hub.example.test/?", "https://hub .example.test",
		"https://hub.example.test:99999", "https://hub.example.test:0", "javascript:alert(1)", "https:hub.example.test",
		"https://hub.example.test/\x00", "https://huḃ.example.test", "https://hub.example.test/" + strings.Repeat("a", 2048),
	} {
		if got, err := NormalizePublicURL(bad); err == nil {
			t.Errorf("NormalizePublicURL(%q) accepted as %q", bad, got)
		}
	}
}

func TestNormalizeName(t *testing.T) {
	if got, err := NormalizeName("  Lab Sakura  "); err != nil || got != "Lab Sakura" {
		t.Errorf("trim: %q, %v", got, err)
	}
	if got, err := NormalizeName(strings.Repeat("ż", 100)); err != nil || len([]rune(got)) != 100 {
		t.Errorf("100 runes: %v", err)
	}
	for _, bad := range []string{"", "   ", "a\nb", "a\x00b", "tab\there", strings.Repeat("ż", 101), "bad\xffutf8"} {
		if _, err := NormalizeName(bad); err == nil {
			t.Errorf("NormalizeName(%q) accepted", bad)
		}
	}
}

func ptr(s string) *string { return &s }

func TestValidatePatch(t *testing.T) {
	cases := []struct {
		name string
		p    Patch
		path string // "" = valid
	}{
		{"ok", Patch{Revision: 1, Timezone: ptr("UTC")}, ""},
		{"no revision", Patch{InstanceName: ptr("x")}, "revision"},
		{"empty", Patch{Revision: 1}, "body"},
		{"bad tz", Patch{Revision: 1, Timezone: ptr("Nope/Zone")}, "timezone"},
		{"bad url", Patch{Revision: 1, PublicURL: ptr("http://x.test")}, "public_url"},
		{"bad name", Patch{Revision: 1, InstanceName: ptr(" ")}, "instance_name"},
		{"clear url", Patch{Revision: 3, PublicURL: ptr("")}, ""},
	}
	for _, c := range cases {
		_, err := Validate(c.p)
		var ve *admin.ValidationError
		switch {
		case c.path == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.path != "" && (!errors.As(err, &ve) || ve.Path != c.path):
			t.Errorf("%s: err = %v, want validation error at %s", c.name, err, c.path)
		}
	}
}

func TestApply(t *testing.T) {
	cur := Settings{InstanceName: "A", Timezone: "UTC", PublicURL: "https://a.test"}
	got, ch := Apply(cur, Patch{InstanceName: ptr("A"), Timezone: ptr("UTC"), PublicURL: ptr("https://a.test")})
	if len(ch) != 0 || got != cur {
		t.Errorf("no-op reported changes %v", ch)
	}
	got, ch = Apply(cur, Patch{InstanceName: ptr("B"), PublicURL: ptr("")})
	if strings.Join(ch, ",") != "instance_name,public_url" || got.InstanceName != "B" || got.PublicURL != "" || got.Timezone != "UTC" {
		t.Errorf("apply = %+v %v", got, ch)
	}
}

type fakeStore struct {
	err    error
	audits []auth.AuditEvent
}

func (f *fakeStore) GetSettings(context.Context) (Settings, error) { return Settings{}, nil }
func (f *fakeStore) UpdateSettings(context.Context, admin.Check, Patch, auth.AuditEvent) (Settings, error) {
	return Settings{Revision: 2}, f.err
}
func (f *fakeStore) RecordAudit(_ context.Context, ev auth.AuditEvent) error {
	f.audits = append(f.audits, ev)
	return nil
}

func TestServiceAuditsRefusalsButNotInfrastructureErrors(t *testing.T) {
	now := func() time.Time { return time.Unix(1_700_000_000, 0) }
	for _, c := range []struct {
		err  error
		code string
	}{
		{admin.ErrReauthRequired, authz.CodeReauthRequired},
		{ErrConflict, CodeConflict},
		{&admin.DeniedError{Decision: authz.Decision{Code: "no_grant"}}, "no_grant"},
		{errors.New("connection refused"), ""},
	} {
		fs := &fakeStore{err: c.err}
		_, err := New(fs, Config{Now: now}, nil).Update(context.Background(), admin.Actor{UserID: "u"}, Patch{Revision: 1, Timezone: ptr("UTC")})
		if !errors.Is(err, c.err) {
			t.Errorf("err = %v, want %v", err, c.err)
		}
		switch {
		case c.code == "" && len(fs.audits) != 0:
			t.Errorf("%v: infrastructure error was audited as a refusal", c.err)
		case c.code != "" && (len(fs.audits) != 1 || fs.audits[0].Code != c.code || fs.audits[0].Result != auth.ResultFailure || fs.audits[0].Action != ActionUpdate):
			t.Errorf("%v: audits = %+v", c.err, fs.audits)
		}
	}
	fs := &fakeStore{}
	if _, err := New(fs, Config{Now: now}, nil).Update(context.Background(), admin.Actor{}, Patch{Revision: 1, Timezone: ptr("Nope")}); err == nil || len(fs.audits) != 1 || fs.audits[0].Code != "invalid_timezone" {
		t.Errorf("validation failure: %v %+v", err, fs.audits)
	}
}
