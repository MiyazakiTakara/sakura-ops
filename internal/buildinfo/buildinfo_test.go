package buildinfo

import "testing"

func TestGetNeverInvents(t *testing.T) {
	i := Get()
	if i.Version != Version || i.Version == "" {
		t.Fatalf("version = %q", i.Version)
	}
	if len(i.Commit) > 12 {
		t.Fatalf("commit %q longer than 12", i.Commit)
	}
	if i.GoVersion == "" {
		t.Fatal("test binaries embed the Go version")
	}
}

func TestCommitFromLdflagsWinsAndIsTruncated(t *testing.T) {
	old := Commit
	t.Cleanup(func() { Commit = old })
	Commit = "0123456789abcdef0123"
	if got := Get().Commit; got != "0123456789ab" {
		t.Fatalf("commit = %q", got)
	}
	Commit = ""
	if got := Get().Commit; len(got) > 12 {
		t.Fatalf("fallback commit = %q", got)
	}
}
