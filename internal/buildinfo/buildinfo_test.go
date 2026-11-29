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
