package task

import "testing"

func TestEmbeddedSchemaCompilesAndNeverLoadsRemoteResources(t *testing.T) {
	if _, err := compileSchema(); err != nil {
		t.Fatal(err)
	}
	if _, err := (noRemote{}).Load("https://example.invalid/other.json"); err == nil {
		t.Fatal("the schema loader must refuse every URL")
	}
}
