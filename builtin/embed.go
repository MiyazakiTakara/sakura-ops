// Package builtin embeds the manifests of the builtin tasks (builtin/tasks/*.yaml) so the hub
// loads exactly the files that are reviewed and digest-pinned in this repository. They are the
// same Sakura Task v1 documents as any custom task; nothing here is executable.
package builtin

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
)

//go:embed tasks/*.yaml profiles/*.json
var files embed.FS

// Doc is one embedded manifest.
type Doc struct {
	Name   string // file name, e.g. "linux-facts.yaml"
	Source []byte
}

// Docs returns the embedded manifests sorted by file name.
func Docs() ([]Doc, error) {
	entries, err := fs.ReadDir(files, "tasks")
	if err != nil {
		return nil, fmt.Errorf("builtin: %w", err)
	}
	out := make([]Doc, 0, len(entries))
	for _, e := range entries {
		b, err := files.ReadFile("tasks/" + e.Name())
		if err != nil {
			return nil, fmt.Errorf("builtin: %w", err)
		}
		out = append(out, Doc{Name: e.Name(), Source: b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ProfileDocs returns the embedded builtin profile documents (profiles/*.json) sorted by file
// name. A profile pins task versions by slug and version; the hub resolves the digests at sync.
func ProfileDocs() ([]Doc, error) {
	entries, err := fs.ReadDir(files, "profiles")
	if err != nil {
		return nil, fmt.Errorf("builtin: %w", err)
	}
	out := make([]Doc, 0, len(entries))
	for _, e := range entries {
		b, err := files.ReadFile("profiles/" + e.Name())
		if err != nil {
			return nil, fmt.Errorf("builtin: %w", err)
		}
		out = append(out, Doc{Name: e.Name(), Source: b})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
