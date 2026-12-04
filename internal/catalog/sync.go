package catalog

import (
	"context"
	"fmt"
	"sort"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// LoadBuiltins compiles the embedded builtin documents. A document that does not compile, or
// two documents with the same id and version, is a build defect and an error.
func LoadBuiltins(comp *task.Compiler, docs map[string][]byte) ([]*task.Definition, error) {
	names := make([]string, 0, len(docs))
	for n := range docs {
		names = append(names, n)
	}
	sort.Strings(names)
	seen := map[string]string{}
	out := make([]*task.Definition, 0, len(docs))
	for _, n := range names {
		def, err := comp.Compile(docs[n], task.FormatYAML)
		if err != nil {
			return nil, fmt.Errorf("builtin %s: %w", n, err)
		}
		key := fmt.Sprintf("%s@%d", def.Task.Metadata.ID, def.Task.Metadata.Version)
		if prev, dup := seen[key]; dup {
			return nil, fmt.Errorf("builtin %s and %s define %s", prev, n, key)
		}
		seen[key] = n
		out = append(out, def)
	}
	// Versions of one task must be stored in ascending order (the database refuses a version that is not greater than every published one),
	// and file names do not guarantee that ("linux-resources-v2.yaml" sorts before "linux-resources.yaml").
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i].Task.Metadata, out[j].Task.Metadata
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Version < b.Version
	})
	return out, nil
}

// SyncBuiltins stores the configured builtin definitions as published versions with no
// publisher. It is idempotent: a version that is stored with the same digest is left alone. A
// stored version with the same id and version but another digest is a *BuiltinDriftError, a
// custom task on a builtin id a *BuiltinSlugTakenError; in both cases nothing is written and
// the caller must refuse to start. It runs at startup, never in a request, and is not audited
// per row (there is no actor); the result is logged by the caller.
func (s *Service) SyncBuiltins(ctx context.Context) (SyncResult, error) {
	defs := make([]PublishData, 0, len(s.cfg.Builtins))
	for _, d := range s.cfg.Builtins {
		defs = append(defs, PublishData{Slug: d.Task.Metadata.ID, Version: d.Task.Metadata.Version, Name: d.Task.Metadata.Name,
			Digest: d.Digest, Canonical: d.Canonical, Risk: string(d.Risk), Capabilities: d.Capabilities, Actions: d.Task.Actions()})
	}
	return s.st.SyncBuiltins(ctx, defs)
}
