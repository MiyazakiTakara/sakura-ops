package task

import (
	"encoding/json"
	"sort"
	"strconv"
)

// ActionRefsOf returns the sorted, distinct "id@version" references of the steps of a stored canonical document (nil when the bytes are not a
// task document). Stored `actions` lists only ids; availability is computed from the references so that it can tell versions of one action
// apart (linux.resources@1 has no adapter, @2 has). Nothing is stored or changed.
func ActionRefsOf(canonical []byte) []string {
	var doc struct {
		Steps []struct {
			Action  string `json:"action"`
			Version int64  `json:"version"`
		} `json:"steps"`
	}
	if json.Unmarshal(canonical, &doc) != nil {
		return nil
	}
	seen := map[string]struct{}{}
	for _, s := range doc.Steps {
		seen[s.Action+"@"+strconv.FormatInt(s.Version, 10)] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for r := range seen {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
