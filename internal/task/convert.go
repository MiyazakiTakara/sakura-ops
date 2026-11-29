package task

// toTask converts a tree that already passed the JSON Schema into the typed model. The
// schema guarantees every shape asserted here; a failed assertion therefore means a schema
// and code mismatch and is reported as an internal error instead of being ignored.
func toTask(root any) (t Task, ok bool) {
	defer func() {
		if recover() != nil {
			t, ok = Task{}, false
		}
	}()
	m := root.(map[string]any)
	md := m["metadata"].(map[string]any)
	t.Metadata = Metadata{
		ID:      md["id"].(string),
		Version: int(md["version"].(int64)),
		Name:    md["name"].(string),
	}
	if d, has := md["description"]; has {
		t.Metadata.Description = d.(string)
	}
	t.Inputs = map[string]Input{}
	if in, has := m["inputs"]; has {
		for name, raw := range in.(map[string]any) {
			im := raw.(map[string]any)
			i := Input{Type: Type(im["type"].(string)), Label: im["label"].(string)}
			if d, has := im["default"]; has {
				i.HasDefault = true
				i.Default = scalarOrList(d)
			}
			if e, has := im["enum"]; has {
				i.Enum = append([]any(nil), e.([]any)...)
			}
			t.Inputs[name] = i
		}
	}
	for _, raw := range m["steps"].([]any) {
		sm := raw.(map[string]any)
		s := Step{
			ID:      sm["id"].(string),
			Action:  sm["action"].(string),
			Version: int(sm["version"].(int64)),
			With:    map[string]Value{},
		}
		if w, has := sm["with"]; has {
			for k, v := range w.(map[string]any) {
				s.With[k] = toValue(v)
			}
		}
		if w, has := sm["when"]; has {
			wm := w.(map[string]any)
			s.When = &Condition{Left: *toValue(wm["left"]).Ref, Op: Op(wm["op"].(string)), Right: wm["right"]}
		}
		t.Steps = append(t.Steps, s)
	}
	return t, true
}

func toValue(v any) Value {
	if m, ok := v.(map[string]any); ok {
		if in, has := m["input"]; has {
			return Value{Ref: &Ref{Input: in.(string)}}
		}
		o := m["output"].(map[string]any)
		return Value{Ref: &Ref{Step: o["step"].(string), Field: o["field"].(string)}}
	}
	return Value{Literal: scalarOrList(v)}
}

// scalarOrList keeps scalars as they are and turns a list into []string when every item is a
// string; otherwise the list stays []any so that semantic validation reports a type mismatch.
func scalarOrList(v any) any {
	l, ok := v.([]any)
	if !ok {
		return v
	}
	out := make([]string, 0, len(l))
	for _, e := range l {
		s, ok := e.(string)
		if !ok {
			return l
		}
		out = append(out, s)
	}
	return out
}
