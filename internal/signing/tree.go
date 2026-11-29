package signing

import "time"

// Typed extraction from the strict-decoded tree (nil, bool, int64, string, []any, map[string]any). Every
// function returns an *Error with CodeInvalidField and the member name on a wrong type.

type reader struct {
	m   map[string]any
	err *Error
}

func (r *reader) str(k string) string {
	s, ok := r.m[k].(string)
	if !ok && r.err == nil {
		r.err = fail(CodeInvalidField, k)
	}
	return s
}

func (r *reader) integer(k string) int64 {
	n, ok := r.m[k].(int64)
	if !ok && r.err == nil {
		r.err = fail(CodeInvalidField, k)
	}
	return n
}

func (r *reader) optStr(k string) *string {
	if r.m[k] == nil {
		return nil
	}
	s, ok := r.m[k].(string)
	if !ok {
		if r.err == nil {
			r.err = fail(CodeInvalidField, k)
		}
		return nil
	}
	return &s
}

func (r *reader) when(k string) time.Time {
	s := r.str(k)
	t, err := time.Parse(TimeFormat, s)
	if err != nil || t.UTC().Format(TimeFormat) != s {
		if r.err == nil {
			r.err = fail(CodeInvalidField, k)
		}
		return time.Time{}
	}
	return t.UTC()
}

func (r *reader) params() map[string]any {
	raw, ok := r.m["params"].(map[string]any)
	if !ok {
		if r.err == nil {
			r.err = fail(CodeInvalidField, "params")
		}
		return nil
	}
	out := make(map[string]any, len(raw))
	for k, v := range raw {
		switch x := v.(type) {
		case string, bool, int64:
			out[k] = x
		case []any:
			l := make([]string, len(x))
			for i, e := range x {
				s, ok := e.(string)
				if !ok {
					if r.err == nil {
						r.err = fail(CodeInvalidField, "params")
					}
					return nil
				}
				l[i] = s
			}
			out[k] = l
		default:
			if r.err == nil {
				r.err = fail(CodeInvalidField, "params")
			}
			return nil
		}
	}
	return out
}

func commandFromTree(m map[string]any) (Command, *Error) {
	r := &reader{m: m}
	c := Command{
		ProtocolVersion: r.integer("protocol_version"), CommandID: r.str("command_id"), RunID: r.optStr("run_id"), StepID: r.str("step_id"),
		AgentID: r.optStr("agent_id"), HostID: r.str("host_id"), ActionID: r.str("action_id"), ActionVersion: r.integer("action_version"),
		AdapterID: r.optStr("adapter_id"), AdapterVersion: r.optStr("adapter_version"), Params: r.params(), ParamsDigest: r.str("params_digest"),
		PlanID: r.str("plan_id"), PlanDigest: r.str("plan_digest"), PolicyRevision: r.integer("policy_revision"),
		IssuedAt: r.when("issued_at"), ExpiresAt: r.when("expires_at"), Nonce: r.str("nonce"), ApprovalClass: r.str("approval_class"),
		TimeoutSeconds: r.integer("timeout_seconds"), KeyID: r.str("key_id"),
	}
	if r.err != nil {
		return Command{}, r.err
	}
	return c, nil
}

func cancelFromTree(m map[string]any) (Cancel, *Error) {
	r := &reader{m: m}
	c := Cancel{
		ProtocolVersion: r.integer("protocol_version"), CommandID: r.str("command_id"), HostID: r.str("host_id"), AgentID: r.optStr("agent_id"),
		ReasonCode: r.str("reason_code"), IssuedAt: r.when("issued_at"), ExpiresAt: r.when("expires_at"), Nonce: r.str("nonce"), KeyID: r.str("key_id"),
	}
	if r.err != nil {
		return Cancel{}, r.err
	}
	return c, nil
}
