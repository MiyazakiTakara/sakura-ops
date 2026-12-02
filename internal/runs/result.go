package runs

import (
	"bytes"
	"encoding/json"
	"time"
)

// StepResult is the agent's result of one step's command as the hub stored it (docs/dev/facts.md). Outputs are the values the agent
// reported, checked by the gateway against the action's contract (declared names, declared types, bounded) before anything was stored;
// they are never shown for a result the gateway refused (Rejected says why). Values are string, int64 or bool.
type StepResult struct {
	Outcome    string // succeeded, failed, expired, cancelled, timed_out, unknown
	Effect     string // none, changed, unknown
	Code       string // the agent's stable code, may be empty
	Rejected   string // why the gateway did not believe the result (then Outputs is empty and the command is failed/result_invalid)
	ObservedAt *time.Time
	ReceivedAt time.Time
	Outputs    map[string]any
	// AckLatencyMs is measured by the hub alone: the time between offering the command to the agent and receiving the agent's
	// acknowledgement of it (one network round trip plus the agent's journal write). Nil when either time is unknown.
	AckLatencyMs *int64
}

// ParseResult reads the stored payload of a result event. It is tolerant of nothing: a payload that is not the object the gateway wrote
// yields nil, so the API shows no result rather than a made-up one.
func ParseResult(payload []byte, received time.Time, offered, acked *time.Time) *StepResult {
	var p struct {
		Outcome    string         `json:"outcome"`
		Effect     string         `json:"effect"`
		Code       string         `json:"code"`
		Rejected   string         `json:"rejected"`
		ObservedAt string         `json:"observed_at"`
		Outputs    map[string]any `json:"outputs"`
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	if len(payload) == 0 || dec.Decode(&p) != nil || p.Outcome == "" || p.Effect == "" {
		return nil
	}
	r := &StepResult{Outcome: p.Outcome, Effect: p.Effect, Code: p.Code, Rejected: p.Rejected, ReceivedAt: received.UTC(), Outputs: map[string]any{}}
	if t, err := time.Parse(time.RFC3339, p.ObservedAt); err == nil {
		t = t.UTC()
		r.ObservedAt = &t
	}
	if r.Rejected == "" {
		for k, v := range p.Outputs {
			switch x := v.(type) {
			case string, bool:
				r.Outputs[k] = x
			case json.Number:
				if n, err := x.Int64(); err == nil {
					r.Outputs[k] = n
				}
			}
		}
	}
	if offered != nil && acked != nil && !acked.Before(*offered) {
		ms := acked.Sub(*offered).Milliseconds()
		r.AckLatencyMs = &ms
	}
	return r
}
