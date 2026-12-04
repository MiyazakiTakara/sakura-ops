package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
	"unicode"
	"unicode/utf8"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Reasons recorded when a result cannot be trusted. The result event is still stored (with the reason), the command ends
// `failed` and the agent gets its ResultAck: a result is never believed to be a success unless it matches the action's contract.
const (
	ReasonResultInvalid = "result_invalid"
)

// checkResult turns a CommandResult into the event to store and the final state of the command. A result that does not match
// the contract of the command's action (unknown or wrongly typed outputs, wrong schema, too large, a claimed effect on a D0
// command) is stored with a recorded reason and ends the command `failed` / result_invalid, never `succeeded`.
func (s *Server) checkResult(cmd Command, r *pb.CommandResult) EventReport {
	rep := EventReport{CommandID: r.GetCommandId(), Seq: r.GetEventSeq(), Kind: "result"}
	base := map[string]any{"outcome": outcomeName(r.GetOutcome()), "effect": effectName(r.GetEffect()), "schema": r.GetResultSchema()}
	// An agent-supplied timestamp outside the representable range (seconds=1e13) is left out of the stored payload, never formatted.
	var observed time.Time
	if t := r.GetObservedAt(); t != nil && t.CheckValid() == nil {
		observed = t.AsTime().UTC()
		base["observed_at"] = observed.Format("2006-01-02T15:04:05Z")
	}
	invalid := func(why string) EventReport {
		base["rejected"] = why
		rep.Payload = marshalBounded(base)
		rep.Final = &Final{Status: StatusFailed, Reason: ReasonResultInvalid}
		return rep
	}
	if r.GetResultSchema() != ResultSchemaDraft1 {
		return invalid("result_schema_unsupported")
	}
	var body struct {
		Code    string         `json:"code"`
		Outputs map[string]any `json:"outputs"`
	}
	dec := json.NewDecoder(bytes.NewReader(r.GetResult()))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if len(r.GetResult()) == 0 {
		body.Code = ""
	} else if err := dec.Decode(&body); err != nil || dec.More() {
		return invalid("result_not_json_object")
	}
	if len(body.Code) > 0 && !codeRE.MatchString(body.Code) {
		return invalid("result_code_invalid")
	}
	// The stored envelope is the signer's output (checked by the database trigger when it was stored); only three members are read,
	// and the gateway links no signing package (it holds no key and verifies nothing: the agent does).
	var cl struct {
		ActionID       string `json:"action_id"`
		ActionVersion  int64  `json:"action_version"`
		TimeoutSeconds int64  `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(cmd.Envelope, &cl); err != nil || cl.ActionID == "" {
		return invalid("envelope_unreadable") // fail closed
	}
	rep.DeadlineSecs = int(cl.TimeoutSeconds) + int(DeadlineGrace.Seconds())
	contract, ok := s.reg.Lookup(cl.ActionID, int(cl.ActionVersion))
	if !ok {
		return invalid("action_unknown")
	}
	if why := checkOutputs(contract, body.Outputs); why != "" {
		return invalid(why)
	}
	base["code"] = body.Code
	if len(body.Outputs) > 0 {
		base["outputs"] = body.Outputs
	}
	payload, err := json.Marshal(base)
	if err != nil || len(payload) > maxResultPayload {
		return invalid("result_too_large")
	}
	rep.Payload = payload
	switch r.GetOutcome() {
	case pb.CommandResult_OUTCOME_SUCCEEDED:
		// D0 commands read; a success that claims a change (or does not know) is not believed.
		if r.GetEffect() != pb.CommandResult_EFFECT_NONE {
			return invalid("effect_not_allowed_for_d0")
		}
		rep.Final = &Final{Status: StatusSucceeded}
		if cl.ActionID == FactsActionID && cl.ActionVersion == 1 {
			// The result is stored whatever the agent's clock says; a fact is recorded only from a plausible observation time.
			rep.Facts = factsFrom(body.Outputs, observed, s.clock())
		}
		if cl.ActionID == ResourcesActionID && cl.ActionVersion == ResourcesActionVersion {
			rep.Resources = resourcesFrom(body.Outputs, observed, s.clock())
		}
		if cl.ActionID == StatusActionID && cl.ActionVersion == StatusActionVer {
			rep.Status = statusFrom(body.Outputs, observed, s.clock())
		}
		if cl.ActionID == UpdatesActionID && cl.ActionVersion == StatusActionVer {
			rep.Updates = updatesFrom(body.Outputs, observed, s.clock())
		}
	case pb.CommandResult_OUTCOME_FAILED:
		rep.Final = &Final{Status: StatusFailed, Reason: sanitizeCode(body.Code, "action_failed")}
	case pb.CommandResult_OUTCOME_EXPIRED:
		rep.Final = &Final{Status: StatusFailed, Reason: sanitizeCode(body.Code, "expired_before_start")}
	case pb.CommandResult_OUTCOME_CANCELED:
		rep.Final = &Final{Status: StatusCancelled, Reason: sanitizeCode(body.Code, "cancelled")}
	case pb.CommandResult_OUTCOME_TIMED_OUT:
		rep.Final = &Final{Status: StatusFailed, Reason: "timed_out"}
	case pb.CommandResult_OUTCOME_UNKNOWN:
		rep.Final = &Final{Status: StatusUnknown, Reason: sanitizeCode(body.Code, "agent_reported_unknown")}
	default:
		return invalid("outcome_unsupported")
	}
	return rep
}

// checkOutputs verifies every reported output is declared by the contract and has its type. Missing outputs are allowed (a
// failed command reports few); unknown names, wrong types and non-scalar values are not.
func checkOutputs(c task.ActionContract, out map[string]any) string {
	declared := map[string]task.Type{}
	for _, o := range c.Outputs {
		declared[o.Name] = o.Type
	}
	for name, v := range out {
		t, ok := declared[name]
		if !ok {
			return "output_not_declared"
		}
		switch t {
		case task.TypeString:
			str, ok := v.(string)
			if !ok || len(str) > 1024 {
				return "output_type_mismatch"
			}
			if !printableOutput(str) {
				return "output_value_invalid"
			}
		case task.TypeBoolean:
			if _, ok := v.(bool); !ok {
				return "output_type_mismatch"
			}
		case task.TypeInteger:
			n, ok := v.(json.Number)
			if !ok {
				return "output_type_mismatch"
			}
			i, err := n.Int64()
			if err != nil || i > 1<<53-1 || i < -(1<<53-1) {
				return "output_type_mismatch"
			}
		default:
			return "output_type_unsupported"
		}
	}
	return ""
}

// printableOutput refuses what must not reach a terminal or a page from an agent: control characters (C0 and C1, so ESC and the OSC
// sequences built on them), format characters (bidirectional overrides such as U+202E, zero-width and isolate marks) and invalid UTF-8.
func printableOutput(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) {
			return false
		}
	}
	return true
}

func (s *Server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func marshalBounded(m map[string]any) []byte {
	b, err := json.Marshal(m)
	if err != nil || len(b) > maxResultPayload {
		return []byte(`{"rejected":"result_too_large"}`)
	}
	return b
}

func outcomeName(o pb.CommandResult_Outcome) string {
	switch o {
	case pb.CommandResult_OUTCOME_SUCCEEDED:
		return "succeeded"
	case pb.CommandResult_OUTCOME_FAILED:
		return "failed"
	case pb.CommandResult_OUTCOME_EXPIRED:
		return "expired"
	case pb.CommandResult_OUTCOME_CANCELED:
		return "cancelled"
	case pb.CommandResult_OUTCOME_TIMED_OUT:
		return "timed_out"
	case pb.CommandResult_OUTCOME_UNKNOWN:
		return "unknown"
	}
	return fmt.Sprintf("unspecified_%d", int32(o))
}

func effectName(e pb.CommandResult_Effect) string {
	switch e {
	case pb.CommandResult_EFFECT_NONE:
		return "none"
	case pb.CommandResult_EFFECT_CHANGED:
		return "changed"
	case pb.CommandResult_EFFECT_UNKNOWN:
		return "unknown"
	}
	return "unspecified"
}
