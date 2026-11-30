package server

import (
	"testing"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

func srvForResults(t *testing.T) *Server {
	t.Helper()
	return &Server{reg: task.BuiltinRegistry()}
}

var echoCmd = Command{ID: "c", Envelope: []byte(`{"action_id":"sakura.simulator.echo","action_version":1,"timeout_seconds":5}`)}

func result(outcome pb.CommandResult_Outcome, effect pb.CommandResult_Effect, body string) *pb.CommandResult {
	return &pb.CommandResult{CommandId: "c", EventSeq: 2, Outcome: outcome, Effect: effect, Result: []byte(body), ResultSchema: ResultSchemaDraft1, ObservedAt: timestamppb.Now()}
}

func TestResultSchemaMatchesTheAgentTransport(t *testing.T) {
	t.Parallel()
	if ResultSchemaDraft1 != transport.ResultSchema {
		t.Fatalf("gateway %q, agent %q", ResultSchemaDraft1, transport.ResultSchema)
	}
}

func TestCheckResultTable(t *testing.T) {
	t.Parallel()
	s := srvForResults(t)
	ok := `{"outputs":{"echo":"hi","count":2,"status":"ok","changed":false}}`
	for _, tc := range []struct {
		name   string
		r      *pb.CommandResult
		status string
		reason string
	}{
		{"valid success", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, ok), StatusSucceeded, ""},
		{"valid failure keeps the agent's code", result(pb.CommandResult_OUTCOME_FAILED, pb.CommandResult_EFFECT_NONE, `{"code":"action_error"}`), StatusFailed, "action_error"},
		{"unknown from the agent", result(pb.CommandResult_OUTCOME_UNKNOWN, pb.CommandResult_EFFECT_UNKNOWN, `{"code":"agent_restarted"}`), StatusUnknown, "agent_restarted"},
		{"cancelled", result(pb.CommandResult_OUTCOME_CANCELED, pb.CommandResult_EFFECT_NONE, `{"code":"cancelled"}`), StatusCancelled, "cancelled"},
		{"timed out", result(pb.CommandResult_OUTCOME_TIMED_OUT, pb.CommandResult_EFFECT_NONE, `{}`), StatusFailed, "timed_out"},
		{"expired before start", result(pb.CommandResult_OUTCOME_EXPIRED, pb.CommandResult_EFFECT_NONE, `{"code":"expired_before_start"}`), StatusFailed, "expired_before_start"},
		{"output not in the contract", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{"outputs":{"rm_rf":"x"}}`), StatusFailed, ReasonResultInvalid},
		{"output of the wrong type", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{"outputs":{"count":"two"}}`), StatusFailed, ReasonResultInvalid},
		{"float where an integer is declared", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{"outputs":{"count":2.5}}`), StatusFailed, ReasonResultInvalid},
		{"nested value", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{"outputs":{"echo":{"a":1}}}`), StatusFailed, ReasonResultInvalid},
		{"unknown member", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{"outputs":{},"extra":1}`), StatusFailed, ReasonResultInvalid},
		{"not JSON", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `not json`), StatusFailed, ReasonResultInvalid},
		{"trailing data", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{} {}`), StatusFailed, ReasonResultInvalid},
		{"success that claims a change on a D0 command", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_CHANGED, `{}`), StatusFailed, ReasonResultInvalid},
		{"success with an unknown effect", result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_UNKNOWN, `{}`), StatusFailed, ReasonResultInvalid},
		{"bad code", result(pb.CommandResult_OUTCOME_FAILED, pb.CommandResult_EFFECT_NONE, `{"code":"Not A Code"}`), StatusFailed, ReasonResultInvalid},
	} {
		rep := s.checkResult(echoCmd, tc.r)
		if rep.Final == nil || rep.Final.Status != tc.status || rep.Final.Reason != tc.reason {
			t.Errorf("%s: %+v", tc.name, rep.Final)
		}
		if len(rep.Payload) == 0 || len(rep.Payload) > maxResultPayload {
			t.Errorf("%s: payload size %d", tc.name, len(rep.Payload))
		}
	}
	bad := result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, ok)
	bad.ResultSchema = "something/else"
	if rep := s.checkResult(echoCmd, bad); rep.Final.Status != StatusFailed || rep.Final.Reason != ReasonResultInvalid {
		t.Errorf("wrong schema: %+v", rep.Final)
	}
	huge := make([]byte, 0, 9000)
	huge = append(huge, `{"outputs":{"echo":"`...)
	for i := 0; i < 1100; i++ {
		huge = append(huge, 'x')
	}
	huge = append(huge, `"}}`...)
	if rep := s.checkResult(echoCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, string(huge))); rep.Final.Status != StatusFailed {
		t.Errorf("an output over the string limit must be refused: %+v", rep.Final)
	}
	if rep := s.checkResult(Command{ID: "c", Envelope: []byte(`{}`)}, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, `{}`)); rep.Final.Status != StatusFailed {
		t.Errorf("an unreadable stored envelope must fail closed: %+v", rep.Final)
	}
	rep := s.checkResult(echoCmd, result(pb.CommandResult_OUTCOME_SUCCEEDED, pb.CommandResult_EFFECT_NONE, ok))
	if rep.DeadlineSecs != 5+int(DeadlineGrace.Seconds()) {
		t.Errorf("deadline %d", rep.DeadlineSecs)
	}
}
