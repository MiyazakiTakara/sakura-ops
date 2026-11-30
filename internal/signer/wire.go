package signer

import (
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerwire"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Wire protocol of the signer socket: one request and one reply per connection, each a frame of a 4-byte
// big-endian length followed by that many bytes of JSON. A frame is at most MaxFrame bytes (64 KiB) and never
// empty. The request is strict JSON (no duplicate keys, no unknown members), so a caller cannot slip a params,
// an action or a time to the signer: every member that is not listed for the operation is invalid_request.
const (
	MaxFrame = signerwire.MaxFrame

	OpSignCommand = signerwire.OpSignCommand
	OpSignCancel  = signerwire.OpSignCancel
	OpInfo        = signerwire.OpInfo
)

// The wire types live in internal/signerwire (no signer logic) so that clients can link them alone.
var (
	ErrFrame   = signerwire.ErrFrame
	WriteFrame = signerwire.WriteFrame
	ReadFrame  = signerwire.ReadFrame
)

// Reply is the signer's answer (see signerwire.Reply).
type Reply = signerwire.Reply

// Request is a parsed request. Exactly the members of its operation are set.
type Request struct {
	Op      string
	Command CommandRequest
	Cancel  CancelRequest
}

var opFields = map[string][]string{
	OpSignCommand: {"op", "command_id", "plan_id", "host_id", "step_id"},
	OpSignCancel:  {"op", "command_id", "reason_code"},
	OpInfo:        {"op"},
}

// ParseRequest decodes a request frame strictly.
func ParseRequest(b []byte) (Request, error) {
	tree, err := task.DecodeStrictJSON(b)
	if err != nil {
		return Request{}, refuse(CodeInvalidRequest)
	}
	m, ok := tree.(map[string]any)
	if !ok {
		return Request{}, refuse(CodeInvalidRequest)
	}
	op, _ := m["op"].(string)
	fields, known := opFields[op]
	if !known || len(m) != len(fields) {
		return Request{}, refuse(CodeInvalidRequest)
	}
	str := func(k string) string {
		s, _ := m[k].(string)
		return s
	}
	for _, f := range fields {
		if _, ok := m[f].(string); !ok {
			return Request{}, refuse(CodeInvalidRequest)
		}
	}
	req := Request{Op: op}
	switch op {
	case OpSignCommand:
		req.Command = CommandRequest{CommandID: str("command_id"), PlanID: str("plan_id"), HostID: str("host_id"), StepID: str("step_id")}
		if !plans.IsUUID(req.Command.CommandID) {
			return Request{}, refuse(CodeInvalidRequest)
		}
	case OpSignCancel:
		req.Cancel = CancelRequest{CommandID: str("command_id"), ReasonCode: str("reason_code")}
	}
	return req, nil
}

// EncodeRequest builds a request frame body (used by tests).
var EncodeRequest = signerwire.EncodeRequest
