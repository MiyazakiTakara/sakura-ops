package signer

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Wire protocol of the signer socket: one request and one reply per connection, each a frame of a 4-byte
// big-endian length followed by that many bytes of JSON. A frame is at most MaxFrame bytes (64 KiB) and never
// empty. The request is strict JSON (no duplicate keys, no unknown members), so a caller cannot slip a params,
// an action or a time to the signer: every member that is not listed for the operation is invalid_request.
const (
	MaxFrame = 64 << 10

	OpSignCommand = "sign_command"
	OpSignCancel  = "sign_cancel"
	OpInfo        = "info"
)

// ErrFrame is a frame the protocol refuses (too large, empty, truncated).
var ErrFrame = errors.New("signer: invalid frame")

// Reply is the signer's answer. OK false carries Code (and Reasons for plan_stale). Envelope and Signature are
// base64 in JSON (the []byte encoding); the envelope is the canonical JSON text that was signed.
type Reply struct {
	OK        bool     `json:"ok"`
	Code      string   `json:"code,omitempty"`
	Reasons   []string `json:"reasons,omitempty"`
	Envelope  []byte   `json:"envelope,omitempty"`
	Signature []byte   `json:"signature,omitempty"`
	KeyID     string   `json:"key_id,omitempty"`
	PublicKey []byte   `json:"public_key,omitempty"`
	ExpiresAt string   `json:"expires_at,omitempty"`
	Replay    bool     `json:"replay,omitempty"`
}

// WriteFrame writes one frame.
func WriteFrame(w io.Writer, body []byte) error {
	if len(body) == 0 || len(body) > MaxFrame {
		return ErrFrame
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)))
	copy(buf[4:], body)
	_, err := w.Write(buf)
	return err
}

// ReadFrame reads one frame; the length is checked before any allocation.
func ReadFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrame {
		return nil, ErrFrame
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, ErrFrame
	}
	return body, nil
}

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

// EncodeRequest builds a request frame body (used by the client).
func EncodeRequest(op string, fields map[string]string) ([]byte, error) {
	m := map[string]string{"op": op}
	for k, v := range fields {
		m[k] = v
	}
	return json.Marshal(m)
}
