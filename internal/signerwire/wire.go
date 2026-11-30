// Package signerwire is the wire protocol of the signer socket and nothing else: frames, the reply type, the refusal type
// and the refusal codes. It holds no key, no policy and no database code, so a client (the worker, NEXT-018a) can link it
// without linking any signer logic (TestWorkerLinksNoSignerLogic). internal/signer re-exports every name for its own use.
package signerwire

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Wire protocol of the signer socket: one request and one reply per connection, each a frame of a 4-byte
// big-endian length followed by that many bytes of JSON. A frame is at most MaxFrame bytes (64 KiB) and never empty.
const (
	MaxFrame = 64 << 10

	OpSignCommand = "sign_command"
	OpSignCancel  = "sign_cancel"
	OpInfo        = "info"
)

// Refusal codes. They are part of the signer's protocol.
const (
	CodeInvalidRequest   = "invalid_request"
	CodePlanNotFound     = "plan_not_found"
	CodeHostNotInPlan    = "host_not_in_plan"
	CodeStepNotFound     = "step_not_found"
	CodePlanStale        = "plan_stale" // Reasons lists the recheck reasons
	CodeRuntimeParams    = "runtime_params_unsupported"
	CodeRiskNotAllowed   = "risk_not_allowed"
	CodeActionUnsupp     = "action_unsupported"
	CodeAdapterUnsupp    = "adapter_unsupported"
	CodeCommandConflict  = "command_id_conflict"
	CodeStepAlreadyDone  = "step_already_signed"
	CodeExpired          = "expired"
	CodeUnknownCommand   = "unknown_command"
	CodeReasonNotAllowed = "reason_not_allowed"
	CodeInternal         = "internal_error"
	CodeAgentNotEnrolled = "agent_not_enrolled"
	CodeAgentChanged     = "agent_changed"
	CodeRunNotActive     = "run_not_active" // the plan has a run and it is not running (cancelled or finished)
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

// Refusal is a request the signer declines. It carries a stable code and, for a stale plan, the recheck reasons.
type Refusal struct {
	Code    string
	Reasons []string
}

func (r *Refusal) Error() string {
	if len(r.Reasons) > 0 {
		return "signer refused: " + r.Code + " (" + strings.Join(r.Reasons, ",") + ")"
	}
	return "signer refused: " + r.Code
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

// EncodeRequest builds a request frame body (used by the client).
func EncodeRequest(op string, fields map[string]string) ([]byte, error) {
	m := map[string]string{"op": op}
	for k, v := range fields {
		m[k] = v
	}
	return json.Marshal(m)
}
