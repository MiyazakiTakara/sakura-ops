// Package core is the transport-agnostic heart of the SakuraOps agent: strict verification of a signed command,
// local policy, a durable journal written before every acknowledgement, execution of a typed action and an outbox
// of events and results that is released only by a ResultAck. It opens no socket and starts no process. The gRPC/mTLS
// transport (NEXT-017) drives it through Offer, Cancel, Pending, AckResult, Active and Capabilities; the wire messages
// CommandAck, CommandEvent, CommandResult and ResultAck map one to one onto Ack, OutboxItem and AckResult.
package core

import (
	"errors"
	"time"
)

// State is the journal state of one command.
type State string

// States. accepted and running are the only non-terminal ones.
const (
	StateAccepted  State = "accepted"  // journaled, not started
	StateRunning   State = "running"   // journaled before the action starts
	StateSucceeded State = "succeeded" // terminal
	StateFailed    State = "failed"
	StateCancelled State = "cancelled"
	StateExpired   State = "expired" // expired before start; never run
	StateTimedOut  State = "timed_out"
	StateUnknown   State = "unknown" // the agent died while running: outcome and effect unknown, never re-run
	StateRejected  State = "rejected"
)

// Terminal reports whether no further transition happens.
func (s State) Terminal() bool { return s != StateAccepted && s != StateRunning }

// Effect of a command on the host (CommandResult.Effect).
type Effect string

// Effects.
const (
	EffectNone    Effect = "none"
	EffectChanged Effect = "changed"
	EffectUnknown Effect = "unknown"
)

// Result is the typed final result of a command (CommandResult). Outputs holds string, int64 (json.Number after a
// restart) and bool values only and never raw error text from the host: failures carry a stable Code.
type Result struct {
	Outcome    State          `json:"outcome"`
	Effect     Effect         `json:"effect"`
	Code       string         `json:"code,omitempty"`
	Outputs    map[string]any `json:"outputs,omitempty"`
	ObservedAt int64          `json:"observed_at"` // unix seconds
}

// AckStatus is the disposition of an offer (CommandAck.Disposition).
type AckStatus string

// Dispositions.
const (
	AckAccepted  AckStatus = "accepted"
	AckRejected  AckStatus = "rejected"
	AckDuplicate AckStatus = "duplicate"
)

// Ack answers Offer and Cancel. It is never the result of the action. For a duplicate it carries the stored state
// and, when there is one, the stored result (the command is never executed again).
type Ack struct {
	CommandID string
	Status    AckStatus
	Code      string // stable machine code; empty for accepted
	State     State  // for accepted and duplicate
	Result    *Result
}

// Rejection and policy codes of the core, in addition to the stable codes of internal/signing (bad_signature,
// unknown_key, expired, wrong_host, wrong_agent, ...), which are passed through unchanged.
const (
	CodeNotEnrolled     = "not_enrolled" // no agent_id configured: every command is refused
	CodeDraining        = "draining"
	CodeClockUnsynced   = "clock_unsynchronized"
	CodeTamper          = "tamper" // known command_id, different envelope digest
	CodeReplay          = "replay" // nonce already used by another command_id
	CodeActionNotAllow  = "action_not_allowed"
	CodeActionUnsupport = "action_unsupported"
	CodeRiskNotAllowed  = "risk_not_allowed"
	CodeAdapterUnsup    = "adapter_unsupported"
	CodeInvalidParams   = "invalid_params"
	CodeTimeoutTooLong  = "timeout_exceeds_contract"
	CodeBusy            = "busy"         // transient, nothing is recorded
	CodeSpoolFull       = "spool_full"   // transient, nothing is recorded
	CodeJournalFull     = "journal_full" // transient, nothing is recorded
	CodeJournalError    = "journal_error"
	CodeUnknownCommand  = "unknown_command" // cancel for a command this agent does not know
	CodeAlreadyTerminal = "already_terminal"
	CodeAgentRestarted  = "agent_restarted"
	CodeActionError     = "action_error"
	CodeActionPanic     = "action_panic"
	CodeAgentShutdown   = "agent_shutdown"
	CodeCancelled       = "cancelled"
	CodeCancelBefore    = "cancelled_before_start"
	CodeExpiredBefore   = "expired_before_start"
	CodeTimeout         = "timeout"
)

// OutboxItem is one pending event of a command, in order. Kind "started" has no Result; kind "result" has one.
type OutboxItem struct {
	CommandID string
	Seq       uint64 // monotonic per command, starting at 1
	Kind      string // "started" | "result"
	At        time.Time
	Result    *Result
}

// Capability is one supported action for the Hello message.
type Capability struct {
	ActionID       string
	ActionVersion  int64
	AdapterID      string
	AdapterVersion string
}

// Errors of AckResult and Open.
var (
	ErrUnknownCommand = errors.New("core: unknown command")
	ErrAckBeyond      = errors.New("core: ack beyond the highest event")
	ErrClosed         = errors.New("core: closed")
)
