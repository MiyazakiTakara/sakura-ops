package signing

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Limits of the typed params of a command (they mirror the bound inputs of a plan).
const (
	MaxParams       = 32
	MaxParamString  = 1024 // runes
	MaxParamListLen = 64
	MaxTimeout      = 3600 // timeout_seconds
)

var (
	uuidRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	nonceRE   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	keyIDRE   = regexp.MustCompile(`^ed25519:[0-9a-f]{32}$`)
	stepIDRE  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
	actionRE  = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	paramRE   = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
	adapterRE = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,62}$`)
	adverRE   = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$`)
	reasonRE  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
)

// Command is the typed signed command envelope. Every field is signed; there are no others.
//
// Nullable fields (RunID, AgentID, AdapterID, AdapterVersion) are present in every envelope and null when the
// stage that fills them does not exist yet: runs (P07), enrollment (P08) and host facts (NEXT-018). The agent
// must REQUIRE agent_id and its own identity (Options.RequireAgentID, ExpectAgentID). The signer sets agent_id to the host's
// active identity (NEXT-015c); null remains parseable for legacy journal rows only.
type Command struct {
	ProtocolVersion int64
	CommandID       string
	RunID           *string
	StepID          string
	AgentID         *string
	HostID          string
	ActionID        string
	ActionVersion   int64
	AdapterID       *string // both adapter fields are null or both set
	AdapterVersion  *string
	Params          map[string]any // string, int64, bool or []string only
	ParamsDigest    string         // ParamsDigestOf(Params)
	PlanID          string
	PlanDigest      string
	PolicyRevision  int64 // the target's frozen policy_rev
	IssuedAt        time.Time
	ExpiresAt       time.Time
	Nonce           string // 128 random bits, 32 lower-case hex digits
	ApprovalClass   string // "D0"
	TimeoutSeconds  int64
	KeyID           string
}

// Cancel is the typed signed cancel envelope. A cancel names one command and a reason; it cannot start anything.
type Cancel struct {
	ProtocolVersion int64
	CommandID       string
	HostID          string
	AgentID         *string
	ReasonCode      string
	IssuedAt        time.Time
	ExpiresAt       time.Time
	Nonce           string
	KeyID           string
}

var commandFields = []string{"protocol_version", "command_id", "run_id", "step_id", "agent_id", "host_id", "action_id", "action_version",
	"adapter_id", "adapter_version", "params", "params_digest", "plan_id", "plan_digest", "policy_revision", "issued_at",
	"expires_at", "nonce", "approval_class", "timeout_seconds", "key_id"}

var cancelFields = []string{"protocol_version", "command_id", "host_id", "agent_id", "reason_code", "issued_at", "expires_at", "nonce", "key_id"}

// NewNonce returns 128 random bits as 32 lower-case hex digits.
func NewNonce() (string, error) {
	var b [nonceBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// ParamsDigestOf returns "sha256:" + hex of the canonical bytes of the params object.
func ParamsDigestOf(params map[string]any) (string, error) {
	m, err := paramsModel(params)
	if err != nil {
		return "", err
	}
	_, d, err := task.Canonicalize(m)
	return d, err
}

func paramsModel(params map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(params))
	for k, v := range params {
		switch x := v.(type) {
		case string, bool, int64:
			out[k] = x
		case []string:
			l := make([]any, len(x))
			for i, s := range x {
				l[i] = s
			}
			out[k] = l
		default:
			return nil, fail(CodeInvalidField, "params")
		}
	}
	return out, nil
}

func nullable(s *string) any {
	if s == nil {
		return nil
	}
	return *s
}

func (c Command) model() (map[string]any, error) {
	p, err := paramsModel(c.Params)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"protocol_version": c.ProtocolVersion, "command_id": c.CommandID, "run_id": nullable(c.RunID), "step_id": c.StepID,
		"agent_id": nullable(c.AgentID), "host_id": c.HostID, "action_id": c.ActionID, "action_version": c.ActionVersion,
		"adapter_id": nullable(c.AdapterID), "adapter_version": nullable(c.AdapterVersion), "params": p,
		"params_digest": c.ParamsDigest, "plan_id": c.PlanID, "plan_digest": c.PlanDigest, "policy_revision": c.PolicyRevision,
		"issued_at": c.IssuedAt.UTC().Format(TimeFormat), "expires_at": c.ExpiresAt.UTC().Format(TimeFormat), "nonce": c.Nonce,
		"approval_class": c.ApprovalClass, "timeout_seconds": c.TimeoutSeconds, "key_id": c.KeyID,
	}, nil
}

func (c Cancel) model() map[string]any {
	return map[string]any{
		"protocol_version": c.ProtocolVersion, "command_id": c.CommandID, "host_id": c.HostID, "agent_id": nullable(c.AgentID),
		"reason_code": c.ReasonCode, "issued_at": c.IssuedAt.UTC().Format(TimeFormat), "expires_at": c.ExpiresAt.UTC().Format(TimeFormat),
		"nonce": c.Nonce, "key_id": c.KeyID,
	}
}

// Canonical returns the canonical bytes of the envelope (what is signed after the domain separator).
func (c Command) Canonical() ([]byte, error) {
	m, err := c.model()
	if err != nil {
		return nil, err
	}
	b, _, err := task.Canonicalize(m)
	return b, err
}

// Canonical returns the canonical bytes of the cancel envelope.
func (c Cancel) Canonical() ([]byte, error) {
	b, _, err := task.Canonicalize(c.model())
	return b, err
}

// ---- validation ---------------------------------------------------------------------------------------------

func validTimes(issued, expires time.Time) *Error {
	if !issued.Equal(issued.Truncate(time.Second)) || !expires.Equal(expires.Truncate(time.Second)) {
		return fail(CodeInvalidField, "issued_at")
	}
	ttl := expires.Sub(issued)
	if ttl <= 0 || ttl > MaxTTL*time.Second {
		return fail(CodeTTLTooLong, "expires_at")
	}
	return nil
}

func optUUID(p *string, field string) *Error {
	if p != nil && !uuidRE.MatchString(*p) {
		return fail(CodeInvalidField, field)
	}
	return nil
}

// Validate checks every field of the command except the clock (see Verify for the time window) and the
// signature. It is what the signer runs before signing and the verifier after the signature.
func (c Command) Validate() error {
	switch {
	case c.ProtocolVersion != ProtocolVersion:
		return fail(CodeUnsupportedVersion, "protocol_version")
	case !uuidRE.MatchString(c.CommandID):
		return fail(CodeInvalidField, "command_id")
	case !stepIDRE.MatchString(c.StepID):
		return fail(CodeInvalidField, "step_id")
	case !uuidRE.MatchString(c.HostID):
		return fail(CodeInvalidField, "host_id")
	case len(c.ActionID) > 128 || !actionRE.MatchString(c.ActionID):
		return fail(CodeInvalidField, "action_id")
	case c.ActionVersion < 1 || c.ActionVersion > 1<<31-1:
		return fail(CodeInvalidField, "action_version")
	case !uuidRE.MatchString(c.PlanID):
		return fail(CodeInvalidField, "plan_id")
	case !digestRE.MatchString(c.PlanDigest):
		return fail(CodeInvalidField, "plan_digest")
	case !digestRE.MatchString(c.ParamsDigest):
		return fail(CodeInvalidField, "params_digest")
	case c.PolicyRevision < 1 || c.PolicyRevision > task.MaxSafeInteger:
		return fail(CodeInvalidField, "policy_revision")
	case !nonceRE.MatchString(c.Nonce):
		return fail(CodeInvalidField, "nonce")
	case c.ApprovalClass != ApprovalD0:
		return fail(CodeInvalidField, "approval_class")
	case c.TimeoutSeconds < 1 || c.TimeoutSeconds > MaxTimeout:
		return fail(CodeInvalidField, "timeout_seconds")
	case !keyIDRE.MatchString(c.KeyID):
		return fail(CodeInvalidField, "key_id")
	}
	if e := optUUID(c.RunID, "run_id"); e != nil {
		return e
	}
	if e := optUUID(c.AgentID, "agent_id"); e != nil {
		return e
	}
	if (c.AdapterID == nil) != (c.AdapterVersion == nil) {
		return fail(CodeInvalidField, "adapter_id")
	}
	if c.AdapterID != nil && !adapterRE.MatchString(*c.AdapterID) {
		return fail(CodeInvalidField, "adapter_id")
	}
	if c.AdapterVersion != nil && !adverRE.MatchString(*c.AdapterVersion) {
		return fail(CodeInvalidField, "adapter_version")
	}
	if e := validParams(c.Params); e != nil {
		return e
	}
	d, err := ParamsDigestOf(c.Params)
	if err != nil {
		return fail(CodeInvalidField, "params")
	}
	if d != c.ParamsDigest {
		return fail(CodeParamsDigest, "params_digest")
	}
	if e := validTimes(c.IssuedAt, c.ExpiresAt); e != nil {
		return e
	}
	return nil
}

func validParams(p map[string]any) *Error {
	if len(p) > MaxParams {
		return fail(CodeInvalidField, "params")
	}
	names := make([]string, 0, len(p))
	for k := range p {
		names = append(names, k)
	}
	sort.Strings(names)
	str := func(s string) bool { return utf8.ValidString(s) && utf8.RuneCountInString(s) <= MaxParamString }
	for _, k := range names {
		if !paramRE.MatchString(k) {
			return fail(CodeInvalidField, "params")
		}
		switch x := p[k].(type) {
		case string:
			if !str(x) {
				return fail(CodeInvalidField, "params")
			}
		case bool:
		case int64:
			if x > task.MaxSafeInteger || x < -task.MaxSafeInteger {
				return fail(CodeInvalidField, "params")
			}
		case []string:
			if len(x) > MaxParamListLen {
				return fail(CodeInvalidField, "params")
			}
			for _, s := range x {
				if !str(s) {
					return fail(CodeInvalidField, "params")
				}
			}
		default:
			return fail(CodeInvalidField, "params")
		}
	}
	return nil
}

// Validate checks every field of the cancel envelope except the clock and the signature.
func (c Cancel) Validate() error {
	switch {
	case c.ProtocolVersion != ProtocolVersion:
		return fail(CodeUnsupportedVersion, "protocol_version")
	case !uuidRE.MatchString(c.CommandID):
		return fail(CodeInvalidField, "command_id")
	case !uuidRE.MatchString(c.HostID):
		return fail(CodeInvalidField, "host_id")
	case !reasonRE.MatchString(c.ReasonCode):
		return fail(CodeInvalidField, "reason_code")
	case !nonceRE.MatchString(c.Nonce):
		return fail(CodeInvalidField, "nonce")
	case !keyIDRE.MatchString(c.KeyID):
		return fail(CodeInvalidField, "key_id")
	}
	if e := optUUID(c.AgentID, "agent_id"); e != nil {
		return e
	}
	if e := validTimes(c.IssuedAt, c.ExpiresAt); e != nil {
		return e
	}
	return nil
}

// Digest returns "sha256:" + hex of b (the digest of the stored envelope bytes in the signer's journal).
func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
