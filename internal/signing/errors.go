package signing

import "fmt"

// Code is a stable, machine-readable verification or signing failure.
type Code string

// Codes. They are part of the contract of the agent (P06) and of the signer's replies.
const (
	CodeOversize           Code = "oversize"            // more than MaxEnvelopeBytes
	CodeMalformed          Code = "malformed"           // not strict JSON (syntax, encoding, depth)
	CodeDuplicateKey       Code = "duplicate_key"       // an object repeats a key
	CodeFloat              Code = "float_not_allowed"   // a fraction, exponent or NaN
	CodeNotCanonical       Code = "not_canonical"       // valid JSON, but not the exact canonical bytes
	CodeUnknownField       Code = "unknown_field"       // a member the envelope does not define
	CodeMissingField       Code = "missing_field"       // a defined member is absent
	CodeInvalidField       Code = "invalid_field"       // wrong type, format or range
	CodeUnsupportedVersion Code = "unsupported_version" // protocol_version is not 1
	CodeUnknownKey         Code = "unknown_key"         // key_id is not in the pinned trust set
	CodeBadSignature       Code = "bad_signature"       // the signature does not verify (or has the wrong length)
	CodeTTLTooLong         Code = "ttl_too_long"        // expires_at - issued_at > MaxTTL, or not positive
	CodeNotYetValid        Code = "not_yet_valid"       // issued_at is later than now + MaxSkew
	CodeExpired            Code = "expired"             // now >= expires_at
	CodeParamsDigest       Code = "params_digest_mismatch"
	CodeWrongHost          Code = "wrong_host"       // Options.ExpectHostID differs
	CodeWrongAgent         Code = "wrong_agent"      // Options.ExpectAgentID differs, or agent_id required and null
	CodeRunRequired        Code = "run_required"     // Options.RequireRunID and run_id is null
	CodeAdapterRequired    Code = "adapter_required" // Options.RequireAdapter and adapter is null
	CodeInternal           Code = "internal_error"
)

// Error is a signing or verification failure. Field names the offending member when there is one. The message
// never contains envelope content beyond the field name.
type Error struct {
	Code  Code
	Field string
}

func (e *Error) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("signing: %s (%s)", e.Code, e.Field)
	}
	return "signing: " + string(e.Code)
}

func fail(code Code, field string) *Error { return &Error{Code: code, Field: field} }

// CodeOf returns the code of err, or "" when err is not an *Error.
func CodeOf(err error) Code {
	if e, ok := err.(*Error); ok {
		return e.Code
	}
	return ""
}

// NewError builds an *Error (for the signing package, which lives apart from verification).
func NewError(code Code, field string) *Error { return fail(code, field) }
