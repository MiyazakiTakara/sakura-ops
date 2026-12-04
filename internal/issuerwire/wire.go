// Package issuerwire is the wire protocol of the issuer's Unix socket and its client (NEXT-017a). It holds no CA key and
// no issuance logic, so the hub may link it (P08 will call the issuer from the enrollment flow); the process that holds the
// CA key is cmd/sakuraops-issuer and its code is internal/issuer, which the hub must not link (TestHubLinksNoIssuerCode).
//
// One request and one reply per connection, each a frame of a 4-byte big-endian length (1..65536) followed by that many
// bytes of JSON. The request is strict JSON (no duplicate keys, no unknown members): a caller cannot pass a subject, a
// name, a validity, a serial or an extension to the issuer, only the agent id and a certificate request.
package issuerwire

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Frame and field limits.
const (
	MaxFrame  = 64 << 10
	MaxCSRPEM = 8 << 10

	OpIssue = "issue"
	OpInfo  = "info"
	// OpRenew certifies the SAME key again for an agent that presents a current certificate (NEXT-027, docs/dev/cert-lifecycle.md). Only a
	// peer uid that is configured as a renewal peer (the gateway) may use it, and such a peer may use nothing else.
	OpRenew = "renew"
)

// Refusal codes. internal_error never carries a database message.
const (
	CodeInvalidRequest  = "invalid_request"
	CodeAgentNotFound   = "agent_not_found"
	CodeIdentityRevoked = "identity_revoked"
	CodeHostNotEligible = "host_not_eligible"
	CodeEnvNotAllowed   = "env_not_allowed"
	CodeInvalidCSR      = "invalid_csr"
	CodeKeyTypeNotAllow = "key_type_not_allowed"
	CodeKeyReused       = "key_reused"
	// Enrollment binding (issue #99, review F1): a caller that is not a direct uid may only have a certificate issued for the key of the
	// approved enrollment attempt of that identity, once.
	CodeNoApprovedEnrollment  = "no_approved_enrollment"
	CodeEnrollmentKeyMismatch = "enrollment_key_mismatch"
	CodeEnrollmentIssued      = "enrollment_already_issued"
	// Renewal (NEXT-027). certificate_not_found covers an unknown serial and a serial of another agent alike (no oracle for serials).
	CodeOpNotAllowed       = "op_not_allowed" // the peer uid may not renew, or a renewal peer asked for something else
	CodeCertNotFound       = "certificate_not_found"
	CodeCertRevoked        = "certificate_revoked"
	CodeCertExpired        = "certificate_expired"
	CodeRenewalTooEarly    = "renewal_too_early"
	CodeRenewalKeyMismatch = "renewal_key_mismatch" // a renewal keeps the key; another key means a new enrollment
	// CodeRenewalNotExtending: the successor would not end strictly after the predecessor (the CA expires within the validity, or the validity
	// was lowered). Not a revocation and not retryable soon: the agent backs off for a long time.
	CodeRenewalNotExtending = "renewal_not_extending"
	CodeInternal            = "internal_error"
	maxRefusalCodeLength    = 64
)

// ErrFrame is a frame the protocol refuses (too large, empty, truncated).
var ErrFrame = errors.New("issuerwire: invalid frame")

// Refusal is an issuer refusal carried as an error by the client.
type Refusal struct{ Code string }

func (r *Refusal) Error() string { return "issuer refused: " + r.Code }

// Reply is the issuer's answer. Certificates are PEM text.
type Reply struct {
	OK          bool   `json:"ok"`
	Code        string `json:"code,omitempty"`
	CertPEM     string `json:"cert_pem,omitempty"`
	ChainPEM    string `json:"chain_pem,omitempty"` // the issuing CA certificate
	Serial      string `json:"serial,omitempty"`
	IssuerKeyID string `json:"issuer_key_id,omitempty"`
	NotBefore   string `json:"not_before,omitempty"`
	NotAfter    string `json:"not_after,omitempty"`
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

// Request is a parsed request.
type Request struct {
	Op      string
	AgentID string
	CSRPEM  string
	// Renewal only: the certificate the agent presented on its mTLS session.
	CertIssuerKeyID string
	CertSerial      string
}

var opFields = map[string][]string{
	OpIssue: {"op", "agent_id", "csr_pem"},
	OpRenew: {"op", "agent_id", "csr_pem", "cert_issuer_key_id", "cert_serial"},
	OpInfo:  {"op"},
}

// ParseRequest decodes a request frame strictly: exactly the members of the operation, all strings.
func ParseRequest(b []byte) (Request, error) {
	bad := &Refusal{Code: CodeInvalidRequest}
	tree, err := task.DecodeStrictJSON(b)
	if err != nil {
		return Request{}, bad
	}
	m, ok := tree.(map[string]any)
	if !ok {
		return Request{}, bad
	}
	op, _ := m["op"].(string)
	fields, known := opFields[op]
	if !known || len(m) != len(fields) {
		return Request{}, bad
	}
	for _, f := range fields {
		if _, ok := m[f].(string); !ok {
			return Request{}, bad
		}
	}
	req := Request{Op: op}
	if op == OpIssue || op == OpRenew {
		req.AgentID, _ = m["agent_id"].(string)
		req.CSRPEM, _ = m["csr_pem"].(string)
		if len(req.CSRPEM) > MaxCSRPEM {
			return Request{}, bad
		}
	}
	if op == OpRenew {
		req.CertIssuerKeyID, _ = m["cert_issuer_key_id"].(string)
		req.CertSerial, _ = m["cert_serial"].(string)
	}
	return req, nil
}

// EncodeRequest builds a request body.
func EncodeRequest(op string, fields map[string]string) ([]byte, error) {
	m := map[string]string{"op": op}
	for k, v := range fields {
		m[k] = v
	}
	return json.Marshal(m)
}

// Client talks to one issuer socket. A connection is made per call.
type Client struct {
	Socket  string
	Timeout time.Duration // per call, default 10 s
}

// Issued is a certificate as returned by the issuer.
type Issued struct {
	CertPEM, ChainPEM, Serial, IssuerKeyID string
	NotBefore, NotAfter                    time.Time
}

func (c Client) call(ctx context.Context, op string, fields map[string]string) (Reply, error) {
	d := c.Timeout
	if d <= 0 {
		d = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return Reply{}, err
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	body, err := EncodeRequest(op, fields)
	if err != nil {
		return Reply{}, err
	}
	if err := WriteFrame(conn, body); err != nil {
		return Reply{}, err
	}
	raw, err := ReadFrame(conn)
	if err != nil {
		return Reply{}, err
	}
	var r Reply
	if err := json.Unmarshal(raw, &r); err != nil {
		return Reply{}, errors.New("issuerwire: malformed reply")
	}
	if !r.OK {
		code := r.Code
		if len(code) > maxRefusalCodeLength {
			code = code[:maxRefusalCodeLength]
		}
		return r, &Refusal{Code: code}
	}
	return r, nil
}

func issued(r Reply) (Issued, error) {
	nb, err1 := time.Parse(time.RFC3339, r.NotBefore)
	na, err2 := time.Parse(time.RFC3339, r.NotAfter)
	if err := errors.Join(err1, err2); err != nil {
		return Issued{}, errors.New("issuerwire: malformed reply times")
	}
	return Issued{CertPEM: r.CertPEM, ChainPEM: r.ChainPEM, Serial: r.Serial, IssuerKeyID: r.IssuerKeyID, NotBefore: nb, NotAfter: na}, nil
}

// Issue asks for a certificate for agentID with the key of csrPEM. A refusal is a *Refusal.
func (c Client) Issue(ctx context.Context, agentID, csrPEM string) (Issued, error) {
	r, err := c.call(ctx, OpIssue, map[string]string{"agent_id": agentID, "csr_pem": csrPEM})
	if err != nil {
		return Issued{}, err
	}
	return issued(r)
}

// Renew asks for a new certificate for the SAME key as the certificate (issuerKeyID, serial) that agentID presented. A refusal is a *Refusal.
func (c Client) Renew(ctx context.Context, agentID, csrPEM, issuerKeyID, serial string) (Issued, error) {
	r, err := c.call(ctx, OpRenew, map[string]string{"agent_id": agentID, "csr_pem": csrPEM, "cert_issuer_key_id": issuerKeyID, "cert_serial": serial})
	if err != nil {
		return Issued{}, err
	}
	return issued(r)
}

// Info returns the issuing CA certificate (PEM) and its issuer key id: what an operator pins in the agent configuration.
func (c Client) Info(ctx context.Context) (caPEM, issuerKeyID string, err error) {
	r, err := c.call(ctx, OpInfo, nil)
	if err != nil {
		return "", "", err
	}
	return r.ChainPEM, r.IssuerKeyID, nil
}
