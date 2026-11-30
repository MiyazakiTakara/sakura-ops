// Package signerclient is the Unix-socket client of the signer process (NEXT-015b). The worker (NEXT-018a) uses it; it imports only internal/signerwire, so it links no signer logic. The client holds no key and verifies nothing about what it receives beyond the
// reply format: the agent verifies signatures against its pinned keys.
package signerclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signerwire"
)

// Client talks to one signer socket. A connection is made per call.
type Client struct {
	Socket  string
	Timeout time.Duration // per call, default 10 s
}

// Signed is a signed envelope as returned by the signerwire.
type Signed struct {
	Envelope  []byte
	Signature []byte
	KeyID     string
	ExpiresAt string
	Replay    bool
}

func (c Client) call(ctx context.Context, op string, fields map[string]string) (signerwire.Reply, error) {
	d := c.Timeout
	if d <= 0 {
		d = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return signerwire.Reply{}, err
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	body, err := signerwire.EncodeRequest(op, fields)
	if err != nil {
		return signerwire.Reply{}, err
	}
	if err := signerwire.WriteFrame(conn, body); err != nil {
		return signerwire.Reply{}, err
	}
	raw, err := signerwire.ReadFrame(conn)
	if err != nil {
		return signerwire.Reply{}, err
	}
	var r signerwire.Reply
	if err := json.Unmarshal(raw, &r); err != nil {
		return signerwire.Reply{}, errors.New("signerclient: malformed reply")
	}
	if !r.OK {
		return r, &signerwire.Refusal{Code: r.Code, Reasons: r.Reasons}
	}
	return r, nil
}

// SignCommand asks for a signed command. A refusal is a *signerwire.Refusal.
func (c Client) SignCommand(ctx context.Context, commandID, planID, hostID, stepID string) (Signed, error) {
	r, err := c.call(ctx, signerwire.OpSignCommand, map[string]string{"command_id": commandID, "plan_id": planID, "host_id": hostID, "step_id": stepID})
	if err != nil {
		return Signed{}, err
	}
	return Signed{Envelope: r.Envelope, Signature: r.Signature, KeyID: r.KeyID, ExpiresAt: r.ExpiresAt, Replay: r.Replay}, nil
}

// SignCancel asks for a signed cancel of a journalled command.
func (c Client) SignCancel(ctx context.Context, commandID, reasonCode string) (Signed, error) {
	r, err := c.call(ctx, signerwire.OpSignCancel, map[string]string{"command_id": commandID, "reason_code": reasonCode})
	if err != nil {
		return Signed{}, err
	}
	return Signed{Envelope: r.Envelope, Signature: r.Signature, KeyID: r.KeyID, ExpiresAt: r.ExpiresAt, Replay: r.Replay}, nil
}

// Info returns the signer's public key and key id (what an operator pins in the agent's trust set).
func (c Client) Info(ctx context.Context) (ed25519.PublicKey, string, error) {
	r, err := c.call(ctx, signerwire.OpInfo, nil)
	if err != nil {
		return nil, "", err
	}
	return ed25519.PublicKey(r.PublicKey), r.KeyID, nil
}
