//go:build gatewaylab

package transport_test

import (
	"crypto/ed25519"
	"fmt"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/transport"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

func nonceOf(i int) string { return fmt.Sprintf("%032x", i+1) }
func uuidOf(i int) string  { return fmt.Sprintf("eeeeeeee-eeee-4eee-8eee-%012x", i+1) }

// signedOffer builds a valid signed command for the agent (test key only).
func (e *env) signedOffer(n int, message string, edit func(*signing.Command)) (envelope, sig []byte, id string) {
	e.t.Helper()
	params := map[string]any{"message": message}
	d, _ := signing.ParamsDigestOf(params)
	aid := agentID
	now := time.Now().Truncate(time.Second)
	c := signing.Command{ProtocolVersion: 1, CommandID: uuidOf(n), StepID: "one", AgentID: &aid, HostID: hostID, ActionID: echoID, ActionVersion: 1,
		Params: params, ParamsDigest: d, PlanID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PlanDigest: "sha256:" + strings.Repeat("ab", 32), PolicyRevision: 2,
		IssuedAt: now, ExpiresAt: now.Add(120 * time.Second), Nonce: nonceOf(n), ApprovalClass: "D0", TimeoutSeconds: 10,
		KeyID: signing.KeyID(e.key.Public().(ed25519.PublicKey))}
	if edit != nil {
		edit(&c)
	}
	env, err := c.Canonical()
	if err != nil {
		e.t.Fatal(err)
	}
	return env, ed25519.Sign(e.key, signing.SignedBytes(signing.DomainCommand, env)), c.CommandID
}

// cloneAgent starts a second client process image with the same certificate (its own core and boot id): the "stolen
// certificate" case.
func (e *env) cloneAgent() *transport.Client {
	e.t.Helper()
	cl, _ := e.run(e.clientCfg(e.newCore()))
	return cl
}
