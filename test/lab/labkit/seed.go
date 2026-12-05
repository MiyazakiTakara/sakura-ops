package labkit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Node is one fictional lab host with its agent identity and the files of its agent (a real process or a simulated one).
type Node struct {
	Alias   string `json:"alias"`
	HostID  string `json:"host_id"`
	AgentID string `json:"agent_id"`
	Root    string `json:"-"`
}

// Config, Cert, State, Key are the node's paths.
func (n Node) Config() string { return filepath.Join(n.Root, "agent.json") }
func (n Node) Cert() string   { return filepath.Join(n.Root, "agent.crt") }
func (n Node) State() string  { return filepath.Join(n.Root, "state") }
func (n Node) Key() string    { return filepath.Join(n.State(), "agent.key") }

// RealAlias is the alias of the n-th host that runs a real agent process.
func RealAlias(n int) string { return fmt.Sprintf("lab-sim-%02d", n) }

// FleetAlias is the alias of the n-th host of the simulated in-process fleet.
func FleetAlias(n int) string { return fmt.Sprintf("lab-fleet-%03d", n) }

// EnsureNode creates the host (pending, env lab) and its agent identity through the public API unless the node directory already
// holds them, and prepares the directory (0700) and state dir (0700). It does not write the agent's configuration.
func (l *Lab) EnsureNode(ctx context.Context, admin *Client, parent, alias string) (Node, error) {
	n := Node{Alias: alias, Root: l.Path(parent, alias)}
	if err := os.MkdirAll(n.State(), 0o700); err != nil {
		return n, err
	}
	for _, d := range []string{n.Root, n.State()} {
		if err := os.Chmod(d, 0o700); err != nil {
			return n, err
		}
	}
	idFile := filepath.Join(n.Root, "identity.json")
	if b, err := os.ReadFile(idFile); err == nil {
		var old Node
		if json.Unmarshal(b, &old) == nil && old.HostID != "" && old.AgentID != "" {
			n.HostID, n.AgentID = old.HostID, old.AgentID
			return n, nil
		}
	}
	r, err := admin.Must(ctx, "POST", "/api/v1/hosts", map[string]any{"alias": alias, "env": "lab", "tags": []string{"lab"}}, 201)
	if err != nil {
		return n, err
	}
	var h struct {
		ID string `json:"id"`
	}
	if err := r.JSON(&h); err != nil || h.ID == "" {
		return n, errors.New("host create: no id in the answer")
	}
	r, err = admin.Must(ctx, "POST", "/api/v1/hosts/"+h.ID+"/agent-identity", nil, 201)
	if err != nil {
		return n, err
	}
	var id struct {
		AgentID string `json:"agent_id"`
	}
	if err := r.JSON(&id); err != nil || id.AgentID == "" {
		return n, errors.New("agent identity: no agent_id in the answer")
	}
	n.HostID, n.AgentID = h.ID, id.AgentID
	b, _ := json.Marshal(n)
	return n, os.WriteFile(idFile, b, 0o600)
}

// SignerPub reads the signer's public key (key id and hex) written by `lab.sh up`.
func (l *Lab) SignerPub() (keyID, pubHex string, err error) {
	b, err := os.ReadFile(l.Path("signer", "pubkey.txt"))
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "key_id":
			keyID = v
		case "public_key_hex":
			pubHex = v
		}
	}
	if keyID == "" || pubHex == "" {
		return "", "", errors.New("signer/pubkey.txt is incomplete")
	}
	return keyID, pubHex, nil
}

// WriteAgentConfig writes the node's agent.json: pinned signer key, the issuer CA bundle, the pinned gateway server CA and name.
// The file holds no secret (docs/dev/agent.md).
func (l *Lab) WriteAgentConfig(n Node) error {
	keyID, pub, err := l.SignerPub()
	if err != nil {
		return err
	}
	doc := map[string]any{
		"state_dir": n.State(), "host_id": n.HostID, "agent_id": n.AgentID,
		"trust_keys": []map[string]string{{"key_id": keyID, "public_key": pub}},
		"cert_file":  n.Cert(), "ca_bundle": l.Path("issuer", "ca.crt"),
		// The simulator is off by default in the agent (issue #105): the lab opts in, switch and allow-list entry both.
		"simulator": true,
		// The agent's own local policy (docs/dev/agent.md): the lab opts in to the simulator and the three D0 adapters of NEXT-022.
		"allow": []map[string]any{{"action_id": "sakura.simulator.echo", "version": 1}, {"action_id": "agent.ping", "version": 1},
			{"action_id": "agent.version", "version": 1}, {"action_id": "linux.facts", "version": 1}, {"action_id": "linux.resources", "version": 2},
			{"action_id": "linux.status", "version": 1}, {"action_id": "linux.updates.status", "version": 1}},
		"gateway": map[string]string{"address": l.GatewayAddr(), "server_name": l.GWName, "server_ca": l.Path("gateway-tls", "server-ca.crt")},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	tmp := n.Config() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, n.Config())
}

// Seed creates the lab operator and the hosts lab-sim-01..N with identities and configurations. Idempotent.
func (l *Lab) Seed(ctx context.Context) error {
	admin, err := l.AdminClient(ctx)
	if err != nil {
		return err
	}
	if err := l.ensureOperator(ctx, admin); err != nil {
		return err
	}
	for i := 1; i <= l.Agents; i++ {
		n, err := l.EnsureNode(ctx, admin, "agents", RealAlias(i))
		if err != nil {
			return fmt.Errorf("%s: %w", RealAlias(i), err)
		}
		if err := l.WriteAgentConfig(n); err != nil {
			return err
		}
	}
	return nil
}

func (l *Lab) ensureOperator(ctx context.Context, admin *Client) error {
	pwFile := l.Path("secrets", "operator_password")
	if _, err := os.Stat(pwFile); err == nil {
		return nil
	}
	pw := UUID() + UUID()[:8]
	r, err := admin.Do(ctx, "POST", "/api/v1/users", map[string]string{"username": OperatorUser, "password": pw})
	if err != nil {
		return err
	}
	if r.Code != 201 {
		return fmt.Errorf("create the operator: %d %s (a user of that name may exist from an earlier lab: down -purge)", r.Code, r.ErrCode())
	}
	var u struct {
		ID string `json:"id"`
	}
	if err := r.JSON(&u); err != nil {
		return err
	}
	if _, err := admin.Must(ctx, "POST", "/api/v1/users/"+u.ID+"/grants", map[string]any{"role": "operator", "scope": map[string]string{"type": "global"}}, 201); err != nil {
		return err
	}
	return os.WriteFile(pwFile, []byte(pw+"\n"), 0o600)
}

// Nodes lists the real-agent nodes that have an identity, in alias order.
func (l *Lab) Nodes(parent string) ([]Node, error) {
	entries, err := os.ReadDir(l.Path(parent))
	if err != nil {
		return nil, err
	}
	var out []Node
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		b, err := os.ReadFile(l.Path(parent, e.Name(), "identity.json"))
		if err != nil {
			continue
		}
		var n Node
		if json.Unmarshal(b, &n) != nil || n.HostID == "" {
			continue
		}
		n.Root = l.Path(parent, e.Name())
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Alias < out[j].Alias })
	return out, nil
}
