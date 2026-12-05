package main

// Subcommands of the upgrade drill (scripts/lab-upgrade-drill.sh): enrollment of a real agent and a read of its connection. Test tooling only.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

func readID(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(b))
	if id == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return id, nil
}

// invite issues a one-hour invite for the host in hostFile. The invite id is written to inviteFile and the one-time token to tokenFile (0600);
// the token is never printed.
func invite(ctx context.Context, c *client, pw, hostFile, inviteFile, tokenFile string, out io.Writer) error {
	if inviteFile == "" || tokenFile == "" {
		return errors.New("-invite and -token-file are required")
	}
	hostID, err := readID(hostFile)
	if err != nil {
		return err
	}
	if err := c.reauth(ctx, pw); err != nil {
		return err
	}
	r, err := c.do(ctx, http.MethodPost, "/api/v1/enrollments", map[string]any{"host_id": hostID, "ttl_seconds": 3600})
	if err != nil {
		return err
	}
	if r.code != http.StatusCreated {
		return fmt.Errorf("create invite: status %d %s", r.code, r.errCode())
	}
	var v struct {
		Enrollment struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"enrollment"`
		Token string `json:"token"`
	}
	if err := json.Unmarshal(r.body, &v); err != nil || v.Enrollment.ID == "" || !strings.HasPrefix(v.Token, "enr_") {
		return errors.New("create invite: no invite id or token in the answer")
	}
	if err := os.WriteFile(tokenFile, []byte(v.Token+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(inviteFile, []byte(v.Enrollment.ID+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Fprintln(out, "invite issued, state "+v.Enrollment.State)
	return nil
}

func approve(ctx context.Context, c *client, pw, inviteFile, fp string, out io.Writer) error {
	id, err := readID(inviteFile)
	if err != nil {
		return err
	}
	if fp == "" {
		return errors.New("-fingerprint is required")
	}
	if err := c.reauth(ctx, pw); err != nil {
		return err
	}
	r, err := c.do(ctx, http.MethodPost, "/api/v1/enrollments/"+id+"/approve", map[string]string{"fingerprint": fp})
	if err != nil {
		return err
	}
	if r.code != http.StatusOK {
		return fmt.Errorf("approve: status %d %s", r.code, r.errCode())
	}
	fmt.Fprintln(out, "invite approved")
	return nil
}

func enrollment(ctx context.Context, c *client, inviteFile, want string, out io.Writer) error {
	id, err := readID(inviteFile)
	if err != nil {
		return err
	}
	r, err := c.do(ctx, http.MethodGet, "/api/v1/enrollments/"+id, nil)
	if err != nil {
		return err
	}
	if r.code != http.StatusOK {
		return fmt.Errorf("get invite: status %d %s", r.code, r.errCode())
	}
	var e struct {
		State string `json:"state"`
	}
	if err := json.Unmarshal(r.body, &e); err != nil || e.State == "" {
		return errors.New("get invite: no state in the answer")
	}
	fmt.Fprintln(out, "state="+e.State)
	if want != "" && e.State != want {
		return fmt.Errorf("the invite is %s, want %s", e.State, want)
	}
	return nil
}

// invites: the invite is among the invites listed for its host, in the wanted state.
func invites(ctx context.Context, c *client, hostFile, inviteFile, want string, out io.Writer) error {
	hostID, err := readID(hostFile)
	if err != nil {
		return err
	}
	id, err := readID(inviteFile)
	if err != nil {
		return err
	}
	r, err := c.do(ctx, http.MethodGet, "/api/v1/enrollments?host_id="+hostID, nil)
	if err != nil {
		return err
	}
	if r.code != http.StatusOK {
		return fmt.Errorf("list invites: status %d %s", r.code, r.errCode())
	}
	var p struct {
		Items []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"items"`
	}
	if err := json.Unmarshal(r.body, &p); err != nil {
		return err
	}
	for _, it := range p.Items {
		if it.ID == id {
			fmt.Fprintln(out, "state="+it.State)
			if want != "" && it.State != want {
				return fmt.Errorf("the invite is %s, want %s", it.State, want)
			}
			return nil
		}
	}
	return errors.New("the invite is not listed for its host")
}

// online prints the connection of the newest agent identity of the host: "status=S epoch=N". It fails unless the status is online.
func online(ctx context.Context, c *client, hostFile string, out io.Writer) error {
	hostID, err := readID(hostFile)
	if err != nil {
		return err
	}
	r, err := c.do(ctx, http.MethodGet, "/api/v1/hosts/"+hostID+"/agent", nil)
	if err != nil {
		return err
	}
	if r.code != http.StatusOK {
		return fmt.Errorf("get agent: status %d %s", r.code, r.errCode())
	}
	var v struct {
		Identities []struct {
			Connection *struct {
				Status string `json:"status"`
				Epoch  int64  `json:"epoch"`
			} `json:"connection"`
		} `json:"identities"`
	}
	if err := json.Unmarshal(r.body, &v); err != nil || len(v.Identities) == 0 || v.Identities[0].Connection == nil {
		return errors.New("the host has no agent connection")
	}
	cn := v.Identities[0].Connection
	fmt.Fprintf(out, "status=%s epoch=%d\n", cn.Status, cn.Epoch)
	if cn.Status != "online" {
		return fmt.Errorf("the agent is %s", cn.Status)
	}
	return nil
}

// enrollConfig reads what the "Dodaj serwer" wizard builds the host command from (GET /api/v1/enrollment-config) and fails unless the command is
// complete: command_ready, nothing missing, an enrollment URL, a gateway address and name, a minimum version and exactly the command-signing key the
// drill expects (-want KEY_ID). It prints public values only.
func enrollConfig(ctx context.Context, c *client, wantKeyID string, out io.Writer) error {
	r, err := c.do(ctx, http.MethodGet, "/api/v1/enrollment-config", nil)
	if err != nil {
		return err
	}
	if r.code != http.StatusOK {
		return fmt.Errorf("get enrollment-config: status %d %s", r.code, r.errCode())
	}
	var v struct {
		CommandReady      bool     `json:"command_ready"`
		Missing           []string `json:"missing"`
		ControllerURL     string   `json:"controller_url"`
		GatewayAddress    string   `json:"gateway_address"`
		GatewayServerName string   `json:"gateway_server_name"`
		MinVersion        string   `json:"min_version"`
		TrustKeys         []struct {
			KeyID string `json:"key_id"`
		} `json:"trust_keys"`
	}
	if err := json.Unmarshal(r.body, &v); err != nil {
		return errors.New("the answer is not the configuration document")
	}
	fmt.Fprintf(out, "command_ready=%v missing=%v controller=%s gateway=%s name=%s min=%s\n", v.CommandReady, v.Missing, v.ControllerURL, v.GatewayAddress, v.GatewayServerName, v.MinVersion)
	if !v.CommandReady || len(v.Missing) != 0 {
		return fmt.Errorf("the host command is not complete (missing %v)", v.Missing)
	}
	if v.ControllerURL == "" || v.GatewayAddress == "" || v.GatewayServerName == "" || v.MinVersion == "" {
		return errors.New("a value of the command is empty")
	}
	if len(v.TrustKeys) != 1 || (wantKeyID != "" && v.TrustKeys[0].KeyID != wantKeyID) {
		return errors.New("the pinned command-signing key is not the signer's key")
	}
	return nil
}
