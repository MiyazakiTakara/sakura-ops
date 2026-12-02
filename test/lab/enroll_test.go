//go:build lab

package lab

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/test/lab/labkit"
)

var fpLine = regexp.MustCompile(`SHA256:[0-9a-f]{4}(?: [0-9a-f]{4}){15}`)

// enrollNode is a host that has no agent yet: a state directory and a base configuration (pinned signer key), no identity.
type enrollNode struct {
	alias, hostID, dir, cfg, state string
}

func newEnrollNode(t *testing.T, ctx context.Context, admin *labkit.Client, alias string) enrollNode {
	t.Helper()
	r, err := admin.Must(ctx, "POST", "/api/v1/hosts", map[string]any{"alias": alias, "env": "lab"}, 201)
	if err != nil {
		t.Fatal(err)
	}
	var h struct {
		ID string `json:"id"`
	}
	if err := r.JSON(&h); err != nil {
		t.Fatal(err)
	}
	dir := lab.Path("agents", alias)
	n := enrollNode{alias: alias, hostID: h.ID, dir: dir, cfg: filepath.Join(dir, "agent.json"), state: filepath.Join(dir, "state")}
	if err := os.MkdirAll(n.state, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o700)
	keyID, pub, err := lab.SignerPub()
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(map[string]any{"state_dir": n.state, "host_id": h.ID, "trust_keys": []map[string]string{{"key_id": keyID, "public_key": pub}}})
	if err := os.WriteFile(n.cfg, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	return n
}

// invite issues an invite through the public API and writes the token to a 0600 file (never argv, never the environment).
func invite(t *testing.T, ctx context.Context, admin *labkit.Client, n enrollNode, ttl int) (id, tokenFile string) {
	t.Helper()
	if err := admin.Reauth(ctx); err != nil {
		t.Fatal(err)
	}
	r, err := admin.Must(ctx, "POST", "/api/v1/enrollments", map[string]any{"host_id": n.hostID, "ttl_seconds": ttl}, 201)
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Enrollment struct {
			ID string `json:"id"`
		} `json:"enrollment"`
		Token string `json:"token"`
	}
	if err := r.JSON(&c); err != nil || !strings.HasPrefix(c.Token, "enr_") {
		t.Fatalf("invite answer: %v", err)
	}
	tokenFile = filepath.Join(n.dir, "token")
	if err := os.WriteFile(tokenFile, []byte(c.Token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return c.Enrollment.ID, tokenFile
}

type agentProc struct {
	cmd  *exec.Cmd
	mu   sync.Mutex
	out  strings.Builder
	fp   chan string
	done chan error
}

func (p *agentProc) output() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.out.String()
}

// startEnroll runs the REAL `sakuraops-agent enroll` with an empty environment; it reads stdout line by line and publishes the
// fingerprint the agent prints, which is the only channel the test uses to learn it.
func startEnroll(t *testing.T, n enrollNode, inviteID, tokenFile string) *agentProc {
	t.Helper()
	args := []string{"enroll", "-config", n.cfg, "-controller", lab.EnrollURL(), "-controller-ca", lab.EnrollCA(), "-invite-id", inviteID, "-token-file", tokenFile,
		"-gateway-address", lab.GatewayAddr(), "-gateway-server-name", lab.GWName, "-gateway-ca", lab.Path("gateway-tls", "server-ca.crt")}
	cmd := exec.Command(lab.Path("bin", "sakuraops-agent"), args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	p := &agentProc{cmd: cmd, fp: make(chan string, 1), done: make(chan error, 1)}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			p.mu.Lock()
			p.out.WriteString(line + "\n")
			p.mu.Unlock()
			if m := fpLine.FindString(line); m != "" {
				select {
				case p.fp <- m:
				default:
				}
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
		p.done <- cmd.Wait()
	}()
	return p
}

func (p *agentProc) waitFingerprint(t *testing.T) string {
	t.Helper()
	select {
	case fp := <-p.fp:
		return fp
	case err := <-p.done:
		t.Fatalf("the agent ended before it printed a fingerprint: %v\n%s", err, p.output())
	case <-time.After(30 * time.Second):
		t.Fatalf("no fingerprint from the agent in 30 s\n%s", p.output())
	}
	return ""
}

func (p *agentProc) wait(t *testing.T, bound time.Duration) int {
	t.Helper()
	select {
	case err := <-p.done:
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	case <-time.After(bound):
		t.Fatalf("the agent did not end in %s\n%s", bound, p.output())
	}
	return -1
}

// TestLabEnrollment: a real agent process enrolls through the whole path (invite, claim, approval with the fingerprint read from the
// agent's own output, certificate from the real issuer, mTLS stream online, host active), and the negatives: an expired invite and a
// wrong fingerprint. Runs after TestLab (file order) on the same lab.
func TestLabEnrollment(t *testing.T) {
	ctx := ctxT(t, 10*time.Minute)
	admin, err := lab.AdminClient(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("full_path_real_agent", func(t *testing.T) {
		n := newEnrollNode(t, ctx, admin, "lab-enr-01")
		id, tokenFile := invite(t, ctx, admin, n, 300)
		tokenBytes, _ := os.ReadFile(tokenFile)
		token := strings.TrimSpace(string(tokenBytes))
		p := startEnroll(t, n, id, tokenFile)
		fp := p.waitFingerprint(t)
		// Before approval: the API never shows the key's fingerprint, the host is pending, the agent waits.
		r, err := admin.Must(ctx, "GET", "/api/v1/enrollments/"+id, nil, 200)
		if err != nil || strings.Contains(string(r.Body), "key_fingerprint") {
			t.Fatalf("the fingerprint is visible before approval: %v %s", err, r)
		}
		if st, _ := lab.SQLString(ctx, `SELECT state FROM sakuraops.hosts WHERE id = $1`, n.hostID); st != "pending" {
			t.Fatalf("host %s", st)
		}
		if err := admin.Reauth(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Must(ctx, "POST", "/api/v1/enrollments/"+id+"/approve", map[string]string{"fingerprint": fp}, 200); err != nil {
			t.Fatal(err)
		}
		if code := p.wait(t, 60*time.Second); code != 0 {
			t.Fatalf("enroll exit %d\n%s", code, p.output())
		}
		if strings.Contains(p.output(), token) {
			t.Fatal("the token is in the agent's output")
		}
		// The key and certificate are on the host with the right modes; the configuration names the identity.
		for path, mode := range map[string]os.FileMode{filepath.Join(n.state, "agent.key"): 0o600, filepath.Join(n.state, "agent.crt"): 0o644, n.cfg: 0o600} {
			st, err := os.Stat(path)
			if err != nil || st.Mode().Perm() != mode {
				t.Fatalf("%s: %v %v", path, st, err)
			}
		}
		if _, err := os.Stat(filepath.Join(n.state, "enroll-attempt.json")); err == nil {
			t.Fatal("the saved attempt was not removed")
		}
		// A normal, explicit agent run: mTLS to the gateway, then the hub reports it online and the enrollment active.
		run := exec.Command(lab.Path("bin", "sakuraops-agent"), "run", "-config", n.cfg)
		run.Env = []string{"PATH=/usr/bin:/bin"}
		run.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := run.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = syscall.Kill(-run.Process.Pid, syscall.SIGKILL); _ = run.Wait() })
		if _, err := admin.WaitConnection(ctx, n.hostID, 40*time.Second, labkit.Online); err != nil {
			t.Fatal(err)
		}
		var got struct {
			State string `json:"state"`
		}
		deadline := time.Now().Add(10 * time.Second)
		for {
			r, _ := admin.Must(ctx, "GET", "/api/v1/enrollments/"+id, nil, 200)
			_ = r.JSON(&got)
			if got.State == "active" || time.Now().After(deadline) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if got.State != "active" {
			t.Fatalf("enrollment state %s", got.State)
		}
		if st, _ := lab.SQLString(ctx, `SELECT state FROM sakuraops.hosts WHERE id = $1`, n.hostID); st != "active" {
			t.Fatalf("host %s after the first stream", st)
		}
		// Reusing the consumed token is refused by the real listener.
		agentCmd := exec.Command(lab.Path("bin", "sakuraops-agent"), "enroll", "-config", n.cfg, "-controller", lab.EnrollURL(), "-controller-ca", lab.EnrollCA(), "-invite-id", id, "-token-file", tokenFile)
		agentCmd.Env = []string{"PATH=/usr/bin:/bin"}
		if out, err := agentCmd.CombinedOutput(); err == nil || strings.Contains(string(out), token) {
			t.Fatalf("a configured agent enrolled again: %v %s", err, out)
		}
		for _, m := range []string{"enrollment.create", "enrollment.claim", "enrollment.approve", "agent.cert_issue", "enrollment.activate"} {
			if c, _ := lab.SQLInt(ctx, `SELECT count(*) FROM sakuraops.audit_events WHERE action = $1 AND details::text LIKE '%' || $2 || '%'`, m, n.hostID); c < 1 {
				t.Errorf("no audit row %s", m)
			}
		}
		if c, _ := lab.SQLInt(ctx, `SELECT count(*) FROM sakuraops.audit_events WHERE details::text LIKE '%' || $1 || '%'`, token); c != 0 {
			t.Error("the token is in the audit trail")
		}
		logs, _ := filepath.Glob(lab.Path("logs", "*.log"))
		for _, f := range logs {
			if b, _ := os.ReadFile(f); strings.Contains(string(b), token) {
				t.Errorf("the token is in %s", f)
			}
		}
		t.Logf("RESULT a real agent enrolled: invite -> claim -> approval with the printed fingerprint -> certificate from the issuer -> online -> active")
	})
	t.Run("wrong_fingerprint_blocks", func(t *testing.T) {
		n := newEnrollNode(t, ctx, admin, "lab-enr-02")
		id, tokenFile := invite(t, ctx, admin, n, 300)
		p := startEnroll(t, n, id, tokenFile)
		fp := p.waitFingerprint(t)
		wrong := "SHA256:" + strings.Repeat("0123", 16)
		if wrong == fp {
			t.Fatal("collision")
		}
		if err := admin.Reauth(ctx); err != nil {
			t.Fatal(err)
		}
		r, err := admin.Do(ctx, "POST", "/api/v1/enrollments/"+id+"/approve", map[string]string{"fingerprint": wrong})
		if err != nil || r.Code != 422 || r.ErrCode() != "fingerprint_mismatch" {
			t.Fatalf("%v %s", err, r)
		}
		select {
		case err := <-p.done:
			t.Fatalf("the agent ended after a refused approval: %v", err)
		case <-time.After(3 * time.Second):
		}
		if c, _ := lab.SQLInt(ctx, `SELECT count(*) FROM sakuraops.agent_identities WHERE host_id = $1`, n.hostID); c != 0 {
			t.Fatal("an identity exists after a mismatch")
		}
		if _, err := os.Stat(filepath.Join(n.state, "agent.crt")); err == nil {
			t.Fatal("a certificate was delivered")
		}
		// The administrator revokes; the waiting agent learns it is closed and exits with code 6.
		if _, err := admin.Must(ctx, "POST", "/api/v1/enrollments/"+id+"/revoke", map[string]string{"reason": "registered_in_error"}, 200); err != nil {
			t.Fatal(err)
		}
		if code := p.wait(t, 40*time.Second); code != 6 {
			t.Fatalf("exit %d\n%s", code, p.output())
		}
	})
	t.Run("expired_invite_is_refused", func(t *testing.T) {
		n := newEnrollNode(t, ctx, admin, "lab-enr-03")
		id, tokenFile := invite(t, ctx, admin, n, 60)
		time.Sleep(62 * time.Second)
		p := startEnroll(t, n, id, tokenFile)
		if code := p.wait(t, 30*time.Second); code != 6 {
			t.Fatalf("exit %d\n%s", code, p.output())
		}
		if !strings.Contains(p.output(), "invite_expired") {
			t.Fatalf("the agent does not say why:\n%s", p.output())
		}
		if _, err := os.Stat(filepath.Join(n.state, "agent.crt")); err == nil {
			t.Fatal("a certificate was delivered")
		}
	})
}
