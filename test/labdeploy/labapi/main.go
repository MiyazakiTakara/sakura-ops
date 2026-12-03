// Command labapi is the API probe of the lab Compose CI job (scripts/lab-compose-check.sh, docs/dev/lab-deploy.md). Test tooling; not part
// of the product and linked by no product binary. It talks to a running lab hub like a browser does: session cookie, CSRF token and the
// Origin of the configured public origin.
//
// The hub is configured with an https public origin (the TLS front arrives in part B) but listens on plain HTTP on loopback. A browser
// cannot log in over that, this tool can: it dials the plain listener whatever the URL scheme says. That shortcut exists only here, in a
// test client; the hub's own checks (https origin, Secure cookie, CSRF) are not touched.
//
//	labapi seed   -addr HOST:PORT -origin URL -user NAME -password-file F -state F    log in, create a host and a task, plan the simulator task
//	labapi verify -addr HOST:PORT -origin URL -user NAME -password-file F -state F    log in again, find the host created by seed
//
// It never prints the password, the session cookie or the CSRF token.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	hostAlias = "lab-ci-persist"
	taskSlug  = "lab-ci-simulator"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || (args[0] != "seed" && args[0] != "verify") {
		fmt.Fprintln(stderr, "usage: labapi seed|verify -addr HOST:PORT -origin URL -user NAME -password-file F -state F")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:8080", "plain HTTP address of the hub")
	origin := fs.String("origin", "", "the hub's configured public origin")
	user := fs.String("user", "", "administrator name")
	pwFile := fs.String("password-file", "", "file with the administrator password")
	state := fs.String("state", "", "file where seed records the id of the host it created and verify reads it")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *origin == "" || *user == "" || *pwFile == "" || *state == "" {
		return 2
	}
	raw, err := os.ReadFile(*pwFile)
	if err != nil {
		fmt.Fprintln(stderr, "labapi: password file:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := newClient(*addr, *origin)
	if err != nil {
		fmt.Fprintln(stderr, "labapi:", err)
		return 2
	}
	pw := strings.TrimSpace(string(raw))
	if err := c.login(ctx, *user, pw); err != nil {
		fmt.Fprintln(stderr, "labapi: login:", err)
		return 1
	}
	switch args[0] {
	case "seed":
		err = seed(ctx, c, pw, *state, stdout)
	default:
		err = verify(ctx, c, *state, stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "labapi:", args[0]+":", err)
		return 1
	}
	return 0
}

type client struct {
	addr   string
	base   string
	origin string
	hc     *http.Client
	csrf   string
}

func newClient(addr, origin string) (*client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid -origin")
	}
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		// Plain TCP to the loopback listener, presented to net/http as an already established TLS connection (HTTP/1.1).
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		DisableKeepAlives: true,
	}
	return &client{addr: addr, base: origin, origin: origin, hc: &http.Client{Jar: jar, Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type resp struct {
	code int
	hdr  http.Header
	body []byte
}

func (r resp) errCode() string {
	var v struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.body, &v)
	return v.Code
}

func (c *client) do(ctx context.Context, method, path string, body any, hdr ...string) (resp, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return resp{}, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return resp{}, err
	}
	req.Header.Set("Origin", c.origin)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := c.hc.Do(req)
	if err != nil {
		return resp{}, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	return resp{code: res.StatusCode, hdr: res.Header, body: b}, err
}

func (c *client) login(ctx context.Context, user, pw string) error {
	r, err := c.do(ctx, http.MethodPost, "/api/v1/auth/login", map[string]string{"username": user, "password": pw})
	if err != nil {
		return err
	}
	if r.code != http.StatusOK {
		return fmt.Errorf("status %d %s", r.code, r.errCode())
	}
	var s struct {
		CSRF string `json:"csrf_token"`
	}
	if err := json.Unmarshal(r.body, &s); err != nil || s.CSRF == "" {
		return errors.New("no CSRF token in the answer")
	}
	c.csrf = s.CSRF
	return nil
}

func (c *client) reauth(ctx context.Context, pw string) error {
	r, err := c.do(ctx, http.MethodPost, "/api/v1/auth/reauth", map[string]string{"password": pw})
	if err != nil {
		return err
	}
	if r.code != http.StatusOK {
		return fmt.Errorf("reauth: status %d %s", r.code, r.errCode())
	}
	return nil
}

func seed(ctx context.Context, c *client, pw, statePath string, out io.Writer) error {
	if err := c.reauth(ctx, pw); err != nil {
		return err
	}
	r, err := c.do(ctx, http.MethodPost, "/api/v1/hosts", map[string]any{"alias": hostAlias, "env": "prod", "tags": []string{"lab-ci"}})
	if err != nil {
		return err
	}
	if r.code != http.StatusCreated {
		return fmt.Errorf("create host: status %d %s", r.code, r.errCode())
	}
	var h struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(r.body, &h); err != nil || h.ID == "" {
		return errors.New("create host: no id in the answer")
	}
	if err := os.WriteFile(statePath, []byte(h.ID+"\n"), 0o600); err != nil {
		return err
	}

	// A custom task with the test simulator action: the catalogue accepts it, the deployment must not let anything run it.
	doc := fmt.Sprintf(`{"apiVersion":"sakuraops/v1","kind":"Task","metadata":{"id":%q,"version":1,"name":"Lab CI simulator probe"},`+
		`"steps":[{"id":"one","action":"sakura.simulator.echo","version":1,"with":{"message":"x"}}]}`, taskSlug)
	r, err = c.do(ctx, http.MethodPost, "/api/v1/task-drafts", map[string]string{"format": "json", "source": doc})
	if err != nil {
		return err
	}
	if r.code != http.StatusCreated {
		return fmt.Errorf("create task draft: status %d %s", r.code, r.errCode())
	}
	var d struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(r.body, &d); err != nil || d.ID == "" {
		return errors.New("task draft: no id in the answer")
	}
	pub, err := c.do(ctx, http.MethodPost, "/api/v1/task-drafts/"+d.ID+"/publish", nil, "If-Match", r.hdr.Get("ETag"))
	if err != nil {
		return err
	}
	if pub.code != http.StatusCreated {
		return fmt.Errorf("publish task: status %d %s", pub.code, pub.errCode())
	}

	// The plan must be REFUSED with simulator_disabled (423, issue #105): the hub runs with -simulator off, and that refusal comes before every
	// host rule, so it is evidence of the switch (host_not_active would be evidence of nothing).
	// Any other answer, above all 201, fails the check.
	// Planning needs the operator role: a throwaway operator (same CI-only password as the administrator) plans it.
	op := "lab-ci-operator"
	r, err = c.do(ctx, http.MethodPost, "/api/v1/users", map[string]string{"username": op, "password": pw})
	if err != nil {
		return err
	}
	if r.code != http.StatusCreated {
		return fmt.Errorf("create operator: status %d %s", r.code, r.errCode())
	}
	var u struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(r.body, &u); err != nil || u.ID == "" {
		return errors.New("create operator: no id in the answer")
	}
	r, err = c.do(ctx, http.MethodPost, "/api/v1/users/"+u.ID+"/grants", map[string]any{"role": "operator", "scope": map[string]string{"type": "global"}})
	if err != nil {
		return err
	}
	if r.code != http.StatusCreated {
		return fmt.Errorf("grant operator: status %d %s", r.code, r.errCode())
	}
	oc, err := newClient(c.addr, c.origin)
	if err != nil {
		return err
	}
	if err := oc.login(ctx, op, pw); err != nil {
		return fmt.Errorf("operator login: %w", err)
	}
	pl, err := oc.do(ctx, http.MethodPost, "/api/v1/plans", map[string]any{"task_slug": taskSlug, "task_version": 1, "targets": map[string]any{"host_ids": []string{h.ID}}})
	if err != nil {
		return err
	}
	switch code := pl.errCode(); {
	case pl.code == http.StatusCreated:
		return errors.New("a simulator task was planned: the simulator is reachable in this deployment")
	case pl.code == http.StatusLocked && code == "simulator_disabled":
		fmt.Fprintf(out, "simulator plan refused: %d %s\n", pl.code, code)
		return nil
	default:
		return fmt.Errorf("simulator plan: unexpected answer %d %q", pl.code, code)
	}
}

func verify(ctx context.Context, c *client, statePath string, out io.Writer) error {
	b, err := os.ReadFile(statePath)
	if err != nil {
		return err
	}
	id := strings.TrimSpace(string(b))
	r, err := c.do(ctx, http.MethodGet, "/api/v1/hosts/"+id, nil)
	if err != nil {
		return err
	}
	if r.code != http.StatusOK {
		return fmt.Errorf("get host: status %d %s", r.code, r.errCode())
	}
	var h struct {
		Alias string `json:"alias"`
		Env   string `json:"env"`
	}
	if err := json.Unmarshal(r.body, &h); err != nil || h.Alias != hostAlias || h.Env != "prod" {
		return errors.New("the host created before the restart is not what was stored")
	}
	fmt.Fprintln(out, "host created before the restart is present")
	return nil
}
