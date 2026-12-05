// Command labapi is the API probe of the lab Compose CI job (scripts/lab-compose-check.sh, docs/dev/lab-deploy.md). Test tooling; not part
// of the product and linked by no product binary. It talks to a running lab hub like a browser does: session cookie, CSRF token and the
// Origin of the configured public origin.
//
// It reaches the hub through the lab's TLS front over real HTTPS: -addr is where the front is published (127.0.0.1:PORT), -origin the hub's
// public https origin (the browser's view; its host is the TLS server name and the Host header), -ca the public certificate of the lab
// UI CA. Cookies are kept by a normal cookie jar, so a Secure cookie is only sent back over TLS, as in a browser.
//
//	labapi seed   -addr HOST:PORT -origin URL -ca F -user NAME -password-file F -state F   log in, create a host and a task, plan the simulator task
//	labapi verify -addr HOST:PORT -origin URL -ca F -user NAME -password-file F -state F   log in again, find the host created by seed
//	labapi cookie -addr HOST:PORT -origin URL -ca F -user NAME -password-file F -state F   log in and assert the session cookie attributes
//	labapi origin -addr HOST:PORT -origin URL -ca F -user NAME -password-file F -state F   a login with a foreign Origin must be refused
//
// The upgrade drill (scripts/lab-upgrade-drill.sh) adds the enrollment of a real agent and a read of its connection (same common flags):
//
//	labapi addhost    -alias A [-env lab|prod|...] -state F        create a host, record its id in F
//	labapi invite     -state HOSTFILE -invite F -token-file T      issue an invite for that host: id to F, the one-time token to T (0600, never printed)
//	labapi approve    -state ANY -invite F -fingerprint FP         approve the invite with the fingerprint the agent printed
//	labapi enrollment -state ANY -invite F -want STATE             the invite is in STATE (prints it); exit 1 otherwise
//	labapi invites    -state HOSTFILE -invite F -want STATE        the invite is listed for its host in STATE
//	labapi online     -state HOSTFILE                              prints "status=S epoch=N"; exit 1 unless the host's agent is online
//
// It never prints the password, the session cookie or the CSRF token.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	if len(args) == 0 || (args[0] != "seed" && args[0] != "verify" && args[0] != "cookie" && args[0] != "origin" && args[0] != "addhost" && args[0] != "flood" &&
		args[0] != "invite" && args[0] != "approve" && args[0] != "enrollment" && args[0] != "invites" && args[0] != "online" && args[0] != "enrollconfig") {
		fmt.Fprintln(stderr, "usage: labapi seed|verify|cookie|origin -addr HOST:PORT -origin URL -ca F -user NAME -password-file F -state F")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	addr := fs.String("addr", "127.0.0.1:9443", "address where the TLS front is published")
	caFile := fs.String("ca", "", "PEM file with the CA certificate of the UI certificate")
	origin := fs.String("origin", "", "the hub's configured public origin")
	user := fs.String("user", "", "administrator name")
	pwFile := fs.String("password-file", "", "file with the administrator password")
	count := fs.Int("n", 8, "flood: number of wrong-password login attempts")
	alias := fs.String("alias", hostAlias, "host alias used by verify and addhost")
	state := fs.String("state", "", "file where seed records the id of the host it created and verify reads it")
	hostEnv := fs.String("env", "prod", "addhost: environment of the new host")
	inviteFile := fs.String("invite", "", "invite, approve, enrollment, invites: file holding the invite id")
	tokenFile := fs.String("token-file", "", "invite: file (created 0600) for the one-time token")
	fingerprint := fs.String("fingerprint", "", "approve: the fingerprint the agent printed")
	want := fs.String("want", "", "enrollment, invites: the expected invite state; enrollconfig: the key id the command must pin")
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 || *origin == "" || *caFile == "" || *user == "" || *pwFile == "" || *state == "" {
		return 2
	}
	raw, err := os.ReadFile(*pwFile)
	if err != nil {
		fmt.Fprintln(stderr, "labapi: password file:", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	ca, err := os.ReadFile(*caFile)
	if err != nil {
		fmt.Fprintln(stderr, "labapi: CA file:", err)
		return 2
	}
	c, err := newClient(*addr, *origin, ca)
	if err != nil {
		fmt.Fprintln(stderr, "labapi:", err)
		return 2
	}
	pw := strings.TrimSpace(string(raw))
	if args[0] == "flood" {
		if err := flood(ctx, c, *user, pw, *count, stdout); err != nil {
			fmt.Fprintln(stderr, "labapi: flood:", err)
			return 1
		}
		return 0
	}
	if args[0] == "origin" {
		if err := foreignOrigin(ctx, c, *user, pw, stdout); err != nil {
			fmt.Fprintln(stderr, "labapi: origin:", err)
			return 1
		}
		return 0
	}
	if err := c.login(ctx, *user, pw); err != nil {
		fmt.Fprintln(stderr, "labapi: login:", err)
		return 1
	}
	switch args[0] {
	case "seed":
		err = seed(ctx, c, pw, *state, stdout)
	case "cookie":
		err = cookieFlags(c, stdout)
	case "addhost":
		err = addHost(ctx, c, pw, *alias, *hostEnv, *state, stdout)
	case "invite":
		err = invite(ctx, c, pw, *state, *inviteFile, *tokenFile, stdout)
	case "approve":
		err = approve(ctx, c, pw, *inviteFile, *fingerprint, stdout)
	case "enrollment":
		err = enrollment(ctx, c, *inviteFile, *want, stdout)
	case "invites":
		err = invites(ctx, c, *state, *inviteFile, *want, stdout)
	case "online":
		err = online(ctx, c, *state, stdout)
	case "enrollconfig":
		err = enrollConfig(ctx, c, *want, stdout)
	default:
		err = verify(ctx, c, *alias, *state, stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "labapi:", args[0]+":", err)
		return 1
	}
	return 0
}

type client struct {
	addr   string
	ca     []byte
	base   string
	origin string
	hc     *http.Client
	csrf   string

	setCookies []string // Set-Cookie lines of the login answer
}

func newClient(addr, origin string, caPEM []byte) (*client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("invalid -origin (https required)")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("-ca holds no certificate")
	}
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{
		// Where the front listens may differ from the origin's port (a published port); TLS still verifies the origin's host name.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: u.Hostname(), MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
	}
	return &client{addr: addr, base: origin, origin: origin, ca: caPEM, hc: &http.Client{Jar: jar, Transport: tr, Timeout: 30 * time.Second,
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
	c.setCookies = r.hdr.Values("Set-Cookie")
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
	oc, err := newClient(c.addr, c.origin, c.ca)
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

// addHost creates one more (prod, inactive) host and records its id in the state file.
func addHost(ctx context.Context, c *client, pw, alias, env, statePath string, out io.Writer) error {
	if err := c.reauth(ctx, pw); err != nil {
		return err
	}
	r, err := c.do(ctx, http.MethodPost, "/api/v1/hosts", map[string]any{"alias": alias, "env": env, "tags": []string{"lab-ci"}})
	if err != nil {
		return err
	}
	var h struct {
		ID string `json:"id"`
	}
	if r.code != http.StatusCreated || json.Unmarshal(r.body, &h) != nil || h.ID == "" {
		return fmt.Errorf("create host: status %d %s", r.code, r.errCode())
	}
	if err := os.WriteFile(statePath, []byte(h.ID+"\n"), 0o600); err != nil {
		return err
	}
	fmt.Fprintln(out, "host created")
	return nil
}

func verify(ctx context.Context, c *client, alias, statePath string, out io.Writer) error {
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
	if err := json.Unmarshal(r.body, &h); err != nil || h.Alias != alias || h.Env != "prod" {
		return errors.New("the host created before the restart is not what was stored")
	}
	fmt.Fprintln(out, "host created before the restart is present")
	return nil
}

// cookieFlags: the Set-Cookie header of the login answer must carry the __Host- session cookie with Secure, HttpOnly, SameSite=Strict, Path=/ and
// no Domain (what makes a browser keep it only for this origin and only over TLS).
func cookieFlags(c *client, out io.Writer) error {
	for _, line := range c.setCookies {
		parts := strings.Split(line, ";")
		if !strings.HasPrefix(strings.TrimSpace(parts[0]), "__Host-sakuraops_session=") {
			continue
		}
		attrs := map[string]bool{}
		for _, p := range parts[1:] {
			p = strings.ToLower(strings.TrimSpace(p))
			attrs[p] = true
			if strings.HasPrefix(p, "domain=") {
				return errors.New("the session cookie has a Domain attribute")
			}
		}
		for _, want := range []string{"secure", "httponly", "samesite=strict", "path=/"} {
			if !attrs[want] {
				return fmt.Errorf("the session cookie lacks %s", want)
			}
		}
		fmt.Fprintln(out, "session cookie: __Host- prefix, Secure, HttpOnly, SameSite=Strict, Path=/, no Domain")
		return nil
	}
	return errors.New("the login answer set no __Host-sakuraops_session cookie")
}

// foreignOrigin: a login whose Origin is not the configured public origin is refused by the hub before any credential check.
func foreignOrigin(ctx context.Context, c *client, user, pw string, out io.Writer) error {
	r, err := c.do(ctx, http.MethodPost, "/api/v1/auth/login", map[string]string{"username": user, "password": pw}, "Origin", "https://evil.example")
	if err != nil {
		return err
	}
	if r.code != http.StatusForbidden || r.errCode() != "origin_forbidden" {
		return fmt.Errorf("a foreign Origin was answered %d %q, want 403 origin_forbidden", r.code, r.errCode())
	}
	fmt.Fprintln(out, "a foreign Origin is refused: 403 origin_forbidden")
	return nil
}

// flood sends n login attempts with a wrong password for the given (unknown) user and prints how often each status came back, for example
// "401=5 429=3". It is how CI shows that the front limits one client address without touching another client.
func flood(ctx context.Context, c *client, user, pw string, n int, out io.Writer) error {
	counts := map[int]int{}
	for i := 0; i < n; i++ {
		r, err := c.do(ctx, http.MethodPost, "/api/v1/auth/login", map[string]string{"username": user, "password": pw + "-wrong"})
		if err != nil {
			return err
		}
		counts[r.code]++
	}
	var parts []string
	for _, code := range []int{200, 401, 403, 429} {
		parts = append(parts, fmt.Sprintf("%d=%d", code, counts[code]))
	}
	fmt.Fprintln(out, strings.Join(parts, " "))
	return nil
}
