package labkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Client is one signed-in session against the hub's public API: cookie, CSRF token and Origin like a browser sends them.
type Client struct {
	Base string
	User string
	hc   *http.Client
	csrf string
	pw   string
}

// Resp is a raw API answer.
type Resp struct {
	Code   int
	Header http.Header
	Body   []byte
}

// ErrCode is the API error code of an error body ("" when there is none).
func (r Resp) ErrCode() string {
	var v struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(r.Body, &v)
	return v.Code
}

// JSON decodes the body.
func (r Resp) JSON(v any) error { return json.Unmarshal(r.Body, v) }

func (r Resp) String() string { return fmt.Sprintf("%d %s", r.Code, strings.TrimSpace(string(r.Body))) }

// NewClient creates an anonymous client for the hub at base (for example http://127.0.0.1:18480).
func NewClient(base string) *Client {
	jar, _ := cookiejar.New(nil)
	return &Client{Base: base, hc: &http.Client{Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Do sends one request; body may be nil, a string (raw JSON) or a value to marshal.
func (c *Client) Do(ctx context.Context, method, path string, body any, hdr ...string) (Resp, error) {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			return Resp{}, err
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, rd)
	if err != nil {
		return Resp{}, err
	}
	req.Header.Set("Origin", c.Base)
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
		return Resp{}, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	return Resp{Code: res.StatusCode, Header: res.Header, Body: raw}, err
}

// Must sends a request and fails unless the status is one of want.
func (c *Client) Must(ctx context.Context, method, path string, body any, want ...int) (Resp, error) {
	r, err := c.Do(ctx, method, path, body)
	if err != nil {
		return r, fmt.Errorf("%s %s: %w", method, path, err)
	}
	for _, w := range want {
		if r.Code == w {
			return r, nil
		}
	}
	return r, fmt.Errorf("%s %s: unexpected answer %s", method, path, r)
}

// Login signs in. The password is kept in memory only to re-confirm it (Reauth); it is never written anywhere.
func (c *Client) Login(ctx context.Context, user, password string) error {
	r, err := c.Do(ctx, "POST", "/api/v1/auth/login", map[string]string{"username": user, "password": password})
	if err != nil {
		return err
	}
	if r.Code != 200 {
		return fmt.Errorf("login %s: %d %s", user, r.Code, r.ErrCode())
	}
	var s struct {
		Csrf string `json:"csrf_token"`
	}
	if err := r.JSON(&s); err != nil || s.Csrf == "" {
		return fmt.Errorf("login %s: no CSRF token in the answer", user)
	}
	c.User, c.csrf, c.pw = user, s.Csrf, password
	remember(s.Csrf)
	if u, err := url.Parse(c.Base); err == nil {
		for _, ck := range c.hc.Jar.Cookies(u) {
			remember(ck.Value)
		}
	}
	return nil
}

// Session values (the CSRF token and the cookie) of every client that signed in during this process. CheckNoSecretLeak
// searches the component logs and process arguments for them: a hub that logged a credential of its own session would fail.
var (
	seenMu      sync.Mutex
	seenSecrets []string
)

func remember(v string) {
	if len(v) < 16 {
		return
	}
	seenMu.Lock()
	seenSecrets = append(seenSecrets, v)
	seenMu.Unlock()
}

func sessionSecrets() []string {
	seenMu.Lock()
	defer seenMu.Unlock()
	return append([]string(nil), seenSecrets...)
}

// Reauth re-confirms the password for administrative mutations.
func (c *Client) Reauth(ctx context.Context) error {
	r, err := c.Do(ctx, "POST", "/api/v1/auth/reauth", map[string]string{"password": c.pw})
	if err != nil {
		return err
	}
	if r.Code != 200 {
		return fmt.Errorf("reauth %s: %d %s", c.User, r.Code, r.ErrCode())
	}
	return nil
}

// UUID returns a random version-4 UUID (idempotency keys, ids in fixtures).
func UUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// AdminClient signs in as the lab administrator (password file under secrets/) and re-confirms the password.
func (l *Lab) AdminClient(ctx context.Context) (*Client, error) {
	pw, err := l.Secret("admin_password")
	if err != nil {
		return nil, err
	}
	c := NewClient(l.HubURL())
	if err := c.Login(ctx, l.AdminUser, pw); err != nil {
		return nil, err
	}
	return c, c.Reauth(ctx)
}

// OperatorClient signs in as the lab operator created by the seed.
func (l *Lab) OperatorClient(ctx context.Context) (*Client, error) {
	pw, err := l.Secret("operator_password")
	if err != nil {
		return nil, err
	}
	c := NewClient(l.HubURL())
	return c, c.Login(ctx, OperatorUser, pw)
}

// OperatorUser is the fictional operator the seed creates (global operator role).
const OperatorUser = "lab-operator"
