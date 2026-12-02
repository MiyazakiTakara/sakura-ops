package enrollhttp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

type nopStore struct{}

func (nopStore) ClaimInvite(context.Context, enrollment.ClaimParams, auth.AuditEvent) (enrollment.Claimed, error) {
	return enrollment.Claimed{}, enrollment.ErrInvalidCredential
}
func (nopStore) GetAttempt(context.Context, time.Time, string) (enrollment.AttemptRecord, error) {
	return enrollment.AttemptRecord{}, enrollment.ErrInvalidCredential
}
func (nopStore) IssueNonce(context.Context, time.Time, string, []byte, time.Time) error { return nil }
func (nopStore) ConsumeNonce(context.Context, time.Time, string, []byte) error          { return nil }
func (nopStore) FindCertificate(context.Context, string, string) (enrollment.CertRecord, bool, error) {
	return enrollment.CertRecord{}, false, nil
}
func (nopStore) RecordCertificate(context.Context, time.Time, string, enrollment.CertRecord, string, string) error {
	return nil
}

type nopIssuer struct{}

func (nopIssuer) Issue(context.Context, string, string) (enrollment.IssuedCert, error) {
	return enrollment.IssuedCert{}, &enrollment.IssuerRefusal{Code: issuerwire.CodeInternal}
}
func (nopIssuer) Info(context.Context) (string, string, error) { return "", "", nil }

const (
	id0  = "00000000-0000-4000-8000-000000000001"
	tok0 = "enr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	cred = "att_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func newH(t *testing.T, rate enrollment.RateConfig) http.Handler {
	svc, err := enrollment.NewAgent(nopStore{}, enrollment.AgentConfig{Issuer: nopIssuer{}, Rate: rate}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return New(svc, Options{})
}

func do(h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "192.0.2.10:4000"
	r.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestOnlyTheThreeRoutesExist(t *testing.T) {
	h := newH(t, enrollment.RateConfig{})
	if rs := Routes(h); len(rs) != 3 {
		t.Fatalf("routes: %v", rs)
	}
	for _, p := range []string{"/", "/api/v1/auth/login", "/api/v1/enrollments", "/healthz", "/enroll/v1", "/enroll/v1/enrollments/" + id0 + "/approve",
		"/enroll/v1/enrollments/" + id0 + "/revoke", "/enroll/v1/enrollments", "/_app/x"} {
		for _, m := range []string{"GET", "POST", "PUT", "DELETE"} {
			if w := do(h, m, p, "{}", nil); w.Code != 404 {
				t.Errorf("%s %s: %d", m, p, w.Code)
			}
		}
	}
	for _, rt := range Routes(h) {
		p := strings.NewReplacer("{enrollment_id}", id0, "{attempt_id}", id0).Replace(rt.Pattern)
		if w := do(h, "GET", p, "", nil); w.Code != 405 || w.Header().Get("Allow") != "POST" {
			t.Errorf("GET %s: %d", p, w.Code)
		}
	}
}

func TestNeverRedirectsAndNoSecretInTheURL(t *testing.T) {
	h := newH(t, enrollment.RateConfig{})
	for _, p := range []string{"//enroll/v1/enrollments/" + id0 + "/claim", "/enroll/v1/enrollments/" + id0 + "/claim/", "/enroll/v1/../enroll/v1/attempts/" + id0 + "/status",
		"/enroll/v1/enrollments/./" + id0 + "/claim", "/enroll/v1/enrollments/" + id0 + "/claim?token=" + tok0, "/enroll/v1/attempts/%2e%2e/x"} {
		w := do(h, "POST", p, "{}", map[string]string{"Authorization": "Bearer " + tok0})
		if w.Code >= 300 && w.Code < 400 || w.Header().Get("Location") != "" {
			t.Errorf("%s: redirect %d", p, w.Code)
		}
		if w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}

func TestStrictRequests(t *testing.T) {
	h := newH(t, enrollment.RateConfig{})
	claim := "/enroll/v1/enrollments/" + id0 + "/claim"
	auth := map[string]string{"Authorization": "Bearer " + tok0}
	check := func(name string, w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want {
			t.Errorf("%s: %d %s", name, w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), tok0) {
			t.Errorf("%s: the token is echoed", name)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: cacheable", name)
		}
	}
	check("oversized", do(h, "POST", claim, `{"csr_pem":"`+strings.Repeat("a", MaxClaimBody)+`"}`, auth), 413)
	check("unknown member", do(h, "POST", claim, `{"csr_pem":"x","x":1}`, auth), 400)
	check("trailing", do(h, "POST", claim, `{"csr_pem":"x"} {}`, auth), 400)
	check("not json", do(h, "POST", claim, `nope`, auth), 400)
	check("wrong type", do(h, "POST", claim, `{"csr_pem":1}`, auth), 400)
	check("content type", do(h, "POST", claim, `{"csr_pem":"x"}`, map[string]string{"Authorization": "Bearer " + tok0, "Content-Type": "text/plain"}), 415)
	check("no credential", do(h, "POST", claim, `{"csr_pem":"x"}`, nil), 401)
	check("basic scheme", do(h, "POST", claim, `{"csr_pem":"x"}`, map[string]string{"Authorization": "Basic " + tok0}), 401)
	check("wrong token", do(h, "POST", claim, `{"csr_pem":"x"}`, auth), 422) // the request is checked before the token: a bad CSR is 422
	status := "/enroll/v1/attempts/" + id0 + "/status"
	check("status body too big", do(h, "POST", status, `{"a":"`+strings.Repeat("a", 2000)+`"}`, map[string]string{"Authorization": "Bearer " + cred}), 413)
	check("status with members", do(h, "POST", status, `{"a":1}`, map[string]string{"Authorization": "Bearer " + cred}), 400)
	check("status wrong credential", do(h, "POST", status, `{}`, map[string]string{"Authorization": "Bearer " + cred}), 401)
	check("status malformed credential", do(h, "POST", status, `{}`, map[string]string{"Authorization": "Bearer nope"}), 401)
	check("uppercase id", do(h, "POST", "/enroll/v1/attempts/"+strings.ToUpper(id0)+"/status", `{}`, map[string]string{"Authorization": "Bearer " + cred}), 401)
	two := httptest.NewRequest("POST", status, strings.NewReader("{}"))
	two.Header.Set("Content-Type", "application/json")
	two.Header.Add("Authorization", "Bearer "+cred)
	two.Header.Add("Authorization", "Bearer "+cred)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, two)
	check("two Authorization headers", w, 401)
}

func TestRateLimits(t *testing.T) {
	h := newH(t, enrollment.RateConfig{PerSource: 1000, PerInvite: 3, PerAttempt: 3})
	auth := map[string]string{"Authorization": "Bearer " + tok0}
	csr := `{"csr_pem":"x"}`
	var codes []int
	for i := 0; i < 5; i++ {
		codes = append(codes, do(h, "POST", "/enroll/v1/enrollments/"+id0+"/claim", csr, auth).Code)
	}
	if codes[2] == 429 || codes[3] != 429 || codes[4] != 429 {
		t.Fatalf("per-invite limit: %v", codes)
	}
	w := do(h, "POST", "/enroll/v1/enrollments/"+id0+"/claim", csr, auth)
	if w.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	// another invite is unaffected
	if c := do(h, "POST", "/enroll/v1/enrollments/00000000-0000-4000-8000-000000000002/claim", csr, auth).Code; c == 429 {
		t.Error("the limit leaked across invites")
	}
	h2 := newH(t, enrollment.RateConfig{PerSource: 2})
	codes = nil
	for i := 0; i < 4; i++ {
		codes = append(codes, do(h2, "POST", "/enroll/v1/attempts/"+id0+"/status", `{}`, map[string]string{"Authorization": "Bearer " + cred}).Code)
	}
	if codes[0] == 429 || codes[1] == 429 || codes[2] != 429 {
		t.Fatalf("per-source limit: %v", codes)
	}
	// a different source has its own budget
	r := httptest.NewRequest("POST", "/enroll/v1/attempts/"+id0+"/status", strings.NewReader("{}"))
	r.RemoteAddr = "192.0.2.99:1"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+cred)
	w = httptest.NewRecorder()
	h2.ServeHTTP(w, r)
	if w.Code == 429 {
		t.Error("the source limit leaked across sources")
	}
}

func TestLimiterIsBounded(t *testing.T) {
	l := enrollment.NewLimiter(1, time.Minute, 3)
	now := time.Now()
	for _, k := range []string{"a", "b", "c"} {
		if ok, _ := l.Allow(k, now); !ok {
			t.Fatal(k)
		}
	}
	if ok, _ := l.Allow("d", now); ok {
		t.Fatal("the table grew past its cap")
	}
	if ok, _ := l.Allow("d", now.Add(2*time.Minute)); !ok {
		t.Fatal("expired windows must be reclaimed")
	}
}

// slowConn opens a connection from the given local address and sends the head of a claim whose body never arrives.
func slowConn(t *testing.T, addr, local string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}, Timeout: 3 * time.Second}).Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Write([]byte("POST /enroll/v1/enrollments/" + id0 + "/claim HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nAuthorization: Bearer " + tok0 +
		"\r\nContent-Length: 100\r\n\r\n{"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func postFrom(t *testing.T, base, local string) int {
	t.Helper()
	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}).DialContext, DisableKeepAlives: true}}
	req, _ := http.NewRequest("POST", base+"/enroll/v1/attempts/"+id0+"/status", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cred)
	res, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	return res.StatusCode
}

// F1: one source holding many slow bodies must not take the listener away from everybody else.
func TestSlowBodiesFromOneSourceDoNotBlockAnotherSource(t *testing.T) {
	srv := httptest.NewServer(newH(t, enrollment.RateConfig{PerSource: 100000, PerInvite: 100000, PerAttempt: 100000}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	var conns []net.Conn
	defer func() { // runs before srv.Close, which waits for open requests
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i < 80; i++ {
		conns = append(conns, slowConn(t, addr, "127.0.0.1"))
	}
	time.Sleep(300 * time.Millisecond)
	if c := postFrom(t, srv.URL, "127.0.0.2"); c != 401 {
		t.Fatalf("another source got %d while one source held slow bodies", c)
	}
	// The flooding source itself is refused, not served, once it holds its share.
	if c := postFrom(t, srv.URL, "127.0.0.1"); c != 429 {
		t.Fatalf("the flooding source got %d", c)
	}
}

// A small body must arrive quickly; the slot is freed when it does not.
func TestSmallBodiesHaveAShortReadDeadline(t *testing.T) {
	old := smallBodyDeadline
	smallBodyDeadline = 300 * time.Millisecond
	defer func() { smallBodyDeadline = old }()
	srv := httptest.NewServer(newH(t, enrollment.RateConfig{}))
	defer srv.Close()
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("POST /enroll/v1/attempts/" + id0 + "/status HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nAuthorization: Bearer " + cred + "\r\nContent-Length: 50\r\n\r\n{"))
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 400") {
		t.Fatalf("the slow small body was not cut off: %q %v", buf[:n], err)
	}
}
