package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/servertls"
)

type fixture struct {
	addr     string
	pool     *x509.CertPool
	dir      string
	seen     chan http.Header
	upstream *httptest.Server
}

func start(t *testing.T, upstream http.Handler) *fixture {
	t.Helper()
	dir := t.TempDir()
	if err := servertls.Generate(dir, []string{"front.lab.test", "127.0.0.1"}, 24*time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, _, err := servertls.Load(filepath.Join(dir, servertls.CertFile), filepath.Join(dir, servertls.KeyFile), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := os.ReadFile(filepath.Join(dir, servertls.CAFile))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	f := &fixture{pool: pool, dir: dir, seen: make(chan http.Header, 16)}
	f.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case f.seen <- r.Header.Clone():
		default:
		}
		w.Header().Set("Strict-Transport-Security", "max-age=1")
		w.Header().Set("Server", "hub-internal")
		w.Header().Set("X-Powered-By", "hub")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		upstream.ServeHTTP(w, r)
	}))
	t.Cleanup(f.upstream.Close)
	up, _ := url.Parse(f.upstream.URL)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = lis.Addr().String()
	srv := newServer(f.addr, newHandler(up, "front.lab.test:9443", slog.New(slog.DiscardHandler), nil), tlsConfig(cert))
	go func() { _ = srv.ServeTLS(lis, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return f
}

func (f *fixture) client(minV, maxV uint16) *http.Client {
	return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: f.pool, ServerName: "front.lab.test", MinVersion: minV, MaxVersion: maxV}}}
}

func (f *fixture) get(t *testing.T, c *http.Client, host, path string, hdr map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", "https://"+f.addr+path, nil)
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

const goodHost = "front.lab.test:9443"

func TestForwardsAndAddsHSTSWithoutVouchingForTheClient(t *testing.T) {
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hub says hi") }))
	resp := f.get(t, f.client(tls.VersionTLS12, 0), goodHost, "/api/v1/x?y=1", map[string]string{
		"X-Forwarded-For": "6.6.6.6", "X-Forwarded-Host": "evil.example", "X-Forwarded-Proto": "http", "Forwarded": "for=6.6.6.6", "X-Real-Ip": "6.6.6.6",
		"Origin": "https://front.lab.test:9443", "Cookie": "a=b"})
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "hub says hi" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Strict-Transport-Security") != hsts {
		t.Errorf("HSTS = %q", resp.Header.Get("Strict-Transport-Security"))
	}
	if resp.Header.Get("Server") != "" || resp.Header.Get("X-Powered-By") != "" {
		t.Error("Server or X-Powered-By leaked")
	}
	if resp.Header.Get("Content-Security-Policy") != "default-src 'self'" {
		t.Error("the hub's own security headers must pass through untouched")
	}
	h := <-f.seen
	for _, name := range forwardingHeaders {
		if http.CanonicalHeaderKey(name) != http.CanonicalHeaderKey(clientIPHeader) && h.Get(name) != "" {
			t.Errorf("%s reached the hub: %q", name, h.Get(name))
		}
	}
	if h.Get("Origin") != "https://front.lab.test:9443" || h.Get("Cookie") != "a=b" {
		t.Error("Origin and Cookie must reach the hub unchanged (the hub enforces the origin)")
	}
}

func TestWrongHostIsRefusedBeforeTheHub(t *testing.T) {
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "x") }))
	for _, host := range []string{"evil.example", "front.lab.test", "front.lab.test:1", "127.0.0.1:9443", "FRONT.lab.test:9443.evil"} {
		resp := f.get(t, f.client(tls.VersionTLS12, 0), host, "/", nil)
		if resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: status %d, want 421", host, resp.StatusCode)
		}
		if resp.Header.Get("Strict-Transport-Security") == "" {
			t.Errorf("Host %q: no HSTS on the refusal", host)
		}
	}
	if len(f.seen) != 0 {
		t.Fatal("a refused request reached the hub")
	}
	// Case-insensitive match of the configured host is fine (browsers lower-case it anyway).
	if resp := f.get(t, f.client(tls.VersionTLS12, 0), "FRONT.LAB.TEST:9443", "/", nil); resp.StatusCode != 200 {
		t.Errorf("case-different Host: %d", resp.StatusCode)
	}
}

func TestUpgradeIsRefused(t *testing.T) {
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "x") }))
	resp := f.get(t, f.client(tls.VersionTLS12, 0), goodHost, "/", map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"})
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(f.seen) != 0 {
		t.Fatal("an upgrade request reached the hub")
	}
}

func TestTLSVersionsAndNoPlainHTTP(t *testing.T) {
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "x") }))
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		if resp := f.get(t, f.client(v, v), goodHost, "/", nil); resp.StatusCode != 200 {
			t.Errorf("TLS %x: %d", v, resp.StatusCode)
		}
	}
	// TLS 1.1 and 1.0 are refused by the server (the client config must opt in to even offer them).
	for _, v := range []uint16{tls.VersionTLS11, tls.VersionTLS10} {
		c := f.client(v, v)
		req, _ := http.NewRequest("GET", "https://"+f.addr+"/", nil)
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
			t.Errorf("TLS %x was accepted", v)
		}
	}
	// Plain HTTP on the TLS port gets no application answer from the hub.
	for len(f.seen) > 0 {
		<-f.seen
	}
	conn, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("GET / HTTP/1.1\r\nHost: " + goodHost + "\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if strings.Contains(line, "200") {
		t.Fatalf("plain HTTP was served: %q", line)
	}
	if len(f.seen) != 0 {
		t.Fatal("plain HTTP reached the hub")
	}
	// A certificate chain for another name is refused by a correctly configured client (the front presents its own certificate).
	bad := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.pool, ServerName: "other.example"}}}
	req, _ := http.NewRequest("GET", "https://"+f.addr+"/", nil)
	if resp, err := bad.Do(req); err == nil {
		resp.Body.Close()
		t.Error("a wrong server name verified")
	}
}

func TestStreamsAreFlushedAsTheHubWritesThem(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "data: two\n\n")
	}))
	defer once.Do(func() { close(release) })
	resp := f.get(t, f.client(tls.VersionTLS12, 0), goodHost, "/events", nil)
	got := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(resp.Body).ReadString('\n')
		got <- line
	}()
	select {
	case l := <-got:
		if l != "data: one\n" {
			t.Fatalf("first chunk %q", l)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first event was held back until the stream ended")
	}
	once.Do(func() { close(release) })
}

func TestOversizedBodyDoesNotSucceed(t *testing.T) {
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, "too big", http.StatusRequestEntityTooLarge)
			return
		}
		io.WriteString(w, "ok")
	}))
	req, _ := http.NewRequest("POST", "https://"+f.addr+"/", bytes.NewReader(make([]byte, maxBodySize+1024)))
	req.Host = goodHost
	resp, err := f.client(tls.VersionTLS12, 0).Do(req)
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("an oversized body was accepted")
		}
	}
}

func TestUpstreamDownIsAPlain502(t *testing.T) {
	f := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	f.upstream.Close()
	resp := f.get(t, f.client(tls.VersionTLS12, 0), goodHost, "/", nil)
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 502 || strings.Contains(string(b), "127.0.0.1") || strings.Contains(string(b), "dial") {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
}

func TestRunRefusals(t *testing.T) {
	dir := t.TempDir()
	if err := servertls.Generate(dir, []string{"127.0.0.1"}, 24*time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	cert, key := filepath.Join(dir, servertls.CertFile), filepath.Join(dir, servertls.KeyFile)
	base := []string{"-listen", "127.0.0.1:0", "-upstream", "http://hub:8080", "-public-host", "127.0.0.1:9443", "-tls-cert", cert, "-tls-key", key}
	nonroot := func() int { return 10009 }
	with := func(replace map[string]string) []string {
		out := append([]string(nil), base...)
		for i := 0; i+1 < len(out); i += 2 {
			if v, ok := replace[out[i]]; ok {
				out[i+1] = v
			}
		}
		return out
	}
	cases := []struct {
		name string
		args []string
		euid func() int
		want int
	}{
		{"root", base, func() int { return 0 }, exitConfig},
		{"no args", nil, nonroot, exitUsage},
		{"https upstream", with(map[string]string{"-upstream": "https://hub:8080"}), nonroot, exitConfig},
		{"upstream with path", with(map[string]string{"-upstream": "http://hub:8080/x"}), nonroot, exitConfig},
		{"upper-case host", with(map[string]string{"-public-host": "Hub.Test"}), nonroot, exitConfig},
		{"missing certificate", with(map[string]string{"-tls-cert": filepath.Join(dir, "none.crt")}), nonroot, exitConfig},
		{"certificate in place of the key", with(map[string]string{"-tls-key": cert}), nonroot, exitConfig},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var b bytes.Buffer
			if got := run(c.args, &b, c.euid); got != c.want {
				t.Fatalf("exit %d, want %d: %s", got, c.want, b.String())
			}
		})
	}
	// A key that others can read is refused.
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if got := run(base, &b, nonroot); got != exitConfig {
		t.Fatalf("world-readable key: exit %d: %s", got, b.String())
	}
}
