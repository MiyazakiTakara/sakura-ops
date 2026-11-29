package httpserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestValidateAuthConfig(t *testing.T) {
	t.Parallel()
	ok := []struct {
		listen string
		cfg    AuthConfig
	}{
		{"0.0.0.0:8080", AuthConfig{PublicOrigin: "https://hub.example.test"}},
		{"127.0.0.1:8080", AuthConfig{PublicOrigin: "https://hub.example.test:8443"}},
		{"127.0.0.1:8080", AuthConfig{PublicOrigin: "http://127.0.0.1:8080", InsecureCookies: true}},
		{"[::1]:8080", AuthConfig{PublicOrigin: "http://localhost:8080", InsecureCookies: true}},
		{"localhost:8080", AuthConfig{PublicOrigin: "http://[::1]:8080", InsecureCookies: true}},
	}
	for _, c := range ok {
		if err := ValidateAuthConfig(c.listen, c.cfg); err != nil {
			t.Errorf("%+v on %s rejected: %v", c.cfg, c.listen, err)
		}
	}
	bad := []struct {
		name   string
		listen string
		cfg    AuthConfig
	}{
		{"insecure on wildcard", "0.0.0.0:8080", AuthConfig{PublicOrigin: "http://127.0.0.1:8080", InsecureCookies: true}},
		{"insecure on empty host", ":8080", AuthConfig{PublicOrigin: "http://127.0.0.1:8080", InsecureCookies: true}},
		{"insecure on private", "192.0.2.10:8080", AuthConfig{PublicOrigin: "http://127.0.0.1:8080", InsecureCookies: true}},
		{"insecure on hostname", "hub.example.test:8080", AuthConfig{PublicOrigin: "http://127.0.0.1:8080", InsecureCookies: true}},
		{"insecure with remote origin", "127.0.0.1:8080", AuthConfig{PublicOrigin: "http://hub.example.test", InsecureCookies: true}},
		{"insecure with https origin", "127.0.0.1:8080", AuthConfig{PublicOrigin: "https://127.0.0.1", InsecureCookies: true}},
		{"http origin, secure cookies", "127.0.0.1:8080", AuthConfig{PublicOrigin: "http://127.0.0.1:8080"}},
		{"empty", "127.0.0.1:8080", AuthConfig{}},
		{"path", "127.0.0.1:8080", AuthConfig{PublicOrigin: "https://hub.example.test/x"}},
		{"slash", "127.0.0.1:8080", AuthConfig{PublicOrigin: "https://hub.example.test/"}},
		{"query", "127.0.0.1:8080", AuthConfig{PublicOrigin: "https://hub.example.test?x=1"}},
		{"userinfo", "127.0.0.1:8080", AuthConfig{PublicOrigin: "https://u:p@hub.example.test"}},
		{"upper case", "127.0.0.1:8080", AuthConfig{PublicOrigin: "https://Hub.Example.test"}},
		{"scheme", "127.0.0.1:8080", AuthConfig{PublicOrigin: "ftp://hub.example.test"}},
		{"no scheme", "127.0.0.1:8080", AuthConfig{PublicOrigin: "hub.example.test"}},
	}
	for _, c := range bad {
		if err := ValidateAuthConfig(c.listen, c.cfg); err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

func TestOriginAllowedTable(t *testing.T) {
	t.Parallel()
	s := &server{authCfg: AuthConfig{PublicOrigin: "https://hub.example.test"}}
	cases := []struct {
		name string
		hdr  http.Header
		want bool
	}{
		{"matching origin", http.Header{"Origin": {"https://hub.example.test"}}, true},
		{"matching origin and same-origin", http.Header{"Origin": {"https://hub.example.test"}, "Sec-Fetch-Site": {"same-origin"}}, true},
		{"metadata only", http.Header{"Sec-Fetch-Site": {"same-origin"}}, true},
		{"nothing", http.Header{}, false},
		{"other origin", http.Header{"Origin": {"https://evil.test"}}, false},
		{"duplicate origin", http.Header{"Origin": {"https://hub.example.test", "https://hub.example.test"}}, false},
		{"duplicate metadata", http.Header{"Origin": {"https://hub.example.test"}, "Sec-Fetch-Site": {"same-origin", "same-origin"}}, false},
		{"cross-site", http.Header{"Origin": {"https://hub.example.test"}, "Sec-Fetch-Site": {"cross-site"}}, false},
		{"case differs", http.Header{"Origin": {"https://HUB.example.test"}}, false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/api/v1/x", nil)
		r.Header = c.hdr
		if got := s.originAllowed(r); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestAuthEndpointsWithoutConfiguration(t *testing.T) {
	t.Parallel()
	h := New(fstest.MapFS{"index.html": {Data: []byte("x")}})
	for _, p := range []string{"/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/auth/session"} {
		method := "POST"
		if p == "/api/v1/auth/session" {
			method = "GET"
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, p, nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
}
