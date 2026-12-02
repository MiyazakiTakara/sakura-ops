package enroll

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func caFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const (
	tok  = "enr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	id   = "00000000-0000-4000-8000-000000000001"
	csr  = "-----BEGIN CERTIFICATE REQUEST-----\nx\n-----END CERTIFICATE REQUEST-----\n"
	rurl = "/enroll/v1/enrollments/" + id + "/claim"
)

func TestClientRefusesARedirectAndNeverSendsTheTokenElsewhere(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	for _, code := range []int{301, 302, 303, 307, 308} {
		srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/x", code) })
		c, err := NewClient(srv.URL, caFile(t, srv))
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Claim(context.Background(), id, tok, csr)
		if !errors.Is(err, ErrRedirect) {
			t.Errorf("%d: %v", code, err)
		}
	}
	if elsewhere.Load() != 0 {
		t.Fatal("the client followed a redirect")
	}
}

func TestClientPinsTheCAAndHasNoInsecureMode(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(201) }))
	defer srv.Close()
	// A CA file that is not the server's: the handshake must fail, and the error must not hold the token.
	other := httptest.NewTLSServer(http.NotFoundHandler())
	defer other.Close()
	c, err := NewClient(srv.URL, caFile(t, other))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Claim(context.Background(), id, tok, csr); err == nil || strings.Contains(err.Error(), tok) {
		t.Fatalf("a server outside the pinned CA was accepted: %v", err)
	}
	tr := c.http.Transport.(*http.Transport)
	if tr.TLSClientConfig.InsecureSkipVerify || tr.Proxy != nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatal("transport is weakened")
	}
	// The system roots are not used: with an unrelated pinned CA the proper server fails above; with its own it works.
	c, _ = NewClient(srv.URL, caFile(t, srv))
	if _, err := c.Claim(context.Background(), id, tok, csr); err == nil {
		t.Fatal("a 201 with an empty body must not parse as a claim")
	}
}

func TestClientURLValidation(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ca := caFile(t, srv)
	for _, u := range []string{"http://hub.example.test", "https://", "https://u:p@hub.example.test", "https://hub.example.test/x", "https://hub.example.test?a=b", "ftp://x", "hub.example.test", "https://hub.example.test#f"} {
		if _, err := NewClient(u, ca); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
	if _, err := NewClient("https://hub.example.test:8443", ca); err != nil {
		t.Error(err)
	}
	if _, err := NewClient("https://hub.example.test", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing CA file was accepted")
	}
	bad := filepath.Join(t.TempDir(), "bad")
	_ = os.WriteFile(bad, []byte("not a cert"), 0o644)
	if _, err := NewClient("https://hub.example.test", bad); err == nil {
		t.Error("an empty pool was accepted")
	}
	wr := filepath.Join(t.TempDir(), "wr")
	_ = os.WriteFile(wr, []byte("x"), 0o666)
	_ = os.Chmod(wr, 0o666)
	if _, err := NewClient("https://hub.example.test", wr); err == nil {
		t.Error("a world-writable CA file was accepted")
	}
}

func TestClientSendsTheTokenOnlyInTheHeader(t *testing.T) {
	var gotAuth, gotURL string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotURL = r.Header.Get("Authorization"), r.URL.String()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"code":"invalid_credential"}`))
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, caFile(t, srv))
	_, err := c.Claim(context.Background(), id, tok, csr)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != "invalid_credential" || ae.Status != 401 {
		t.Fatalf("%v", err)
	}
	if gotAuth != "Bearer "+tok || gotURL != rurl || strings.Contains(gotURL, "enr_") {
		t.Fatalf("auth %q url %q", gotAuth, gotURL)
	}
}
