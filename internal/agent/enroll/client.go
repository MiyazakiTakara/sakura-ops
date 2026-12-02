// Package enroll is the agent's enrollment client (NEXT-023): claim an invite with a one-time token and a certificate request, wait for the
// administrator to approve the key fingerprint, prove possession of the key and fetch the certificate. It is the agent's second (and
// only other) network client besides internal/agent/transport; it dials out only, to the one controller URL it is given, over HTTPS
// pinned to a CA file named explicitly. There is no insecure option, no proxy from the environment and no redirect.
package enroll

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident/secretfile"
)

const maxResponse = 64 << 10

// ErrRedirect is returned when the controller answers with a redirect: the credential is never sent anywhere else.
var ErrRedirect = errors.New("enroll: the controller answered with a redirect; refusing to follow it")

// APIError is a refusal by the controller.
type APIError struct {
	Status int
	Code   string
}

func (e *APIError) Error() string { return fmt.Sprintf("controller refused: %d %s", e.Status, e.Code) }

// Client talks to one controller.
type Client struct {
	base *url.URL
	http *http.Client
}

// NewClient validates the controller URL (https, a host, no credentials, no query or fragment) and pins TLS to the CA bundle in caFile
// (a regular file, not a symlink, not writable by others). The system roots are NOT used.
func NewClient(controller, caFile string) (*Client, error) {
	u, err := url.Parse(controller)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("enroll: the controller must be a plain https://host[:port] URL")
	}
	pemb, err := secretfile.ReadPublic(caFile, 256<<10)
	if err != nil {
		return nil, fmt.Errorf("enroll: controller CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemb) {
		return nil, errors.New("enroll: the controller CA file holds no certificate")
	}
	tr := &http.Transport{
		Proxy:               nil, // never from the environment
		TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: u.Hostname()},
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}
	c := &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{base: &url.URL{Scheme: "https", Host: u.Host}, http: c}, nil
}

func (c *Client) post(ctx context.Context, path, secret string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base.String()+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
	res, err := c.http.Do(req)
	if err != nil {
		return redact(err, secret)
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return ErrRedirect
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return errors.New("enroll: unreadable or oversized response")
	}
	if res.StatusCode/100 != 2 {
		var e struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(raw, &e)
		return &APIError{Status: res.StatusCode, Code: e.Code}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return errors.New("enroll: unexpected response")
	}
	return nil
}

func redact(err error, secret string) error {
	return errors.New(strings.ReplaceAll(err.Error(), secret, "[redacted]"))
}

// ClaimResponse is the controller's answer to a claim.
type ClaimResponse struct {
	AttemptID         string    `json:"attempt_id"`
	AttemptCredential string    `json:"attempt_credential"`
	ExpiresAt         time.Time `json:"expires_at"`
	State             string    `json:"state"`
}

// Claim consumes the invite.
func (c *Client) Claim(ctx context.Context, inviteID, token, csrPEM string) (ClaimResponse, error) {
	var r ClaimResponse
	err := c.post(ctx, "/enroll/v1/enrollments/"+url.PathEscape(inviteID)+"/claim", token, map[string]string{"csr_pem": csrPEM}, &r)
	return r, err
}

// StatusResponse is the state of an attempt.
type StatusResponse struct {
	State          string     `json:"state"`
	Nonce          string     `json:"nonce"`
	NonceExpiresAt *time.Time `json:"nonce_expires_at"`
}

// Status polls the attempt.
func (c *Client) Status(ctx context.Context, attemptID, credential string) (StatusResponse, error) {
	var r StatusResponse
	err := c.post(ctx, "/enroll/v1/attempts/"+url.PathEscape(attemptID)+"/status", credential, struct{}{}, &r)
	return r, err
}

// CertResponse is the certificate delivery.
type CertResponse struct {
	AgentID        string    `json:"agent_id"`
	HostID         string    `json:"host_id"`
	CertificatePEM string    `json:"certificate_pem"`
	CAPEM          string    `json:"ca_pem"`
	Serial         string    `json:"serial"`
	IssuerKeyID    string    `json:"issuer_key_id"`
	NotBefore      time.Time `json:"not_before"`
	NotAfter       time.Time `json:"not_after"`
}

// Certificate fetches the certificate with the signed challenge.
func (c *Client) Certificate(ctx context.Context, attemptID, credential, nonce, signature string) (CertResponse, error) {
	var r CertResponse
	err := c.post(ctx, "/enroll/v1/attempts/"+url.PathEscape(attemptID)+"/certificate", credential, map[string]string{"nonce": nonce, "signature": signature}, &r)
	return r, err
}
