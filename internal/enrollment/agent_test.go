package enrollment

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
)

// liar is a store that reports an attempt whose credential deadline has passed as still approved: the service's own deadline check (the
// first layer) must refuse it even if the store layer (the second) did not.
type liar struct {
	rec AttemptRecord
}

func (l liar) ClaimInvite(context.Context, ClaimParams, auth.AuditEvent) (Claimed, error) {
	return Claimed{}, ErrInvalidCredential
}
func (l liar) GetAttempt(context.Context, time.Time, string) (AttemptRecord, error) {
	return l.rec, nil
}
func (l liar) IssueNonce(context.Context, time.Time, string, []byte, time.Time) error {
	return errors.New("the service must not ask for a challenge for an expired credential")
}
func (l liar) ConsumeNonce(context.Context, time.Time, string, []byte) error {
	return errors.New("the service must not consume a challenge for an expired credential")
}
func (l liar) FindCertificate(context.Context, string, string) (CertRecord, bool, error) {
	return CertRecord{}, false, errors.New("must not be reached")
}
func (l liar) RecordCertificate(context.Context, time.Time, string, CertRecord, string, string) error {
	return errors.New("must not be reached")
}

type noIssuer struct{}

func (noIssuer) Issue(context.Context, string, string) (IssuedCert, error) {
	return IssuedCert{}, errors.New("the issuer must not be asked")
}
func (noIssuer) Info(context.Context) (string, string, error) { return "", "", nil }

func TestStatusAndCertificateReportAnExpiredCredentialAsExpired(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	cred, hash, err := newSecret(strings.NewReader(strings.Repeat("k", 64)), credPrefix)
	if err != nil {
		t.Fatal(err)
	}
	const id = "00000000-0000-4000-8000-000000000001"
	for name, deadline := range map[string]time.Time{"past": now.Add(-time.Second), "exactly now": now} {
		rec := AttemptRecord{AttemptID: id, State: StateApproved, CredentialHash: hash, CredentialExpiresAt: deadline, AgentID: id, HostID: id}
		svc, err := NewAgent(liar{rec}, AgentConfig{Now: func() time.Time { return now }, Issuer: noIssuer{}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = svc.Status(context.Background(), "192.0.2.1", id, cred)
		var se *StateError
		if !errors.As(err, &se) || se.State != StateExpired {
			t.Errorf("%s: status: %v", name, err)
		}
		_, err = svc.Certificate(context.Background(), "192.0.2.1", id, cred, "AAAA", "AAAA", "r")
		if !errors.As(err, &se) || se.State != StateExpired {
			t.Errorf("%s: certificate: %v", name, err)
		}
	}
	// The same record with a live deadline is NOT reported expired (the check is not vacuous).
	rec := AttemptRecord{AttemptID: id, State: StatePendingVerification, CredentialHash: hash, CredentialExpiresAt: now.Add(time.Minute)}
	svc, _ := NewAgent(liar{rec}, AgentConfig{Now: func() time.Time { return now }, Issuer: noIssuer{}}, nil)
	if r, err := svc.Status(context.Background(), "192.0.2.1", id, cred); err != nil || r.State != StatePendingVerification {
		t.Errorf("live: %+v %v", r, err)
	}
}
