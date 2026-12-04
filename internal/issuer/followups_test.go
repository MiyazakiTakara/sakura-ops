package issuer

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// Review L1: a CA that expires within the validity gives the predecessor the CA's end; the renewal could not end later, so it is refused
// BEFORE signing, with its own code (not certificate_revoked), and nothing is stored.
func TestRenewalThatWouldNotExtendIsRefusedBeforeSigning(t *testing.T) {
	e := newEnv(t, Config{DirectUIDs: []uint32{directUID}, RenewUIDs: []uint32{renewUID}, Validity: 30 * 24 * time.Hour})
	e.st.revoked = map[string]bool{}
	caEnd := e.ca.Cert().NotAfter
	e.clock = caEnd.Add(-10 * 24 * time.Hour)
	csr, _ := newCSR(t)
	c, err := e.svc.Issue(context.Background(), directUID, agentA, csr)
	if err != nil || !c.NotAfter.Equal(caEnd) {
		t.Fatalf("setup: %v not_after %v ca %v", err, c.NotAfter, caEnd)
	}
	e.clock = c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore)/2 + time.Second)
	n := len(e.st.recs)
	_, err = e.svc.Renew(context.Background(), renewUID, agentA, csr, c.IssuerKeyID, c.Serial)
	if got := refusalCode(err); got != issuerwire.CodeRenewalNotExtending {
		t.Fatalf("code %q err %v", got, err)
	}
	if len(e.st.recs) != n {
		t.Fatal("a certificate was stored for a renewal that cannot extend")
	}
}

// Review L1: the predecessor guard is not a revocation signal, so it must not be reported as one.
func TestPredecessorGuardIsNotReportedAsRevoked(t *testing.T) {
	if got := refusalCode(mapStoreErr(ErrRenewalPredecessor)); got == issuerwire.CodeCertRevoked {
		t.Fatalf("mapped to %q", got)
	}
}

// Review L3: through the real socket the renewal uid gets op_not_allowed for `info`; an allowed uid that is not a renewal peer still gets it.
func TestServerRefusesInfoToTheRenewalPeerOnTheSocket(t *testing.T) {
	uid := uint32(os.Getuid())
	renewer := newEnv(t, Config{DirectUIDs: []uint32{directUID}, RenewUIDs: []uint32{uid}})
	_, _, err := issuerwire.Client{Socket: startServer(t, renewer, []uint32{uid})}.Info(context.Background())
	if refusalCode(err) != issuerwire.CodeOpNotAllowed {
		t.Fatalf("info for the renewal peer: %v", err)
	}
	plain := newEnv(t, Config{DirectUIDs: []uint32{uid}, RenewUIDs: []uint32{directUID}})
	pemText, id, err := issuerwire.Client{Socket: startServer(t, plain, []uint32{uid})}.Info(context.Background())
	if err != nil || id != plain.ca.IssuerKeyID() || pemText == "" {
		t.Fatalf("info for an allowed uid: %v", err)
	}
}

// Review L1, second cause: an operator lowered -validity, so the successor would end strictly BEFORE the predecessor.
func TestRenewalWithLoweredValidityIsRefusedBeforeSigning(t *testing.T) {
	e := newEnv(t, Config{DirectUIDs: []uint32{directUID}, RenewUIDs: []uint32{renewUID}, Validity: 7 * 24 * time.Hour})
	e.st.revoked = map[string]bool{}
	csr, _ := newCSR(t)
	c, err := e.svc.Issue(context.Background(), directUID, agentA, csr)
	if err != nil {
		t.Fatal(err)
	}
	lowered, err := New(e.ca, e.st, Config{DirectUIDs: []uint32{directUID}, RenewUIDs: []uint32{renewUID}, Validity: 48 * time.Hour, Now: func() time.Time { return e.clock }})
	if err != nil {
		t.Fatal(err)
	}
	e.clock = c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore)/2 + time.Second) // 84h in: now+48h is before the predecessor's end
	n := len(e.st.recs)
	_, err = lowered.Renew(context.Background(), renewUID, agentA, csr, c.IssuerKeyID, c.Serial)
	if got := refusalCode(err); got != issuerwire.CodeRenewalNotExtending || len(e.st.recs) != n {
		t.Fatalf("code %q err %v records %d->%d", got, err, n, len(e.st.recs))
	}
}
