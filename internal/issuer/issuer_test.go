package issuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer/cakey"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

const (
	agentA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	agentB = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	hostA  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	hostB  = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
)

// memStore models the database behaviour the issuer relies on: identity lookup, unique key fingerprint, unique
// (issuer, serial), and the guard that refuses a certificate for an inactive identity.
type memStore struct {
	mu    sync.Mutex
	ids   map[string]Identity
	recs  []Record
	binds map[string]Binding
	// revoked: serials revoked individually (the real database also cascades).
	revoked map[string]bool
	fail    error
}

func (m *memStore) InTx(ctx context.Context, fn func(Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fail != nil {
		return m.fail
	}
	tx := &memTx{m: m}
	if err := fn(tx); err != nil {
		return err
	}
	m.recs = append(m.recs, tx.pending...)
	return nil
}

type memTx struct {
	m       *memStore
	pending []Record
}

func (t *memTx) Identity(_ context.Context, id string) (Identity, bool, error) {
	v, ok := t.m.ids[id]
	return v, ok, nil
}

func (t *memTx) Binding(_ context.Context, id string) (Binding, bool, error) {
	b, ok := t.m.binds[id]
	return b, ok, nil
}

func (t *memTx) all() []Record { return append(append([]Record{}, t.m.recs...), t.pending...) }

func (t *memTx) RenewTarget(_ context.Context, issuerKeyID, serial string) (RenewTarget, bool, error) {
	for _, x := range t.all() {
		if x.IssuerKeyID == issuerKeyID && x.Serial == serial {
			id := t.m.ids[x.AgentID]
			return RenewTarget{AgentID: x.AgentID, HostID: x.HostID, KeyFingerprint: x.KeyFingerprint, NotBefore: x.NotBefore, NotAfter: x.NotAfter,
				Revoked: t.m.revoked[x.Serial], IdentityState: id.State, HostState: id.HostState, Env: id.HostEnv}, true, nil
		}
	}
	return RenewTarget{}, false, nil
}

func (t *memTx) Successor(_ context.Context, issuerKeyID, serial string) (Successor, bool, error) {
	for _, x := range t.all() {
		if x.RenewedFrom != nil && x.RenewedFrom.IssuerKeyID == issuerKeyID && x.RenewedFrom.Serial == serial {
			return Successor{IssuerKeyID: x.IssuerKeyID, Serial: x.Serial, KeyFingerprint: x.KeyFingerprint, NotBefore: x.NotBefore, NotAfter: x.NotAfter,
				CertDER: x.CertDER, Revoked: t.m.revoked[x.Serial]}, true, nil
		}
	}
	return Successor{}, false, nil
}

func (t *memTx) Insert(_ context.Context, r Record) error {
	for _, x := range t.all() {
		if x.KeyFingerprint == r.KeyFingerprint && r.RenewedFrom == nil && x.RenewedFrom == nil {
			return ErrKeyReused
		}
		if r.RenewedFrom != nil && x.RenewedFrom != nil && *x.RenewedFrom == *r.RenewedFrom {
			return ErrRenewalRace
		}
		if x.IssuerKeyID == r.IssuerKeyID && x.Serial == r.Serial {
			return ErrSerialConflict
		}
	}
	t.pending = append(t.pending, r)
	return nil
}

type env struct {
	svc   *Service
	st    *memStore
	ca    *cakey.CA
	clock time.Time
}

func newEnv(t *testing.T, cfg Config) *env {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ca")
	if _, _, err := cakey.Init(dir, "Test CA", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	ca, err := cakey.Load(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st := &memStore{ids: map[string]Identity{
		agentA: {ID: agentA, HostID: hostA, State: "active", HostState: "active", HostEnv: "lab"},
		agentB: {ID: agentB, HostID: hostB, State: "active", HostState: "pending", HostEnv: "lab"},
	}}
	if cfg.DirectUIDs == nil { // the older tests issue without an enrollment; the binding tests pass an empty non-nil list
		cfg.DirectUIDs = []uint32{1, 1234, uint32(os.Getuid())}
	}
	e := &env{st: st, ca: ca, clock: time.Now().UTC().Truncate(time.Second)}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return e.clock }
	}
	e.svc, err = New(ca, st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func csrFor(t testing.TB, key any, tmpl *x509.CertificateRequest) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func newCSR(t testing.TB) (string, *ecdsa.PrivateKey) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return csrFor(t, k, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent:" + agentA}}), k
}

func refusalCode(err error) string {
	var r *issuerwire.Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

func parse(t *testing.T, pemBytes []byte) *x509.Certificate {
	t.Helper()
	c, err := agentident.ParseCertPEM(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestIssuedCertificateIsExactlyTheProfile(t *testing.T) {
	e := newEnv(t, Config{})
	csr, key := newCSR(t)
	got, err := e.svc.Issue(context.Background(), 1234, agentA, csr)
	if err != nil {
		t.Fatal(err)
	}
	c := parse(t, got.CertPEM)
	// Every field of the template, one by one.
	if c.Subject.CommonName != "agent:"+agentA || len(c.Subject.Names) != 1 {
		t.Errorf("subject %v", c.Subject)
	}
	if len(c.URIs) != 2 || c.URIs[0].String() != "urn:sakuraops:agent:"+agentA || c.URIs[1].String() != "urn:sakuraops:host:"+hostA {
		t.Errorf("URIs %v", c.URIs)
	}
	if len(c.DNSNames)+len(c.IPAddresses)+len(c.EmailAddresses) != 0 {
		t.Error("extra names")
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(c.UnknownExtKeyUsage) != 0 {
		t.Errorf("EKU %v", c.ExtKeyUsage)
	}
	if c.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("key usage %v", c.KeyUsage)
	}
	if c.IsCA || !c.BasicConstraintsValid {
		t.Error("basic constraints")
	}
	if c.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Errorf("signature algorithm %v", c.SignatureAlgorithm)
	}
	if pub, ok := c.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		t.Error("the certificate carries another key than the request")
	}
	if !c.NotBefore.Equal(e.clock.Add(-time.Minute)) {
		t.Errorf("not_before %v, now %v", c.NotBefore, e.clock)
	}
	if c.NotAfter.Sub(c.NotBefore) != agentident.DefaultValidity {
		t.Errorf("validity %v", c.NotAfter.Sub(c.NotBefore))
	}
	if c.SerialNumber.BitLen() > 128 || c.SerialNumber.Sign() <= 0 {
		t.Errorf("serial %v", c.SerialNumber)
	}
	// And what every verifier says about it.
	roots, err := agentident.NewRoots(e.ca.Cert())
	if err != nil {
		t.Fatal(err)
	}
	id, err := roots.Verify(c, e.clock)
	if err != nil || id.AgentID != agentA || id.HostID != hostA || id.Serial != got.Serial || id.IssuerKeyID != got.IssuerKeyID {
		t.Fatalf("verify: %v %+v", err, id)
	}
	if got.IssuerKeyID != e.ca.IssuerKeyID() || string(got.ChainPEM) != string(e.ca.CertPEM()) {
		t.Error("issuer / chain")
	}
	// What was stored.
	if len(e.st.recs) != 1 {
		t.Fatalf("records %d", len(e.st.recs))
	}
	r := e.st.recs[0]
	if r.PeerUID != 1234 || r.AgentID != agentA || r.HostID != hostA || r.Serial != got.Serial || r.KeyFingerprint != id.KeyFingerprint ||
		!bytes.Equal(r.CertDER, c.Raw) || !r.NotBefore.Equal(c.NotBefore) || !r.NotAfter.Equal(c.NotAfter) || !strings.HasPrefix(r.CertSHA256, "sha256:") {
		t.Errorf("record %+v", r)
	}
}

func TestEverythingInTheRequestExceptTheKeyIsIgnored(t *testing.T) {
	e := newEnv(t, Config{})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u, _ := url.Parse("urn:sakuraops:agent:" + agentB)
	// A request that asks for another agent's identity, a CA, other hosts, DNS names and a different subject.
	csr := csrFor(t, k, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "agent:" + agentB, Organization: []string{"Evil"}},
		DNSNames: []string{"hub.example.test"}, EmailAddresses: []string{"root@example.test"}, URIs: []*url.URL{u},
		IPAddresses: []net.IP{net.ParseIP("192.0.2.9")},
		ExtraExtensions: []pkix.Extension{
			{Id: []int{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}, // basicConstraints CA:true
			{Id: []int{2, 5, 29, 37}, Value: []byte{0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}},
		},
	})
	got, err := e.svc.Issue(context.Background(), 1, agentA, csr)
	if err != nil {
		t.Fatal(err)
	}
	c := parse(t, got.CertPEM)
	roots, _ := agentident.NewRoots(e.ca.Cert())
	id, err := roots.Verify(c, e.clock)
	if err != nil {
		t.Fatalf("the forged request produced an off-profile certificate: %v", err)
	}
	if id.AgentID != agentA || id.HostID != hostA || c.IsCA || len(c.DNSNames) != 0 || len(c.Subject.Organization) != 0 || len(c.URIs) != 2 {
		t.Fatalf("something from the request leaked into the certificate: %+v %v", id, c.Subject)
	}
}

func TestIssueRefusals(t *testing.T) {
	e := newEnv(t, Config{})
	csr, _ := newCSR(t)
	k256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	good := csrFor(t, k256, &x509.CertificateRequest{})
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	// A request with a valid structure whose signature is broken.
	blk, _ := pem.Decode([]byte(good))
	tampered := append([]byte{}, blk.Bytes...)
	tampered[len(tampered)-3] ^= 0xff
	badSig := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: tampered}))
	twoBlocks := good + good
	certAsCSR := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes}))

	e.st.ids[agentB] = Identity{ID: agentB, HostID: hostB, State: "revoked", HostState: "active", HostEnv: "lab"}
	const agentC, agentD, agentE = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "ffffffff-ffff-4fff-8fff-ffffffffffff", "99999999-9999-4999-8999-999999999999"
	e.st.ids[agentC] = Identity{ID: agentC, HostID: hostB, State: "active", HostState: "retired", HostEnv: "lab"}
	e.st.ids[agentD] = Identity{ID: agentD, HostID: hostB, State: "active", HostState: "suspended", HostEnv: "lab"}
	e.st.ids[agentE] = Identity{ID: agentE, HostID: hostB, State: "active", HostState: "active", HostEnv: "prod"}

	tests := []struct {
		name, agent, csr, code string
	}{
		{"unknown agent", "12345678-1234-4234-8234-123456789012", csr, issuerwire.CodeAgentNotFound},
		{"revoked identity", agentB, csr, issuerwire.CodeIdentityRevoked},
		{"retired host", agentC, csr, issuerwire.CodeHostNotEligible},
		{"suspended host", agentD, csr, issuerwire.CodeHostNotEligible},
		{"production host", agentE, csr, issuerwire.CodeEnvNotAllowed},
		{"agent id not a uuid", "agent", csr, issuerwire.CodeInvalidRequest},
		{"upper-case agent id", strings.ToUpper(agentA), csr, issuerwire.CodeInvalidRequest},
		{"empty csr", agentA, "", issuerwire.CodeInvalidCSR},
		{"not pem", agentA, "hello", issuerwire.CodeInvalidCSR},
		{"a certificate instead of a request", agentA, certAsCSR, issuerwire.CodeInvalidCSR},
		{"two blocks", agentA, twoBlocks, issuerwire.CodeInvalidCSR},
		{"trailing data", agentA, good + "junk", issuerwire.CodeInvalidCSR},
		{"broken signature (no proof of possession)", agentA, badSig, issuerwire.CodeInvalidCSR},
		{"ed25519 key", agentA, csrFor(t, edk, &x509.CertificateRequest{}), issuerwire.CodeKeyTypeNotAllow},
		{"rsa key", agentA, csrFor(t, rk, &x509.CertificateRequest{}), issuerwire.CodeKeyTypeNotAllow},
		{"p-384 key", agentA, csrFor(t, p384, &x509.CertificateRequest{}), issuerwire.CodeKeyTypeNotAllow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.svc.Issue(context.Background(), 1, tc.agent, tc.csr)
			if refusalCode(err) != tc.code {
				t.Fatalf("got %v, want %s", err, tc.code)
			}
		})
	}
	if len(e.st.recs) != 0 {
		t.Fatalf("a refusal stored a certificate: %d", len(e.st.recs))
	}
}

func TestTheSameKeyIsNeverCertifiedTwice(t *testing.T) {
	e := newEnv(t, Config{})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr := csrFor(t, k, &x509.CertificateRequest{})
	if _, err := e.svc.Issue(context.Background(), 1, agentA, csr); err != nil {
		t.Fatal(err)
	}
	// Same agent, same key: refused. Another agent with the same key: refused.
	if _, err := e.svc.Issue(context.Background(), 1, agentA, csr); refusalCode(err) != issuerwire.CodeKeyReused {
		t.Fatalf("same agent: %v", err)
	}
	if _, err := e.svc.Issue(context.Background(), 1, agentB, csr); refusalCode(err) != issuerwire.CodeKeyReused {
		t.Fatalf("other agent: %v", err)
	}
	if len(e.st.recs) != 1 {
		t.Fatalf("records %d", len(e.st.recs))
	}
}

func TestDatabaseRaceOutcomesMapToRefusals(t *testing.T) {
	e := newEnv(t, Config{})
	csr, _ := newCSR(t)
	for want, dberr := range map[string]error{
		issuerwire.CodeIdentityRevoked: ErrIdentityState,
		issuerwire.CodeHostNotEligible: ErrHostState,
	} {
		e.st.fail = dberr
		if _, err := e.svc.Issue(context.Background(), 1, agentA, csr); refusalCode(err) != want {
			t.Errorf("%v: %v", dberr, err)
		}
	}
	// Anything else is an internal error, never a refusal.
	e.st.fail = errors.New("connection reset")
	if _, err := e.svc.Issue(context.Background(), 1, agentA, csr); err == nil || refusalCode(err) != "" {
		t.Fatalf("infrastructure error: %v", err)
	}
}

func TestConfigBounds(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ca")
	if _, _, err := cakey.Init(dir, "x", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	ca, _ := cakey.Load(dir, time.Now())
	st := &memStore{}
	for _, v := range []time.Duration{time.Minute, 59 * time.Minute, 31 * 24 * time.Hour, -time.Hour} {
		if _, err := New(ca, st, Config{Validity: v}); err == nil {
			t.Errorf("validity %v accepted", v)
		}
	}
	for _, v := range []time.Duration{time.Hour, agentident.MaxValidity} {
		if _, err := New(ca, st, Config{Validity: v}); err != nil {
			t.Errorf("validity %v refused: %v", v, err)
		}
	}
	if _, err := New(ca, st, Config{AllowedEnvs: []string{"staging"}}); err == nil {
		t.Error("unknown environment accepted")
	}
	if _, err := New(nil, st, Config{}); err == nil {
		t.Error("nil CA accepted")
	}
	// The default environment is lab only.
	s, _ := New(ca, st, Config{})
	if len(s.cfg.AllowedEnvs) != 1 || s.cfg.AllowedEnvs[0] != "lab" {
		t.Errorf("default envs %v", s.cfg.AllowedEnvs)
	}
}

func TestProdIsIssuedOnlyWhenExplicitlyEnabled(t *testing.T) {
	e := newEnv(t, Config{AllowedEnvs: []string{"lab", "prod"}})
	e.st.ids[agentA] = Identity{ID: agentA, HostID: hostA, State: "active", HostState: "active", HostEnv: "prod"}
	csr, _ := newCSR(t)
	if _, err := e.svc.Issue(context.Background(), 1, agentA, csr); err != nil {
		t.Fatal(err)
	}
}

func TestACertificateNeverOutlivesItsCA(t *testing.T) {
	e := newEnv(t, Config{Validity: 30 * 24 * time.Hour})
	caNotAfter := e.ca.Cert().NotAfter
	// Ten days before the CA expires: the 30-day request is clamped to the CA's end.
	e.clock = caNotAfter.Add(-10 * 24 * time.Hour)
	csr, _ := newCSR(t)
	got, err := e.svc.Issue(context.Background(), 1, agentA, csr)
	if err != nil {
		t.Fatal(err)
	}
	if !got.NotAfter.Equal(caNotAfter) {
		t.Fatalf("not_after %v, CA %v", got.NotAfter, caNotAfter)
	}
	// Thirty minutes before: too little life to be useful, refused (an internal error, not a silent shortening).
	e.clock = caNotAfter.Add(-30 * time.Minute)
	csr2, _ := newCSR(t)
	if _, err := e.svc.Issue(context.Background(), 1, agentA, csr2); err == nil {
		t.Fatal("issued from a CA that is about to expire")
	}
	// After: refused.
	e.clock = caNotAfter.Add(time.Hour)
	csr3, _ := newCSR(t)
	if _, err := e.svc.Issue(context.Background(), 1, agentA, csr3); err == nil {
		t.Fatal("issued from an expired CA")
	}
}

func TestSerialsAreUniquePerCertificate(t *testing.T) {
	e := newEnv(t, Config{})
	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		csr, _ := newCSR(t)
		got, err := e.svc.Issue(context.Background(), 1, agentA, csr)
		if err != nil {
			t.Fatal(err)
		}
		if seen[got.Serial] || len(got.Serial) != 32 {
			t.Fatalf("serial %q", got.Serial)
		}
		seen[got.Serial] = true
	}
}

func FuzzParseCSR(f *testing.F) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, k)
	f.Add(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	f.Add("")
	f.Add("-----BEGIN CERTIFICATE REQUEST-----\n-----END CERTIFICATE REQUEST-----\n")
	f.Fuzz(func(t *testing.T, s string) {
		pub, fp, err := ParseCSR(s)
		if err != nil {
			var r *issuerwire.Refusal
			if !errors.As(err, &r) {
				t.Fatalf("ParseCSR returned a non-refusal error: %v", err)
			}
			return
		}
		if pub == nil || pub.Curve != elliptic.P256() || !strings.HasPrefix(fp, "sha256:") {
			t.Fatal("success with an off-policy key")
		}
	})
}

// --- socket server ---------------------------------------------------------------------------------

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ik")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func startServer(t *testing.T, e *env, allowed []uint32) string {
	t.Helper()
	sock := filepath.Join(shortDir(t), "i.sock")
	srv, err := NewServer(e.svc, ServerConfig{Socket: sock, AllowedUIDs: allowed, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return sock
}

func rawCall(t *testing.T, sock string, frame []byte) (issuerwire.Reply, error) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write(frame); err != nil {
		return issuerwire.Reply{}, err
	}
	body, err := issuerwire.ReadFrame(c)
	if err != nil {
		return issuerwire.Reply{}, err
	}
	var r issuerwire.Reply
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatal(err)
	}
	return r, nil
}

func frame(body string) []byte {
	b := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(b, uint32(len(body)))
	copy(b[4:], body)
	return b
}

func TestServerIssuesThroughTheSocket(t *testing.T) {
	e := newEnv(t, Config{})
	sock := startServer(t, e, []uint32{uint32(os.Getuid())})
	if st, err := os.Stat(sock); err != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm() != 0o660 {
		t.Fatalf("socket %v %v", st, err)
	}
	cl := issuerwire.Client{Socket: sock}
	csr, _ := newCSR(t)
	got, err := cl.Issue(context.Background(), agentA, csr)
	if err != nil {
		t.Fatal(err)
	}
	c := parse(t, []byte(got.CertPEM))
	if got.Serial == "" || !got.NotAfter.Equal(c.NotAfter) || got.IssuerKeyID != e.ca.IssuerKeyID() {
		t.Fatalf("%+v", got)
	}
	if e.st.recs[0].PeerUID != uint32(os.Getuid()) {
		t.Fatalf("the journal records uid %d", e.st.recs[0].PeerUID)
	}
	pemText, id, err := cl.Info(context.Background())
	if err != nil || id != e.ca.IssuerKeyID() || !strings.Contains(pemText, "BEGIN CERTIFICATE") || strings.Contains(pemText, "PRIVATE") {
		t.Fatalf("info: %v %q", err, id)
	}
	// A refusal arrives as a refusal with a code and nothing else.
	_, err = cl.Issue(context.Background(), agentA, csr) // same key again
	if refusalCode(err) != issuerwire.CodeKeyReused {
		t.Fatalf("%v", err)
	}
}

func TestServerClosesUnauthorizedPeersWithoutAReply(t *testing.T) {
	e := newEnv(t, Config{})
	sock := startServer(t, e, []uint32{uint32(os.Getuid()) + 1})
	csr, _ := newCSR(t)
	_, err := issuerwire.Client{Socket: sock}.Issue(context.Background(), agentA, csr)
	if err == nil || refusalCode(err) != "" {
		t.Fatalf("an unauthorized peer must get no refusal code: %v", err)
	}
	if _, _, err := (issuerwire.Client{Socket: sock}).Info(context.Background()); err == nil {
		t.Fatal("info served to an unauthorized peer")
	}
	if len(e.st.recs) != 0 {
		t.Fatal("a certificate was issued for an unauthorized peer")
	}
}

func TestServerProtocolIsStrict(t *testing.T) {
	e := newEnv(t, Config{})
	sock := startServer(t, e, []uint32{uint32(os.Getuid())})
	csr, _ := newCSR(t)
	j, _ := json.Marshal(csr)
	for name, body := range map[string]string{
		"unknown member (a subject)": `{"op":"issue","agent_id":"` + agentA + `","csr_pem":` + string(j) + `,"subject":"x"}`,
		"a validity":                 `{"op":"issue","agent_id":"` + agentA + `","csr_pem":` + string(j) + `,"validity":"720h"}`,
		"a host id":                  `{"op":"issue","agent_id":"` + agentA + `","csr_pem":` + string(j) + `,"host_id":"` + hostB + `"}`,
		"duplicate key":              `{"op":"issue","op":"issue","agent_id":"` + agentA + `","csr_pem":` + string(j) + `}`,
		"missing member":             `{"op":"issue","agent_id":"` + agentA + `"}`,
		"wrong type":                 `{"op":"issue","agent_id":1,"csr_pem":` + string(j) + `}`,
		"unknown op":                 `{"op":"revoke","agent_id":"` + agentA + `"}`,
		"info with a member":         `{"op":"info","agent_id":"x"}`,
		"not json":                   `hello`,
		"array":                      `[]`,
		"csr over the limit":         `{"op":"issue","agent_id":"` + agentA + `","csr_pem":"` + strings.Repeat("a", issuerwire.MaxCSRPEM+1) + `"}`,
	} {
		r, err := rawCall(t, sock, frame(body))
		if err != nil || r.OK || r.Code != issuerwire.CodeInvalidRequest {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	// A frame header that lies about its length, a zero-length frame and an oversized one.
	for name, f := range map[string][]byte{
		"zero length": {0, 0, 0, 0},
		"too large":   {0, 1, 0, 1},
		"truncated":   append([]byte{0, 0, 0, 50}, []byte("{}")...),
	} {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = c.Write(f)
		if cw, ok := c.(*net.UnixConn); ok {
			_ = cw.CloseWrite()
		}
		body, err := issuerwire.ReadFrame(c)
		if err == nil {
			var r issuerwire.Reply
			_ = json.Unmarshal(body, &r)
			if r.OK {
				t.Errorf("%s: served", name)
			}
		}
		c.Close()
	}
	if len(e.st.recs) != 0 {
		t.Fatal("a malformed request produced a certificate")
	}
}

func TestInternalErrorsNeverLeakAMessage(t *testing.T) {
	e := newEnv(t, Config{})
	e.st.fail = errors.New("pq: password authentication failed for user sakuraops_issuer at 10.9.8.7")
	sock := startServer(t, e, []uint32{uint32(os.Getuid())})
	csr, _ := newCSR(t)
	j, _ := json.Marshal(csr)
	r, err := rawCall(t, sock, frame(`{"op":"issue","agent_id":"`+agentA+`","csr_pem":`+string(j)+`}`))
	if err != nil || r.OK || r.Code != issuerwire.CodeInternal {
		t.Fatalf("%+v %v", r, err)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "password") || strings.Contains(string(b), "10.9.8.7") {
		t.Fatalf("the reply leaks the error: %s", b)
	}
}

func TestListenRefusals(t *testing.T) {
	e := newEnv(t, Config{})
	sock := startServer(t, e, []uint32{1})
	// A live socket is not taken over, a regular file is not replaced, a world-writable directory is refused.
	srv, _ := NewServer(e.svc, ServerConfig{Socket: sock, AllowedUIDs: []uint32{1}})
	if err := srv.Listen(); err == nil {
		t.Fatal("took over a live socket")
	}
	d := shortDir(t)
	if err := os.WriteFile(filepath.Join(d, "s"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, _ = NewServer(e.svc, ServerConfig{Socket: filepath.Join(d, "s"), AllowedUIDs: []uint32{1}})
	if err := srv.Listen(); err == nil {
		t.Fatal("replaced a regular file")
	}
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	srv, _ = NewServer(e.svc, ServerConfig{Socket: filepath.Join(d, "t"), AllowedUIDs: []uint32{1}})
	if err := srv.Listen(); err == nil {
		t.Fatal("listened in a world-writable directory")
	}
	if _, err := NewServer(e.svc, ServerConfig{Socket: sock}); err == nil {
		t.Fatal("empty allow-list accepted")
	}
	if _, err := NewServer(e.svc, ServerConfig{Socket: "rel.sock", AllowedUIDs: []uint32{1}}); err == nil {
		t.Fatal("relative socket accepted")
	}
	if _, err := NewServer(nil, ServerConfig{Socket: sock, AllowedUIDs: []uint32{1}}); err == nil {
		t.Fatal("nil service accepted")
	}
}
