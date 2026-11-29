package agentident

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func str(s string) *string { return &s }

func mustRoots(t testing.TB, cas ...*testCA) *Roots {
	t.Helper()
	var cs []*x509.Certificate
	for _, c := range cas {
		cs = append(cs, c.cert)
	}
	r, err := NewRoots(cs...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func codeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestGoodCertificateVerifiesAndYieldsTheIdentity(t *testing.T) {
	ca := newCA(t, caOpts{})
	roots := mustRoots(t, ca)
	leaf, _ := ca.issue(t, leafOpts{})
	id, err := roots.Verify(leaf, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if id.AgentID != testAgent || id.HostID != testHost {
		t.Fatalf("identity %+v", id)
	}
	if len(id.Serial) != 32 || strings.ToLower(id.Serial) != id.Serial {
		t.Fatalf("serial %q", id.Serial)
	}
	if id.IssuerKeyID != IssuerKeyID(ca.cert) || !strings.HasPrefix(id.IssuerKeyID, "sha256:") || len(id.IssuerKeyID) != 71 {
		t.Fatalf("issuer key id %q", id.IssuerKeyID)
	}
	if id.KeyFingerprint != SPKIFingerprint(leaf.RawSubjectPublicKeyInfo) {
		t.Fatal("key fingerprint")
	}
	if got := roots.IssuerKeyIDs(); len(got) != 1 || got[0] != id.IssuerKeyID {
		t.Fatalf("issuer ids %v", got)
	}
	// VerifyPeer: exactly one certificate.
	if _, err := roots.VerifyPeer([]*x509.Certificate{leaf}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := roots.VerifyPeer([]*x509.Certificate{leaf, ca.cert}, time.Now()); codeOf(err) != CodeChain {
		t.Fatalf("an extra presented certificate must be refused: %v", err)
	}
	if _, err := roots.VerifyPeer(nil, time.Now()); codeOf(err) != CodeChain {
		t.Fatal("no certificate")
	}
}

func TestProfileRefusals(t *testing.T) {
	ca := newCA(t, caOpts{})
	roots := mustRoots(t, ca)
	other := "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	now := time.Now()
	tests := []struct {
		name string
		o    leafOpts
		code string
	}{
		{"extra URI", leafOpts{uris: []string{AgentURIPrefix + testAgent, HostURIPrefix + testHost, "urn:sakuraops:host:" + other}}, CodeSAN},
		{"only the agent URI", leafOpts{uris: []string{AgentURIPrefix + testAgent}}, CodeSAN},
		{"only the host URI", leafOpts{uris: []string{HostURIPrefix + testHost}}, CodeSAN},
		{"no SAN at all", leafOpts{noURIs: true}, CodeSAN},
		{"host before agent", leafOpts{uris: []string{HostURIPrefix + testHost, AgentURIPrefix + testAgent}}, CodeSAN},
		{"two agent URIs", leafOpts{uris: []string{AgentURIPrefix + testAgent, AgentURIPrefix + other}}, CodeSAN},
		{"wrong scheme", leafOpts{uris: []string{"https://sakuraops/agent/" + testAgent, HostURIPrefix + testHost}}, CodeSAN},
		{"wrong namespace", leafOpts{uris: []string{"urn:other:agent:" + testAgent, HostURIPrefix + testHost}}, CodeSAN},
		{"upper-case scheme", leafOpts{rawSAN: []string{"URN:sakuraops:agent:" + testAgent, HostURIPrefix + testHost}}, CodeSAN},
		{"raw good SAN is accepted by the helper (control)", leafOpts{rawSAN: []string{AgentURIPrefix + testAgent, HostURIPrefix + testHost}}, ""},
		{"raw SAN with an extra name", leafOpts{rawSAN: []string{AgentURIPrefix + testAgent, HostURIPrefix + testHost, "urn:x:y"}}, CodeSAN},
		{"upper-case uuid", leafOpts{uris: []string{AgentURIPrefix + "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", HostURIPrefix + testHost}}, CodeSAN},
		{"not a uuid", leafOpts{uris: []string{AgentURIPrefix + "not-a-uuid", HostURIPrefix + testHost}}, CodeSAN},
		{"trailing path", leafOpts{uris: []string{AgentURIPrefix + testAgent + "/x", HostURIPrefix + testHost}}, CodeSAN},
		{"query", leafOpts{uris: []string{AgentURIPrefix + testAgent + "?x=1", HostURIPrefix + testHost}}, CodeSAN},
		{"dns name added", leafOpts{dns: []string{"hub.example.test"}}, CodeSAN},
		{"ip added", leafOpts{ips: []net.IP{net.ParseIP("192.0.2.1")}}, CodeSAN},
		{"email added", leafOpts{emails: []string{"a@example.test"}}, CodeSAN},
		{"CN does not match the agent", leafOpts{cn: str("agent:" + other)}, CodeSubject},
		{"CN without the prefix", leafOpts{cn: str(testAgent)}, CodeSubject},
		{"CN of a host", leafOpts{cn: str("host:" + testHost)}, CodeSubject},
		{"empty CN", leafOpts{cn: str("")}, CodeSubject},
		{"extra subject attribute", leafOpts{org: "Example"}, CodeSubject},
		{"serverAuth only", leafOpts{eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, CodeEKU},
		{"clientAuth and serverAuth", leafOpts{eku: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}, CodeEKU},
		{"any EKU", leafOpts{eku: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}, CodeEKU},
		{"no EKU", leafOpts{noEKU: true}, CodeEKU},
		{"CA:true leaf", leafOpts{isCA: true, usage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}, CodeBasic},
		{"no basic constraints", leafOpts{noBasic: true}, CodeBasic},
		{"key encipherment too", leafOpts{usage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}, CodeKeyUsage},
		{"cert sign usage", leafOpts{usage: x509.KeyUsageCertSign}, CodeKeyUsage},
		{"validity over 30 days", leafOpts{notAfter: time.Now().Add(31 * 24 * time.Hour)}, CodeValidity},
		{"expired", leafOpts{notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Hour)}, CodeExpired},
		{"not yet valid", leafOpts{notBefore: now.Add(time.Hour), notAfter: now.Add(2 * time.Hour)}, CodeNotYetValid},
		{"policy extension", leafOpts{policy: true}, CodeExtension},
		{"unknown extension", leafOpts{extra: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: []byte{5, 0}}}}, CodeExtension},
		{"huge serial", leafOpts{serialN: new(big.Int).Lsh(big.NewInt(1), 130)}, CodeSerial},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			leaf, _ := ca.issue(t, tc.o)
			_, err := roots.Verify(leaf, now)
			if tc.code == "" {
				if err != nil {
					t.Fatalf("control refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted")
			}
			if codeOf(err) != tc.code {
				t.Fatalf("code %q, want %q: %v", codeOf(err), tc.code, err)
			}
		})
	}
}

func TestKeyTypesOtherThanP256AreRefused(t *testing.T) {
	ca := newCA(t, caOpts{})
	roots := mustRoots(t, ca)
	for name, o := range map[string]leafOpts{
		"RSA":     {pub: &rsaKey(t).PublicKey},
		"Ed25519": {pub: edKey(t).Public()},
		"P-384":   {pub: &p384Key(t).PublicKey},
	} {
		leaf, _ := ca.issue(t, o)
		if _, err := roots.Verify(leaf, time.Now()); codeOf(err) != CodeKeyType {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestForeignAndWeakChainsAreRefused(t *testing.T) {
	ca := newCA(t, caOpts{})
	roots := mustRoots(t, ca)
	// A leaf from another CA that carries the same names and key shape.
	foreign := newCA(t, caOpts{})
	leaf, _ := foreign.issue(t, leafOpts{})
	if _, err := roots.Verify(leaf, time.Now()); codeOf(err) != CodeChain {
		t.Fatalf("foreign CA: %v", err)
	}
	// A leaf signed by an intermediate that the root vouched for: the verifier takes no intermediates and the root has pathlen 0.
	interKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	interTmpl := &x509.Certificate{SerialNumber: serial(t), Subject: pkix.Name{CommonName: "intermediate"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, ca.cert, &interKey.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	interCert, _ := x509.ParseCertificate(interDER)
	three, _ := (&testCA{cert: interCert, key: interKey}).issue(t, leafOpts{})
	if _, err := roots.Verify(three, time.Now()); codeOf(err) != CodeChain {
		t.Fatalf("a three-certificate chain: %v", err)
	}
	// Expired CA: the leaf cannot be verified.
	oldCA := newCA(t, caOpts{notBefore: time.Now().Add(-48 * time.Hour), notAfter: time.Now().Add(-24 * time.Hour)})
	rootsOld, err := NewRoots(oldCA.cert)
	if err != nil {
		t.Fatal(err)
	}
	l2, _ := oldCA.issue(t, leafOpts{notBefore: time.Now().Add(-47 * time.Hour), notAfter: time.Now().Add(time.Hour)})
	if _, err := rootsOld.Verify(l2, time.Now()); codeOf(err) != CodeChain {
		t.Fatalf("expired CA: %v", err)
	}
}

func TestCAProfile(t *testing.T) {
	bad := map[string]caOpts{
		"no purpose restriction": {eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}},
		"server purpose":         {eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		"unbounded pathlen":      {noPathZero: true},
		"extra key usage":        {usage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature},
		"no certSign":            {usage: x509.KeyUsageCRLSign},
	}
	for name, o := range bad {
		ca := newCA(t, o)
		if _, err := NewRoots(ca.cert); codeOf(err) != CodeCA {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A leaf is not a CA.
	ca := newCA(t, caOpts{})
	leaf, _ := ca.issue(t, leafOpts{})
	if _, err := NewRoots(leaf); err == nil {
		t.Error("a leaf was pinned as a CA")
	}
	// A CA that is not self-signed.
	if err := CheckCA(&x509.Certificate{}); err == nil {
		t.Error("empty certificate accepted as CA")
	}
	// Bundle parsing.
	a, b := newCA(t, caOpts{}), newCA(t, caOpts{})
	both := append(pemOf(a.cert), pemOf(b.cert)...)
	r, err := ParseRootsPEM(both)
	if err != nil || len(r.IssuerKeyIDs()) != 2 {
		t.Fatalf("bundle: %v", err)
	}
	for name, in := range map[string][]byte{
		"empty":            nil,
		"trailing garbage": append(pemOf(a.cert), []byte("junk")...),
		"duplicate":        append(pemOf(a.cert), pemOf(a.cert)...),
		"a private key":    []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
		"a leaf":           pemOf(leaf),
	} {
		if _, err := ParseRootsPEM(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var many []byte
	for i := 0; i < MaxRoots+1; i++ {
		many = append(many, pemOf(newCA(t, caOpts{}).cert)...)
	}
	if _, err := ParseRootsPEM(many); err == nil {
		t.Error("more than MaxRoots accepted")
	}
}

func TestParseCertPEMIsStrict(t *testing.T) {
	ca := newCA(t, caOpts{})
	leaf, _ := ca.issue(t, leafOpts{})
	if _, err := ParseCertPEM(pemOf(leaf)); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string][]byte{
		"two blocks":    append(pemOf(leaf), pemOf(ca.cert)...),
		"trailing data": append(pemOf(leaf), []byte("x")...),
		"empty":         nil,
		"wrong type":    []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"),
	} {
		if _, err := ParseCertPEM(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseCertDER(make([]byte, maxCertBytes+1)); err == nil {
		t.Error("oversized DER accepted")
	}
}

func TestSerialString(t *testing.T) {
	for _, n := range []*big.Int{nil, big.NewInt(0), big.NewInt(-5), new(big.Int).Lsh(big.NewInt(1), 128)} {
		if _, ok := SerialString(n); ok {
			t.Errorf("%v accepted", n)
		}
	}
	s, ok := SerialString(big.NewInt(255))
	if !ok || s != "000000000000000000000000000000ff" {
		t.Fatalf("%q", s)
	}
	max := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	if s, ok := SerialString(max); !ok || s != strings.Repeat("f", 32) {
		t.Fatalf("%q", s)
	}
}

// The issued shape must work as a real TLS 1.3 client certificate against Go's own chain verification (the decision to use
// ECDSA P-256 and a clientAuth-restricted CA rests on this), and the profile check in VerifyConnection must agree.
func TestTLS13ClientAuthWithTheProfile(t *testing.T) {
	ca := newCA(t, caOpts{})
	roots := mustRoots(t, ca)
	// The server certificate comes from a separate server CA: the agent CA must never vouch for a server.
	srvCert, srvKey := newServerCert(t)

	handshake := func(clientLeaf *x509.Certificate, clientKey *ecdsa.PrivateKey, serverRoots *Roots) (Identity, error) {
		var got Identity
		cfg := &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{srvCert.Raw}, PrivateKey: srvKey}},
			ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: serverRoots.Pool(),
			VerifyConnection: func(cs tls.ConnectionState) error {
				id, err := serverRoots.VerifyPeer(cs.PeerCertificates, time.Now())
				got = id
				return err
			},
		}
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		srv := tls.Server(c1, cfg)
		cli := tls.Client(c2, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: poolOf(srvCert), ServerName: "hub.example.test",
			Certificates: []tls.Certificate{{Certificate: [][]byte{clientLeaf.Raw}, PrivateKey: clientKey}}})
		errc := make(chan error, 1)
		go func() {
			_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
			if err := cli.Handshake(); err != nil {
				errc <- err
				return
			}
			// TLS 1.3 reports a rejected client certificate on the first read.
			_, err := cli.Read(make([]byte, 1))
			errc <- err
		}()
		_ = srv.SetDeadline(time.Now().Add(5 * time.Second))
		serr := srv.Handshake()
		if serr == nil {
			_ = srv.Close()
		}
		<-errc
		return got, serr
	}

	leaf, key := ca.issue(t, leafOpts{})
	id, err := handshake(leaf, key, roots)
	if err != nil || id.AgentID != testAgent {
		t.Fatalf("a profile certificate must complete TLS 1.3 client authentication: %v %+v", err, id)
	}
	foreign := newCA(t, caOpts{})
	fl, fk := foreign.issue(t, leafOpts{})
	if _, err := handshake(fl, fk, roots); err == nil {
		t.Fatal("a certificate of a foreign CA completed the handshake")
	}
	// Not a profile certificate: a server-purpose leaf from a CA that was wrongly allowed to do both is refused by Go's chain
	// check already; one with the right purpose but a bad SAN passes Go's check and is stopped by the profile in VerifyConnection.
	badSAN, bk := ca.issue(t, leafOpts{dns: []string{"x.example.test"}})
	if _, err := handshake(badSAN, bk, roots); err == nil {
		t.Fatal("a certificate outside the profile completed the handshake")
	}
}

func newServerCert(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	ca := newCA(t, caOpts{eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	leaf, key := ca.issue(t, leafOpts{noURIs: true, cn: str("hub"), eku: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, dns: []string{"hub.example.test"}})
	// Self-contained pin: the test client trusts exactly this CA through poolOf.
	serverCAs[leaf.SerialNumber.String()] = ca.cert
	return leaf, key
}

var serverCAs = map[string]*x509.Certificate{}

func poolOf(leaf *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(serverCAs[leaf.SerialNumber.String()])
	return p
}

func FuzzCheckProfile(f *testing.F) {
	ca := newCA(f, caOpts{})
	good, _ := ca.issue(f, leafOpts{})
	f.Add(good.Raw)
	bad, _ := ca.issue(f, leafOpts{dns: []string{"x.example.test"}})
	f.Add(bad.Raw)
	f.Add(ca.cert.Raw)
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		c, err := ParseCertDER(der)
		if err != nil {
			return
		}
		id, err := CheckProfile(c)
		if err != nil {
			return
		}
		// Whatever passes the profile must carry exactly the shape the profile promises.
		if !IsUUID(id.AgentID) || !IsUUID(id.HostID) || len(id.Serial) != 32 || c.IsCA ||
			c.Subject.CommonName != CNPrefix+id.AgentID || len(c.ExtKeyUsage) != 1 || c.KeyUsage != x509.KeyUsageDigitalSignature ||
			len(c.DNSNames)+len(c.EmailAddresses)+len(c.IPAddresses) != 0 || len(c.URIs) != 2 {
			t.Fatalf("a certificate passed the profile with an off-profile shape: %+v", id)
		}
		if c.NotAfter.Sub(c.NotBefore) > MaxValidity {
			t.Fatal("validity over the maximum passed the profile")
		}
	})
}

func FuzzParseRootsPEM(f *testing.F) {
	ca := newCA(f, caOpts{})
	f.Add(pemOf(ca.cert))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := ParseRootsPEM(b)
		if err == nil && (r == nil || len(r.IssuerKeyIDs()) < 1) {
			t.Fatal("success without a root")
		}
	})
}
