package agentident

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

// All key material is generated at test time and lives in memory. Nothing is committed.

const (
	testAgent = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	testHost  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

type caOpts struct {
	eku        []x509.ExtKeyUsage
	noPathZero bool
	usage      x509.KeyUsage
	notAfter   time.Time
	notBefore  time.Time
}

func newCA(t testing.TB, o caOpts) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if o.eku == nil {
		o.eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if o.usage == 0 {
		o.usage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Hour)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: "test agent CA"},
		NotBefore: o.notBefore, NotAfter: o.notAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: !o.noPathZero,
		KeyUsage: o.usage, ExtKeyUsage: o.eku,
	}
	if o.noPathZero {
		tmpl.MaxPathLen = -1
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: c, key: key}
}

func serial(t testing.TB) *big.Int {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[0] |= 0x40 // never zero
	return new(big.Int).SetBytes(b)
}

// leafOpts mutates the good certificate. Every zero value means "as the profile demands".
type leafOpts struct {
	agent, host string
	cn          *string
	uris        []string // nil: the two profile URIs; non-nil replaces them
	noURIs      bool
	dns         []string
	ips         []net.IP
	emails      []string
	eku         []x509.ExtKeyUsage
	noEKU       bool
	usage       x509.KeyUsage
	isCA        bool
	noBasic     bool
	notBefore   time.Time
	notAfter    time.Time
	serialN     *big.Int
	pub         crypto.PublicKey
	signer      crypto.Signer
	org         string
	extra       []pkix.Extension
	policy      bool
	rawSAN      []string // exact bytes of URI GeneralNames, bypassing url.Parse normalisation
}

func (c *testCA) issue(t testing.TB, o leafOpts) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if o.agent == "" {
		o.agent = testAgent
	}
	if o.host == "" {
		o.host = testHost
	}
	cn := "agent:" + o.agent
	if o.cn != nil {
		cn = *o.cn
	}
	uris := o.uris
	if uris == nil && !o.noURIs {
		uris = []string{AgentURIPrefix + o.agent, HostURIPrefix + o.host}
	}
	var us []*url.URL
	for _, u := range uris {
		p, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		us = append(us, p)
	}
	if o.usage == 0 {
		o.usage = x509.KeyUsageDigitalSignature
	}
	eku := o.eku
	if eku == nil && !o.noEKU {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if o.notBefore.IsZero() {
		o.notBefore = time.Now().Add(-time.Minute)
	}
	if o.notAfter.IsZero() {
		o.notAfter = time.Now().Add(7 * 24 * time.Hour)
	}
	sn := o.serialN
	if sn == nil {
		sn = serial(t)
	}
	subj := pkix.Name{CommonName: cn}
	if o.org != "" {
		subj.Organization = []string{o.org}
	}
	tmpl := &x509.Certificate{
		SerialNumber: sn, Subject: subj, NotBefore: o.notBefore, NotAfter: o.notAfter,
		KeyUsage: o.usage, ExtKeyUsage: eku, URIs: us, DNSNames: o.dns, IPAddresses: o.ips, EmailAddresses: o.emails,
		BasicConstraintsValid: !o.noBasic, IsCA: o.isCA, ExtraExtensions: o.extra,
	}
	if o.isCA {
		tmpl.MaxPathLen = 0
		tmpl.MaxPathLenZero = true
	}
	if o.policy {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 32}, Value: []byte{0x30, 0x00}})
	}
	if o.rawSAN != nil {
		var names []asn1.RawValue
		for _, u := range o.rawSAN {
			names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)})
		}
		v, err := asn1.Marshal(names)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: v})
		tmpl.URIs = nil
	}
	var pub crypto.PublicKey = &priv.PublicKey
	if o.pub != nil {
		pub = o.pub
	}
	var signer crypto.Signer = c.key
	if o.signer != nil {
		signer = o.signer
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf, priv
}

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func rsaKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func edKey(t testing.TB) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func p384Key(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
