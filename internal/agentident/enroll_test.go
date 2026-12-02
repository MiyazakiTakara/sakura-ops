package agentident

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net"
	"net/url"
	"strings"
	"testing"
)

func csrPEM(t *testing.T, tpl *x509.CertificateRequest, key any) string {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestParseEnrollCSR(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	good := csrPEM(t, &x509.CertificateRequest{SignatureAlgorithm: x509.ECDSAWithSHA256}, p256)
	info, err := ParseEnrollCSR(good)
	if err != nil || !strings.HasPrefix(info.Fingerprint, "sha256:") || len(info.Fingerprint) != 71 {
		t.Fatalf("good request refused: %v %v", info, err)
	}
	u, _ := url.Parse("urn:sakuraops:agent:00000000-0000-4000-8000-000000000001")
	cases := map[string]struct{ in, code string }{
		"rsa":          {csrPEM(t, &x509.CertificateRequest{}, rsaKey), CodeCSRKeyType},
		"p384":         {csrPEM(t, &x509.CertificateRequest{}, p384), CodeCSRKeyType},
		"ed25519":      {csrPEM(t, &x509.CertificateRequest{}, edKey), CodeCSRKeyType},
		"dns san":      {csrPEM(t, &x509.CertificateRequest{DNSNames: []string{"evil.example.test"}}, p256), CodeCSRNotMinimal},
		"uri san":      {csrPEM(t, &x509.CertificateRequest{URIs: []*url.URL{u}}, p256), CodeCSRNotMinimal},
		"ip san":       {csrPEM(t, &x509.CertificateRequest{IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}}, p256), CodeCSRNotMinimal},
		"empty":        {"", CodeCSRMalformed},
		"garbage":      {"not pem", CodeCSRMalformed},
		"wrong type":   {strings.ReplaceAll(good, "CERTIFICATE REQUEST", "CERTIFICATE"), CodeCSRMalformed},
		"trailing":     {good + "x", CodeCSRMalformed},
		"two blocks":   {good + good, CodeCSRMalformed},
		"oversized":    {good + strings.Repeat(" ", MaxCSRPEM), CodeCSRMalformed},
		"with subject": {"", ""},
	}
	delete(cases, "with subject")
	// A flipped signature byte.
	blk, _ := pem.Decode([]byte(good))
	bad := append([]byte(nil), blk.Bytes...)
	bad[len(bad)-1] ^= 0xff
	cases["bad signature"] = struct{ in, code string }{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: bad})), ""}
	for name, c := range cases {
		_, err := ParseEnrollCSR(c.in)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if e, ok := err.(*Error); !ok || (c.code != "" && e.Code != c.code) {
			t.Errorf("%s: %v, want code %s", name, err, c.code)
		}
	}
	// A subject alone is allowed (informative).
	if _, err := ParseEnrollCSR(csrPEM(t, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, p256)); err != nil {
		t.Errorf("subject refused: %v", err)
	}
}

func TestFingerprintNormalizeAndFormat(t *testing.T) {
	h := sha256.Sum256([]byte("k"))
	fp := SPKIFingerprint([]byte("k"))
	if hexs := strings.TrimPrefix(fp, "sha256:"); len(hexs) != 64 || hexs[:2] == "" || h[0] == 0 && false {
		t.Fatal("shape")
	}
	for _, in := range []string{fp, strings.ToUpper(fp), FormatFingerprint(fp), "  " + fp + "\n", strings.ReplaceAll(strings.TrimPrefix(fp, "sha256:"), "a", "A")} {
		got, ok := NormalizeFingerprint(in)
		if !ok || got != fp {
			t.Errorf("%q -> %q %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "sha256:", fp[:len(fp)-1], fp + "0", "sha256:zz" + fp[9:], strings.Repeat("a", 200), "md5:" + fp[7:]} {
		if _, ok := NormalizeFingerprint(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestPoP(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	nonce := make([]byte, 32)
	msg := PoPMessage("a", nonce, "sha256:"+strings.Repeat("0", 64))
	sign := func(key *ecdsa.PrivateKey, m []byte) []byte {
		h := sha256.Sum256(m)
		s, _ := ecdsa.SignASN1(rand.Reader, key, h[:])
		return s
	}
	if !VerifyPoP(&k.PublicKey, msg, sign(k, msg)) {
		t.Fatal("good proof refused")
	}
	if VerifyPoP(&k.PublicKey, msg, sign(other, msg)) {
		t.Fatal("another key accepted")
	}
	if VerifyPoP(&k.PublicKey, PoPMessage("b", nonce, "sha256:"+strings.Repeat("0", 64)), sign(k, msg)) {
		t.Fatal("another attempt accepted")
	}
	n2 := make([]byte, 32)
	n2[0] = 1
	if VerifyPoP(&k.PublicKey, PoPMessage("a", n2, "sha256:"+strings.Repeat("0", 64)), sign(k, msg)) {
		t.Fatal("another nonce accepted")
	}
	if VerifyPoP(&k.PublicKey, msg, nil) || VerifyPoP(nil, msg, sign(k, msg)) {
		t.Fatal("empty accepted")
	}
}
