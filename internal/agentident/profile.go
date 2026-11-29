package agentident

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"time"
)

// Profile constants. The issuer builds exactly this and every verifier demands exactly this.
const (
	AgentURIPrefix = "urn:sakuraops:agent:"
	HostURIPrefix  = "urn:sakuraops:host:"
	CNPrefix       = "agent:"

	// DefaultValidity is the lifetime the issuer uses unless configured otherwise; MaxValidity is the most any verifier accepts
	// (and the database CHECK); MinValidity is the least the issuer is configured with.
	DefaultValidity = 7 * 24 * time.Hour
	MaxValidity     = 30 * 24 * time.Hour
	MinValidity     = time.Hour
	// NotBeforeSkew is how far before the issuing time NotBefore is set (clock skew tolerance for the agent).
	NotBeforeSkew = time.Minute

	maxCertBytes = 4096
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// IsUUID reports whether s is a canonical lower-case UUID.
func IsUUID(s string) bool { return uuidRE.MatchString(s) }

// Error is a verification failure with a stable, non-secret code (for logs and tests).
type Error struct{ Code, Msg string }

func (e *Error) Error() string { return "agentident: " + e.Code + ": " + e.Msg }

func fail(code, format string, a ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// Codes of *Error.
const (
	CodeMalformed   = "malformed"
	CodeKeyType     = "key_type"
	CodeSignature   = "signature_algorithm"
	CodeSubject     = "subject"
	CodeSAN         = "san"
	CodeKeyUsage    = "key_usage"
	CodeEKU         = "ext_key_usage"
	CodeBasic       = "basic_constraints"
	CodeExtension   = "extension"
	CodeSerial      = "serial"
	CodeValidity    = "validity"
	CodeChain       = "chain"
	CodeNotYetValid = "not_yet_valid"
	CodeExpired     = "expired"
	CodeCA          = "ca"
)

// Identity is what a valid client certificate asserts.
type Identity struct {
	AgentID        string
	HostID         string
	Serial         string // 32 lower-case hex digits
	IssuerKeyID    string // sha256: + hex of the SHA-256 of the CA's SubjectPublicKeyInfo; empty until the chain is verified
	KeyFingerprint string // same construction over the certificate's own public key
	NotBefore      time.Time
	NotAfter       time.Time
}

// SPKIFingerprint is "sha256:" + hex(SHA-256(SubjectPublicKeyInfo DER)): the identity of a public key.
func SPKIFingerprint(spki []byte) string {
	h := sha256.Sum256(spki)
	return "sha256:" + hex.EncodeToString(h[:])
}

// IssuerKeyID is the issuer identifier a certificate row and a revocation lookup are keyed by: the fingerprint of the CA's
// public key. It survives a re-issue of the CA certificate for the same key and changes with a new CA key.
func IssuerKeyID(ca *x509.Certificate) string { return SPKIFingerprint(ca.RawSubjectPublicKeyInfo) }

// SerialString renders a certificate serial as 32 lower-case hex digits; ok is false for a serial outside 1..2^128-1.
func SerialString(n *big.Int) (string, bool) {
	if n == nil || n.Sign() <= 0 || n.BitLen() > 128 {
		return "", false
	}
	return fmt.Sprintf("%032x", n), true
}

var (
	oidSAN       = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidKeyUsage  = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidEKU       = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidBasic     = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidSKI       = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAKI       = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidCommonNam = asn1.ObjectIdentifier{2, 5, 4, 3}
)

func isP256(pub any) bool {
	k, ok := pub.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P256()
}

// CheckProfile validates a parsed certificate against the agent profile, without a chain and without the clock. It returns
// the identity it names (IssuerKeyID empty). A certificate that passes is exactly what the issuer produces, so a verifier
// that accepts a chain to the pinned CA gets no other shape of certificate.
func CheckProfile(c *x509.Certificate) (Identity, error) {
	var id Identity
	if c == nil || len(c.Raw) == 0 || len(c.Raw) > maxCertBytes {
		return id, fail(CodeMalformed, "no certificate or too large")
	}
	if c.Version != 3 {
		return id, fail(CodeMalformed, "not an X.509 v3 certificate")
	}
	if !isP256(c.PublicKey) {
		return id, fail(CodeKeyType, "the public key must be ECDSA P-256")
	}
	if c.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		return id, fail(CodeSignature, "the signature algorithm must be ECDSA with SHA-256")
	}
	if len(c.UnhandledCriticalExtensions) != 0 {
		return id, fail(CodeExtension, "unknown critical extension")
	}
	for _, e := range c.Extensions {
		if !(e.Id.Equal(oidSAN) || e.Id.Equal(oidKeyUsage) || e.Id.Equal(oidEKU) || e.Id.Equal(oidBasic) || e.Id.Equal(oidSKI) || e.Id.Equal(oidAKI)) {
			return id, fail(CodeExtension, "extension %s is not part of the profile", e.Id)
		}
	}
	if !c.BasicConstraintsValid || c.IsCA {
		return id, fail(CodeBasic, "BasicConstraints must be present with CA:false")
	}
	if c.KeyUsage != x509.KeyUsageDigitalSignature {
		return id, fail(CodeKeyUsage, "KeyUsage must be digitalSignature only")
	}
	if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(c.UnknownExtKeyUsage) != 0 {
		return id, fail(CodeEKU, "ExtKeyUsage must be clientAuth only")
	}
	serial, ok := SerialString(c.SerialNumber)
	if !ok {
		return id, fail(CodeSerial, "serial must be between 1 and 2^128-1")
	}
	agent, host, err := parseSAN(c)
	if err != nil {
		return id, err
	}
	if len(c.Subject.Names) != 1 || !c.Subject.Names[0].Type.Equal(oidCommonNam) || c.Subject.CommonName != CNPrefix+agent {
		return id, fail(CodeSubject, "Subject must be exactly CN=%s<agent_id> matching the agent URI", CNPrefix)
	}
	if !c.NotAfter.After(c.NotBefore) || c.NotAfter.Sub(c.NotBefore) > MaxValidity {
		return id, fail(CodeValidity, "validity must be positive and at most %s", MaxValidity)
	}
	return Identity{AgentID: agent, HostID: host, Serial: serial, KeyFingerprint: SPKIFingerprint(c.RawSubjectPublicKeyInfo),
		NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC()}, nil
}

// parseSAN reads the raw SubjectAltName extension (not the lossy parsed fields): exactly two GeneralNames, both URIs,
// byte-exact urn:sakuraops:agent:<uuid> then urn:sakuraops:host:<uuid>, upper-case or any other spelling refused.
func parseSAN(c *x509.Certificate) (agent, host string, err error) {
	var ext []byte
	n := 0
	for _, e := range c.Extensions {
		if e.Id.Equal(oidSAN) {
			ext = e.Value
			n++
		}
	}
	if n != 1 {
		return "", "", fail(CodeSAN, "exactly one SubjectAltName extension is required")
	}
	var names []asn1.RawValue
	rest, perr := asn1.Unmarshal(ext, &names)
	if perr != nil || len(rest) != 0 {
		return "", "", fail(CodeSAN, "malformed SubjectAltName")
	}
	if len(names) != 2 {
		return "", "", fail(CodeSAN, "SubjectAltName must hold exactly two URIs")
	}
	for i, nm := range names {
		if nm.Class != asn1.ClassContextSpecific || nm.Tag != 6 || nm.IsCompound {
			return "", "", fail(CodeSAN, "SubjectAltName entry %d is not a URI", i)
		}
	}
	a, h := string(names[0].Bytes), string(names[1].Bytes)
	if len(a) != len(AgentURIPrefix)+36 || a[:len(AgentURIPrefix)] != AgentURIPrefix || !IsUUID(a[len(AgentURIPrefix):]) {
		return "", "", fail(CodeSAN, "first URI must be %s<agent_id>", AgentURIPrefix)
	}
	if len(h) != len(HostURIPrefix)+36 || h[:len(HostURIPrefix)] != HostURIPrefix || !IsUUID(h[len(HostURIPrefix):]) {
		return "", "", fail(CodeSAN, "second URI must be %s<host_id>", HostURIPrefix)
	}
	return a[len(AgentURIPrefix):], h[len(HostURIPrefix):], nil
}

// CheckCA validates a certificate pinned as an agent CA: self-signed, ECDSA P-256, CA:true with pathlen 0, KeyUsage
// certSign (cRLSign allowed), and restricted to the clientAuth purpose so that it can never vouch for a server.
func CheckCA(ca *x509.Certificate) error {
	if ca == nil || len(ca.Raw) == 0 || len(ca.Raw) > maxCertBytes {
		return fail(CodeCA, "no certificate or too large")
	}
	if !isP256(ca.PublicKey) {
		return fail(CodeCA, "the CA key must be ECDSA P-256")
	}
	if !ca.BasicConstraintsValid || !ca.IsCA || ca.MaxPathLen != 0 || !ca.MaxPathLenZero {
		return fail(CodeCA, "the CA must have CA:true with pathlen 0")
	}
	if ca.KeyUsage&x509.KeyUsageCertSign == 0 || ca.KeyUsage&^(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return fail(CodeCA, "the CA KeyUsage must be certSign (and optionally cRLSign)")
	}
	if len(ca.ExtKeyUsage) != 1 || ca.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(ca.UnknownExtKeyUsage) != 0 {
		return fail(CodeCA, "the CA must be restricted to the clientAuth purpose")
	}
	if err := ca.CheckSignatureFrom(ca); err != nil {
		return fail(CodeCA, "the CA certificate is not validly self-signed")
	}
	return nil
}

// ParseCertDER parses one DER certificate with a size bound and no trailing bytes.
func ParseCertDER(der []byte) (*x509.Certificate, error) {
	if len(der) == 0 || len(der) > maxCertBytes {
		return nil, fail(CodeMalformed, "certificate size")
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fail(CodeMalformed, "not a certificate")
	}
	return c, nil
}

var errNoPEM = errors.New("agentident: expected exactly one PEM block")
