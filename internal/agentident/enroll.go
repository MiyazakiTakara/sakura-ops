package agentident

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"strings"
)

// The enrollment helpers (NEXT-023): what the hub checks in a claimed certificate request, the fingerprint an operator
// compares, and the proof-of-possession message. They are verification-only (no key is generated or used to sign here), so
// the hub, the agent and the tests share exactly one definition.

// MaxCSRPEM is the largest certificate request the enrollment accepts (the issuer's own limit is the same).
const MaxCSRPEM = 8 << 10

// Codes of enrollment request failures (*Error.Code).
const (
	CodeCSRMalformed    = "csr_malformed"
	CodeCSRKeyType      = "csr_key_type"
	CodeCSRNotMinimal   = "csr_not_minimal"
	CodeCSRSignature    = "csr_signature"
	popContext          = "sakuraops-enroll-pop-v1"
	fingerprintHexBytes = 64
)

// CSRInfo is what a valid enrollment request yields.
type CSRInfo struct {
	Public      *ecdsa.PublicKey
	SPKI        []byte
	Fingerprint string // "sha256:" + hex, the same construction the issuer records
}

// ParseEnrollCSR checks a PEM certificate request claimed at enrollment. It is stricter than the issuer (which ignores
// everything but the key): exactly one CERTIFICATE REQUEST block and nothing else, a valid signature (proof of possession of
// the key), an ECDSA P-256 key, and NO requested names or extensions (an enrollment request asks for a key to be certified,
// never for a name, so a request that carries SANs, a CA flag or any extension is refused instead of silently ignored).
func ParseEnrollCSR(csrPEM string) (CSRInfo, error) {
	if len(csrPEM) == 0 || len(csrPEM) > MaxCSRPEM {
		return CSRInfo{}, fail(CodeCSRMalformed, "request size")
	}
	blk, rest := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" || len(blk.Headers) != 0 {
		return CSRInfo{}, fail(CodeCSRMalformed, "not a single CERTIFICATE REQUEST block")
	}
	for _, c := range rest {
		if c != '\n' && c != '\r' && c != ' ' && c != '\t' {
			return CSRInfo{}, fail(CodeCSRMalformed, "trailing data")
		}
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return CSRInfo{}, fail(CodeCSRMalformed, "unparseable request")
	}
	if err := csr.CheckSignature(); err != nil {
		return CSRInfo{}, fail(CodeCSRSignature, "the request signature does not verify")
	}
	if !isP256(csr.PublicKey) {
		return CSRInfo{}, fail(CodeCSRKeyType, "the key must be ECDSA P-256")
	}
	if len(csr.Extensions) != 0 || len(csr.ExtraExtensions) != 0 || len(csr.DNSNames) != 0 || len(csr.EmailAddresses) != 0 ||
		len(csr.IPAddresses) != 0 || len(csr.URIs) != 0 {
		return CSRInfo{}, fail(CodeCSRNotMinimal, "the request asks for names or extensions")
	}
	pub := csr.PublicKey.(*ecdsa.PublicKey)
	return CSRInfo{Public: pub, SPKI: csr.RawSubjectPublicKeyInfo, Fingerprint: SPKIFingerprint(csr.RawSubjectPublicKeyInfo)}, nil
}

// NormalizeFingerprint accepts what an operator types or pastes: an optional "sha256:" prefix (any case), 64 hex digits in any
// case, with spaces, colons or dashes between them. It returns the canonical "sha256:" + 64 lower-case hex digits; ok is false
// for anything else (a prefix of the fingerprint is not accepted: the whole key fingerprint is compared).
func NormalizeFingerprint(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 160 {
		return "", false
	}
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == ' ' || c == ':' || c == '-':
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
			b.WriteRune(c)
		case c >= 'A' && c <= 'F':
			b.WriteRune(c + ('a' - 'A'))
		default:
			return "", false
		}
	}
	if b.Len() != fingerprintHexBytes {
		return "", false
	}
	return "sha256:" + b.String(), true
}

// FormatFingerprint renders a canonical fingerprint for a human: "SHA256:" and sixteen groups of four hex digits. NormalizeFingerprint
// accepts it back.
func FormatFingerprint(fp string) string {
	h := strings.TrimPrefix(fp, "sha256:")
	var parts []string
	for i := 0; i+4 <= len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return "SHA256:" + strings.Join(parts, " ")
}

// PoPMessage is what the agent signs to prove, at the time it fetches its certificate, that it holds the key of its request:
// a fixed context, the attempt id, the server's single-use nonce and the key fingerprint. Binding the attempt id and the
// fingerprint keeps a signature from being replayed for another attempt or key; the nonce keeps it from being replayed at all.
func PoPMessage(attemptID string, nonce []byte, fingerprint string) []byte {
	return []byte(popContext + "\n" + attemptID + "\n" + hex.EncodeToString(nonce) + "\n" + fingerprint + "\n")
}

// VerifyPoP verifies an ECDSA (ASN.1) signature over SHA-256 of msg.
func VerifyPoP(pub *ecdsa.PublicKey, msg, sig []byte) bool {
	if pub == nil || len(sig) == 0 || len(sig) > 128 {
		return false
	}
	h := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(pub, h[:], sig)
}
