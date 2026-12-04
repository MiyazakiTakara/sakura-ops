package issuer

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuer/cakey"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// Signer is the CA: the only operation that uses the private key. *cakey.CA implements it.
type Signer interface {
	Cert() *x509.Certificate
	CertPEM() []byte
	IssuerKeyID() string
	Sign(tmpl *x509.Certificate, pub crypto.PublicKey) ([]byte, error)
}

// Identity is what the issuer may read about an agent identity and its host.
type Identity struct {
	ID, HostID, State, HostState, HostEnv string
}

// Binding is the enrollment an identity was created for: the approved invite whose agent_id is the identity, and the attempt it holds.
type Binding struct {
	KeyFingerprint string // the claimed (and operator-approved) key
	Issued         bool   // the attempt already has a certificate recorded
}

// RenewTarget is the certificate a renewal is bound to and the state around it.
type RenewTarget struct {
	AgentID, HostID, KeyFingerprint string
	NotBefore, NotAfter             time.Time
	Revoked                         bool
	IdentityState, HostState, Env   string
}

// Successor is the renewal that already exists for a certificate.
type Successor struct {
	IssuerKeyID, Serial, KeyFingerprint string
	NotBefore, NotAfter                 time.Time
	CertDER                             []byte
	Revoked                             bool
}

// Ref names a certificate.
type Ref struct{ IssuerKeyID, Serial string }

// Record is the certificate row and its journal row (written in one transaction).
type Record struct {
	IssuerKeyID, Serial, AgentID, HostID, KeyFingerprint, CertSHA256 string
	NotBefore, NotAfter, IssuedAt                                    time.Time
	CertDER                                                          []byte
	PeerUID                                                          uint32
	// RenewedFrom is the certificate this one renews (NEXT-027); nil for an enrollment issuance.
	RenewedFrom *Ref
}

// Constraint names the store maps its database errors to.
var (
	ErrKeyReused      = errors.New("issuer: public key already certified")
	ErrSerialConflict = errors.New("issuer: serial already used")
	ErrIdentityState  = errors.New("issuer: identity is not active") // raised by the database guard when a revoke won the race
	ErrHostState      = errors.New("issuer: host is not eligible")   // same, for the host
	// ErrRenewalRace: another renewal of the same certificate committed first (one successor per certificate); the service re-reads and answers idempotently.
	ErrRenewalRace = errors.New("issuer: certificate already renewed")
	// ErrRenewalPredecessor: the database guard refused the successor: the predecessor is revoked (a revoke won the race), expired, or the successor does not end later.
	ErrRenewalPredecessor = errors.New("issuer: renewal guard refused the predecessor (revoked, expired or not later)")
)

// Store is the issuer's persistence (internal/issuer/sqlstore). InTx runs fn in one transaction (rollback on error); the
// database guards (migration 00012) lock the host and identity rows FOR SHARE on insert and refuse an inactive identity.
type Store interface {
	InTx(ctx context.Context, fn func(Tx) error) error
}

// Tx is one transaction.
type Tx interface {
	Identity(ctx context.Context, agentID string) (Identity, bool, error)
	Insert(ctx context.Context, r Record) error
	// Binding returns the approved enrollment of the identity (state approved, agent_id = agentID) and its attempt, if any.
	Binding(ctx context.Context, agentID string) (Binding, bool, error)
	// RenewTarget reads the certificate (issuer key id, serial) with its identity and host state.
	RenewTarget(ctx context.Context, issuerKeyID, serial string) (RenewTarget, bool, error)
	// Successor returns the renewal of the certificate, if any.
	Successor(ctx context.Context, issuerKeyID, serial string) (Successor, bool, error)
}

// Config of the service.
type Config struct {
	// Validity of a certificate: MinValidity..MaxValidity (default 7 days). The certificate's NotBefore is one minute before
	// the issuing time and NotAfter = NotBefore + Validity, so the whole span is Validity.
	Validity time.Duration
	// AllowedEnvs are the host environments the issuer certifies (default only "lab"): a production host needs an explicit
	// owner decision (docs/dev/issuer.md).
	AllowedEnvs []string
	Now         func() time.Time
	// DirectUIDs are the peer uids that may have a certificate issued WITHOUT an approved enrollment (the lab helper `sakuraops-issuer
	// request`). Every other allowed uid, the enrollment process in particular, is bound: the certificate is issued only for the key of
	// the approved enrollment attempt of that identity and only once (issue #99 review F1: code execution in the internet-facing
	// enrollment process must not mint certificates for arbitrary enrolled agents). Empty (the default) binds every caller.
	DirectUIDs []uint32
	// RenewUIDs are the peer uids that may RENEW (the gateway, NEXT-027): a renewal is bound to the serial of the certificate the agent
	// presented on its mTLS session, to its key and to its identity. A renewal peer may do nothing else (no `issue`), and no other uid
	// (the enrollment process, the lab helper) may renew. Empty (the default): renewal is off. It must not overlap DirectUIDs.
	RenewUIDs []uint32
}

// Service issues certificates.
type Service struct {
	ca  Signer
	st  Store
	cfg Config
}

// DefaultEnvs is the restrictive default.
var DefaultEnvs = []string{"lab"}

// New validates the configuration.
func New(ca Signer, st Store, cfg Config) (*Service, error) {
	if ca == nil || st == nil {
		return nil, errors.New("issuer: a CA and a store are required")
	}
	if cfg.Validity == 0 {
		cfg.Validity = agentident.DefaultValidity
	}
	if cfg.Validity < agentident.MinValidity || cfg.Validity > agentident.MaxValidity {
		return nil, fmt.Errorf("issuer: validity must be between %s and %s", agentident.MinValidity, agentident.MaxValidity)
	}
	if len(cfg.AllowedEnvs) == 0 {
		cfg.AllowedEnvs = DefaultEnvs
	}
	for _, e := range cfg.AllowedEnvs {
		if e != "lab" && e != "prod" {
			return nil, errors.New("issuer: allowed environments are lab and prod")
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	for _, u := range cfg.RenewUIDs {
		if slices.Contains(cfg.DirectUIDs, u) {
			return nil, errors.New("issuer: a renewal uid must not also be a direct uid")
		}
	}
	return &Service{ca: ca, st: st, cfg: cfg}, nil
}

// IsRenewPeer reports whether uid is a renewal peer (the gateway): it may renew and do nothing else, `info` included.
func (s *Service) IsRenewPeer(uid uint32) bool { return slices.Contains(s.cfg.RenewUIDs, uid) }

// IssuerKeyID of the CA.
func (s *Service) IssuerKeyID() string { return s.ca.IssuerKeyID() }

// CAPEM is the public CA certificate.
func (s *Service) CAPEM() []byte { return s.ca.CertPEM() }

// Issued is a successful result.
type Issued struct {
	CertPEM, ChainPEM []byte
	Serial            string
	IssuerKeyID       string
	NotBefore         time.Time
	NotAfter          time.Time
}

func refuse(code string) error { return &issuerwire.Refusal{Code: code} }

// ParseCSR decodes a PEM certificate request and checks it: exactly one CERTIFICATE REQUEST block, a valid signature (proof
// of possession of the key), an ECDSA P-256 key. Everything else in it (subject, names, extensions, attributes) is ignored
// by design: the issuer never copies anything from a request into a certificate except the public key.
func ParseCSR(csrPEM string) (*ecdsa.PublicKey, string, error) {
	blk, rest := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" || len(blk.Headers) != 0 {
		return nil, "", refuse(issuerwire.CodeInvalidCSR)
	}
	for _, c := range rest {
		if c != '\n' && c != '\r' && c != ' ' && c != '\t' {
			return nil, "", refuse(issuerwire.CodeInvalidCSR)
		}
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		return nil, "", refuse(issuerwire.CodeInvalidCSR)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		// A parseable request with another key type (RSA, Ed25519, another curve) is a policy refusal, not a format error.
		if csr.CheckSignature() != nil {
			return nil, "", refuse(issuerwire.CodeInvalidCSR)
		}
		return nil, "", refuse(issuerwire.CodeKeyTypeNotAllow)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, "", refuse(issuerwire.CodeInvalidCSR)
	}
	return pub, agentident.SPKIFingerprint(csr.RawSubjectPublicKeyInfo), nil
}

// Template builds the leaf certificate exactly as the profile demands. Nothing in it comes from the request except pub
// (which the caller passes to Sign).
func Template(agentID, hostID string, serial []byte, notBefore, notAfter time.Time) (*x509.Certificate, error) {
	if !agentident.IsUUID(agentID) || !agentident.IsUUID(hostID) {
		return nil, errors.New("issuer: ids must be lower-case UUIDs")
	}
	au, err1 := url.Parse(agentident.AgentURIPrefix + agentID)
	hu, err2 := url.Parse(agentident.HostURIPrefix + hostID)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	sn := new(big.Int).SetBytes(serial)
	return &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: agentident.CNPrefix + agentID},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		URIs:                  []*url.URL{au, hu}, // agent first, then host: the order every verifier demands
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}, nil
}

// Issue certifies the key of csrPEM for the identity agentID. peerUID is the uid the socket server authenticated (recorded
// in the journal). Every refusal is a *issuerwire.Refusal; anything else is an internal error the server maps to
// internal_error without a message.
func (s *Service) Issue(ctx context.Context, peerUID uint32, agentID, csrPEM string) (Issued, error) {
	if slices.Contains(s.cfg.RenewUIDs, peerUID) {
		return Issued{}, refuse(issuerwire.CodeOpNotAllowed) // the gateway renews; it does not enroll
	}
	if !agentident.IsUUID(agentID) {
		return Issued{}, refuse(issuerwire.CodeInvalidRequest)
	}
	pub, fp, err := ParseCSR(csrPEM)
	if err != nil {
		return Issued{}, err
	}
	var out Issued
	// A serial collision among 2^128 values is not expected; one retry covers the impossible without a loop.
	for attempt := 0; attempt < 2; attempt++ {
		out, err = s.issueOnce(ctx, peerUID, agentID, pub, fp)
		if !errors.Is(err, ErrSerialConflict) {
			break
		}
	}
	return out, err
}

// validity returns the issuing time and the certificate's span, never past the CA's own NotAfter.
func (s *Service) validity() (now, notBefore, notAfter time.Time, err error) {
	now = s.cfg.Now().UTC().Truncate(time.Second)
	notBefore = now.Add(-agentident.NotBeforeSkew)
	notAfter = notBefore.Add(s.cfg.Validity)
	caCert := s.ca.Cert()
	if now.Before(caCert.NotBefore) || !now.Before(caCert.NotAfter) {
		return now, notBefore, notAfter, errors.New("issuer: the CA certificate is not valid now")
	}
	if notAfter.After(caCert.NotAfter) {
		// A certificate never outlives its CA. If too little CA life is left to be useful, refuse rather than shorten silently.
		notAfter = caCert.NotAfter
		if notAfter.Sub(notBefore) < agentident.MinValidity {
			return now, notBefore, notAfter, errors.New("issuer: the CA certificate expires too soon to issue")
		}
	}
	return now, notBefore, notAfter, nil
}

func (s *Service) issueOnce(ctx context.Context, peerUID uint32, agentID string, pub *ecdsa.PublicKey, fp string) (Issued, error) {
	n, err := cakey.RandomSerial()
	if err != nil {
		return Issued{}, err
	}
	now, notBefore, notAfter, err := s.validity()
	if err != nil {
		return Issued{}, err
	}
	var out Issued
	err = s.st.InTx(ctx, func(tx Tx) error {
		id, found, err := tx.Identity(ctx, agentID)
		if err != nil {
			return err
		}
		switch {
		case !found:
			return refuse(issuerwire.CodeAgentNotFound)
		case id.State != "active":
			return refuse(issuerwire.CodeIdentityRevoked)
		case id.HostState != "pending" && id.HostState != "active":
			return refuse(issuerwire.CodeHostNotEligible)
		case !slices.Contains(s.cfg.AllowedEnvs, id.HostEnv):
			return refuse(issuerwire.CodeEnvNotAllowed)
		}
		if !slices.Contains(s.cfg.DirectUIDs, peerUID) {
			b, ok, err := tx.Binding(ctx, agentID)
			switch {
			case err != nil:
				return err
			case !ok:
				return refuse(issuerwire.CodeNoApprovedEnrollment)
			case b.KeyFingerprint != fp:
				return refuse(issuerwire.CodeEnrollmentKeyMismatch)
			case b.Issued:
				return refuse(issuerwire.CodeEnrollmentIssued)
			}
		}
		out, err = s.mint(ctx, tx, peerUID, agentID, id.HostID, pub, fp, n.Bytes(), now, notBefore, notAfter, nil)
		return err
	})
	return out, mapStoreErr(err)
}

func mapStoreErr(err error) error {
	switch {
	case errors.Is(err, ErrKeyReused):
		return refuse(issuerwire.CodeKeyReused)
	case errors.Is(err, ErrIdentityState):
		return refuse(issuerwire.CodeIdentityRevoked)
	case errors.Is(err, ErrHostState):
		return refuse(issuerwire.CodeHostNotEligible)
	case errors.Is(err, ErrRenewalPredecessor):
		// The guard also covers an expired or not-later predecessor, so this is not necessarily a revocation (review L1).
		return refuse(issuerwire.CodeInternal)
	}
	return err
}

// mint builds, signs, self-checks and stores one certificate inside tx. renewedFrom is set for a renewal.
func (s *Service) mint(ctx context.Context, tx Tx, peerUID uint32, agentID, hostID string, pub *ecdsa.PublicKey, fp string, serialBytes []byte,
	now, notBefore, notAfter time.Time, renewedFrom *Ref) (Issued, error) {
	caCert := s.ca.Cert()
	tmpl, err := Template(agentID, hostID, serialBytes, notBefore, notAfter)
	if err != nil {
		return Issued{}, err
	}
	der, err := s.ca.Sign(tmpl, pub)
	if err != nil {
		return Issued{}, fmt.Errorf("issuer: sign: %w", err)
	}
	// Self-check: what was just signed must be exactly what every verifier demands, and chain to this CA, or it is never stored.
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return Issued{}, fmt.Errorf("issuer: parse own certificate: %w", err)
	}
	ident, err := agentident.CheckProfile(leaf)
	if err != nil || ident.AgentID != agentID || ident.HostID != hostID || ident.KeyFingerprint != fp {
		return Issued{}, errors.New("issuer: the issued certificate does not match the profile")
	}
	if err := leaf.CheckSignatureFrom(caCert); err != nil {
		return Issued{}, errors.New("issuer: the issued certificate does not chain to the CA")
	}
	sum := sha256.Sum256(der)
	rec := Record{IssuerKeyID: s.ca.IssuerKeyID(), Serial: ident.Serial, AgentID: agentID, HostID: hostID, KeyFingerprint: fp,
		CertSHA256: "sha256:" + hex.EncodeToString(sum[:]), NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		IssuedAt: now, CertDER: der, PeerUID: peerUID, RenewedFrom: renewedFrom}
	if err := tx.Insert(ctx, rec); err != nil {
		return Issued{}, err
	}
	return Issued{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), ChainPEM: s.ca.CertPEM(),
		Serial: ident.Serial, IssuerKeyID: rec.IssuerKeyID, NotBefore: rec.NotBefore, NotAfter: rec.NotAfter}, nil
}

var (
	serialRE    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	issuerKeyRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Renew certifies the SAME key again for the agent that presented the certificate (certIssuerKeyID, certSerial) on its mTLS session
// (NEXT-027). The caller (the gateway) has verified that session; the issuer does not trust that: in ONE transaction with the insert it checks that
// the serial exists, belongs to agentID, is not revoked and not expired, that its identity is active and its host eligible and in an allowed
// environment, that the request's key is the certificate's key (proof of possession by the CSR signature), that the certificate is at least half
// through its life (so renewal cannot be spun in a loop) and that it was not already renewed. A repeated request for an already renewed
// certificate is answered with the same successor (a lost reply costs nothing and the chain does not branch). Only a renewal peer uid may call it.
func (s *Service) Renew(ctx context.Context, peerUID uint32, agentID, csrPEM, certIssuerKeyID, certSerial string) (Issued, error) {
	if !slices.Contains(s.cfg.RenewUIDs, peerUID) {
		return Issued{}, refuse(issuerwire.CodeOpNotAllowed)
	}
	if !agentident.IsUUID(agentID) || !serialRE.MatchString(certSerial) || !issuerKeyRE.MatchString(certIssuerKeyID) {
		return Issued{}, refuse(issuerwire.CodeInvalidRequest)
	}
	pub, fp, err := ParseCSR(csrPEM)
	if err != nil {
		return Issued{}, err
	}
	var out Issued
	// One retry covers a serial collision (impossible in practice) and a concurrent renewal that committed first (the re-read then returns it).
	for attempt := 0; attempt < 2; attempt++ {
		out, err = s.renewOnce(ctx, peerUID, agentID, pub, fp, certIssuerKeyID, certSerial)
		if !errors.Is(err, ErrSerialConflict) && !errors.Is(err, ErrRenewalRace) {
			break
		}
	}
	if errors.Is(err, ErrRenewalRace) {
		return Issued{}, errors.New("issuer: renewal race did not settle")
	}
	return out, err
}

func (s *Service) renewOnce(ctx context.Context, peerUID uint32, agentID string, pub *ecdsa.PublicKey, fp, certIssuerKeyID, certSerial string) (Issued, error) {
	n, err := cakey.RandomSerial()
	if err != nil {
		return Issued{}, err
	}
	now, notBefore, notAfter, err := s.validity()
	if err != nil {
		return Issued{}, err
	}
	var out Issued
	err = s.st.InTx(ctx, func(tx Tx) error {
		t, found, err := tx.RenewTarget(ctx, certIssuerKeyID, certSerial)
		if err != nil {
			return err
		}
		// An unknown serial and the serial of ANOTHER agent look the same: no oracle for serials.
		if !found || t.AgentID != agentID {
			return refuse(issuerwire.CodeCertNotFound)
		}
		switch {
		case t.Revoked:
			return refuse(issuerwire.CodeCertRevoked)
		case t.IdentityState != "active":
			return refuse(issuerwire.CodeIdentityRevoked)
		case t.HostState != "pending" && t.HostState != "active" && t.HostState != "suspended":
			// A suspended host is not revoked: its agent keeps its certificate current so that resume finds a working identity. A retired host is refused.
			return refuse(issuerwire.CodeHostNotEligible)
		case !slices.Contains(s.cfg.AllowedEnvs, t.Env):
			return refuse(issuerwire.CodeEnvNotAllowed)
		case !now.Before(t.NotAfter):
			return refuse(issuerwire.CodeCertExpired)
		case t.KeyFingerprint != fp:
			return refuse(issuerwire.CodeRenewalKeyMismatch)
		}
		if sc, ok, err := tx.Successor(ctx, certIssuerKeyID, certSerial); err != nil {
			return err
		} else if ok {
			// Already renewed: the same request (same key, which was just checked) gets the same certificate back while it is usable.
			if sc.Revoked {
				return refuse(issuerwire.CodeCertRevoked)
			}
			if !now.Before(sc.NotAfter) {
				return refuse(issuerwire.CodeCertExpired)
			}
			out = Issued{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sc.CertDER}), ChainPEM: s.ca.CertPEM(),
				Serial: sc.Serial, IssuerKeyID: sc.IssuerKeyID, NotBefore: sc.NotBefore, NotAfter: sc.NotAfter}
			return nil
		}
		if now.Sub(t.NotBefore)*2 < t.NotAfter.Sub(t.NotBefore) {
			return refuse(issuerwire.CodeRenewalTooEarly)
		}
		// Never sign a certificate the database guard would discard: the successor must end strictly after the predecessor (review L1).
		if !notAfter.After(t.NotAfter) {
			return refuse(issuerwire.CodeRenewalNotExtending)
		}
		out, err = s.mint(ctx, tx, peerUID, agentID, t.HostID, pub, fp, n.Bytes(), now, notBefore, notAfter, &Ref{IssuerKeyID: certIssuerKeyID, Serial: certSerial})
		return err
	})
	return out, mapStoreErr(err)
}
