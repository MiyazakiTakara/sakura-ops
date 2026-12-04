// Package revocation is the gateway's revocation lookup (NEXT-017a, for the gateway of NEXT-017b): it answers "may this verified
// certificate still be used" from PostgreSQL, which is the single source of truth, so every hub replica gives the same
// answer the moment a revocation commits. It implements agentident.RevocationChecker. It is gateway-side code: the agent
// must not link it (TestAgentLinksNoHubCode), and it is read-only (it works under the hub's role, which may SELECT identities and
// certificates).
//
// A certificate is usable only when ALL of this holds in the registry row for (issuer_key_id, serial): the row exists
// (a certificate the issuer's database never recorded is refused, whatever its signature says); it belongs to the agent id
// the caller presented (the SAN of the certificate, never a client-supplied field); the certificate is not revoked; its
// identity is active; its host is not retired; it has not expired. A suspended host is NOT revoked: the Result says so and the gateway
// decides (docs/13: freeze new tasks, keep the stream for diagnostics). Any lookup error is "deny".
//
// Caching policy (the only one): by default NONE, every call reads the database. An optional cache keeps only "good" answers,
// for at most CacheTTL (hard limit 30 s) and never past the certificate's expiry; a refusal is never cached. The maximum
// revocation latency of a replica is therefore CacheTTL (0 by default) plus the interval at which the gateway rechecks its open
// streams. A cached verdict is returned whole, including the host state and host id, so all of it can be up to CacheTTL old
// (production sets no cache: TTL 0). Raising CacheTTL is a conscious trade of latency for database load and must be documented where it is set.
package revocation

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
)

// MaxCacheTTL is the hard upper bound of the optional cache.
const MaxCacheTTL = 30 * time.Second

const maxCacheEntries = 4096

// Row is the registry state of one certificate, joined with its identity and host.
type Row struct {
	AgentID, HostID, KeyFingerprint string
	NotAfter                        time.Time
	CertRevokedAt                   *time.Time
	CertRevokedReason               string
	IdentityState                   string // active | revoked
	HostState                       string // pending | active | suspended | retired
}

// Source reads the registry. internal/store.Store implements it.
type Source interface {
	LookupAgentCertificate(ctx context.Context, issuerKeyID, serial string) (Row, bool, error)
}

// Status is the verdict of a lookup.
type Status string

// Verdicts. Good is the only one that allows a connection.
const (
	Good            Status = "good"
	Unknown         Status = "unknown"          // no such (issuer, serial) in the registry
	AgentMismatch   Status = "agent_mismatch"   // the certificate belongs to another agent than the one presented
	CertRevoked     Status = "cert_revoked"     // the certificate row is revoked
	IdentityRevoked Status = "identity_revoked" // the identity is revoked
	HostRetired     Status = "host_retired"     // the host is retired
	Expired         Status = "expired"          // not_after has passed (an open stream outliving its certificate)
)

// Result is the verdict with what the gateway may need to decide the rest.
type Result struct {
	Status    Status
	AgentID   string
	HostID    string
	HostState string
	NotAfter  time.Time
	Reason    string // revocation reason code, when revoked
}

// Allowed reports whether the verdict allows a connection.
func (r Result) Allowed() bool { return r.Status == Good }

// Options of the checker.
type Options struct {
	// CacheTTL: 0 (default) = no cache. At most MaxCacheTTL.
	CacheTTL time.Duration
	Now      func() time.Time
}

// Checker implements agentident.RevocationChecker over a Source.
type Checker struct {
	src  Source
	ttl  time.Duration
	now  func() time.Time
	mu   sync.Mutex
	good map[key]cached // key -> verdict and its validity
}

type key struct{ issuer, serial, agent string }

type cached struct {
	until time.Time
	res   Result // the whole verdict, so a hit equals a fresh answer (HostID included)
}

var _ agentident.RevocationChecker = (*Checker)(nil)

// New builds a Checker.
func New(src Source, o Options) (*Checker, error) {
	if src == nil {
		return nil, errors.New("revocation: a source is required")
	}
	if o.CacheTTL < 0 || o.CacheTTL > MaxCacheTTL {
		return nil, errors.New("revocation: CacheTTL must be between 0 and 30s")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Checker{src: src, ttl: o.CacheTTL, now: o.Now, good: map[key]cached{}}, nil
}

// MaxLatency is the longest a revocation can stay unnoticed by this checker itself (its cache TTL).
func (c *Checker) MaxLatency() time.Duration { return c.ttl }

// Lookup reads (or, within the TTL, remembers) the registry verdict for a verified certificate. The error is for
// logging; a caller must deny on any non-nil error.
func (c *Checker) Lookup(ctx context.Context, issuerKeyID, serial, agentID string) (Result, error) {
	k := key{issuerKeyID, serial, agentID}
	now := c.now()
	if c.ttl > 0 {
		c.mu.Lock()
		hit, ok := c.good[k]
		c.mu.Unlock()
		if ok && now.Before(hit.until) {
			return hit.res, nil
		}
	}
	row, found, err := c.src.LookupAgentCertificate(ctx, issuerKeyID, serial)
	if err != nil {
		return Result{}, err
	}
	res := verdict(row, found, agentID, now)
	if res.Status == Good && c.ttl > 0 {
		until := now.Add(c.ttl)
		if row.NotAfter.Before(until) {
			until = row.NotAfter
		}
		c.mu.Lock()
		if len(c.good) >= maxCacheEntries {
			c.good = map[key]cached{}
		}
		c.good[k] = cached{until: until, res: res}
		c.mu.Unlock()
	}
	return res, nil
}

func verdict(r Row, found bool, agentID string, now time.Time) Result {
	if !found {
		return Result{Status: Unknown}
	}
	res := Result{AgentID: r.AgentID, HostID: r.HostID, HostState: r.HostState, NotAfter: r.NotAfter}
	switch {
	case r.AgentID != agentID:
		res.Status = AgentMismatch
	case r.CertRevokedAt != nil:
		res.Status, res.Reason = CertRevoked, r.CertRevokedReason
	case r.IdentityState != "active":
		res.Status = IdentityRevoked
	case r.HostState == "retired":
		res.Status = HostRetired
	case !now.Before(r.NotAfter):
		res.Status = Expired
	default:
		res.Status = Good
	}
	return res
}

// IsRevoked implements agentident.RevocationChecker: true for every verdict except Good (and with the error, true, so a
// careless caller that ignores the error still denies).
func (c *Checker) IsRevoked(ctx context.Context, issuerKeyID, serial, agentID string) (bool, error) {
	res, err := c.Lookup(ctx, issuerKeyID, serial, agentID)
	if err != nil {
		return true, err
	}
	return !res.Allowed(), nil
}
