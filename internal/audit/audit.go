// Package audit is the read side of the audit trail (NEXT-019): scoped, redacted, cursor-paginated history of
// audit_events and the aggregated refused requests (audit_denied_buckets). Writes stay with the services that mutate
// state (same transaction); this package never writes except the explicit retention command (prune.go).
//
// Redaction is an allow-list applied on read, not a promise of the writers: only the typed detail keys below leave the
// service, each with a bounded charset, and the client address is reduced to its network.
package audit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Limits of the read API.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

var (
	// ErrBadCursor is a cursor that does not decode or belongs to another listing.
	ErrBadCursor = errors.New("audit: invalid cursor")
	// ErrBadQuery is a filter outside its documented shape.
	ErrBadQuery = errors.New("audit: invalid query")
)

// Actor is a user as shown in the history. Username is "" when the account no longer resolves.
type Actor struct{ ID, Username string }

// Event is one audit row as the API shows it.
type Event struct {
	Seq        int64
	OccurredAt time.Time
	Action     string
	Result     string
	Code       string
	Actor      *Actor
	Target     *Actor
	ClientNet  string
	RequestID  string
	Details    map[string]string
}

// Bucket is an aggregate of refused requests.
type Bucket struct {
	ID          int64
	BucketStart time.Time
	Kind        string // denial | suppressed
	Actor       *Actor
	ClientNet   string
	Action      string
	RouteKey    string
	Method      string
	Code        string
	Count       int64
	FirstAt     time.Time
	LastAt      time.Time
	RequestID   string
}

// Query filters the history. Zero values mean "no filter". Since is inclusive, Until exclusive.
type Query struct {
	ActionPrefix string
	Result       string
	ActorID      string
	TargetID     string
	HostID       string
	Since, Until time.Time
	Limit        int
	Cursor       string
}

// Page is one page of events; NextCursor is empty on the last page.
type Page struct {
	Items      []Event
	NextCursor string
}

// BucketQuery filters the aggregated denials.
type BucketQuery struct {
	ActorID      string
	Since, Until time.Time
	Limit        int
	Cursor       string
}

// BucketPage is one page of buckets.
type BucketPage struct {
	Items      []Bucket
	NextCursor string
}

// Store is the persistence the read service needs (internal/store implements it).
type Store interface {
	ListAudit(ctx context.Context, q Query, after *Position) ([]Event, error)
	ListDenied(ctx context.Context, q BucketQuery, after *Position) ([]Bucket, error)
}

// Position is a decoded cursor: the (time, id) of the last row of the previous page.
type Position struct {
	At time.Time
	ID int64
}

// Service reads the audit trail.
type Service struct{ st Store }

// New builds the service.
func New(st Store) *Service { return &Service{st: st} }

var (
	actionPrefixRE = regexp.MustCompile(`^[a-z_]{1,32}(\.[a-z_]{0,32})?$`)
	uuidRE         = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// Validate checks the shape of every filter (the store trusts it, and uses parameters anyway).
func (q *Query) Validate() error {
	if q.ActionPrefix != "" && !actionPrefixRE.MatchString(q.ActionPrefix) {
		return ErrBadQuery
	}
	if q.Result != "" && q.Result != "success" && q.Result != "failure" {
		return ErrBadQuery
	}
	for _, id := range []string{q.ActorID, q.TargetID, q.HostID} {
		if id != "" && !uuidRE.MatchString(id) {
			return ErrBadQuery
		}
	}
	q.ActorID, q.TargetID, q.HostID = strings.ToLower(q.ActorID), strings.ToLower(q.TargetID), strings.ToLower(q.HostID)
	if !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until) {
		return ErrBadQuery
	}
	if q.Limit == 0 {
		q.Limit = DefaultLimit
	}
	if q.Limit < 1 || q.Limit > MaxLimit {
		return ErrBadQuery
	}
	return nil
}

// Validate checks the denied-bucket filters.
func (q *BucketQuery) Validate() error {
	if q.ActorID != "" {
		if !uuidRE.MatchString(q.ActorID) {
			return ErrBadQuery
		}
		q.ActorID = strings.ToLower(q.ActorID)
	}
	if !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until) {
		return ErrBadQuery
	}
	if q.Limit == 0 {
		q.Limit = DefaultLimit
	}
	if q.Limit < 1 || q.Limit > MaxLimit {
		return ErrBadQuery
	}
	return nil
}

// List returns one page, newest first, ordered by (occurred_at, seq) descending.
func (s *Service) List(ctx context.Context, q Query) (Page, error) {
	if err := q.Validate(); err != nil {
		return Page{}, err
	}
	pos, err := decodeCursor(q.Cursor, "e")
	if err != nil {
		return Page{}, err
	}
	rows, err := s.st.ListAudit(ctx, q, pos) // asks for Limit+1 rows
	if err != nil {
		return Page{}, err
	}
	var next string
	if len(rows) > q.Limit {
		rows = rows[:q.Limit]
		last := rows[len(rows)-1]
		next = encodeCursor("e", Position{At: last.OccurredAt, ID: last.Seq})
	}
	for i := range rows {
		rows[i].Details = RedactDetails(rows[i].Details)
		rows[i].ClientNet = NetOf(rows[i].ClientNet)
	}
	return Page{Items: rows, NextCursor: next}, nil
}

// ListDenied returns one page of aggregated refused requests, newest bucket first.
func (s *Service) ListDenied(ctx context.Context, q BucketQuery) (BucketPage, error) {
	if err := q.Validate(); err != nil {
		return BucketPage{}, err
	}
	pos, err := decodeCursor(q.Cursor, "d")
	if err != nil {
		return BucketPage{}, err
	}
	rows, err := s.st.ListDenied(ctx, q, pos)
	if err != nil {
		return BucketPage{}, err
	}
	var next string
	if len(rows) > q.Limit {
		rows = rows[:q.Limit]
		last := rows[len(rows)-1]
		next = encodeCursor("d", Position{At: last.BucketStart, ID: last.ID})
	}
	return BucketPage{Items: rows, NextCursor: next}, nil
}

type cursorDoc struct {
	K string `json:"k"`
	T int64  `json:"t"`
	I int64  `json:"i"`
}

func encodeCursor(kind string, p Position) string {
	b, _ := json.Marshal(cursorDoc{K: kind, T: p.At.UTC().UnixMicro(), I: p.ID})
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(c, kind string) (*Position, error) {
	if c == "" {
		return nil, nil
	}
	if len(c) > 128 {
		return nil, ErrBadCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return nil, ErrBadCursor
	}
	var d cursorDoc
	if err := json.Unmarshal(raw, &d); err != nil || d.K != kind || d.I < 0 {
		return nil, ErrBadCursor
	}
	return &Position{At: time.UnixMicro(d.T).UTC(), ID: d.I}, nil
}

// NetOf reduces a client address to its network: IPv4 /24, IPv6 /48, anything else (a name, "local", garbage) to
// "unknown" or "local". Already-truncated values ("a.b.c.0/24") pass through unchanged.
func NetOf(addr string) string {
	addr = strings.TrimSpace(addr)
	switch addr {
	case "":
		return ""
	case "local":
		return "local"
	}
	if p, err := netip.ParsePrefix(addr); err == nil {
		return truncate(p.Addr())
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return "unknown"
	}
	return truncate(a)
}

func truncate(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return "unknown"
	}
	return p.Masked().String()
}

// detailKeys is the allow-list of typed detail fields. Every value is bounded and restricted to a plain charset.
// Free text of the operator (host description, tags, user names typed into a form) is deliberately absent.
var detailKeys = map[string]struct{}{
	"role": {}, "effect": {}, "scope": {}, "permission": {}, "permissions": {}, "expires_in_days": {}, "method": {},
	"token_id": {}, "host_id": {}, "group_id": {}, "agent_id": {}, "from": {}, "to": {}, "reason": {}, "policy_rev": {},
	"metadata_rev": {}, "group_revision": {}, "env": {}, "profile": {}, "slug": {}, "version": {}, "digest": {}, "risk": {},
	"draft": {}, "copy_of": {}, "target_id": {}, "task": {}, "plan_digest": {}, "certificates_revoked": {},
	"freeze_reason": {}, "cause": {}, "count": {}, "cutoff": {}, "denied_count": {}, "denied_cutoff": {},
	"older_than_days": {}, "fields": {}, "alias": {}, "plan_id": {}, "run_id": {},
	// Enrollment (NEXT-023): ids, the mismatch counter, the state a closure came from, first or repeat delivery. NOT key_fingerprint: the
	// claimed key's fingerprint is what the operator must read from the host's console, so no read API may serve it.
	"enrollment_id": {}, "attempt_id": {}, "mismatches": {}, "from_state": {}, "delivery": {},
	// Certificate lifecycle (NEXT-027): the serial of the revoked certificate (public, 32 hex digits).
	"serial": {},
}

var detailValueRE = regexp.MustCompile(`^[A-Za-z0-9_.:@,/+=-]{0,128}$`)

// DetailKeys lists the allow-listed keys (sorted by the caller if it needs order); used by tests and documentation.
func DetailKeys() []string {
	out := make([]string, 0, len(detailKeys))
	for k := range detailKeys {
		out = append(out, k)
	}
	return out
}

// RedactDetails keeps only allow-listed keys whose value has the plain shape, and drops values that look like a secret
// (token prefixes, long unbroken base64-ish strings that are not digests or uuids).
func RedactDetails(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if _, ok := detailKeys[k]; !ok || !detailValueRE.MatchString(v) || secretShaped(v) {
			continue
		}
		out[k] = v
	}
	return out
}

var longOpaqueRE = regexp.MustCompile(`^[A-Za-z0-9_-]{40,}$`)

func secretShaped(v string) bool {
	l := strings.ToLower(v)
	return strings.HasPrefix(l, "sot_") || strings.Contains(l, "password") || strings.Contains(l, "bearer") || longOpaqueRE.MatchString(v)
}
