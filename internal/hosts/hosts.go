// Package hosts implements the host registry of the hub (NEXT-013a): registering hosts,
// editing their metadata, tags and environment, the lifecycle (suspend, resume, retire) and the
// membership of hosts in host groups. A host row alone carries no agent identity and no access;
// 'active' becomes reachable only through enrollment, a later gate, so nothing here sets it.
//
// Every mutation is rechecked inside its database transaction (the actor's revision, the needed
// permission, a fresh password confirmation where required, and the actor's visibility of the
// host) and audited in the same transaction, so a mutation without an audit row cannot commit.
package hosts

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
)

// Errors. They map one to one to HTTP answers in internal/httpserver. Absent and invisible hosts
// are both admin.ErrNotFound.
var (
	ErrAliasTaken         = errors.New("host alias already taken")
	ErrPreconditionFailed = errors.New("host changed since it was read")
	ErrRetired            = errors.New("host is retired")
	ErrInvalidState       = errors.New("operation not allowed in the current host state")
	ErrProfileRetired     = errors.New("profile is retired")
)

// Limits.
const (
	MaxTags        = 16
	MaxDescription = 500
)

// DefaultProfileSlug is the profile a new host is assigned (its latest published version at
// creation time), when it is loaded and not retired.
const DefaultProfileSlug = "linux-basic"

// Environments and states.
const (
	EnvLab  = "lab"
	EnvProd = "prod"

	StatePending   = "pending"
	StateActive    = "active"
	StateSuspended = "suspended"
	StateRetired   = "retired"
)

// Reasons is the closed vocabulary for suspending or retiring a host. It is a code, not free
// text, so an audit row never carries pasted secrets or personal data.
var Reasons = []string{"maintenance", "investigation", "decommissioned", "replaced", "registered_in_error", "other"}

var (
	aliasRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	tagRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,31}$`)
	prefRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
)

// GroupRef names a group a host belongs to (only groups the reader may see).
type GroupRef struct{ ID, Name string }

// ProfileRef names the profile version pinned to a host.
type ProfileRef struct {
	VersionID string
	Slug      string
	Version   int
	Retired   bool // the profile was retired after the assignment; the assignment stays visible
}

// Host is the registry view of a host.
type Host struct {
	ID          string
	Alias       string
	Description string
	Env         string
	State       string
	StateReason string // empty unless suspended or retired
	Tags        []string
	Groups      []GroupRef
	Profile     *ProfileRef // nil: no profile assigned
	MetadataRev int64       // alias, description, tags
	PolicyRev   int64       // environment, state, group membership
	CreatedAt   time.Time
	UpdatedAt   time.Time
	RetiredAt   *time.Time
}

// FactsStaleAfter is the age of the last facts after which they are shown as stale. It is measured from the hub's clock at the time the
// result was stored (received_at), not from the agent's. Facts change rarely (a kernel update, a reboot), so a day is a deliberate
// choice, independent of the profile's observation_ttl_minutes (docs/dev/facts.md).
const FactsStaleAfter = 24 * time.Hour

// Facts are the last known facts of a host: those of its latest succeeded, complete linux.facts command.
// Collected is false (and every other field zero) when no such command has finished yet.
type Facts struct {
	HostID        string
	Collected     bool
	OSID          string
	OSVersion     string
	Kernel        string
	Arch          string
	UptimeSeconds int64
	BootID        string
	ObservedAt    time.Time // the agent's clock
	ReceivedAt    time.Time // the hub's clock
	Stale         bool
}

// Resources is the last known resource observation of a host (NEXT-030): that of its latest succeeded linux.resources command whose
// reading was stored (complete or partial). Collected is false (and every other field zero) when none exists. A nil pointer is a value
// the agent did not read; Status is "ok" (every value read) or "partial" (ErrorCode is the first reason).
type Resources struct {
	HostID    string
	Collected bool
	Status    string
	ErrorCode string

	MemTotalBytes, MemAvailableBytes, SwapTotalBytes, SwapUsedBytes *int64
	Load1Milli, Load5Milli, Load15Milli                             *int64
	CPUCount                                                        *int32
	CPUModel                                                        *string
	UptimeSeconds                                                   *int64
	DiskMaxUsedPercent, InodeMaxUsedPercent                         *int16
	DiskMaxUsedMount                                                *string
	DiskMountsCount                                                 *int32

	ObservedAt time.Time // the agent's clock
	ReceivedAt time.Time // the hub's clock; freshness is judged on it
	Stale      bool
	StaleAfter time.Duration // the TTL used: the host's effective observation_ttl_minutes
}

// StatusObs is the last linux.status observation of a host (NEXT-031). Collected is false (every other field zero) when none exists. A nil
// count is a value the agent could not determine; the matching *State says unsupported or unknown.
type StatusObs struct {
	Collected                                bool
	Status, ErrorCode                        string
	ServicesState, PkgManager, PackagesState string
	RebootState                              string
	ServicesRunning, PackagesInstalled       *int32
	ObservedAt, ReceivedAt                   time.Time
	Stale                                    bool
	StaleAfter                               time.Duration
}

// UpdatesObs is the last linux.updates.status observation of a host (NEXT-032), cache-only.
type UpdatesObs struct {
	Collected                        bool
	Status, ErrorCode, Source, State string
	Upgradable, Security             *int32
	CacheAgeSeconds                  *int64
	ObservedAt, ReceivedAt           time.Time
	Stale                            bool
	StaleAfter                       time.Duration
}

// HostStatusReport is both observations of one host.
type HostStatusReport struct {
	HostID  string
	System  StatusObs
	Updates UpdatesObs
}

// Rev is the pair of revisions a conditional request is checked against.
type Rev struct{ Metadata, Policy int64 }

// ETag is the strong entity tag of the host's revisions, e.g. "m3-p2".
func (r Rev) ETag() string {
	return `"m` + strconv.FormatInt(r.Metadata, 10) + "-p" + strconv.FormatInt(r.Policy, 10) + `"`
}

// Rev returns the revisions of h.
func (h Host) Rev() Rev { return Rev{Metadata: h.MetadataRev, Policy: h.PolicyRev} }

// ParseETag parses the value of an If-Match header. Only one exact strong tag is accepted
// (no list, no wildcard, no weak tag).
func ParseETag(v string) (Rev, bool) {
	if len(v) < 6 || len(v) > 48 || v[0] != '"' || v[len(v)-1] != '"' {
		return Rev{}, false
	}
	m, p, ok := strings.Cut(v[2:len(v)-1], "-p")
	if v[1] != 'm' || !ok {
		return Rev{}, false
	}
	mi, err1 := strconv.ParseInt(m, 10, 64)
	pi, err2 := strconv.ParseInt(p, 10, 64)
	if err1 != nil || err2 != nil || mi < 1 || pi < 1 || strconv.FormatInt(mi, 10) != m || strconv.FormatInt(pi, 10) != p {
		return Rev{}, false
	}
	return Rev{Metadata: mi, Policy: pi}, true
}

// Filter narrows a list. Empty fields do not filter. GroupID, when set, must be a group the caller
// may read, otherwise the page is empty (a filter must not reveal membership of an unreadable group).
type Filter struct {
	State, Env, Tag, AliasPrefix, GroupID string
	ExcludeRetired                        bool
}

// NewHost is a validated creation request.
type NewHost struct {
	Alias, AliasNorm, Description, Env string
	Tags                               []string
}

// Patch is a validated metadata change; nil fields are not changed.
type Patch struct {
	Alias, AliasNorm *string
	Description      *string
	Tags             *[]string
}

// Transition is a lifecycle change.
type Transition string

const (
	Suspend Transition = "suspend"
	Resume  Transition = "resume"
	Retire  Transition = "retire"
)

// Store is the persistence of the registry; internal/store implements it. Mutating methods run
// in one transaction: advisory lock, recheck, the change, revision bumps and the audit row.
type Store interface {
	ListHosts(ctx context.Context, vis authz.Visibility, f Filter, after admin.Cursor, limit int) ([]Host, error)
	GetHost(ctx context.Context, vis authz.Visibility, id string) (Host, error) // admin.ErrNotFound when absent or invisible
	// GetHostFacts returns the facts of a visible host (Collected false when there are none); admin.ErrNotFound when the host is absent or invisible.
	GetHostFacts(ctx context.Context, vis authz.Visibility, id string) (Facts, error)
	// GetHostResources returns the resource observation of a visible host (Collected false when there is none); admin.ErrNotFound when the host is absent or invisible.
	GetHostResources(ctx context.Context, vis authz.Visibility, id string) (Resources, error)
	// GetHostStatus returns the status and update observations of a visible host (each with Collected false when absent); admin.ErrNotFound when the host is absent or invisible.
	GetHostStatus(ctx context.Context, vis authz.Visibility, id string) (HostStatusReport, error)
	CreateHost(ctx context.Context, c admin.Check, n NewHost, ev auth.AuditEvent) (Host, error)
	UpdateHost(ctx context.Context, c admin.Check, id string, rev Rev, p Patch, ev auth.AuditEvent) (Host, error)
	SetEnv(ctx context.Context, c admin.Check, id string, rev Rev, env string, ev auth.AuditEvent) (Host, error)
	Transition(ctx context.Context, c admin.Check, id string, t Transition, reason string, ev auth.AuditEvent) (Host, error)
	SetMembership(ctx context.Context, c admin.Check, id, groupID string, add bool, ev auth.AuditEvent) (Host, error)
	// AssignProfile pins a published profile version to the host and bumps policy_rev, in one
	// transaction with the audit row. An unknown version is a *admin.ValidationError.
	AssignProfile(ctx context.Context, c admin.Check, id string, rev Rev, profileVersionID string, ev auth.AuditEvent) (Host, error)
	RecordAudit(ctx context.Context, ev auth.AuditEvent) error
}

// Config of the service.
type Config struct {
	ReauthWindow time.Duration // default admin.DefaultReauthWindow
	Now          func() time.Time
}

// Service is the registry use-case layer.
type Service struct {
	st  Store
	cfg Config
	log *slog.Logger
}

// New validates the configuration.
func New(st Store, cfg Config, log *slog.Logger) (*Service, error) {
	if cfg.ReauthWindow == 0 {
		cfg.ReauthWindow = admin.DefaultReauthWindow
	}
	if cfg.ReauthWindow < time.Minute || cfg.ReauthWindow > 15*time.Minute {
		return nil, errors.New("hosts: reauth window must be between 1 and 15 minutes")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{st: st, cfg: cfg, log: log}, nil
}

func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

func (s *Service) check(a admin.Actor) admin.Check {
	return admin.Check{Actor: a, Now: s.now(), ReauthWindow: s.cfg.ReauthWindow}
}

func (s *Service) event(a admin.Actor, action, hostID string, details map[string]string) auth.AuditEvent {
	d := map[string]string{}
	for k, v := range details {
		d[k] = v
	}
	if hostID != "" {
		d["host_id"] = hostID
	}
	return auth.AuditEvent{OccurredAt: s.now(), ActorUserID: a.UserID, Action: action, Result: auth.ResultSuccess,
		Code: "ok", ClientAddr: a.ClientAddr, RequestID: a.RequestID, Details: d}
}

// fail records a refused mutation. Best effort: the refusal itself is already returned to the
// caller, and an audit outage must not turn it into a different answer. Only a well-formed id
// and fixed codes are recorded, never request values.
func (s *Service) fail(ctx context.Context, a admin.Actor, action, hostID string, err error) error {
	if code := failureCode(err); code != "" {
		d := map[string]string{}
		if isUUIDText(hostID) {
			d["host_id"] = strings.ToLower(hostID)
		}
		ev := s.event(a, action, "", d)
		ev.Result, ev.Code = auth.ResultFailure, code
		if aerr := s.st.RecordAudit(ctx, ev); aerr != nil {
			s.log.Error("audit write failed", "action", action, "code", code)
		}
	}
	return err
}

func failureCode(err error) string {
	var den *admin.DeniedError
	var val *admin.ValidationError
	switch {
	case errors.As(err, &den):
		return den.Decision.Code
	case errors.As(err, &val):
		return "invalid_" + val.Code
	case errors.Is(err, admin.ErrReauthRequired):
		return authz.CodeReauthRequired
	case errors.Is(err, ErrAliasTaken):
		return "alias_taken"
	case errors.Is(err, ErrPreconditionFailed):
		return "precondition_failed"
	case errors.Is(err, ErrRetired):
		return "host_retired"
	case errors.Is(err, ErrInvalidState):
		return "invalid_state"
	case errors.Is(err, ErrProfileRetired):
		return "profile_retired"
	case errors.Is(err, admin.ErrNotFound), errors.Is(err, admin.ErrGroupNotFound):
		return "not_found"
	}
	return "" // infrastructure errors are logged by the caller, not audited as policy failures
}

func isUUIDText(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

func invalid(path, code, msg string) error {
	return &admin.ValidationError{Path: path, Code: code, Message: msg}
}

// NormalizeAlias validates a display alias (ASCII letters, digits, '.' and '-', 1-63 characters,
// starting with a letter or digit) and returns its lower-case form.
func NormalizeAlias(a string) (string, error) {
	if !aliasRE.MatchString(a) {
		return "", invalid("alias", "alias", "1-63 ASCII letters, digits, '.' or '-', starting with a letter or digit")
	}
	return strings.ToLower(a), nil
}

// ValidateDescription accepts valid UTF-8 of at most 500 characters without control characters.
func ValidateDescription(d string) error {
	if !utf8.ValidString(d) {
		return invalid("description", "description", "must be valid UTF-8")
	}
	if utf8.RuneCountInString(d) > MaxDescription {
		return invalid("description", "description", fmt.Sprintf("at most %d characters", MaxDescription))
	}
	for _, r := range d {
		if unicode.IsControl(r) {
			return invalid("description", "description", "control characters are not allowed")
		}
	}
	return nil
}

// NormalizeTags lower-cases, validates and de-duplicates tags (sorted). More than MaxTags distinct
// tags is refused.
func NormalizeTags(in []string) ([]string, error) {
	if len(in) > 4*MaxTags {
		return nil, invalid("tags", "too_many", fmt.Sprintf("at most %d tags", MaxTags))
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, t := range in {
		n := strings.ToLower(t)
		if !tagRE.MatchString(n) {
			return nil, invalid("tags", "tag", "1-32 characters: letters, digits, '_', '.' or '-', starting with a letter or digit")
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) > MaxTags {
		return nil, invalid("tags", "too_many", fmt.Sprintf("at most %d tags", MaxTags))
	}
	sort.Strings(out)
	return out, nil
}

// NormalizeTag validates one tag filter value.
func NormalizeTag(t string) (string, bool) {
	n := strings.ToLower(t)
	return n, tagRE.MatchString(n)
}

// NormalizePrefix validates an alias prefix filter (lower-cased).
func NormalizePrefix(q string) (string, bool) {
	n := strings.ToLower(q)
	return n, prefRE.MatchString(n)
}

// ValidEnv reports whether e is a known environment.
func ValidEnv(e string) bool { return e == EnvLab || e == EnvProd }

// ValidState reports whether s is a known state.
func ValidState(s string) bool {
	return s == StatePending || s == StateActive || s == StateSuspended || s == StateRetired
}

func validReason(r string) bool {
	for _, x := range Reasons {
		if r == x {
			return true
		}
	}
	return false
}

// List returns one page after the cursor under the visibility filter, which the store applies in
// SQL before ordering and paging (the caller asks for limit+1 rows to learn whether more follow).
func (s *Service) List(ctx context.Context, vis authz.Visibility, f Filter, after admin.Cursor, limit int) ([]Host, error) {
	return s.st.ListHosts(ctx, vis, f, after, limit)
}

// Get returns a visible host; a host outside vis is indistinguishable from a missing one.
func (s *Service) Get(ctx context.Context, vis authz.Visibility, id string) (Host, error) {
	return s.st.GetHost(ctx, vis, id)
}

// Facts returns the last known facts of a visible host, with their freshness judged at the service's clock. A host outside vis is
// indistinguishable from a missing one.
func (s *Service) Facts(ctx context.Context, vis authz.Visibility, id string) (Facts, error) {
	f, err := s.st.GetHostFacts(ctx, vis, id)
	if err != nil {
		return Facts{}, err
	}
	if f.Collected {
		f.Stale = s.cfg.Now().Sub(f.ReceivedAt) > FactsStaleAfter
	}
	return f, nil
}

// Resources returns the last resource observation of a visible host with its freshness judged at the service's clock against ttl (the
// host's effective observation_ttl_minutes, resolved by the caller). A host outside vis is indistinguishable from a missing one.
func (s *Service) Resources(ctx context.Context, vis authz.Visibility, id string, ttl time.Duration) (Resources, error) {
	r, err := s.st.GetHostResources(ctx, vis, id)
	if err != nil {
		return Resources{}, err
	}
	if r.Collected {
		r.StaleAfter = ttl
		r.Stale = s.cfg.Now().Sub(r.ReceivedAt) > ttl
	}
	return r, nil
}

// Status returns the status and update observations of a visible host with freshness judged at the service's clock against ttl.
func (s *Service) Status(ctx context.Context, vis authz.Visibility, id string, ttl time.Duration) (HostStatusReport, error) {
	r, err := s.st.GetHostStatus(ctx, vis, id)
	if err != nil {
		return HostStatusReport{}, err
	}
	now := s.cfg.Now()
	if r.System.Collected {
		r.System.StaleAfter, r.System.Stale = ttl, now.Sub(r.System.ReceivedAt) > ttl
	}
	if r.Updates.Collected {
		r.Updates.StaleAfter, r.Updates.Stale = ttl, now.Sub(r.Updates.ReceivedAt) > ttl
	}
	return r, nil
}

// Create registers a host in the 'pending' state, in no group. Needs enrollment.manage globally.
func (s *Service) Create(ctx context.Context, a admin.Actor, alias, description, env string, tags []string) (Host, error) {
	n := NewHost{Alias: alias, Description: description, Env: env}
	var err error
	if n.AliasNorm, err = NormalizeAlias(alias); err != nil {
		return Host{}, s.fail(ctx, a, "host.create", "", err)
	}
	if err = ValidateDescription(description); err != nil {
		return Host{}, s.fail(ctx, a, "host.create", "", err)
	}
	if !ValidEnv(env) {
		return Host{}, s.fail(ctx, a, "host.create", "", invalid("env", "env", "must be lab or prod"))
	}
	if n.Tags, err = NormalizeTags(tags); err != nil {
		return Host{}, s.fail(ctx, a, "host.create", "", err)
	}
	h, err := s.st.CreateHost(ctx, s.check(a), n, s.event(a, "host.create", "", nil))
	if err != nil {
		return Host{}, s.fail(ctx, a, "host.create", "", err)
	}
	return h, nil
}

// Update changes alias, description and/or the complete tag set, if rev is still current.
// Needs enrollment.manage globally; no password confirmation.
func (s *Service) Update(ctx context.Context, a admin.Actor, id string, rev Rev, alias, description *string, tags *[]string) (Host, error) {
	var p Patch
	if alias == nil && description == nil && tags == nil {
		return Host{}, s.fail(ctx, a, "host.update", id, invalid("body", "empty", "at least one of alias, description or tags"))
	}
	if alias != nil {
		n, err := NormalizeAlias(*alias)
		if err != nil {
			return Host{}, s.fail(ctx, a, "host.update", id, err)
		}
		p.Alias, p.AliasNorm = alias, &n
	}
	if description != nil {
		if err := ValidateDescription(*description); err != nil {
			return Host{}, s.fail(ctx, a, "host.update", id, err)
		}
		p.Description = description
	}
	if tags != nil {
		nt, err := NormalizeTags(*tags)
		if err != nil {
			return Host{}, s.fail(ctx, a, "host.update", id, err)
		}
		p.Tags = &nt
	}
	h, err := s.st.UpdateHost(ctx, s.check(a), id, rev, p, s.event(a, "host.update", id, nil))
	if err != nil {
		return Host{}, s.fail(ctx, a, "host.update", id, err)
	}
	return h, nil
}

// SetEnv changes the environment in either direction (prod to lab included). Needs
// enrollment.manage globally and a fresh password confirmation; bumps policy_rev.
func (s *Service) SetEnv(ctx context.Context, a admin.Actor, id string, rev Rev, env string) (Host, error) {
	if !ValidEnv(env) {
		return Host{}, s.fail(ctx, a, "host.env_change", id, invalid("env", "env", "must be lab or prod"))
	}
	h, err := s.st.SetEnv(ctx, s.check(a), id, rev, env, s.event(a, "host.env_change", id, nil))
	if err != nil {
		return Host{}, s.fail(ctx, a, "host.env_change", id, err)
	}
	return h, nil
}

// Suspend, Resume and Retire change the lifecycle state. Needs enrollment.manage globally and a
// fresh password confirmation. Suspend and retire need a reason code; retired is terminal.
func (s *Service) Suspend(ctx context.Context, a admin.Actor, id, reason string) (Host, error) {
	return s.transition(ctx, a, id, Suspend, reason, "host.suspend")
}

// Resume returns a suspended host to the state it was suspended from.
func (s *Service) Resume(ctx context.Context, a admin.Actor, id string) (Host, error) {
	return s.transition(ctx, a, id, Resume, "", "host.resume")
}

// Retire ends the host's life for good: no resurrection, no further change.
func (s *Service) Retire(ctx context.Context, a admin.Actor, id, reason string) (Host, error) {
	return s.transition(ctx, a, id, Retire, reason, "host.retire")
}

func (s *Service) transition(ctx context.Context, a admin.Actor, id string, t Transition, reason, action string) (Host, error) {
	if t != Resume && !validReason(reason) {
		return Host{}, s.fail(ctx, a, action, id, invalid("reason", "reason", "must be one of: "+strings.Join(Reasons, ", ")))
	}
	h, err := s.st.Transition(ctx, s.check(a), id, t, reason, s.event(a, action, id, nil))
	if err != nil {
		return Host{}, s.fail(ctx, a, action, id, err)
	}
	return h, nil
}

// AddToGroup and RemoveFromGroup change membership. They need rbac.manage globally and a fresh
// password confirmation, because membership changes who can see and act on the host. Each real
// change bumps the group's revision and the host's policy_rev in the same transaction; adding an
// existing member is a no-op that writes nothing.
func (s *Service) AddToGroup(ctx context.Context, a admin.Actor, id, groupID string) (Host, error) {
	h, err := s.st.SetMembership(ctx, s.check(a), id, groupID, true, s.event(a, "host.group_add", id, map[string]string{"group_id": strings.ToLower(groupID)}))
	if err != nil {
		return Host{}, s.fail(ctx, a, "host.group_add", id, err)
	}
	return h, nil
}

// RemoveFromGroup is the inverse of AddToGroup; removing a non-member is admin.ErrNotFound.
func (s *Service) RemoveFromGroup(ctx context.Context, a admin.Actor, id, groupID string) (Host, error) {
	h, err := s.st.SetMembership(ctx, s.check(a), id, groupID, false, s.event(a, "host.group_remove", id, map[string]string{"group_id": strings.ToLower(groupID)}))
	if err != nil {
		return Host{}, s.fail(ctx, a, "host.group_remove", id, err)
	}
	return h, nil
}

// AssignProfile pins a published profile version to the host, if rev is still current. Needs
// policy.manage globally and a fresh password confirmation; bumps policy_rev. A retired host and
// a retired profile are refused. Publishing a newer profile version never moves a host: only this
// call does. Assigning the version already pinned writes nothing.
func (s *Service) AssignProfile(ctx context.Context, a admin.Actor, id string, rev Rev, profileVersionID string) (Host, error) {
	if !isUUIDText(profileVersionID) {
		return Host{}, s.fail(ctx, a, "host.profile_assign", id, invalid("profile_version_id", "profile_version", "must be the id of a published profile version"))
	}
	pv := strings.ToLower(profileVersionID)
	h, err := s.st.AssignProfile(ctx, s.check(a), id, rev, pv, s.event(a, "host.profile_assign", id, nil))
	if err != nil {
		return Host{}, s.fail(ctx, a, "host.profile_assign", id, err)
	}
	return h, nil
}
