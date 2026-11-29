// Package settings implements the instance settings of the hub (NEXT-010): the instance
// name, the default time zone and the public URL. Reads are open to anyone who may read hosts
// somewhere; a change needs the global administration permission, a fresh password
// confirmation and an unchanged actor revision, all rechecked inside the same database
// transaction that writes the row and its audit event (docs/15-permissions.md).
//
// The public URL is a stored, validated display value. It is NOT the origin that the hub
// compares Origin headers and sets cookies against: that comes from the -public-origin flag,
// so editing the setting can never loosen CSRF or cookie handling.
package settings

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"

	_ "time/tzdata" // IANA names must validate the same on a minimal container image
)

// Limits, mirrored by the OpenAPI document and the CHECK constraints of migration 00005.
const (
	MaxNameRunes = 100
	MaxTimezone  = 64
	MaxPublicURL = 2048
	ActionUpdate = "settings.update"
	CodeConflict = "settings_conflict"
)

// ErrConflict is returned when the revision in a patch is not the stored one.
var ErrConflict = errors.New("settings changed since they were read")

// Settings is the singleton row.
type Settings struct {
	InstanceName string
	Timezone     string
	PublicURL    string // empty: not set
	Revision     int64
	UpdatedAt    time.Time
}

// Patch is a partial update against Revision. A nil field is left unchanged; an empty
// PublicURL clears it.
type Patch struct {
	Revision     int64
	InstanceName *string
	Timezone     *string
	PublicURL    *string
}

// Store is the persistence; internal/store implements it.
type Store interface {
	GetSettings(ctx context.Context) (Settings, error)
	// Update runs in one transaction: advisory lock, actor recheck (revision, rbac.manage,
	// password confirmation), the revision check (ErrConflict), Apply, the write and the audit row.
	// Nothing is written, and nothing audited, when the patch changes no value.
	UpdateSettings(ctx context.Context, c admin.Check, p Patch, ev auth.AuditEvent) (Settings, error)
	RecordAudit(ctx context.Context, ev auth.AuditEvent) error
}

// Config of the service.
type Config struct {
	ReauthWindow time.Duration
	Now          func() time.Time
}

// Service is the settings use-case layer.
type Service struct {
	st  Store
	cfg Config
	log *slog.Logger
}

// New builds the service. ReauthWindow must match the administration service's.
func New(st Store, cfg Config, log *slog.Logger) *Service {
	if cfg.ReauthWindow == 0 {
		cfg.ReauthWindow = admin.DefaultReauthWindow
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{st: st, cfg: cfg, log: log}
}

// Get returns the current settings.
func (s *Service) Get(ctx context.Context) (Settings, error) { return s.st.GetSettings(ctx) }

// Update validates and applies a patch on behalf of a. It returns the stored settings.
func (s *Service) Update(ctx context.Context, a admin.Actor, p Patch) (Settings, error) {
	norm, err := Validate(p)
	if err != nil {
		return Settings{}, s.fail(ctx, a, err)
	}
	now := s.cfg.Now().UTC()
	ev := auth.AuditEvent{OccurredAt: now, ActorUserID: a.UserID, Action: ActionUpdate, Result: auth.ResultSuccess,
		Code: "ok", ClientAddr: a.ClientAddr, RequestID: a.RequestID}
	c := admin.Check{Actor: a, Now: now, ReauthWindow: s.cfg.ReauthWindow}
	out, err := s.st.UpdateSettings(ctx, c, norm, ev)
	if err != nil {
		return Settings{}, s.fail(ctx, a, err)
	}
	return out, nil
}

// fail records a refused change (best effort; the refusal is returned unchanged).
func (s *Service) fail(ctx context.Context, a admin.Actor, err error) error {
	code := failureCode(err)
	if code == "" {
		return err
	}
	ev := auth.AuditEvent{OccurredAt: s.cfg.Now().UTC(), ActorUserID: a.UserID, Action: ActionUpdate, Result: auth.ResultFailure,
		Code: code, ClientAddr: a.ClientAddr, RequestID: a.RequestID}
	if aerr := s.st.RecordAudit(ctx, ev); aerr != nil {
		s.log.Error("audit write failed", "action", ActionUpdate, "code", code)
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
	case errors.Is(err, ErrConflict):
		return CodeConflict
	}
	return ""
}

var tzForm = regexp.MustCompile(`^[A-Za-z0-9_+/-]+$`)

// Validate checks every present field and returns the patch in its stored form (trimmed name,
// canonical URL). The error is an *admin.ValidationError naming the field.
func Validate(p Patch) (Patch, error) {
	bad := func(path, code, msg string) (Patch, error) {
		return Patch{}, &admin.ValidationError{Path: path, Code: code, Message: msg}
	}
	if p.Revision < 1 {
		return bad("revision", "revision", "the revision of the settings that were read is required")
	}
	if p.InstanceName == nil && p.Timezone == nil && p.PublicURL == nil {
		return bad("body", "empty", "at least one of instance_name, timezone and public_url is required")
	}
	out := Patch{Revision: p.Revision}
	if p.InstanceName != nil {
		n, err := NormalizeName(*p.InstanceName)
		if err != nil {
			return bad("instance_name", "instance_name", err.Error())
		}
		out.InstanceName = &n
	}
	if p.Timezone != nil {
		z, err := ValidateTimezone(*p.Timezone)
		if err != nil {
			return bad("timezone", "timezone", err.Error())
		}
		out.Timezone = &z
	}
	if p.PublicURL != nil {
		u, err := NormalizePublicURL(*p.PublicURL)
		if err != nil {
			return bad("public_url", "public_url", err.Error())
		}
		out.PublicURL = &u
	}
	return out, nil
}

// NormalizeName trims the instance name and refuses empty, over-long or control-character names.
func NormalizeName(s string) (string, error) {
	n := strings.TrimSpace(s)
	switch {
	case !utf8.ValidString(n):
		return "", errors.New("must be valid UTF-8")
	case n == "":
		return "", errors.New("must not be empty")
	case utf8.RuneCountInString(n) > MaxNameRunes:
		return "", fmt.Errorf("at most %d characters", MaxNameRunes)
	}
	for _, r := range n {
		if unicode.IsControl(r) {
			return "", errors.New("must not contain control characters")
		}
	}
	return n, nil
}

// ValidateTimezone accepts an IANA time zone name known to the embedded database. "Local" and
// the empty string are refused: the setting must mean the same on every host.
func ValidateTimezone(s string) (string, error) {
	if s == "" || len(s) > MaxTimezone || !tzForm.MatchString(s) || s == "Local" {
		return "", errors.New("must be an IANA time zone name such as Europe/Warsaw or UTC")
	}
	if _, err := time.LoadLocation(s); err != nil {
		return "", errors.New("unknown IANA time zone name")
	}
	return s, nil
}

// NormalizePublicURL validates the public URL: https, a host, no credentials, query or
// fragment. The scheme and host are lower-cased and one trailing slash of a bare host is
// dropped. The empty string clears the setting and is returned unchanged.
func NormalizePublicURL(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	if len(s) > MaxPublicURL {
		return "", fmt.Errorf("at most %d characters", MaxPublicURL)
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f || r > unicode.MaxASCII {
			return "", errors.New("must be ASCII without spaces (use the punycode form of an international host)")
		}
	}
	u, err := url.Parse(s)
	switch {
	case err != nil || u.Opaque != "":
		return "", errors.New("is not a valid URL")
	case !strings.EqualFold(u.Scheme, "https"):
		return "", errors.New("must start with https://")
	case u.Hostname() == "":
		return "", errors.New("must contain a host")
	case u.User != nil:
		return "", errors.New("must not contain credentials")
	case u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(s, "?#"):
		return "", errors.New("must not contain a query or fragment")
	case strings.Contains(s, "@"):
		return "", errors.New("must not contain credentials")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", errors.New("has an invalid port")
		}
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	return "https://" + strings.ToLower(u.Host) + path, nil
}

// Apply returns cur with p applied and the names of the fields whose value changed.
func Apply(cur Settings, p Patch) (Settings, []string) {
	var changed []string
	if p.InstanceName != nil && *p.InstanceName != cur.InstanceName {
		cur.InstanceName = *p.InstanceName
		changed = append(changed, "instance_name")
	}
	if p.Timezone != nil && *p.Timezone != cur.Timezone {
		cur.Timezone = *p.Timezone
		changed = append(changed, "timezone")
	}
	if p.PublicURL != nil && *p.PublicURL != cur.PublicURL {
		cur.PublicURL = *p.PublicURL
		changed = append(changed, "public_url")
	}
	return cur, changed
}
