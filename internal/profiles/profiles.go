// Package profiles implements the versioned profiles of the hub (NEXT-013c): the builtin
// "Linux Basic" profile as immutable published versions, read access to them, and the effective
// configuration of a host (each setting with the source it came from).
//
// MVP scope: only builtin profiles exist. There is no authoring (draft, publish, retire) yet, no
// host override, no group defaults and no suggested schedules; see docs/21-profiles.md. A profile
// grants nothing: its task references are pinned published task versions, and a task is shown
// runnable only if task.Availability says so and the host can take tasks at all.
package profiles

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Sources of a profile.
const (
	SourceBuiltin = "builtin"
	SourceCustom  = "custom"
)

// Source kinds of an effective setting.
const (
	SourceGlobalDefault = "global_default"
	SourceProfile       = "profile"
)

// Reasons a task of the effective configuration is not runnable.
const (
	ReasonHostNotActive = "host_not_active"
)

// GlobalDefaults are the hub-wide defaults the profile layer overrides.
var GlobalDefaults = struct {
	DiskWarnPercent, DiskCritPercent, LoadWarnPerCPU, ObservationTTLMinutes int
}{DiskWarnPercent: 85, DiskCritPercent: 95, LoadWarnPerCPU: 4, ObservationTTLMinutes: 120}

// Errors.
var (
	ErrNotFound  = errors.New("not found")
	ErrBadCursor = errors.New("invalid cursor")
	ErrIntegrity = errors.New("stored profile version failed its integrity check")
)

// BuiltinDriftError: an embedded builtin has the same slug and version as a stored one but a
// different digest. A release must bump the version; the hub refuses to start.
type BuiltinDriftError struct {
	Slug     string
	Version  int
	Stored   string
	Embedded string
}

func (e *BuiltinDriftError) Error() string {
	return fmt.Sprintf("builtin profile %s version %d differs from the stored one (stored %s, embedded %s): a release must bump the version",
		e.Slug, e.Version, e.Stored, e.Embedded)
}

// BuiltinSlugTakenError: a custom profile already uses the slug of a builtin that this release adds.
type BuiltinSlugTakenError struct{ Slug string }

func (e *BuiltinSlugTakenError) Error() string {
	return "a custom profile already uses the id of the builtin profile " + e.Slug
}

// Permanent reports whether err needs a human (as opposed to a database that is not ready).
func Permanent(err error) bool {
	var d *BuiltinDriftError
	var s *BuiltinSlugTakenError
	return errors.As(err, &d) || errors.As(err, &s) || errors.Is(err, ErrIntegrity)
}

// VersionRow is a stored profile version. ID is the value a host assignment names.
type VersionRow struct {
	ID          string
	Slug        string
	Source      string
	Retired     bool
	Version     int
	Name        string
	Digest      string
	Canonical   []byte
	PublishedBy string // empty for builtin
	PublishedAt time.Time
}

// Record is a row of profiles.
type Record struct {
	Slug      string
	Source    string
	CreatedAt time.Time
	RetiredAt *time.Time
}

// TaskInfo is the published task version a profile reference points to.
type TaskInfo struct {
	Slug    string
	Version int
	Name    string
	Digest  string
	Risk    string
	Actions []string
	// ActionRefs are "id@version" references of the steps; availability prefers them (see task.ActionRefsOf).
	ActionRefs []string
}

// HostInput is what the effective configuration of a host is computed from.
type HostInput struct {
	HostID    string
	State     string
	PolicyRev int64
	Profile   *VersionRow // nil: no profile assigned
}

// BuiltinData is a builtin version to store.
type BuiltinData struct {
	Slug      string
	Version   int
	Name      string
	Digest    string
	Canonical []byte
}

// SyncResult counts what a builtin sync did.
type SyncResult struct{ Inserted, Unchanged int }

// Store is the persistence; internal/store implements it.
type Store interface {
	// ListProfiles returns the latest published version of every profile after afterSlug.
	ListProfiles(ctx context.Context, afterSlug string, limit int, includeRetired bool) ([]VersionRow, error)
	GetProfile(ctx context.Context, slug string) (Record, []VersionRow, error)           // ErrNotFound
	GetProfileVersion(ctx context.Context, slug string, version int) (VersionRow, error) // ErrNotFound
	TaskVersionByDigest(ctx context.Context, digest string) (TaskInfo, error)            // ErrNotFound
	// HostInput returns the host when the visibility lets the caller read it; admin.ErrNotFound otherwise.
	HostInput(ctx context.Context, vis authz.Visibility, hostID string) (HostInput, error)
	// SyncBuiltins inserts the missing builtin versions in one transaction; *BuiltinDriftError and
	// *BuiltinSlugTakenError roll everything back.
	SyncBuiltinProfiles(ctx context.Context, defs []BuiltinData) (SyncResult, error)
}

// Config of the service.
type Config struct {
	// Builtins are the compiled embedded builtin profiles; their slugs are reserved.
	Builtins []*Definition
	// Simulator is the hard simulator switch (default off); it decides the runnable flag of a pinned task.
	Simulator task.SimulatorMode
}

// Service is the profile use-case layer.
type Service struct {
	st  Store
	cfg Config
	log *slog.Logger
}

// New builds the service.
func New(st Store, cfg Config, log *slog.Logger) *Service {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{st: st, cfg: cfg, log: log}
}

// SyncBuiltins stores the configured builtin versions (see catalog.Service.SyncBuiltins for the
// rules; it runs after the task sync because it pins builtin task versions).
func (s *Service) SyncBuiltins(ctx context.Context) (SyncResult, error) {
	defs := make([]BuiltinData, 0, len(s.cfg.Builtins))
	for _, d := range s.cfg.Builtins {
		defs = append(defs, BuiltinData{Slug: d.Slug, Version: d.Version, Name: d.Name, Digest: d.Digest, Canonical: d.Canonical})
	}
	return s.st.SyncBuiltinProfiles(ctx, defs)
}

// LoadBuiltins compiles the embedded documents against the compiled builtin tasks (whose
// digests the references are pinned to). A document that does not compile, a slug outside the
// reserved namespace, or a duplicate is a build defect and an error.
func LoadBuiltins(docs map[string][]byte, tasks []*task.Definition) ([]*Definition, error) {
	digests := make(map[string]string, len(tasks))
	for _, t := range tasks {
		digests[fmt.Sprintf("%s@%d", t.Task.Metadata.ID, t.Task.Metadata.Version)] = t.Digest
	}
	resolve := func(slug string, version int) (string, bool) {
		d, ok := digests[fmt.Sprintf("%s@%d", slug, version)]
		return d, ok
	}
	names := make([]string, 0, len(docs))
	for n := range docs {
		names = append(names, n)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	out := make([]*Definition, 0, len(docs))
	for _, n := range names {
		def, err := Compile(docs[n], resolve)
		if err != nil {
			return nil, fmt.Errorf("builtin profile %s: %w", n, err)
		}
		if !ReservedSlug(def.Slug) {
			return nil, fmt.Errorf("builtin profile %s: id %q is outside the reserved prefixes %v", n, def.Slug, ReservedPrefixes)
		}
		key := fmt.Sprintf("%s@%d", def.Slug, def.Version)
		if seen[key] {
			return nil, fmt.Errorf("builtin profile %s defines %s twice", n, key)
		}
		seen[key] = true
		out = append(out, def)
	}
	// Ascending versions per profile, whatever the file names sort to (see catalog.LoadBuiltins).
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Slug != out[j].Slug {
			return out[i].Slug < out[j].Slug
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

// ---- views ----

// TaskRefView is a pinned task version of a profile version.
type TaskRefView struct {
	Slug    string
	Version int
	Digest  string
}

// DefaultsView is Defaults with plain values; Has* tell which are set.
type DefaultsView struct {
	DiskWarnPercent, DiskCritPercent, LoadWarnPerCPU, ObservationTTLMinutes *int
}

// Summary is one catalog entry: the profile and its latest published version.
type Summary struct {
	Slug          string
	Source        string
	Name          string
	LatestVersion int
	Digest        string
	Retired       bool
	TaskCount     int
	PublishedAt   time.Time
}

// VersionSummary is one published version in the list of a profile.
type VersionSummary struct {
	ID          string
	Version     int
	Name        string
	Digest      string
	PublishedAt time.Time
}

// ProfileView is a profile with all its published versions, newest first.
type ProfileView struct {
	Slug      string
	Source    string
	Retired   bool
	RetiredAt *time.Time
	CreatedAt time.Time
	Versions  []VersionSummary
}

// VersionView is a published version with its typed content.
type VersionView struct {
	ID          string
	Slug        string
	Source      string
	Retired     bool
	Version     int
	Name        string
	Description string
	Digest      string
	Defaults    DefaultsView
	MaxRisk     string
	Tasks       []TaskRefView
	PublishedAt time.Time
	PublishedBy string
}

type canonView struct {
	Metadata struct {
		Description string `json:"description"`
	} `json:"metadata"`
	Defaults struct {
		DiskWarnPercent       *int `json:"disk_warn_percent"`
		DiskCritPercent       *int `json:"disk_crit_percent"`
		LoadWarnPerCPU        *int `json:"load_warn_per_cpu"`
		ObservationTTLMinutes *int `json:"observation_ttl_minutes"`
	} `json:"defaults"`
	Policy struct {
		MaxRisk string `json:"max_risk"`
	} `json:"policy"`
	Tasks []struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
		Digest  string `json:"digest"`
	} `json:"tasks"`
}

// verify checks the stored bytes against the stored digest and decodes them. A mismatch is
// ErrIntegrity and nothing is served.
func verify(r VersionRow) (canonView, error) {
	sum := sha256.Sum256(r.Canonical)
	want := "sha256:" + hex.EncodeToString(sum[:])
	var v canonView
	if len(r.Digest) != len(want) || subtle.ConstantTimeCompare([]byte(r.Digest), []byte(want)) != 1 {
		return v, ErrIntegrity
	}
	if err := json.Unmarshal(r.Canonical, &v); err != nil {
		return v, ErrIntegrity
	}
	return v, nil
}

func versionView(r VersionRow) (VersionView, error) {
	c, err := verify(r)
	if err != nil {
		return VersionView{}, err
	}
	out := VersionView{ID: r.ID, Slug: r.Slug, Source: r.Source, Retired: r.Retired, Version: r.Version, Name: r.Name,
		Description: c.Metadata.Description, Digest: r.Digest, MaxRisk: c.Policy.MaxRisk, PublishedAt: r.PublishedAt, PublishedBy: r.PublishedBy,
		Defaults: DefaultsView{DiskWarnPercent: c.Defaults.DiskWarnPercent, DiskCritPercent: c.Defaults.DiskCritPercent,
			LoadWarnPerCPU: c.Defaults.LoadWarnPerCPU, ObservationTTLMinutes: c.Defaults.ObservationTTLMinutes}}
	for _, t := range c.Tasks {
		out.Tasks = append(out.Tasks, TaskRefView{Slug: t.ID, Version: t.Version, Digest: t.Digest})
	}
	if out.Tasks == nil {
		out.Tasks = []TaskRefView{}
	}
	return out, nil
}

func encodeCursor(slug string) string { return base64.RawURLEncoding.EncodeToString([]byte(slug)) }

func decodeCursor(c string) (string, bool) {
	if c == "" {
		return "", true
	}
	if len(c) > 128 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c)
	if err != nil || !slugForm.Match(raw) {
		return "", false
	}
	return string(raw), true
}

// ListQuery selects a page of the catalog.
type ListQuery struct {
	IncludeRetired bool
	Cursor         string
	Limit          int
}

// List returns one page of profiles (latest version each) and the next cursor ("" on the last).
func (s *Service) List(ctx context.Context, q ListQuery) ([]Summary, string, error) {
	after, ok := decodeCursor(q.Cursor)
	if !ok {
		return nil, "", ErrBadCursor
	}
	limit := q.Limit
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.st.ListProfiles(ctx, after, limit+1, q.IncludeRetired)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(rows) > limit {
		rows = rows[:limit]
		next = encodeCursor(rows[limit-1].Slug)
	}
	out := make([]Summary, 0, len(rows))
	for _, r := range rows {
		v, err := versionView(r)
		if err != nil {
			return nil, "", err
		}
		out = append(out, Summary{Slug: r.Slug, Source: r.Source, Name: r.Name, LatestVersion: r.Version, Digest: r.Digest,
			Retired: r.Retired, TaskCount: len(v.Tasks), PublishedAt: r.PublishedAt})
	}
	return out, next, nil
}

// Get returns a profile with all its versions.
func (s *Service) Get(ctx context.Context, slug string) (ProfileView, error) {
	rec, rows, err := s.st.GetProfile(ctx, slug)
	if err != nil {
		return ProfileView{}, err
	}
	v := ProfileView{Slug: rec.Slug, Source: rec.Source, Retired: rec.RetiredAt != nil, RetiredAt: rec.RetiredAt, CreatedAt: rec.CreatedAt,
		Versions: make([]VersionSummary, 0, len(rows))}
	for _, r := range rows {
		v.Versions = append(v.Versions, VersionSummary{ID: r.ID, Version: r.Version, Name: r.Name, Digest: r.Digest, PublishedAt: r.PublishedAt})
	}
	return v, nil
}

// GetVersion returns one published version after checking its bytes against its digest.
func (s *Service) GetVersion(ctx context.Context, slug string, version int) (VersionView, error) {
	r, err := s.st.GetProfileVersion(ctx, slug, version)
	if err != nil {
		return VersionView{}, err
	}
	return versionView(r)
}

// ---- effective configuration ----

// Source says where a setting came from.
type Source struct {
	Kind           string // global_default | profile
	ProfileSlug    string // profile only
	ProfileVersion int    // profile only
}

// IntSetting is an integer setting with its source.
type IntSetting struct {
	Value  int
	Source Source
}

// StringSetting is a string setting with its source.
type StringSetting struct {
	Value  string
	Source Source
}

// ProfileRef names the assigned profile version.
type ProfileRef struct {
	VersionID string
	Slug      string
	Version   int
	Digest    string
	Retired   bool
}

// EffectiveTask is a profile task reference with what the catalog says about it.
type EffectiveTask struct {
	Slug     string
	Version  int
	Digest   string
	Name     string
	Risk     string
	Runnable bool
	Reason   string // empty when runnable
	// BlockedBy is "simulator_disabled" when the simulator switch is off and the task has a simulator action.
	BlockedBy string
}

// Settings of the effective configuration.
type Settings struct {
	DiskWarnPercent       IntSetting
	DiskCritPercent       IntSetting
	LoadWarnPerCPU        IntSetting
	ObservationTTLMinutes IntSetting
}

// Effective is the effective configuration of a host.
type Effective struct {
	HostID    string
	HostState string
	PolicyRev int64
	Profile   *ProfileRef
	Settings  Settings
	MaxRisk   StringSetting
	Tasks     []EffectiveTask
}

// Effective computes the configuration of a host the caller may read (admin.ErrNotFound
// otherwise): global defaults, overlaid by the pinned profile version. Host overrides and group
// defaults do not exist in the MVP. Tasks are the profile's pinned references; nothing becomes
// runnable through a profile: runnable needs an accepted adapter (task.Availability) and a host
// that is active.
func (s *Service) Effective(ctx context.Context, vis authz.Visibility, hostID string) (Effective, error) {
	in, err := s.st.HostInput(ctx, vis, hostID)
	if err != nil {
		return Effective{}, err
	}
	g := Source{Kind: SourceGlobalDefault}
	out := Effective{HostID: in.HostID, HostState: in.State, PolicyRev: in.PolicyRev, Tasks: []EffectiveTask{},
		Settings: Settings{
			DiskWarnPercent:       IntSetting{GlobalDefaults.DiskWarnPercent, g},
			DiskCritPercent:       IntSetting{GlobalDefaults.DiskCritPercent, g},
			LoadWarnPerCPU:        IntSetting{GlobalDefaults.LoadWarnPerCPU, g},
			ObservationTTLMinutes: IntSetting{GlobalDefaults.ObservationTTLMinutes, g},
		},
		MaxRisk: StringSetting{MaxRiskD0, g}}
	if in.Profile == nil {
		return out, nil
	}
	v, err := versionView(*in.Profile)
	if err != nil {
		return Effective{}, err
	}
	ps := Source{Kind: SourceProfile, ProfileSlug: v.Slug, ProfileVersion: v.Version}
	out.Profile = &ProfileRef{VersionID: v.ID, Slug: v.Slug, Version: v.Version, Digest: v.Digest, Retired: v.Retired}
	over := func(dst *IntSetting, p *int) {
		if p != nil {
			*dst = IntSetting{*p, ps}
		}
	}
	over(&out.Settings.DiskWarnPercent, v.Defaults.DiskWarnPercent)
	over(&out.Settings.DiskCritPercent, v.Defaults.DiskCritPercent)
	over(&out.Settings.LoadWarnPerCPU, v.Defaults.LoadWarnPerCPU)
	over(&out.Settings.ObservationTTLMinutes, v.Defaults.ObservationTTLMinutes)
	if v.MaxRisk != "" {
		out.MaxRisk = StringSetting{v.MaxRisk, ps}
	}
	for _, ref := range v.Tasks {
		ti, err := s.st.TaskVersionByDigest(ctx, ref.Digest)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return Effective{}, ErrIntegrity
			}
			return Effective{}, err
		}
		runnable, reason := task.AvailabilityFor(s.cfg.Simulator)(refsOrActions(ti))
		blockedBy := ""
		if reason == task.ReasonSimulatorDisabled {
			// The API keeps its reason vocabulary (additive-only contract): the switch is a separate field.
			reason, blockedBy = task.ReasonAdapterNotAccepted, task.ReasonSimulatorDisabled
		}
		if runnable && in.State != "active" {
			runnable, reason = false, ReasonHostNotActive
		}
		out.Tasks = append(out.Tasks, EffectiveTask{Slug: ref.Slug, Version: ref.Version, Digest: ref.Digest, Name: ti.Name, Risk: ti.Risk,
			Runnable: runnable, Reason: reason, BlockedBy: blockedBy})
	}
	return out, nil
}

// refsOrActions prefers the version-qualified references (a stored ids list cannot tell versions of one action apart).
func refsOrActions(ti TaskInfo) []string {
	if len(ti.ActionRefs) > 0 {
		return ti.ActionRefs
	}
	return ti.Actions
}
