// Package catalog is the task catalog of the hub (NEXT-014b): persistent Sakura Task v1
// definitions, drafts and immutable TaskVersions on top of the pure parser in internal/task.
//
// Lifecycle: import (a draft that compiled) -> validate (stateless, or the fresh result on
// read) -> publish (re-validated on the server inside the transaction, frozen as canonical
// bytes with their digest). A published version never changes. Builtin tasks are loaded by the
// hub at startup as published versions with no publisher. Nothing here executes anything:
// `runnable` only says whether every action of a version has an accepted adapter.
//
// Every mutation is rechecked inside its database transaction (the actor's revision, the
// permission, and for publish and retire a fresh password confirmation) and audited in that
// transaction (docs/15-permissions.md).
package catalog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Audit actions, mirrored by the CHECK constraint of migration 00008.
const (
	ActionImport      = "task.import"
	ActionDraftUpdate = "task.draft_update"
	ActionDraftDelete = "task.draft_delete"
	ActionPublish     = "task.publish"
	ActionRetire      = "task.retire"
)

// Limits.
const (
	MaxDraftsPerOwner = 50
	MaxQueryRunes     = 64
)

// Sources of a task.
const (
	SourceBuiltin = "builtin"
	SourceCustom  = "custom"
)

// Source formats of a draft.
const (
	FormatYAML = "yaml"
	FormatJSON = "json"
)

// Additional issue codes produced by this package (the parser's codes are in internal/task).
const (
	CodeReservedSlug      task.Code = "reserved_slug"
	CodeTaskRetired       task.Code = "task_retired"
	CodeVersionConflict   task.Code = "version_conflict"
	CodeVersionNotGreater task.Code = "version_not_greater"
	CodeInvalidSlug       task.Code = "invalid_slug"
)

// Errors. They map one to one to HTTP answers in internal/httpserver.
var (
	ErrNotFound          = errors.New("not found")
	ErrDraftChanged      = errors.New("the draft changed since it was read")
	ErrDraftLimit        = errors.New("too many drafts")
	ErrSlugReserved      = errors.New("the task id belongs to a builtin task")
	ErrTaskRetired       = errors.New("the task is retired")
	ErrVersionConflict   = errors.New("this version is already published with a different digest")
	ErrVersionNotGreater = errors.New("the version is not greater than the latest published version")
	ErrBuiltinImmutable  = errors.New("builtin tasks cannot be changed")
	// ErrIntegrity: a stored row does not match its own digest. It is never served.
	ErrIntegrity = errors.New("stored task version failed its integrity check")
)

// InvalidError is a document that does not compile (HTTP 422). Nothing was stored.
type InvalidError struct{ Issues []task.Issue }

func (e *InvalidError) Error() string {
	if len(e.Issues) == 0 {
		return "task: invalid"
	}
	return "task: " + e.Issues[0].String()
}

// BuiltinDriftError: an embedded builtin has the same slug and version as a stored one but a
// different digest. A release must bump the version; the hub refuses to start.
type BuiltinDriftError struct {
	Slug     string
	Version  int
	Stored   string
	Embedded string
}

func (e *BuiltinDriftError) Error() string {
	return fmt.Sprintf("builtin task %s version %d differs from the stored one (stored %s, embedded %s): a release must bump the version",
		e.Slug, e.Version, e.Stored, e.Embedded)
}

// BuiltinSlugTakenError: a custom task already uses the slug of a builtin that this release adds.
type BuiltinSlugTakenError struct{ Slug string }

func (e *BuiltinSlugTakenError) Error() string {
	return "a custom task already uses the id of the builtin task " + e.Slug
}

// Permanent reports whether err needs a human (as opposed to a database that is not ready).
func Permanent(err error) bool {
	var d *BuiltinDriftError
	var s *BuiltinSlugTakenError
	var i *InvalidError
	return errors.As(err, &d) || errors.As(err, &s) || errors.As(err, &i) || errors.Is(err, ErrIntegrity)
}

// TaskRecord is a row of tasks.
type TaskRecord struct {
	Slug      string
	Source    string
	CreatedBy string // empty for builtin
	CreatedAt time.Time
	RetiredAt *time.Time
	RetiredBy string
}

// VersionRow is a row of task_versions with its task. Canonical is nil in lists.
type VersionRow struct {
	Slug         string
	Source       string
	Retired      bool
	Version      int
	Name         string
	Digest       string
	Risk         string
	Capabilities []string
	Actions      []string
	// ActionRefs are the "id@version" references of the steps (computed from the canonical bytes by the store); availability uses them.
	ActionRefs  []string
	Canonical   []byte
	PublishedBy string // empty for builtin
	PublishedAt time.Time
}

// ListFilter selects catalog rows.
type ListFilter struct {
	Source         string // "", builtin or custom
	Risk           string // "", D0, D1, Z1, Z2
	Query          string // substring of slug or name, already escaped for LIKE by the caller of the store
	IncludeRetired bool
}

// DraftWrite is what a draft stores: the author's text and the summary of what it compiled to.
type DraftWrite struct {
	Format  string
	Source  string
	Slug    string
	Version int
	Name    string
	Digest  string
}

// Draft is a stored draft.
type Draft struct {
	ID        string
	OwnerID   string
	Revision  int64
	CreatedAt time.Time
	UpdatedAt time.Time
	DraftWrite
}

// PublishData is the frozen result of a server-side compile.
type PublishData struct {
	Slug         string
	Version      int
	Name         string
	Digest       string
	Canonical    []byte
	Risk         string
	Capabilities []string
	Actions      []string
}

// SyncResult counts what a builtin sync did.
type SyncResult struct{ Inserted, Unchanged int }

// Store is the persistence; internal/store implements it. Mutating methods run in one
// transaction: advisory lock, recheck of the actor (revision, permission, and for publish and
// retire a password confirmation inside the window), the change and the audit row.
type Store interface {
	ListCatalog(ctx context.Context, f ListFilter, afterSlug string, limit int) ([]VersionRow, error)
	GetTask(ctx context.Context, slug string) (TaskRecord, []VersionRow, error)   // ErrNotFound
	GetVersion(ctx context.Context, slug string, version int) (VersionRow, error) // ErrNotFound
	// Preflight reports, without writing, what publishing slug@version with digest would meet:
	// published=true when exactly this digest is already published (idempotent), otherwise one of
	// ErrSlugReserved, ErrTaskRetired, ErrVersionConflict, ErrVersionNotGreater, or nil.
	Preflight(ctx context.Context, slug string, version int, digest string) (published bool, err error)

	GetDraft(ctx context.Context, ownerID, id string) (Draft, error) // ErrNotFound for a missing or foreign draft
	ListDrafts(ctx context.Context, ownerID string) ([]Draft, error)
	CreateDraft(ctx context.Context, c admin.Check, d DraftWrite, ev auth.AuditEvent) (Draft, error)
	ReplaceDraft(ctx context.Context, c admin.Check, id string, revision int64, d DraftWrite, ev auth.AuditEvent) (Draft, error)
	DeleteDraft(ctx context.Context, c admin.Check, id string, ev auth.AuditEvent) error
	// PublishDraft freezes the draft's compile result as a new version (created=true) or, when the
	// same digest is already published, returns that version (created=false).
	PublishDraft(ctx context.Context, c admin.Check, id string, revision int64, d PublishData, ev auth.AuditEvent) (v VersionRow, created bool, err error)
	// Retire marks a custom task retired (idempotent); builtin: ErrBuiltinImmutable.
	Retire(ctx context.Context, c admin.Check, slug string, ev auth.AuditEvent) (TaskRecord, error)
	// SyncBuiltins inserts the builtin versions that are missing, all in one transaction;
	// *BuiltinDriftError, *BuiltinSlugTakenError roll everything back.
	SyncBuiltins(ctx context.Context, defs []PublishData) (SyncResult, error)
	RecordAudit(ctx context.Context, ev auth.AuditEvent) error
}

// Config of the service.
type Config struct {
	// ReauthWindow must match the administration service's.
	ReauthWindow time.Duration
	Now          func() time.Time
	// Builtins are the compiled embedded builtin tasks. Their slugs are reserved: no custom
	// task may use one, with or without a database row.
	Builtins []*task.Definition
	// Simulator is the hard simulator switch (default off): with it off a task with a simulator action is listed as not runnable with
	// the reason simulator_disabled.
	Simulator task.SimulatorMode
}

// Service is the catalog use-case layer.
type Service struct {
	st       Store
	comp     *task.Compiler
	cfg      Config
	log      *slog.Logger
	reserved map[string]struct{}
}

// New builds the service.
func New(st Store, comp *task.Compiler, cfg Config, log *slog.Logger) *Service {
	if cfg.ReauthWindow == 0 {
		cfg.ReauthWindow = admin.DefaultReauthWindow
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	res := make(map[string]struct{}, len(cfg.Builtins))
	for _, d := range cfg.Builtins {
		res[d.Task.Metadata.ID] = struct{}{}
	}
	return &Service{st: st, comp: comp, cfg: cfg, log: log, reserved: res}
}
