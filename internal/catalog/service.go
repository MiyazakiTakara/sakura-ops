package catalog

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// ReservedWord is a path segment of the API that a task id must not shadow (/api/v1/tasks/validate).
const ReservedWord = "validate"

// ReservedPrefixes is the namespace of the builtin tasks: a custom task id may not start with
// any of them (CHECK on tasks, and refused early here). Every embedded builtin id must start with
// one (unit test), so a release can never add a builtin that collides with a custom task.
var ReservedPrefixes = []string{"linux-", "agent-", "sakura-", "builtin-"}

var slugForm = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

// Validation is the result of validating a source text.
type Validation struct {
	OK         bool
	Reserved   bool // the id is in the reserved namespace (builtin id, prefix or API word)
	Issues     []task.Issue
	Definition *DefinitionView // set when OK
	def        *task.Definition
}

// slugReserved: builtin ids, the reserved prefixes and the API word.
func (s *Service) slugReserved(slug string) bool {
	if _, taken := s.reserved[slug]; taken || slug == ReservedWord {
		return true
	}
	for _, p := range ReservedPrefixes {
		if strings.HasPrefix(slug, p) {
			return true
		}
	}
	return false
}

func taskFormat(f string) (task.Format, bool) {
	switch f {
	case FormatYAML:
		return task.FormatYAML, true
	case FormatJSON:
		return task.FormatJSON, true
	}
	return 0, false
}

// Validate compiles a source text and applies the rules that need no database: the builtin
// namespace is reserved. It is stateless and writes nothing.
func (s *Service) Validate(format, source string) (Validation, error) {
	f, ok := taskFormat(format)
	if !ok {
		return Validation{Issues: []task.Issue{{Code: task.CodeUnknownFormat, Path: "/format", Message: "format must be yaml or json"}}}, nil
	}
	def, err := s.comp.Compile([]byte(source), f)
	if err != nil {
		var te *task.Error
		if errors.As(err, &te) {
			return Validation{Issues: te.Issues}, nil
		}
		return Validation{}, err
	}
	if s.slugReserved(def.Task.Metadata.ID) {
		return Validation{Reserved: true, Issues: []task.Issue{{Code: CodeReservedSlug, Path: "/metadata/id", Message: "this id belongs to a builtin task; builtin ids are reserved"}}}, nil
	}
	view, err := previewOf(s.cfg.Simulator, def)
	if err != nil {
		return Validation{}, err
	}
	return Validation{OK: true, Definition: &view, def: def}, nil
}

func (s *Service) check(a admin.Actor) admin.Check {
	return admin.Check{Actor: a, Now: s.cfg.Now().UTC(), ReauthWindow: s.cfg.ReauthWindow}
}

func (s *Service) event(a admin.Actor, action string, details map[string]string) auth.AuditEvent {
	return auth.AuditEvent{OccurredAt: s.cfg.Now().UTC(), ActorUserID: a.UserID, Action: action, Result: auth.ResultSuccess,
		Code: "ok", ClientAddr: a.ClientAddr, RequestID: a.RequestID, Details: details}
}

// fail records a refused mutation (best effort; the refusal is returned unchanged).
func (s *Service) fail(ctx context.Context, a admin.Actor, action string, details map[string]string, err error) error {
	code := failureCode(err)
	if code == "" {
		return err
	}
	ev := s.event(a, action, details)
	ev.Result, ev.Code = auth.ResultFailure, code
	if aerr := s.st.RecordAudit(ctx, ev); aerr != nil {
		s.log.Error("audit write failed", "action", action, "code", code)
	}
	return err
}

func failureCode(err error) string {
	var den *admin.DeniedError
	var inv *InvalidError
	switch {
	case errors.As(err, &den):
		return den.Decision.Code
	case errors.Is(err, admin.ErrReauthRequired):
		return authz.CodeReauthRequired
	case errors.As(err, &inv):
		return "invalid_task"
	case errors.Is(err, ErrDraftChanged):
		return "draft_conflict"
	case errors.Is(err, ErrDraftLimit):
		return "draft_limit"
	case errors.Is(err, ErrSlugReserved):
		return "slug_reserved"
	case errors.Is(err, ErrTaskRetired):
		return "task_retired"
	case errors.Is(err, ErrVersionConflict):
		return "version_conflict"
	case errors.Is(err, ErrVersionNotGreater):
		return "version_not_greater"
	case errors.Is(err, ErrBuiltinImmutable):
		return "builtin_immutable"
	case errors.Is(err, ErrNotFound):
		return "not_found"
	}
	return ""
}

func (s *Service) write(v Validation, format, source string) DraftWrite {
	d := v.def
	return DraftWrite{Format: format, Source: source, Slug: d.Task.Metadata.ID, Version: d.Task.Metadata.Version,
		Name: d.Task.Metadata.Name, Digest: d.Digest}
}

// ImportDraft stores a source text that compiles as a new draft of the actor. A source that
// does not compile is an *InvalidError and nothing is stored.
func (s *Service) ImportDraft(ctx context.Context, a admin.Actor, format, source string) (DraftView, error) {
	v, err := s.Validate(format, source)
	if err != nil {
		return DraftView{}, err
	}
	if v.Reserved {
		return DraftView{}, s.fail(ctx, a, ActionImport, nil, ErrSlugReserved)
	}
	if !v.OK {
		return DraftView{}, &InvalidError{Issues: v.Issues}
	}
	d := s.write(v, format, source)
	ev := s.event(a, ActionImport, map[string]string{"slug": d.Slug, "version": strconv.Itoa(d.Version), "digest": d.Digest})
	dr, err := s.st.CreateDraft(ctx, s.check(a), d, ev)
	if err != nil {
		return DraftView{}, s.fail(ctx, a, ActionImport, map[string]string{"slug": d.Slug}, err)
	}
	return s.viewDraft(ctx, dr)
}

// ReplaceDraft replaces the source of a draft of the actor; revision must be the one that was read.
func (s *Service) ReplaceDraft(ctx context.Context, a admin.Actor, id string, revision int64, format, source string) (DraftView, error) {
	v, err := s.Validate(format, source)
	if err != nil {
		return DraftView{}, err
	}
	if v.Reserved {
		return DraftView{}, s.fail(ctx, a, ActionDraftUpdate, map[string]string{"draft": id}, ErrSlugReserved)
	}
	if !v.OK {
		return DraftView{}, &InvalidError{Issues: v.Issues}
	}
	d := s.write(v, format, source)
	ev := s.event(a, ActionDraftUpdate, map[string]string{"draft": id, "slug": d.Slug, "version": strconv.Itoa(d.Version), "digest": d.Digest})
	dr, err := s.st.ReplaceDraft(ctx, s.check(a), id, revision, d, ev)
	if err != nil {
		return DraftView{}, s.fail(ctx, a, ActionDraftUpdate, map[string]string{"draft": id}, err)
	}
	return s.viewDraft(ctx, dr)
}

// DeleteDraft removes a draft of the actor for good.
func (s *Service) DeleteDraft(ctx context.Context, a admin.Actor, id string) error {
	ev := s.event(a, ActionDraftDelete, map[string]string{"draft": id})
	if err := s.st.DeleteDraft(ctx, s.check(a), id, ev); err != nil {
		return s.fail(ctx, a, ActionDraftDelete, map[string]string{"draft": id}, err)
	}
	return nil
}

// DraftView is a draft with a fresh validation against the current registry and catalog.
type DraftView struct {
	Draft
	Validation Validation
	// Published: exactly this digest is already a published version.
	Published bool
}

// GetDraft reads a draft of the owner and re-validates it now: the registry, the reserved
// namespace and the published versions may have changed since it was written.
func (s *Service) GetDraft(ctx context.Context, ownerID, id string) (DraftView, error) {
	d, err := s.st.GetDraft(ctx, ownerID, id)
	if err != nil {
		return DraftView{}, err
	}
	return s.viewDraft(ctx, d)
}

func (s *Service) viewDraft(ctx context.Context, d Draft) (DraftView, error) {
	v, err := s.Validate(d.Format, d.Source)
	if err != nil {
		return DraftView{}, err
	}
	out := DraftView{Draft: d, Validation: v}
	if !v.OK {
		return out, nil
	}
	published, perr := s.st.Preflight(ctx, d.Slug, d.Version, v.def.Digest)
	out.Published = published
	if perr != nil {
		issue, ok := preflightIssue(perr)
		if !ok {
			return DraftView{}, perr
		}
		out.Validation = Validation{Issues: []task.Issue{issue}}
	}
	return out, nil
}

func preflightIssue(err error) (task.Issue, bool) {
	switch {
	case errors.Is(err, ErrSlugReserved):
		return task.Issue{Code: CodeReservedSlug, Path: "/metadata/id", Message: "this id belongs to a builtin task; builtin ids are reserved"}, true
	case errors.Is(err, ErrTaskRetired):
		return task.Issue{Code: CodeTaskRetired, Path: "/metadata/id", Message: "this task is retired and takes no new version"}, true
	case errors.Is(err, ErrVersionConflict):
		return task.Issue{Code: CodeVersionConflict, Path: "/metadata/version", Message: "this version is already published with different content"}, true
	case errors.Is(err, ErrVersionNotGreater):
		return task.Issue{Code: CodeVersionNotGreater, Path: "/metadata/version", Message: "the version must be greater than the latest published version"}, true
	}
	return task.Issue{}, false
}

// ListDrafts returns the owner's drafts, newest first (at most MaxDraftsPerOwner).
func (s *Service) ListDrafts(ctx context.Context, ownerID string) ([]Draft, error) {
	return s.st.ListDrafts(ctx, ownerID)
}

// Publish freezes a draft of the actor as an immutable version. The source is compiled again
// here, on the server, whatever the client saw; revision must be the draft revision the
// client reviewed. Publishing the digest that is already published returns that version.
func (s *Service) Publish(ctx context.Context, a admin.Actor, id string, revision int64) (VersionView, bool, error) {
	d, err := s.st.GetDraft(ctx, a.UserID, id)
	if err != nil {
		return VersionView{}, false, err
	}
	details := map[string]string{"draft": id, "slug": d.Slug, "version": strconv.Itoa(d.Version)}
	if d.Revision != revision {
		return VersionView{}, false, s.fail(ctx, a, ActionPublish, details, ErrDraftChanged)
	}
	v, err := s.Validate(d.Format, d.Source)
	if err != nil {
		return VersionView{}, false, err
	}
	if !v.OK {
		return VersionView{}, false, s.fail(ctx, a, ActionPublish, details, &InvalidError{Issues: v.Issues})
	}
	def := v.def
	pd := PublishData{Slug: def.Task.Metadata.ID, Version: def.Task.Metadata.Version, Name: def.Task.Metadata.Name, Digest: def.Digest,
		Canonical: def.Canonical, Risk: string(def.Risk), Capabilities: def.Capabilities, Actions: def.Task.Actions()}
	ev := s.event(a, ActionPublish, map[string]string{"slug": pd.Slug, "version": strconv.Itoa(pd.Version), "digest": pd.Digest, "risk": pd.Risk})
	row, created, err := s.st.PublishDraft(ctx, s.check(a), id, revision, pd, ev)
	if err != nil {
		return VersionView{}, false, s.fail(ctx, a, ActionPublish, details, err)
	}
	view, err := versionView(s.cfg.Simulator, row)
	return view, created, err
}

// Retire marks a custom task retired: its versions stay readable, it takes no new version.
func (s *Service) Retire(ctx context.Context, a admin.Actor, slug string) (TaskRecord, error) {
	ev := s.event(a, ActionRetire, map[string]string{"slug": slug})
	rec, err := s.st.Retire(ctx, s.check(a), slug, ev)
	if err != nil {
		return TaskRecord{}, s.fail(ctx, a, ActionRetire, map[string]string{"slug": slug}, err)
	}
	return rec, nil
}

// CopyAsCustom creates a draft of the actor from a published version (builtin or custom) under
// a new task id. The copy is made on the JSON model, not on text: only metadata.id changes.
// Nothing is inherited besides the document: there are no approvals or grants to carry over.
func (s *Service) CopyAsCustom(ctx context.Context, a admin.Actor, slug string, version int, newSlug string) (DraftView, error) {
	row, err := s.st.GetVersion(ctx, slug, version)
	if err != nil {
		return DraftView{}, err
	}
	if !slugForm.MatchString(newSlug) {
		return DraftView{}, &InvalidError{Issues: []task.Issue{{Code: CodeInvalidSlug, Path: "/slug", Message: "must match ^[a-z][a-z0-9_-]{0,62}$"}}}
	}
	if s.slugReserved(newSlug) {
		return DraftView{}, s.fail(ctx, a, ActionImport, map[string]string{"slug": newSlug}, ErrSlugReserved)
	}
	if !digestMatches(row.Canonical, row.Digest) {
		return DraftView{}, ErrIntegrity
	}
	dec := json.NewDecoder(bytes.NewReader(row.Canonical))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return DraftView{}, ErrIntegrity
	}
	meta, ok := doc["metadata"].(map[string]any)
	if !ok {
		return DraftView{}, ErrIntegrity
	}
	meta["id"] = newSlug
	src, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return DraftView{}, err
	}
	v, err := s.Validate(FormatJSON, string(src))
	if err != nil {
		return DraftView{}, err
	}
	if !v.OK {
		return DraftView{}, &InvalidError{Issues: v.Issues}
	}
	d := s.write(v, FormatJSON, string(src))
	ev := s.event(a, ActionImport, map[string]string{"slug": d.Slug, "version": strconv.Itoa(d.Version), "digest": d.Digest,
		"copy_of": slug + "@" + strconv.Itoa(version)})
	dr, err := s.st.CreateDraft(ctx, s.check(a), d, ev)
	if err != nil {
		return DraftView{}, s.fail(ctx, a, ActionImport, map[string]string{"slug": d.Slug}, err)
	}
	return s.viewDraft(ctx, dr)
}

// ListQuery is the catalog query of the API.
type ListQuery struct {
	Source         string
	Risk           string
	Query          string
	IncludeRetired bool
	Cursor         string
	Limit          int
}

// ErrBadCursor and ErrBadQuery are refused list parameters (HTTP 400).
var (
	ErrBadCursor = errors.New("invalid cursor")
	ErrBadQuery  = errors.New("invalid query")
)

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

func likeEscape(q string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(q)
}

// List returns one page of the catalog (latest published version per task) and the cursor of
// the next page ("" on the last one).
func (s *Service) List(ctx context.Context, q ListQuery) ([]Summary, string, error) {
	after, ok := decodeCursor(q.Cursor)
	if !ok {
		return nil, "", ErrBadCursor
	}
	switch q.Source {
	case "", SourceBuiltin, SourceCustom:
	default:
		return nil, "", ErrBadQuery
	}
	switch q.Risk {
	case "", "D0", "D1", "Z1", "Z2":
	default:
		return nil, "", ErrBadQuery
	}
	if !utf8.ValidString(q.Query) || utf8.RuneCountInString(q.Query) > MaxQueryRunes {
		return nil, "", ErrBadQuery
	}
	for _, r := range q.Query {
		if r < ' ' || r == 0x7f {
			return nil, "", ErrBadQuery
		}
	}
	limit := q.Limit
	if limit < 1 || limit > 200 {
		limit = 50
	}
	rows, err := s.st.ListCatalog(ctx, ListFilter{Source: q.Source, Risk: q.Risk, Query: likeEscape(q.Query), IncludeRetired: q.IncludeRetired}, after, limit+1)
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
		out = append(out, Summary{Slug: r.Slug, Source: r.Source, Name: r.Name, LatestVersion: r.Version, Digest: r.Digest, Risk: r.Risk,
			Availability: availability(s.cfg.Simulator, refsOrActions(r)), Retired: r.Retired, PublishedAt: r.PublishedAt})
	}
	return out, next, nil
}

// GetTask returns a task with all its versions.
func (s *Service) GetTask(ctx context.Context, slug string) (TaskView, error) {
	rec, rows, err := s.st.GetTask(ctx, slug)
	if err != nil {
		return TaskView{}, err
	}
	v := TaskView{Slug: rec.Slug, Source: rec.Source, Retired: rec.RetiredAt != nil, RetiredAt: rec.RetiredAt, CreatedAt: rec.CreatedAt,
		Versions: make([]VersionSummary, 0, len(rows))}
	for _, r := range rows {
		v.Versions = append(v.Versions, VersionSummary{Version: r.Version, Name: r.Name, Digest: r.Digest, Risk: r.Risk,
			Capabilities: append([]string{}, r.Capabilities...), Availability: availability(s.cfg.Simulator, refsOrActions(r)), PublishedAt: r.PublishedAt, PublishedBy: r.PublishedBy})
	}
	return v, nil
}

// GetVersion returns the definition of one published version after checking the stored bytes
// against the stored digest. A mismatch is ErrIntegrity and nothing is served.
func (s *Service) GetVersion(ctx context.Context, slug string, version int) (VersionView, error) {
	r, err := s.st.GetVersion(ctx, slug, version)
	if err != nil {
		return VersionView{}, err
	}
	return versionView(s.cfg.Simulator, r)
}
