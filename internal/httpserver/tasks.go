package httpserver

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// maxTaskBody bounds the body of the endpoints that carry a task source: 64 KiB of source can
// grow to six times that when every byte is a JSON \u00XX escape, plus a small envelope.
const maxTaskBody = 6*task.MaxInputBytes + 1<<10

var (
	taskSlugRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
	draftTagRe = regexp.MustCompile(`^"d([0-9]{1,18})"$`)
)

// registerTasks declares the task catalog routes (NEXT-014b). Reads need host.read somewhere
// (the catalog is installation-wide); validate, drafts and copy need task.write; publish and
// retire need task.publish globally and a fresh password confirmation. Mutations are session
// only (no WithToken) and every one rechecks its permission inside its transaction.
func (s *server) registerTasks(mux *http.ServeMux) {
	read := Needs(authz.HostRead).InAnyScope().NeedsTaskService().WithToken()
	write := Needs(authz.TaskWrite).NeedsTaskService()
	publish := Needs(authz.TaskPublish).WithReauth().NeedsTaskService()
	s.route(mux, "/api/v1/tasks", ep(http.MethodGet, read, s.listTasks))
	s.route(mux, "/api/v1/tasks/validate", ep(http.MethodPost, write, s.validateTask))
	s.route(mux, "/api/v1/task-drafts",
		ep(http.MethodGet, write, s.listTaskDrafts),
		ep(http.MethodPost, write, s.importTaskDraft))
	s.route(mux, "/api/v1/task-drafts/{draft_id}",
		ep(http.MethodGet, write, s.getTaskDraft),
		ep(http.MethodPut, write, s.replaceTaskDraft),
		ep(http.MethodDelete, write, s.deleteTaskDraft))
	s.route(mux, "/api/v1/task-drafts/{draft_id}/publish", ep(http.MethodPost, publish, s.publishTaskDraft))
	s.route(mux, "/api/v1/tasks/{slug}", ep(http.MethodGet, read, s.getTask))
	s.route(mux, "/api/v1/tasks/{slug}/versions/{version}", ep(http.MethodGet, read, s.getTaskVersion))
	s.route(mux, "/api/v1/tasks/{slug}/versions/{version}/copy", ep(http.MethodPost, write, s.copyTaskVersion))
	s.route(mux, "/api/v1/tasks/{slug}/retire", ep(http.MethodPost, publish, s.retireTask))
}

// readJSONLimit is readJSON with the body limit of the endpoint; over it the answer is 413.
func readJSONLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json.")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.More() {
		err = errors.New("trailing data")
	}
	if err == nil {
		if _, terr := dec.Token(); terr != io.EOF {
			err = errors.New("trailing data")
		}
	}
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "The request body is too large.")
			return false
		}
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed request body.")
		return false
	}
	return true
}

func toAPIIssues(in []task.Issue) []apitypes.TaskIssue {
	out := make([]apitypes.TaskIssue, 0, len(in))
	for _, i := range in {
		v := apitypes.TaskIssue{Code: string(i.Code), Path: i.Path, Message: i.Message}
		if i.Line > 0 {
			l, c := i.Line, i.Column
			v.Line, v.Column = &l, &c
		}
		out = append(out, v)
	}
	return out
}

func toAPIAvailability(a catalog.Availability) apitypes.TaskAvailability {
	out := apitypes.TaskAvailability{Runnable: a.Runnable}
	if a.Reason != "" {
		r := apitypes.TaskAvailabilityReason(a.Reason)
		out.Reason = &r
	}
	if a.BlockedBy != "" {
		b := apitypes.TaskAvailabilityBlockedBy(a.BlockedBy)
		out.BlockedBy = &b
	}
	return out
}

func toAPIDefinition(d catalog.DefinitionView) apitypes.TaskDefinition {
	out := apitypes.TaskDefinition{Id: d.Slug, Version: d.Version, Name: d.Name, Digest: d.Digest, Risk: apitypes.TaskRisk(d.Risk),
		Capabilities: d.Capabilities, Availability: toAPIAvailability(d.Availability), Document: d.Document,
		Inputs: make([]apitypes.TaskInput, 0, len(d.Inputs)), Steps: make([]apitypes.TaskStep, 0, len(d.Steps))}
	if d.Description != "" {
		x := d.Description
		out.Description = &x
	}
	for _, in := range d.Inputs {
		v := apitypes.TaskInput{Name: in.Name, Type: apitypes.TaskInputType(in.Type), Label: in.Label, Required: in.Required}
		if in.HasDefault {
			v.Default = in.Default
		}
		if len(in.Enum) > 0 {
			e := in.Enum
			v.Enum = &e
		}
		out.Inputs = append(out.Inputs, v)
	}
	for _, st := range d.Steps {
		out.Steps = append(out.Steps, apitypes.TaskStep{Id: st.ID, Action: st.Action, Version: st.Version, Conditional: st.Conditional})
	}
	return out
}

func toAPIValidation(v catalog.Validation) apitypes.TaskValidation {
	out := apitypes.TaskValidation{Ok: v.OK, Issues: toAPIIssues(v.Issues)}
	if v.Definition != nil {
		d := toAPIDefinition(*v.Definition)
		out.Definition = &d
	}
	return out
}

func draftETag(rev int64) string { return `"d` + strconv.FormatInt(rev, 10) + `"` }

func toAPIDraftSummary(d catalog.Draft) apitypes.TaskDraftSummary {
	return apitypes.TaskDraftSummary{Id: d.ID, Format: apitypes.TaskDraftSummaryFormat(d.Format), Revision: d.Revision, Slug: d.Slug,
		Version: d.Version, Name: d.Name, Digest: d.Digest, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt}
}

func writeDraft(w http.ResponseWriter, status int, d catalog.DraftView) {
	out := apitypes.TaskDraft{Id: d.ID, Format: apitypes.TaskDraftFormat(d.Format), Revision: d.Revision, Slug: d.Slug, Version: d.Version,
		Name: d.Name, Digest: d.Digest, CreatedAt: d.CreatedAt, UpdatedAt: d.UpdatedAt, Source: d.Source, Published: d.Published,
		Validation: toAPIValidation(d.Validation)}
	w.Header().Set("ETag", draftETag(d.Revision))
	writeJSON(w, status, out)
}

func toAPIVersion(v catalog.VersionView) apitypes.TaskVersion {
	out := apitypes.TaskVersion{Slug: v.Slug, Source: apitypes.TaskVersionSource(v.Source), Retired: v.Retired, PublishedAt: v.PublishedAt,
		Definition: toAPIDefinition(v.DefinitionView)}
	if v.PublishedBy != "" {
		by := v.PublishedBy
		out.PublishedBy = &by
	}
	return out
}

func toAPITask(t catalog.TaskView) apitypes.Task {
	out := apitypes.Task{Slug: t.Slug, Source: apitypes.TaskSource(t.Source), Retired: t.Retired, RetiredAt: t.RetiredAt, CreatedAt: t.CreatedAt,
		Versions: make([]apitypes.TaskVersionSummary, 0, len(t.Versions))}
	for _, v := range t.Versions {
		x := apitypes.TaskVersionSummary{Version: v.Version, Name: v.Name, Digest: v.Digest, Risk: apitypes.TaskRisk(v.Risk), Capabilities: v.Capabilities,
			Availability: toAPIAvailability(v.Availability), PublishedAt: v.PublishedAt}
		if v.PublishedBy != "" {
			by := v.PublishedBy
			x.PublishedBy = &by
		}
		out.Versions = append(out.Versions, x)
	}
	return out
}

func (s *server) writeTaskError(w http.ResponseWriter, err error) {
	var inv *catalog.InvalidError
	switch {
	case errors.As(err, &inv):
		writeJSON(w, http.StatusUnprocessableEntity, apitypes.TaskInvalidError{Code: apitypes.TaskInvalidErrorCodeInvalidTask, Message: "The task is not valid.",
			RequestId: w.Header().Get("X-Request-ID"), Issues: toAPIIssues(inv.Issues)})
	case errors.Is(err, catalog.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
	case errors.Is(err, catalog.ErrDraftChanged):
		writeError(w, http.StatusPreconditionFailed, "precondition_failed", "The draft changed since it was read. Reload and try again.")
	case errors.Is(err, catalog.ErrDraftLimit):
		writeError(w, http.StatusConflict, "draft_limit", "Too many drafts. Delete one first.")
	case errors.Is(err, catalog.ErrSlugReserved):
		writeError(w, http.StatusConflict, "slug_reserved", "This task id belongs to a builtin task.")
	case errors.Is(err, catalog.ErrTaskRetired):
		writeError(w, http.StatusConflict, "task_retired", "The task is retired and takes no new version.")
	case errors.Is(err, catalog.ErrVersionConflict):
		writeError(w, http.StatusConflict, "version_conflict", "This version is already published with different content.")
	case errors.Is(err, catalog.ErrVersionNotGreater):
		writeError(w, http.StatusConflict, "version_not_greater", "The version must be greater than the latest published version.")
	case errors.Is(err, catalog.ErrBuiltinImmutable):
		writeError(w, http.StatusConflict, "builtin_immutable", "Builtin tasks cannot be changed.")
	case errors.Is(err, catalog.ErrBadCursor):
		writeError(w, http.StatusBadRequest, "bad_cursor", "Invalid cursor.")
	case errors.Is(err, catalog.ErrBadQuery):
		writeError(w, http.StatusBadRequest, "bad_request", "Invalid filter.")
	case errors.Is(err, catalog.ErrIntegrity):
		s.log.Error("stored task version failed its integrity check", "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "integrity_error", "The stored task failed its integrity check.")
	default:
		s.writeAdminError(w, err)
	}
}

func (s *server) listTasks(w http.ResponseWriter, r *http.Request, p *principal) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed query string.")
		return
	}
	limit := 50
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 200.")
			return
		}
		limit = n
	}
	inc := false
	if v := q.Get("include_retired"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "include_retired must be true or false.")
			return
		}
		inc = b
	}
	rows, next, err := s.tasks.List(r.Context(), catalog.ListQuery{Source: q.Get("source"), Risk: q.Get("risk"), Query: q.Get("q"),
		IncludeRetired: inc, Cursor: q.Get("cursor"), Limit: limit})
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	out := apitypes.TaskCatalogPage{Items: make([]apitypes.TaskCatalogItem, 0, len(rows))}
	for _, v := range rows {
		out.Items = append(out.Items, apitypes.TaskCatalogItem{Slug: v.Slug, Source: apitypes.TaskCatalogItemSource(v.Source), Name: v.Name,
			LatestVersion: v.LatestVersion, Digest: v.Digest, Risk: apitypes.TaskRisk(v.Risk), Availability: toAPIAvailability(v.Availability),
			Retired: v.Retired, PublishedAt: v.PublishedAt})
	}
	if next != "" {
		out.NextCursor = &next
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) validateTask(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.ValidateTaskRequest
	if !readJSONLimit(w, r, &req, maxTaskBody) {
		return
	}
	v, err := s.tasks.Validate(string(req.Format), req.Source)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPIValidation(v))
}

func (s *server) listTaskDrafts(w http.ResponseWriter, r *http.Request, p *principal) {
	rows, err := s.tasks.ListDrafts(r.Context(), p.userID())
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	out := apitypes.TaskDraftList{Items: make([]apitypes.TaskDraftSummary, 0, len(rows))}
	for _, d := range rows {
		out.Items = append(out.Items, toAPIDraftSummary(d))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) importTaskDraft(w http.ResponseWriter, r *http.Request, p *principal) {
	var req apitypes.ValidateTaskRequest
	if !readJSONLimit(w, r, &req, maxTaskBody) {
		return
	}
	d, err := s.tasks.ImportDraft(r.Context(), s.actor(r, p, w), string(req.Format), req.Source)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	writeDraft(w, http.StatusCreated, d)
}

func draftParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("draft_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return "", false
	}
	return id, true
}

// draftIfMatch requires exactly one strong tag "d<revision>": 428 when absent, 400 when malformed.
func draftIfMatch(w http.ResponseWriter, r *http.Request) (int64, bool) {
	v := r.Header.Values("If-Match")
	if len(v) == 0 {
		writeError(w, http.StatusPreconditionRequired, "precondition_required", "If-Match with the draft's ETag is required.")
		return 0, false
	}
	m := draftTagRe.FindStringSubmatch(v[0])
	if len(v) > 1 || m == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed If-Match.")
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n < 1 {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed If-Match.")
		return 0, false
	}
	return n, true
}

func (s *server) getTaskDraft(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := draftParam(w, r)
	if !ok {
		return
	}
	d, err := s.tasks.GetDraft(r.Context(), p.userID(), id)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	writeDraft(w, http.StatusOK, d)
}

func (s *server) replaceTaskDraft(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := draftParam(w, r)
	if !ok {
		return
	}
	rev, ok := draftIfMatch(w, r)
	if !ok {
		return
	}
	var req apitypes.ValidateTaskRequest
	if !readJSONLimit(w, r, &req, maxTaskBody) {
		return
	}
	d, err := s.tasks.ReplaceDraft(r.Context(), s.actor(r, p, w), id, rev, string(req.Format), req.Source)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	writeDraft(w, http.StatusOK, d)
}

func (s *server) deleteTaskDraft(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := draftParam(w, r)
	if !ok {
		return
	}
	if err := s.tasks.DeleteDraft(r.Context(), s.actor(r, p, w), id); err != nil {
		s.writeTaskError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) publishTaskDraft(w http.ResponseWriter, r *http.Request, p *principal) {
	id, ok := draftParam(w, r)
	if !ok {
		return
	}
	rev, ok := draftIfMatch(w, r)
	if !ok {
		return
	}
	v, created, err := s.tasks.Publish(r.Context(), s.actor(r, p, w), id, rev)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	w.Header().Set("ETag", `"`+v.Digest+`"`)
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, toAPIVersion(v))
}

func slugParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	slug := r.PathValue("slug")
	if !taskSlugRe.MatchString(slug) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return "", false
	}
	return slug, true
}

func versionParam(w http.ResponseWriter, r *http.Request) (int, bool) {
	n, err := strconv.ParseUint(r.PathValue("version"), 10, 31)
	if err != nil || n < 1 || r.PathValue("version")[0] == '0' {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return 0, false
	}
	return int(n), true
}

func (s *server) getTask(w http.ResponseWriter, r *http.Request, p *principal) {
	slug, ok := slugParam(w, r)
	if !ok {
		return
	}
	t, err := s.tasks.GetTask(r.Context(), slug)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPITask(t))
}

func (s *server) getTaskVersion(w http.ResponseWriter, r *http.Request, p *principal) {
	slug, ok := slugParam(w, r)
	if !ok {
		return
	}
	n, ok := versionParam(w, r)
	if !ok {
		return
	}
	v, err := s.tasks.GetVersion(r.Context(), slug, n)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	w.Header().Set("ETag", `"`+v.Digest+`"`)
	writeJSON(w, http.StatusOK, toAPIVersion(v))
}

func (s *server) copyTaskVersion(w http.ResponseWriter, r *http.Request, p *principal) {
	slug, ok := slugParam(w, r)
	if !ok {
		return
	}
	n, ok := versionParam(w, r)
	if !ok {
		return
	}
	var req apitypes.CopyTaskRequest
	if !readJSONLimit(w, r, &req, maxAuthBody) {
		return
	}
	d, err := s.tasks.CopyAsCustom(r.Context(), s.actor(r, p, w), slug, n, req.Slug)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	writeDraft(w, http.StatusCreated, d)
}

func (s *server) retireTask(w http.ResponseWriter, r *http.Request, p *principal) {
	slug, ok := slugParam(w, r)
	if !ok {
		return
	}
	if _, err := s.tasks.Retire(r.Context(), s.actor(r, p, w), slug); err != nil {
		s.writeTaskError(w, err)
		return
	}
	t, err := s.tasks.GetTask(r.Context(), slug)
	if err != nil {
		s.writeTaskError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toAPITask(t))
}
