package httpserver

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/runs"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// registerRunBatch declares the batch-result routes of NEXT-034: the read-only retry and the sanitized export. Retry needs run.plan in
// some scope at the gate (and on every retried host inside plan creation, as for any plan); export is a read with the visibility of
// getRun. Session only, like every run route.
func (s *server) registerRunBatch(mux *http.ServeMux) {
	retry := Needs(authz.RunPlan).InAnyScope().NeedsPlanService().NeedsRunService()
	export := Needs(authz.HostRead).InAnyScope().NeedsPlanService().NeedsRunService().Hidden()
	s.route(mux, "/api/v1/runs/{run_id}/retry", ep(http.MethodPost, retry, s.retryRun))
	s.route(mux, "/api/v1/runs/{run_id}/export", ep(http.MethodGet, export, s.exportRun))
}

// retryRun runs the hosts of a finished read-only run that failed, were unknown or were blocked, as a NEW plan and a NEW run with the same
// task version and bound inputs. Everything a plan and a run need (permissions per host, recheck, capabilities, limits) is decided by the
// plan and run services exactly as for a run started by hand; nothing here relaxes it.
func (s *server) retryRun(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("run_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 {
		s.writeRunError(w, runs.ErrBadKey)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1024))
	if t := strings.TrimSpace(string(raw)); err != nil || (t != "" && t != "{}") {
		writeError(w, http.StatusBadRequest, "bad_request", "The body must be empty or {}.")
		return
	}
	ctx := r.Context()
	a := s.actor(r, p, w)
	run, err := s.runs.Get(ctx, p.subject(), id)
	if err != nil {
		s.writeRunError(w, err)
		return
	}
	pl, err := s.plans.Get(ctx, p.subject(), run.PlanID)
	if err != nil {
		s.writePlanError(w, err)
		return
	}
	details := map[string]string{"run_id": run.ID}
	refuse := func(status int, e *runs.RefusedError) {
		s.runs.Record(ctx, a, runs.ActionRetry, e.Code, details)
		writeError(w, status, e.Code, e.Message)
	}
	hostIDs := runs.RetryTargets(run)
	switch {
	case !runs.IsFinished(run.State):
		refuse(http.StatusConflict, runs.ErrRunNotFinished)
		return
	case pl.Risk != string(task.RiskD0):
		refuse(http.StatusUnprocessableEntity, runs.ErrNotReadOnly)
		return
	case len(hostIDs) == 0:
		refuse(http.StatusConflict, runs.ErrNothingToRetry)
		return
	}
	np, err := s.plans.Create(ctx, a, plans.CreateRequest{TaskSlug: pl.TaskSlug, TaskVersion: pl.TaskVersion, Inputs: pl.Inputs, HostIDs: hostIDs})
	if err != nil {
		s.runs.Record(ctx, a, runs.ActionRetry, "plan_refused", details)
		s.writePlanError(w, err)
		return
	}
	nr, created, err := s.runs.Create(ctx, a, np.ID, keys[0])
	if err != nil {
		s.log.Debug("run retry refused", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		s.runs.Record(ctx, a, runs.ActionRetry, "run_refused", details)
		s.writeRunError(w, err)
		return
	}
	details["new_run_id"], details["plan_id"], details["hosts"] = nr.ID, np.ID, strconv.Itoa(len(hostIDs))
	s.runs.Record(ctx, a, runs.ActionRetry, "ok", details)
	status := http.StatusOK
	if created {
		status = http.StatusCreated
		w.Header().Set("Location", "/api/v1/runs/"+nr.ID)
	}
	writeJSON(w, status, toAPIRun(nr))
}

// exportRun serves the sanitized results of one run as a download. The file is built from what the caller may read through getRun; the
// sanitizing lives in internal/runs (Sanitize, CSVCell, redactOutput) so it is tested without HTTP.
func (s *server) exportRun(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("run_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		writeError(w, http.StatusBadRequest, "bad_request", "format must be json or csv.")
		return
	}
	ctx := r.Context()
	run, err := s.runs.Get(ctx, p.subject(), id)
	if err != nil {
		s.writeRunError(w, err)
		return
	}
	taskRef := ""
	if pl, err := s.plans.Get(ctx, p.subject(), run.PlanID); err == nil {
		taskRef = pl.TaskSlug + "@" + strconv.Itoa(pl.TaskVersion)
	} else if !errors.Is(err, plans.ErrNotFound) {
		s.writePlanError(w, err)
		return
	}
	names := map[string]string{}
	if s.hosts != nil {
		for _, h := range run.HostRuns {
			if hh, err := s.hosts.Get(ctx, authz.Visible(p.subject(), authz.HostRead), h.HostID); err == nil {
				names[h.HostID] = hh.Alias
			}
		}
	}
	ex := runs.BuildExport(run, taskRef, func(id string) string { return names[id] })
	var body []byte
	ctype := "application/json; charset=utf-8"
	if format == "csv" {
		body, err = ex.CSV()
		ctype = "text/csv; charset=utf-8"
	} else {
		body, err = ex.JSON()
	}
	if err != nil {
		s.log.Error("run export failed", "request_id", w.Header().Get("X-Request-ID"))
		writeError(w, http.StatusServiceUnavailable, "export_failed", "The export could not be built.")
		return
	}
	s.runs.Record(ctx, s.actor(r, p, w), runs.ActionExport, "ok", map[string]string{"run_id": run.ID, "format": format, "hosts": strconv.Itoa(len(run.HostRuns))})
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", `attachment; filename="run-`+run.ID+`.`+format+`"`)
	_, _ = w.Write(body)
}
