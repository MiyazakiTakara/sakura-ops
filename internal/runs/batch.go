package runs

// Batch results (NEXT-034, issue #33): the summary of one run over many hosts, the read-only retry of the hosts that did not
// succeed, and the sanitized export. Pure functions over Run; the HTTP layer does the authorisation, the audit and the reads.

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
)

// Audit actions of NEXT-034 (migration 00032).
const (
	ActionRetry  = "run.retry"
	ActionExport = "run.export"
)

// Retry refusals (HTTP 409 / 422).
var (
	ErrRunNotFinished = &RefusedError{Code: "run_not_finished", Message: "The run has not finished yet."}
	ErrNothingToRetry = &RefusedError{Code: "nothing_to_retry", Message: "No host of the run failed or was unreachable."}
	ErrNotReadOnly    = &RefusedError{Code: "retry_not_read_only", Message: "Only runs of read-only (D0) tasks can be retried."}
)

// IsFinished reports whether the run reached a final state.
func IsFinished(state string) bool {
	switch state {
	case StateSucceeded, StateFailed, StatePartial, StateCancelled:
		return true
	}
	return false
}

// Retryable reports whether a host run ended without a usable result: failed, unknown (outcome not known) or blocked (never started,
// for example no agent or a missing capability). Succeeded and cancelled hosts are never retried.
func Retryable(hostState string) bool {
	switch hostState {
	case "failed", "unknown", "blocked":
		return true
	}
	return false
}

// RetryTargets returns the ids of the hosts a retry would run again, in the run's order.
func RetryTargets(r Run) []string {
	var out []string
	for _, h := range r.HostRuns {
		if Retryable(h.State) {
			out = append(out, h.HostID)
		}
	}
	return out
}

// Counts is the per-host-state summary of a run.
func Counts(r Run) map[string]int {
	out := map[string]int{}
	for _, h := range r.HostRuns {
		out[h.State]++
	}
	return out
}

// Record writes one audit row for a batch action (best effort: a failed audit write is logged, never turned into success or failure
// of the action itself). code is "ok" for a success, else the stable failure code.
func (s *Service) Record(ctx context.Context, a admin.Actor, action, code string, details map[string]string) {
	ev := s.event(a, action, details)
	if code != "" && code != "ok" {
		ev.Result, ev.Code = auth.ResultFailure, code
	}
	if err := s.st.RecordAudit(ctx, ev); err != nil {
		s.log.Error("audit write failed", "action", action, "code", code)
	}
}

// ---- sanitized export ----------------------------------------------------------------------------------------------

// MaxCell bounds one exported value in runes.
const MaxCell = 512

var secretKey = regexp.MustCompile(`(?i)secret|token|passw|passphrase|credential|private|key|auth|cookie`)

// Sanitize makes a value safe to put in a file a person opens in a spreadsheet or a terminal: control, format and unassigned characters
// are removed (a line break or tab becomes a space), the length is bounded.
func Sanitize(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			r = ' '
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar || !unicode.IsPrint(r) && r != ' ':
			continue
		}
		if n >= MaxCell {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// CSVCell is Sanitize plus the formula guard: a cell that a spreadsheet would read as a formula (starts with = + - @) is prefixed with '.
func CSVCell(s string) string {
	s = Sanitize(s)
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		return "'" + s
	}
	return s
}

var ipv4Lit = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)

// redactOutput keeps an output value a person may export: a value under a secret-like key is replaced, and so is a value that contains
// a private, loopback or link-local address (the export leaves the hub; an internal address of the lab is not for the file).
func redactOutput(key, value string) string {
	if secretKey.MatchString(key) {
		return "[redacted]"
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil && internalAddr(a) {
		return "[redacted-address]"
	}
	for _, m := range ipv4Lit.FindAllString(value, -1) {
		if a, err := netip.ParseAddr(m); err == nil && internalAddr(a) {
			return "[redacted-address]"
		}
	}
	return value
}

func internalAddr(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified()
}

// ExportStep is one step of one host in an export.
type ExportStep struct {
	Step       string            `json:"step"`
	State      string            `json:"state"`
	Reason     string            `json:"reason,omitempty"`
	Outcome    string            `json:"outcome,omitempty"`
	Effect     string            `json:"effect,omitempty"`
	Code       string            `json:"code,omitempty"`
	Rejected   string            `json:"rejected,omitempty"`
	ObservedAt *time.Time        `json:"observed_at,omitempty"`
	Outputs    map[string]string `json:"outputs,omitempty"`
}

// ExportHost is one host of the run in an export. Host is the alias; ids are not exported.
type ExportHost struct {
	Host       string       `json:"host"`
	State      string       `json:"state"`
	Reason     string       `json:"reason,omitempty"`
	StartedAt  *time.Time   `json:"started_at,omitempty"`
	FinishedAt *time.Time   `json:"finished_at,omitempty"`
	Steps      []ExportStep `json:"steps"`
}

// Export is the sanitized result of one run.
type Export struct {
	RunID      string         `json:"run_id"`
	State      string         `json:"state"`
	Task       string         `json:"task"`
	CreatedAt  time.Time      `json:"created_at"`
	StartedAt  *time.Time     `json:"started_at,omitempty"`
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	Counts     map[string]int `json:"counts"`
	Hosts      []ExportHost   `json:"hosts"`
}

// BuildExport sanitizes a run for export. task is "<slug>@<version>"; alias names a host id (unknown ids become "host-N", never the id).
func BuildExport(r Run, task string, alias func(string) string) Export {
	ex := Export{RunID: r.ID, State: r.State, Task: Sanitize(task), CreatedAt: r.CreatedAt, StartedAt: r.StartedAt, FinishedAt: r.FinishedAt,
		Counts: Counts(r), Hosts: make([]ExportHost, 0, len(r.HostRuns))}
	for i, h := range r.HostRuns {
		name := Sanitize(alias(h.HostID))
		if name == "" {
			name = fmt.Sprintf("host-%d", i+1)
		}
		eh := ExportHost{Host: name, State: h.State, Reason: Sanitize(h.Reason), StartedAt: h.StartedAt, FinishedAt: h.FinishedAt, Steps: []ExportStep{}}
		for _, st := range h.Steps {
			es := ExportStep{Step: Sanitize(st.StepID), State: st.State, Reason: Sanitize(st.Reason)}
			if st.Result != nil {
				res := st.Result
				es.Outcome, es.Effect, es.Code, es.Rejected = Sanitize(res.Outcome), Sanitize(res.Effect), Sanitize(res.Code), Sanitize(res.Rejected)
				es.ObservedAt = res.ObservedAt
				if len(res.Outputs) > 0 {
					es.Outputs = map[string]string{}
					for k, v := range res.Outputs {
						es.Outputs[Sanitize(k)] = Sanitize(redactOutput(k, fmt.Sprint(v)))
					}
				}
			}
			eh.Steps = append(eh.Steps, es)
		}
		ex.Hosts = append(ex.Hosts, eh)
	}
	sort.SliceStable(ex.Hosts, func(i, j int) bool { return ex.Hosts[i].Host < ex.Hosts[j].Host })
	return ex
}

// JSON renders the export as indented JSON (no HTML escaping surprises: json.Marshal escapes <, > and & as \u00xx, which stays valid).
func (e Export) JSON() ([]byte, error) { return json.MarshalIndent(e, "", "  ") }

// CSVHeader is the column list of the CSV export.
var CSVHeader = []string{"run_id", "task", "run_state", "host", "host_state", "host_reason", "step", "step_state", "step_reason", "outcome", "effect", "code", "outputs"}

// CSV renders one row per host and step (a host without steps still has one row) with every cell sanitized and formula-safe.
func (e Export) CSV() ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(CSVHeader); err != nil {
		return nil, err
	}
	write := func(cells ...string) error {
		for i := range cells {
			cells[i] = CSVCell(cells[i])
		}
		return w.Write(cells)
	}
	for _, h := range e.Hosts {
		if len(h.Steps) == 0 {
			if err := write(e.RunID, e.Task, e.State, h.Host, h.State, h.Reason, "", "", "", "", "", "", ""); err != nil {
				return nil, err
			}
		}
		for _, s := range h.Steps {
			keys := make([]string, 0, len(s.Outputs))
			for k := range s.Outputs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, k+"="+s.Outputs[k])
			}
			if err := write(e.RunID, e.Task, e.State, h.Host, h.State, h.Reason, s.Step, s.State, s.Reason, s.Outcome, s.Effect, s.Code, strings.Join(parts, "; ")); err != nil {
				return nil, err
			}
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}
