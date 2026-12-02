package httpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
	"github.com/MiyazakiTakara/sakura-ops/internal/runs"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
)

// RunStreamConfig bounds the live event streams of runs (NEXT-018b2, docs/dev/runs.md "Live events"). Zero fields take the
// defaults; tests shorten the intervals.
type RunStreamConfig struct {
	Poll      time.Duration // how often the run is read (default 1 s, never below 100 ms)
	Recheck   time.Duration // how often the session and the permission are checked again (default 15 s)
	Heartbeat time.Duration // a comment line after this much silence (default 15 s)
	Quiesce   time.Duration // a terminal, unchanged run ends the stream after this long (default 5 s)
	MaxLife   time.Duration // maximum age of one connection (default 30 min)
	PerUser   int           // open streams per user (default 5)
	Total     int           // open streams per hub (default 100)
}

func (c RunStreamConfig) withDefaults() RunStreamConfig {
	def := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&c.Poll, time.Second)
	def(&c.Recheck, 15*time.Second)
	def(&c.Heartbeat, 15*time.Second)
	def(&c.Quiesce, 5*time.Second)
	def(&c.MaxLife, 30*time.Minute)
	if c.Poll < 100*time.Millisecond {
		c.Poll = 100 * time.Millisecond
	}
	if c.PerUser <= 0 {
		c.PerUser = 5
	}
	if c.Total <= 0 {
		c.Total = 100
	}
	return c
}

// WithShutdownSignal sets a channel whose closing ends every open run stream with `closed: shutdown`. The server binary closes it
// from http.Server.RegisterOnShutdown, so open streams do not delay Shutdown while ordinary requests still finish (their request
// contexts are NOT cancelled).
func WithShutdownSignal(stop <-chan struct{}) Option {
	return func(s *server) { s.stop = stop }
}

// WithStreamSessionFault is a construction-time test seam: fn runs before every session recheck of a run stream and a non-nil
// error is treated as a transient failure of the lookup. It can only fail a check, never make one pass.
func WithStreamSessionFault(fn func(context.Context) error) Option {
	return func(s *server) { s.peekFault = fn }
}

// WithRunStreams overrides the bounds of the run event streams (a construction-time test seam, not a setting).
func WithRunStreams(c RunStreamConfig) Option {
	return func(s *server) { s.streamCfg = c.withDefaults() }
}

// streamSlots counts the open streams per user and in total.
type streamSlots struct {
	mu    sync.Mutex
	per   map[string]int
	total int
}

func (l *streamSlots) acquire(user string, perUser, total int) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.per == nil {
		l.per = map[string]int{}
	}
	if l.per[user] >= perUser || l.total >= total {
		return nil, false
	}
	l.per[user]++
	l.total++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.per[user]--; l.per[user] <= 0 {
				delete(l.per, user)
			}
			l.total--
		})
	}, true
}

// registerRunEvents declares the stream: session only (EventSource cannot send a token and a token must never reach it),
// host.read in some scope, then the visibility of the run. Hidden: a denial looks like a missing run.
func (s *server) registerRunEvents(mux *http.ServeMux) {
	read := Needs(authz.HostRead).InAnyScope().NeedsRunService().Hidden()
	s.route(mux, "/api/v1/runs/{run_id}/events", ep(http.MethodGet, read, s.runEvents))
}

const sseWriteTimeout = 10 * time.Second

type sseConn struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func (c *sseConn) write(b []byte) error {
	// The server-wide WriteTimeout would end the stream: every write gets its own, short deadline instead.
	_ = c.rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
	if _, err := c.w.Write(b); err != nil {
		return err
	}
	return c.rc.Flush()
}

func (c *sseConn) event(id int64, typ string, v any) error {
	data, err := json.Marshal(v) // one line: encoding/json escapes newlines
	if err != nil {
		return err
	}
	return c.write([]byte(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", id, typ, data)))
}

func (c *sseConn) closed(id int64, reason apitypes.RunEventClosedReason) {
	_ = c.event(id, "closed", apitypes.RunEventClosed{Reason: reason})
}

func toAPIRunEvent(runID string, e runs.Event) (any, bool) {
	switch e.Type {
	case runs.EventRunStatus:
		return apitypes.RunEventRunStatus{RunId: runID, State: apitypes.RunState(e.Run.State), StartedAt: e.Run.StartedAt, FinishedAt: e.Run.FinishedAt, CancelRequestedAt: e.Run.CancelRequestedAt}, true
	case runs.EventHostStatus:
		h := e.Host
		out := apitypes.RunEventHostStatus{RunId: runID, HostId: h.HostID, State: apitypes.HostRunState(h.State), CurrentStep: h.CurrentStep,
			StepCount: h.StepCount, StartedAt: h.StartedAt, FinishedAt: h.FinishedAt}
		if h.Reason != "" {
			r := h.Reason
			out.Reason = &r
		}
		return out, true
	case runs.EventStepStatus:
		st := e.Step
		out := apitypes.RunEventStepStatus{RunId: runID, HostId: e.Of.HostID, Index: st.Index, StepId: st.StepID, State: apitypes.StepRunState(st.State)}
		if st.Reason != "" {
			r := st.Reason
			out.Reason = &r
		}
		if st.Command != nil {
			out.Command = &apitypes.RunCommand{CommandId: st.Command.CommandID, Status: apitypes.CommandStatus(st.Command.Status), KeyId: st.Command.KeyID, ExpiresAt: st.Command.ExpiresAt}
			if st.Command.Reason != "" {
				cr := st.Command.Reason
				out.Command.Reason = &cr
			}
		}
		return out, true
	}
	return nil, false
}

func (s *server) runEvents(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("run_id")
	if !isUUID(id) {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	cfg := s.streamCfg
	release, ok := s.streams.acquire(p.userID(), cfg.PerUser, cfg.Total)
	if !ok {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, "too_many_streams", "Too many open live streams. Close one and retry.")
		return
	}
	defer release()
	sub := p.subject()
	// The first read decides before any byte of the stream: a run the caller cannot see is a plain 404.
	cur, err := s.runs.Get(r.Context(), sub, id)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		if !errors.Is(err, runs.ErrNotFound) {
			s.log.Error("run stream read failed", "err", store.Describe(err), "request_id", w.Header().Get("X-Request-ID"))
		}
		s.writeRunError(w, err)
		return
	}
	cookie, _ := r.Cookie(s.cookieName())
	token := ""
	if cookie != nil {
		token = cookie.Value
	}

	rc := http.NewResponseController(w)
	// ReadTimeout would otherwise cancel the request context of a long response when it expires.
	_ = rc.SetReadDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	c := &sseConn{w: w, rc: rc}
	if c.write([]byte("retry: 3000\n\n")) != nil {
		return
	}
	rev := runs.Revision(cur)
	snap := toAPIRun(cur)
	if c.event(rev, runs.EventSnapshot, snap) != nil {
		return
	}

	ctx := r.Context()
	tick := time.NewTicker(cfg.Poll)
	defer tick.Stop()
	start := time.Now()
	lastWrite, lastCheck := start, start
	var quiet time.Time // when the run was last seen terminal and unchanged
	failures, recheckFails := 0, 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stop:
			// The hub is shutting down: say so (the client reconnects with back-off) instead of letting Shutdown wait.
			c.closed(rev, apitypes.RunEventClosedReasonShutdown)
			return
		case <-tick.C:
		}
		now := time.Now()
		if now.Sub(start) >= cfg.MaxLife {
			c.closed(rev, apitypes.RunEventClosedReasonLifetime)
			return
		}
		if now.Sub(lastCheck) >= cfg.Recheck {
			lastCheck = now
			ns, reason, transient := s.recheckStream(ctx, token, sub)
			if reason != "" {
				c.closed(rev, reason)
				return
			}
			if transient {
				if recheckFails++; recheckFails >= maxRecheckFailures {
					c.closed(rev, apitypes.RunEventClosedReasonUnavailable)
					return
				}
			} else {
				recheckFails = 0
			}
			sub = ns
		}
		next, err := s.runs.Get(ctx, sub, id)
		switch {
		case errors.Is(err, runs.ErrNotFound):
			c.closed(rev, apitypes.RunEventClosedReasonNotVisible)
			return
		case err != nil:
			if ctx.Err() != nil {
				return
			}
			if failures++; failures >= 5 {
				c.closed(rev, apitypes.RunEventClosedReasonUnavailable)
				return
			}
			continue
		}
		failures = 0
		if !authz.Decide(sub, authz.HostRead, authz.AnyScope()).Allow {
			c.closed(rev, apitypes.RunEventClosedReasonForbidden)
			return
		}
		evs := runs.Diff(cur, next)
		if len(evs) > 0 {
			rev = runs.Revision(next)
			for _, e := range evs {
				data, ok := toAPIRunEvent(id, e)
				if ok && c.event(rev, e.Type, data) != nil {
					return
				}
			}
			cur, lastWrite, quiet = next, now, time.Time{}
		}
		if runs.Terminal(cur) {
			if quiet.IsZero() {
				quiet = now
			} else if now.Sub(quiet) >= cfg.Quiesce {
				_ = c.event(rev, "end", struct{}{})
				return
			}
		}
		if now.Sub(lastWrite) >= cfg.Heartbeat {
			if c.write([]byte(": hb\n\n")) != nil {
				return
			}
			lastWrite = now
		}
	}
}

// maxRecheckFailures is how many consecutive rechecks may fail transiently before the stream gives up with `unavailable`
// (3 x Recheck = 45 s by default). Closing at once would turn one dropped connection into a reconnect storm; never closing
// would keep a stream whose session can no longer be verified.
const maxRecheckFailures = 3

// recheckStream validates the session again WITHOUT extending its idle expiry and returns the subject with the grants as they
// are now. A non-empty reason ends the stream. On a transient failure of the lookup it returns cur unchanged and transient=true:
// the previous subject stays valid until the next recheck decides.
func (s *server) recheckStream(ctx context.Context, token string, cur authz.Subject) (sub authz.Subject, reason apitypes.RunEventClosedReason, transient bool) {
	var (
		sess auth.Session
		err  error
	)
	if s.peekFault != nil {
		err = s.peekFault(ctx)
	}
	if err == nil {
		sess, err = s.peek(ctx, token)
	}
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return authz.Subject{}, apitypes.RunEventClosedReasonSessionEnded, false
	case err != nil:
		if ctx.Err() != nil {
			return cur, apitypes.RunEventClosedReasonUnavailable, false
		}
		s.log.Warn("run stream session recheck failed", "err", store.Describe(err))
		return cur, "", true
	}
	if sess.MustChange {
		return authz.Subject{}, apitypes.RunEventClosedReasonSessionEnded, false
	}
	return sess.Subject(), "", false
}
