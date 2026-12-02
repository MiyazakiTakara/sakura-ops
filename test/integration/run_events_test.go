//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
)

// --- a minimal SSE client ----------------------------------------------------------------------------------

type sseFrame struct {
	id    int64
	event string
	data  string
}

type sseStream struct {
	t      *testing.T
	code   int
	hdr    http.Header
	body   []byte // the whole body of a non-200 answer
	frames chan sseFrame
	hbs    chan struct{}
	done   chan struct{}
	cancel context.CancelFunc
}

func (e *authEnv) openStreamAt(base string, s session, path string, opts ...reqOpt) *sseStream {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, "GET", base+path, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Accept", "text/event-stream")
	if s.token != "" {
		req.AddCookie(&http.Cookie{Name: e.cookieName(), Value: s.token})
	}
	for _, o := range opts {
		o(req)
	}
	res, err := (&http.Client{}).Do(req)
	if err != nil {
		e.t.Fatalf("open stream: %v", err)
	}
	st := &sseStream{t: e.t, code: res.StatusCode, hdr: res.Header, frames: make(chan sseFrame, 256), hbs: make(chan struct{}, 64), done: make(chan struct{}), cancel: cancel}
	if res.StatusCode != 200 {
		var b bytes.Buffer
		_, _ = b.ReadFrom(res.Body)
		_ = res.Body.Close()
		st.body = b.Bytes()
		close(st.done)
		close(st.frames)
		return st
	}
	go func() {
		defer close(st.done)
		defer close(st.frames)
		defer res.Body.Close()
		sc := bufio.NewScanner(res.Body)
		var f sseFrame
		have := false
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if have {
					st.frames <- f
				}
				f, have = sseFrame{}, false
			case strings.HasPrefix(line, ":"):
				select { // never block the reader: tests that ignore heartbeats must not stall the frames
				case st.hbs <- struct{}{}:
				default:
				}
			case strings.HasPrefix(line, "id: "):
				f.id, _ = strconv.ParseInt(line[4:], 10, 64)
				have = true
			case strings.HasPrefix(line, "event: "):
				f.event, have = line[7:], true
			case strings.HasPrefix(line, "data: "):
				f.data, have = line[6:], true
			}
		}
	}()
	return st
}

func (e *authEnv) openStream(s session, runID string, opts ...reqOpt) *sseStream {
	e.t.Helper()
	return e.openStreamAt(e.srv.URL, s, "/api/v1/runs/"+runID+"/events", opts...)
}

// next returns the next frame or fails after d.
func (s *sseStream) next(d time.Duration) (sseFrame, bool) {
	s.t.Helper()
	select {
	case f, ok := <-s.frames:
		return f, ok
	case <-time.After(d):
		s.t.Fatalf("no frame within %s", d)
		return sseFrame{}, false
	}
}

// until reads frames until one satisfies pred, failing after d. It returns every frame read.
func (s *sseStream) until(d time.Duration, pred func(sseFrame) bool) []sseFrame {
	s.t.Helper()
	var got []sseFrame
	deadline := time.After(d)
	for {
		select {
		case f, ok := <-s.frames:
			if !ok {
				s.t.Fatalf("stream ended before the expected frame; got %+v", got)
			}
			got = append(got, f)
			if pred(f) {
				return got
			}
		case <-deadline:
			s.t.Fatalf("expected frame not seen within %s; got %+v", d, got)
		}
	}
}

func (s *sseStream) ended(d time.Duration) bool {
	select {
	case <-s.done:
		return true
	case <-time.After(d):
		return false
	}
}

var fastStreams = httpserver.RunStreamConfig{Poll: 100 * time.Millisecond, Recheck: 250 * time.Millisecond, Heartbeat: 300 * time.Millisecond, Quiesce: 400 * time.Millisecond}

// --- tests -------------------------------------------------------------------------------------------------

func TestRunEventsSnapshotThenChanges(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)

	st := e.openStream(rw.bob, run.Id, withHeader("Last-Event-ID", "99999"))
	if st.code != 200 || !strings.HasPrefix(st.hdr.Get("Content-Type"), "text/event-stream") || st.hdr.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %d %v", st.code, st.hdr)
	}
	if st.hdr.Get("Content-Security-Policy") == "" || st.hdr.Get("X-Content-Type-Options") != "nosniff" || st.hdr.Get("X-Request-ID") == "" {
		t.Fatalf("the security headers of every response must be present on the stream: %v", st.hdr)
	}
	first, _ := st.next(5 * time.Second)
	if first.event != "snapshot" {
		t.Fatalf("first frame: %+v", first)
	}
	// A client's Last-Event-ID never skips the snapshot and the id is derived from the state, not from the client.
	var snap apitypes.Run
	dec := json.NewDecoder(strings.NewReader(first.data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil || snap.Id != run.Id || snap.State != apitypes.RunState("queued") || snap.HostRuns == nil || len(*snap.HostRuns) != 1 {
		t.Fatalf("snapshot: %v %s", err, first.data)
	}
	if first.id <= 0 || first.id == 99999 {
		t.Fatalf("snapshot id %d", first.id)
	}

	// The worker starts the run, claims the host and signs the first command: three kinds of change.
	drain(t, rw.worker("w1", nil))
	frames := st.until(10*time.Second, func(f sseFrame) bool {
		if f.event != "step.status" {
			return false
		}
		var s apitypes.RunEventStepStatus
		return json.Unmarshal([]byte(f.data), &s) == nil && s.State == "ready" && s.Command != nil && s.Command.Status == "ready"
	})
	seen := map[string]bool{}
	last := first.id
	for _, f := range frames {
		seen[f.event] = true
		if f.id < last {
			t.Errorf("ids must not decrease: %d after %d (%s)", f.id, last, f.event)
		}
		last = f.id
		for _, banned := range []string{"envelope", "signature", "\"output\"", "stdout", "stderr"} {
			if strings.Contains(f.data, banned) {
				t.Errorf("event %s leaks %q: %s", f.event, banned, f.data)
			}
		}
		dec := json.NewDecoder(strings.NewReader(f.data))
		dec.DisallowUnknownFields()
		var target any
		switch f.event {
		case "run.status":
			target = &apitypes.RunEventRunStatus{}
		case "host.status":
			target = &apitypes.RunEventHostStatus{}
		case "step.status":
			target = &apitypes.RunEventStepStatus{}
		default:
			t.Errorf("unexpected event %s", f.event)
			continue
		}
		if err := dec.Decode(target); err != nil {
			t.Errorf("%s does not match its schema: %v: %s", f.event, err, f.data)
		}
	}
	for _, k := range []string{"run.status", "host.status", "step.status"} {
		if !seen[k] {
			t.Errorf("no %s event; saw %v", k, seen)
		}
	}
	// What the stream says is what GET says: the last id equals the revision of the API's run.
	api := rw.getRun(rw.bob, run.Id)
	if api.code != 200 {
		t.Fatal(api.code)
	}
	cur := decode[apitypes.Run](t, api)
	if cur.State != "running" {
		t.Fatalf("run state %s", cur.State)
	}
	if last <= first.id {
		t.Errorf("the revision must have grown: %d -> %d", first.id, last)
	}
	// A new connection after the changes starts with the same revision the last event carried.
	st2 := e.openStream(rw.bob, run.Id)
	f2, _ := st2.next(5 * time.Second)
	if f2.event != "snapshot" || f2.id != last {
		t.Errorf("resync id %d, last event id %d", f2.id, last)
	}
}

func TestRunEventsEndsWhenTheRunIsTerminal(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	// The host is suspended after the run was queued: the worker blocks it and the run fails.
	if r := e.as(rw.a, "POST", "/api/v1/hosts/"+rw.host.Id+"/suspend", map[string]string{"reason": "other"}); r.code != 200 {
		t.Fatal(r.code)
	}
	st := e.openStream(rw.bob, run.Id)
	st.next(5 * time.Second)
	drain(t, rw.worker("w1", nil))
	frames := st.until(10*time.Second, func(f sseFrame) bool { return f.event == "end" })
	var sawFinal bool
	for _, f := range frames {
		if f.event == "run.status" && strings.Contains(f.data, `"state":"failed"`) {
			sawFinal = true
		}
	}
	if !sawFinal {
		t.Errorf("no terminal run.status before end: %+v", frames)
	}
	if !st.ended(3 * time.Second) {
		t.Error("the server must close the stream after end")
	}
	if cur := decode[apitypes.Run](t, rw.getRun(rw.bob, run.Id)); cur.State != "failed" {
		t.Errorf("GET says %s", cur.State)
	}
}

func TestRunEventsAccessRules(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	path := "/api/v1/runs/" + run.Id + "/events"

	if st := e.openStream(session{}, run.Id); st.code != 401 {
		t.Errorf("no session: %d", st.code)
	}
	// A token never reaches the stream (EventSource cannot send one, and a token must not use session-only routes).
	if r := e.do("GET", path, nil, withHeader("Authorization", "Bearer sot_whatever")); r.code != 403 || r.errCode() != "token_not_allowed" {
		t.Errorf("token: %d %s", r.code, r.body)
	}
	// Another user (a viewer) cannot see bob's run: 404 before any stream byte, the same answer as for a missing run.
	other := e.openStream(rw.ca, run.Id)
	missing := e.openStream(rw.ca, "00000000-0000-4000-8000-0000000000aa")
	if other.code != 404 || missing.code != 404 || !sameShape(resp{code: other.code, hdr: other.hdr, body: other.body}, resp{code: missing.code, hdr: missing.hdr, body: missing.body}) {
		t.Errorf("hidden run: %d %s vs %d %s", other.code, other.body, missing.code, missing.body)
	}
	if st := e.openStream(rw.bob, "not-a-uuid"); st.code != 404 {
		t.Errorf("bad id: %d", st.code)
	}
	if r := e.as(rw.bob, "POST", path, nil); r.code != 405 {
		t.Errorf("POST: %d", r.code)
	}
	// The creator is served.
	if st := e.openStream(rw.bob, run.Id); st.code != 200 {
		t.Errorf("creator: %d", st.code)
	}
}

func TestRunEventsClosedWhenTheSessionEnds(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	st := e.openStream(rw.bob, run.Id)
	st.next(5 * time.Second)
	if r := e.logout(rw.bob, rw.bob.csrf); r.code != 204 && r.code != 200 {
		t.Fatalf("logout %d", r.code)
	}
	frames := st.until(5*time.Second, func(f sseFrame) bool { return f.event == "closed" })
	if f := frames[len(frames)-1]; !strings.Contains(f.data, `"session_ended"`) {
		t.Errorf("closed: %s", f.data)
	}
	if !st.ended(2 * time.Second) {
		t.Error("stream must close")
	}
}

func TestRunEventsClosedWhenTheRunIsNoLongerVisible(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams})
	e := rw.e
	g := e.superGroup("restricted")
	// bob may not read hosts of group g; log in again so the session has the new revision.
	e.give("bob", "operator", "deny", g)
	bob := e.mustLogin("bob", bobPW)
	p := e.mustPlan(bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(bob, p.Id)
	st := e.openStream(bob, run.Id)
	st.next(5 * time.Second)
	// The host joins the group: every target must be readable for the run to stay visible.
	if r := e.joinGroup(rw.a, rw.host.Id, g); r.code != 200 {
		t.Fatalf("join: %d %s", r.code, r.body)
	}
	frames := st.until(5*time.Second, func(f sseFrame) bool { return f.event == "closed" })
	if f := frames[len(frames)-1]; !strings.Contains(f.data, `"not_visible"`) {
		t.Errorf("closed: %s", f.data)
	}
	if r := rw.getRun(bob, run.Id); r.code != 404 {
		t.Errorf("GET must agree: %d", r.code)
	}
}

func TestRunEventsClosedWhenGrantsChange(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	st := e.openStream(rw.bob, run.Id)
	st.next(5 * time.Second)
	// Any change of grants bumps the user's revision: the session ends, the stream with it.
	e.give("bob", "viewer", "allow", "")
	frames := st.until(5*time.Second, func(f sseFrame) bool { return f.event == "closed" })
	if !strings.Contains(frames[len(frames)-1].data, `"session_ended"`) {
		t.Errorf("closed: %s", frames[len(frames)-1].data)
	}
}

func TestRunEventsLimitsAndHeartbeat(t *testing.T) {
	cfg := fastStreams
	cfg.PerUser, cfg.Total = 2, 3
	rw := newRunWorldOpts(t, authOpts{streams: cfg})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	a := e.openStream(rw.bob, run.Id)
	b := e.openStream(rw.bob, run.Id)
	c := e.openStream(rw.bob, run.Id)
	if a.code != 200 || b.code != 200 || c.code != 429 || c.hdr.Get("Retry-After") == "" || !strings.Contains(string(c.body), "too_many_streams") {
		t.Fatalf("per-user limit: %d %d %d %s", a.code, b.code, c.code, c.body)
	}
	// An idle stream is kept alive by comments.
	a.next(5 * time.Second)
	select {
	case <-a.hbs:
	case <-time.After(5 * time.Second):
		t.Error("no heartbeat comment")
	}
	// Closing a stream frees its slot.
	a.cancel()
	a.ended(2 * time.Second)
	var ok bool
	for i := 0; i < 50 && !ok; i++ {
		d := e.openStream(rw.bob, run.Id)
		ok = d.code == 200
		if !ok {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if !ok {
		t.Error("slot not released")
	}
}

func TestRunEventsGlobalLimit(t *testing.T) {
	cfg := fastStreams
	cfg.PerUser, cfg.Total = 5, 1
	rw := newRunWorldOpts(t, authOpts{streams: cfg})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	if st := e.openStream(rw.bob, run.Id); st.code != 200 {
		t.Fatal(st.code)
	}
	if st := e.openStream(rw.bob, run.Id); st.code != 429 {
		t.Errorf("global limit: %d", st.code)
	}
}

// The server runs with ReadTimeout and WriteTimeout like cmd/sakuraops-server: a stream must outlive both.
func TestRunEventsOutliveServerTimeouts(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	srv := httptest.NewUnstartedServer(e.h)
	srv.Config.ReadTimeout = 700 * time.Millisecond
	srv.Config.WriteTimeout = 700 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	st := e.openStreamAt(srv.URL, rw.bob, "/api/v1/runs/"+run.Id+"/events")
	st.next(5 * time.Second)
	// Wait well past both timeouts, then change the run: the event still arrives.
	time.Sleep(2 * time.Second)
	select {
	case <-st.done:
		t.Fatal("the stream was cut by a server timeout")
	default:
	}
	drain(t, rw.worker("w1", nil))
	st.until(10*time.Second, func(f sseFrame) bool { return f.event == "run.status" })
}

// Many streams of one run do not multiply anything but reads; concurrent open/close keeps the counters exact.
func TestRunEventsSlotsAreExactUnderChurn(t *testing.T) {
	cfg := fastStreams
	cfg.PerUser, cfg.Total = 3, 100
	rw := newRunWorldOpts(t, authOpts{streams: cfg})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", e.srv.URL+"/api/v1/runs/"+run.Id+"/events", nil)
			req.AddCookie(&http.Cookie{Name: e.cookieName(), Value: rw.bob.token})
			if res, err := http.DefaultClient.Do(req); err == nil {
				buf := make([]byte, 64)
				_, _ = res.Body.Read(buf)
				<-ctx.Done()
				_ = res.Body.Close()
			}
		}()
	}
	wg.Wait()
	time.Sleep(300 * time.Millisecond)
	for i := 0; i < 3; i++ {
		if st := e.openStream(rw.bob, run.Id); st.code != 200 {
			t.Fatalf("slot %d leaked: %d", i, st.code)
		}
	}
}

// A cancel request moves no state, yet it is a visible change: the stream says so, with a higher revision.
func TestRunEventsShowTheCancelRequest(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	st := e.openStream(rw.bob, run.Id)
	first, _ := st.next(5 * time.Second)
	if r := e.as(rw.bob, "POST", "/api/v1/runs/"+run.Id+"/cancel", nil); r.code != 202 && r.code != 200 {
		t.Fatalf("cancel: %d %s", r.code, r.body)
	}
	frames := st.until(10*time.Second, func(f sseFrame) bool {
		var s apitypes.RunEventRunStatus
		return f.event == "run.status" && json.Unmarshal([]byte(f.data), &s) == nil && s.CancelRequestedAt != nil
	})
	if last := frames[len(frames)-1]; last.id <= first.id {
		t.Errorf("revision must grow: %d -> %d", first.id, last.id)
	}
	if cur := decode[apitypes.Run](t, rw.getRun(rw.bob, run.Id)); cur.CancelRequestedAt == nil {
		t.Error("the API must agree")
	}
}

// --- review findings of PR #88 ------------------------------------------------------------------------------

// One failed session lookup must not end a healthy stream (it used to: the zero subject made the next read "not found", so
// the stream closed as not_visible) and the stream must keep delivering events afterwards.
func TestRunEventsSurviveATransientSessionRecheckFailure(t *testing.T) {
	var calls atomic.Int32
	fault := func(context.Context) error {
		if calls.Add(1) <= 2 { // below maxRecheckFailures (3), so it never gives up
			return errors.New("lookup failed")
		}
		return nil
	}
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams, streamFault: fault})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	st := e.openStream(rw.bob, run.Id)
	st.next(5 * time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for calls.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if calls.Load() < 3 {
		t.Fatalf("the recheck ran only %d times", calls.Load())
	}
	if r := e.as(rw.bob, "POST", "/api/v1/runs/"+run.Id+"/cancel", nil); r.code != 202 && r.code != 200 {
		t.Fatalf("cancel: %d %s", r.code, r.body)
	}
	frames := st.until(10*time.Second, func(f sseFrame) bool {
		if f.event == "closed" {
			t.Fatalf("a transient recheck failure closed the stream: %s", f.data)
		}
		var s apitypes.RunEventRunStatus
		return f.event == "run.status" && json.Unmarshal([]byte(f.data), &s) == nil && s.CancelRequestedAt != nil
	})
	if len(frames) == 0 {
		t.Fatal("no events after the failures")
	}
}

func TestRunEventsEndUnavailableWhenTheSessionCannotBeVerified(t *testing.T) {
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams, streamFault: func(context.Context) error { return errors.New("lookup failed") }})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	st := e.openStream(rw.bob, run.Id)
	st.next(5 * time.Second)
	frames := st.until(10*time.Second, func(f sseFrame) bool { return f.event == "closed" })
	if f := frames[len(frames)-1]; !strings.Contains(f.data, `"unavailable"`) {
		t.Errorf("closed: %s", f.data)
	}
	if !st.ended(2 * time.Second) {
		t.Error("stream must close")
	}
}

func TestRunEventsClosedAtMaxLife(t *testing.T) {
	cfg := fastStreams
	cfg.MaxLife = 700 * time.Millisecond
	rw := newRunWorldOpts(t, authOpts{streams: cfg})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)
	st := e.openStream(rw.bob, run.Id)
	st.next(5 * time.Second)
	frames := st.until(5*time.Second, func(f sseFrame) bool { return f.event == "closed" })
	if f := frames[len(frames)-1]; !strings.Contains(f.data, `"lifetime"`) {
		t.Errorf("closed: %s", f.data)
	}
	if !st.ended(2 * time.Second) {
		t.Error("stream must close")
	}
}

// http.Server.Shutdown waits for open streams and for requests in flight. The streams get closed:shutdown at once (through the
// signal wired to RegisterOnShutdown, exactly as cmd/sakuraops-server does), while a request in flight keeps its context and
// finishes: Shutdown returns only after it, and promptly after.
func TestRunEventsShutdownEndsStreamsButNotRequestsInFlight(t *testing.T) {
	stop := make(chan struct{})
	rw := newRunWorldOpts(t, authOpts{streams: fastStreams, shutdown: stop})
	e := rw.e
	p := e.mustPlan(rw.bob, planBody("echo-plan", inputs(nil), rw.host.Id))
	run := rw.mustRun(rw.bob, p.Id)

	inFlight := make(chan struct{})
	release := make(chan struct{})
	var slowCtxErr atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		close(inFlight)
		<-release
		if err := r.Context().Err(); err != nil {
			slowCtxErr.Store(err.Error())
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("/", e.h)
	srv := &http.Server{Handler: mux}
	var once sync.Once
	srv.RegisterOnShutdown(func() { once.Do(func() { close(stop) }) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	base := "http://" + ln.Addr().String()

	st := e.openStreamAt(base, rw.bob, "/api/v1/runs/"+run.Id+"/events")
	if st.code != 200 {
		t.Fatalf("open: %d", st.code)
	}
	st.next(5 * time.Second)
	slowDone := make(chan int, 1)
	go func() {
		res, err := http.Get(base + "/slow")
		if err != nil {
			slowDone <- -1
			return
		}
		_ = res.Body.Close()
		slowDone <- res.StatusCode
	}()
	<-inFlight

	shutdownDone := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	t0 := time.Now()
	go func() { shutdownDone <- srv.Shutdown(ctx) }()

	frames := st.until(5*time.Second, func(f sseFrame) bool { return f.event == "closed" })
	if f := frames[len(frames)-1]; !strings.Contains(f.data, `"shutdown"`) {
		t.Errorf("closed: %s", f.data)
	}
	select {
	case err := <-shutdownDone:
		t.Fatalf("Shutdown returned (%v) while a request was still in flight", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not finish after the request completed")
	}
	if code := <-slowDone; code != http.StatusNoContent {
		t.Errorf("the request in flight was aborted: %d", code)
	}
	if v := slowCtxErr.Load(); v != nil {
		t.Errorf("the request context was cancelled by the shutdown: %v", v)
	}
	t.Logf("shutdown completed %s after it began", time.Since(t0).Round(time.Millisecond))
}
