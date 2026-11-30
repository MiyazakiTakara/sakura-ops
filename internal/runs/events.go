package runs

import (
	"sort"
	"time"
)

// Live events of a run (NEXT-018b2, docs/dev/runs.md "Live events"). There is NO event log: every event is derived from the
// run as the API reads it (one repeatable-read snapshot), so what a stream says can never differ from `GET /runs/{id}`.
// The event id is a revision computed from that state, not a stored counter.

// Event types of the stream.
const (
	EventSnapshot   = "snapshot"    // the whole run (as GET), first frame of every connection
	EventRunStatus  = "run.status"  // run state or its times changed
	EventHostStatus = "host.status" // a host run changed
	EventStepStatus = "step.status" // a step run, or the status of its command, changed
)

// rankOf is a progress rank per lifecycle: every state machine of docs/dev/runs.md only moves forward, so the sum of the
// ranks of a run grows with EVERY visible change and never shrinks. A state that is not listed ranks as terminal of its
// kind; TestEveryStateHasARank (OpenAPI enums) fails when a new state is added without a decision here.
var (
	runRank  = map[string]int64{StateQueued: 0, StateRunning: 1}
	hostRank = map[string]int64{"queued": 0, "running": 1}
	stepRank = map[string]int64{"pending": 0, "signing": 1, "ready": 2, "running": 3}
	cmdRank  = map[string]int64{"ready": 1, "offered": 2, "acked": 3, "running": 4}
)

const (
	runTerminal  = 2
	hostTerminal = 2
	stepTerminal = 4
	cmdTerminal  = 5
)

func rank(m map[string]int64, terminal int64, state string) int64 {
	if r, ok := m[state]; ok {
		return r
	}
	return terminal
}

// Revision is the event id of a run: the sum of the progress ranks of the run, its host runs, step runs and commands, plus
// every host's current step. Equal state gives an equal revision; any change that the API shows increases it.
func Revision(r Run) int64 {
	n := 1 + rank(runRank, runTerminal, r.State) // starts at 1: an id of 0 reads as "no id"
	if r.CancelRequestedAt != nil {
		n++ // a cancel request is a visible change that moves no state (it is never withdrawn)
	}
	for _, h := range r.HostRuns {
		n += rank(hostRank, hostTerminal, h.State) + int64(h.CurrentStep)
		for _, s := range h.Steps {
			n += rank(stepRank, stepTerminal, s.State)
			if s.Command != nil {
				n += rank(cmdRank, cmdTerminal, s.Command.Status)
			}
		}
	}
	return n
}

// Terminal reports whether the run reached a final state.
func Terminal(r Run) bool {
	_, live := runRank[r.State]
	return !live
}

// Event is one change between two reads of a run. Exactly one of the pointer fields is set, by Type.
type Event struct {
	Type string
	Run  *Run     // snapshot, run.status
	Host *HostRun // host.status
	Step *StepRun // step.status
	Of   *HostRun // the host run a step belongs to (host id only is sent)
}

func sameTimes(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// Diff lists the changes from prev to cur in a stable order: run, then hosts (by host id), then steps (by index). A host or
// step that appears is a change. Nothing is emitted for equal runs.
func Diff(prev, cur Run) []Event {
	var out []Event
	if prev.State != cur.State || !sameTimes(prev.StartedAt, cur.StartedAt) || !sameTimes(prev.FinishedAt, cur.FinishedAt) ||
		!sameTimes(prev.CancelRequestedAt, cur.CancelRequestedAt) {
		c := cur
		c.HostRuns = nil
		out = append(out, Event{Type: EventRunStatus, Run: &c})
	}
	old := map[string]HostRun{}
	for _, h := range prev.HostRuns {
		old[h.HostID] = h
	}
	hosts := append([]HostRun(nil), cur.HostRuns...)
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].HostID < hosts[j].HostID })
	for _, h := range hosts {
		o, seen := old[h.HostID]
		if !seen || o.State != h.State || o.Reason != h.Reason || o.CurrentStep != h.CurrentStep ||
			!sameTimes(o.StartedAt, h.StartedAt) || !sameTimes(o.FinishedAt, h.FinishedAt) {
			hc := h
			hc.Steps = nil
			out = append(out, Event{Type: EventHostStatus, Host: &hc})
		}
		os := map[int]StepRun{}
		for _, s := range o.Steps {
			os[s.Index] = s
		}
		for _, s := range h.Steps {
			p, had := os[s.Index]
			if !seen || !had || p.State != s.State || p.Reason != s.Reason || !sameCommand(p.Command, s.Command) {
				sc, hc := s, h
				hc.Steps = nil
				out = append(out, Event{Type: EventStepStatus, Step: &sc, Of: &hc})
			}
		}
	}
	return out
}

func sameCommand(a, b *CommandRef) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.CommandID == b.CommandID && a.Status == b.Status && a.Reason == b.Reason
}
