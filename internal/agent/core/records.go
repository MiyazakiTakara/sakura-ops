package core

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// Journal records. The in-memory model is built ONLY by apply, both at replay and live (a record is appended
// first, then applied), so what a restart sees is exactly what the running agent had.
const (
	kindCmd  = "cmd"  // a verified command became known: accepted or rejected
	kindSt   = "st"   // state transition, optionally with one event (started/result)
	kindAck  = "ack"  // ResultAck: events up to Seq are released
	kindSnap = "snap" // compaction: the full state of one command
)

type evRec struct {
	Seq    uint64  `json:"seq"`
	Kind   string  `json:"kind"`
	At     int64   `json:"at"`
	Result *Result `json:"result,omitempty"`
}

type rec struct {
	K       string  `json:"k"`
	C       string  `json:"c"`
	Nonce   string  `json:"nonce,omitempty"`
	Digest  string  `json:"digest,omitempty"`
	Action  string  `json:"action,omitempty"`
	Version int64   `json:"version,omitempty"`
	State   State   `json:"state,omitempty"`
	Code    string  `json:"code,omitempty"`
	Issued  int64   `json:"issued,omitempty"`
	Expires int64   `json:"expires,omitempty"`
	At      int64   `json:"at,omitempty"`
	Event   *evRec  `json:"event,omitempty"`
	Seq     uint64  `json:"seq,omitempty"` // kindAck: highest released seq
	Events  []evRec `json:"events,omitempty"`
	Acked   uint64  `json:"acked,omitempty"`
}

// entry is the in-memory state of one command.
type entry struct {
	id      string
	nonce   string
	digest  string
	action  string
	version int64
	state   State
	code    string
	issued  int64
	expires int64
	at      int64 // when the command became known
	events  []evRec
	acked   uint64
	order   uint64

	// runtime only (not journaled)
	cancel          func()
	cancelRequested bool
	done            chan struct{}
}

func (e *entry) lastSeq() uint64 {
	if n := len(e.events); n > 0 {
		return e.events[n-1].Seq
	}
	return 0
}

func (e *entry) result() *Result {
	for i := len(e.events) - 1; i >= 0; i-- {
		if e.events[i].Result != nil {
			r := *e.events[i].Result
			return &r
		}
	}
	return nil
}

// settled: the hub has everything it needs and the entry only has to be remembered (nonce, tombstone).
func (e *entry) settled() bool {
	if !e.state.Terminal() {
		return false
	}
	return e.state == StateRejected || e.acked >= e.lastSeq()
}

func encode(r rec) ([]byte, error) { return json.Marshal(r) }

func decode(b []byte) (rec, error) {
	var r rec
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	dec.UseNumber() // outputs: integers stay integers
	if err := dec.Decode(&r); err != nil {
		return rec{}, err
	}
	return r, nil
}

func (e *entry) snapshot() rec {
	return rec{K: kindSnap, C: e.id, Nonce: e.nonce, Digest: e.digest, Action: e.action, Version: e.version, State: e.state,
		Code: e.code, Issued: e.issued, Expires: e.expires, At: e.at, Events: append([]evRec(nil), e.events...), Acked: e.acked}
}

// apply folds one record into the model. It returns an error for a record that contradicts the model, which at
// replay means a corrupt journal (the agent refuses to start).
func (c *Core) apply(r rec) error {
	switch r.K {
	case kindCmd, kindSnap:
		if _, dup := c.entries[r.C]; dup {
			return fmt.Errorf("journal: command %s recorded twice", r.C)
		}
		if other, dup := c.nonces[r.Nonce]; dup {
			return fmt.Errorf("journal: nonce of %s already used by %s", r.C, other)
		}
		c.seq++
		e := &entry{id: r.C, nonce: r.Nonce, digest: r.Digest, action: r.Action, version: r.Version, state: r.State, code: r.Code,
			issued: r.Issued, expires: r.Expires, at: r.At, order: c.seq}
		if r.K == kindSnap {
			e.events, e.acked = r.Events, r.Acked
		}
		c.entries[e.id] = e
		c.nonces[e.nonce] = e.id
		c.digests[e.digest] = e.id
	case kindSt:
		e, ok := c.entries[r.C]
		if !ok {
			return fmt.Errorf("journal: state record for unknown command %s", r.C)
		}
		if e.state.Terminal() {
			return fmt.Errorf("journal: transition of terminal command %s", r.C)
		}
		e.state, e.code = r.State, r.Code
		if r.Event != nil {
			if r.Event.Seq != e.lastSeq()+1 {
				return fmt.Errorf("journal: event sequence gap for %s", r.C)
			}
			e.events = append(e.events, *r.Event)
		}
	case kindAck:
		e, ok := c.entries[r.C]
		if !ok || r.Seq > e.lastSeq() {
			return fmt.Errorf("journal: ack for unknown command or sequence %s", r.C)
		}
		if r.Seq > e.acked {
			e.acked = r.Seq
		}
	default:
		return fmt.Errorf("journal: unknown record kind %q", r.K)
	}
	return nil
}
