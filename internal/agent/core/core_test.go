package core

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agent/action"
	"github.com/MiyazakiTakara/sakura-ops/internal/agent/journal"
	"github.com/MiyazakiTakara/sakura-ops/internal/signing"
)

func TestAcceptRunResultAck(t *testing.T) {
	f := newFixture(t, nil)
	a, _, _ := f.offer(nil)
	if a.Status != AckAccepted || a.State != StateAccepted {
		t.Fatal(a)
	}
	f.core.Wait(a.CommandID)
	st, res, ok := f.core.Status(a.CommandID)
	if !ok || st != StateSucceeded || res.Outcome != StateSucceeded || res.Effect != EffectNone {
		t.Fatal(st, res)
	}
	if res.Outputs["echo"] != "hello" || res.Outputs["count"] != int64(5) || res.Outputs["changed"] != false ||
		res.Outputs["adapter_id"] != "simulator" || res.Outputs["status"] != "ok" || res.Outputs["observed_at"] != "2026-03-04T05:06:07Z" {
		t.Fatalf("outputs %v", res.Outputs)
	}
	p := f.core.Pending(10)
	if len(p) != 2 || p[0].Kind != "started" || p[0].Seq != 1 || p[1].Kind != "result" || p[1].Seq != 2 || p[1].Result == nil {
		t.Fatalf("pending %+v", p)
	}
	if err := f.core.AckResult(a.CommandID, 3); !errors.Is(err, ErrAckBeyond) {
		t.Fatal(err)
	}
	if err := f.core.AckResult("nope", 1); !errors.Is(err, ErrUnknownCommand) {
		t.Fatal(err)
	}
	if err := f.core.AckResult(a.CommandID, 1); err != nil {
		t.Fatal(err)
	}
	if p := f.core.Pending(10); len(p) != 1 || p[0].Seq != 2 {
		t.Fatalf("after partial ack %+v", p)
	}
	if err := f.core.AckResult(a.CommandID, 2); err != nil || len(f.core.Pending(10)) != 0 {
		t.Fatal(err)
	}
	if err := f.core.AckResult(a.CommandID, 1); err != nil { // lower value: no-op
		t.Fatal(err)
	}
	if len(f.core.Active()) != 0 {
		t.Fatal("active")
	}
}

func TestVerificationFailures(t *testing.T) {
	f := newFixture(t, nil)
	flip := func(sig []byte) []byte { s := append([]byte(nil), sig...); s[0] ^= 1; return s }
	cases := []struct {
		name string
		edit func(*signing.Command)
		mut  func(env, sig []byte) ([]byte, []byte)
		clk  time.Duration
		code string
	}{
		{name: "bad signature", mut: func(e, s []byte) ([]byte, []byte) { return e, flip(s) }, code: "bad_signature"},
		{name: "cancel domain as command", mut: func(e, s []byte) ([]byte, []byte) {
			return e, ed25519.Sign(keyA, signing.SignedBytes(signing.DomainCancel, e))
		}, code: "bad_signature"},
		{name: "future beyond skew", edit: func(c *signing.Command) {
			c.IssuedAt = c.IssuedAt.Add(31 * time.Second)
			c.ExpiresAt = c.IssuedAt.Add(60 * time.Second)
		}, code: "not_yet_valid"},
		{name: "ttl too long", edit: func(c *signing.Command) { c.ExpiresAt = c.IssuedAt.Add(301 * time.Second) }, code: "ttl_too_long"},
		{name: "unknown key", edit: func(c *signing.Command) { c.KeyID = signing.KeyID(pub(keyB)) }, code: "unknown_key"},
		{name: "wrong host", edit: func(c *signing.Command) { c.HostID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbc" }, code: "wrong_host"},
		{name: "wrong agent", edit: func(c *signing.Command) { c.AgentID = sp("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeef") }, code: "wrong_agent"},
		{name: "null agent", edit: func(c *signing.Command) { c.AgentID = nil }, code: "wrong_agent"},
		{name: "not D0", edit: func(c *signing.Command) { c.ApprovalClass = "D1" }, code: "invalid_field"},
		{name: "garbage", mut: func(e, s []byte) ([]byte, []byte) { return []byte("{"), s }, code: "malformed"},
	}
	for _, tc := range cases {
		env, sig := f.command(tc.edit)
		if tc.mut != nil {
			env, sig = tc.mut(env, sig)
		}
		a := f.core.Offer(context.Background(), env, sig)
		if a.Status != AckRejected || a.Code != tc.code {
			t.Errorf("%s: got %v want %s", tc.name, a, tc.code)
		}
	}
	// expired
	env, sig := f.command(nil)
	f.clk.Add(121 * time.Second)
	if a := f.core.Offer(context.Background(), env, sig); a.Code != "expired" || a.Status != AckRejected {
		t.Errorf("expired: %v", a)
	}
	// Nothing of this was journaled: a verification failure spends no nonce.
	if len(f.core.entries) != 0 {
		t.Errorf("%d entries journaled by failed verifications", len(f.core.entries))
	}
	if f.cnt.runs.Load() != 0 {
		t.Error("an action ran")
	}
}

func TestSkewTightening(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxSkew = 5 * time.Second })
	a, _, _ := f.offer(func(c *signing.Command) {
		c.IssuedAt = c.IssuedAt.Add(10 * time.Second)
		c.ExpiresAt = c.IssuedAt.Add(60 * time.Second)
	})
	if a.Code != "not_yet_valid" {
		t.Fatal(a)
	}
}

func TestNotEnrolledRefusesEverything(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.AgentID = "" })
	for _, edit := range []func(*signing.Command){nil, func(c *signing.Command) { c.AgentID = nil }} {
		if a, _, _ := f.offer(edit); a.Status != AckRejected || a.Code != CodeNotEnrolled {
			t.Fatal(a)
		}
	}
	env, sig := f.cancel(uuidOf(1), nil)
	if a := f.core.Cancel(context.Background(), env, sig); a.Code != CodeNotEnrolled {
		t.Fatal(a)
	}
	if f.cnt.runs.Load() != 0 || len(f.core.entries) != 0 {
		t.Fatal("something happened")
	}
}

func TestLocalPolicy(t *testing.T) {
	f := newFixture(t, nil)
	cases := []struct {
		name string
		edit func(*signing.Command)
		code string
	}{
		{"unknown action", func(c *signing.Command) { c.ActionID = "linux.facts" }, CodeActionUnsupport},
		{"unknown version", func(c *signing.Command) { c.ActionVersion = 2 }, CodeActionUnsupport},
		{"adapter id mismatch", func(c *signing.Command) { c.AdapterID, c.AdapterVersion = sp("apt"), sp("1") }, CodeAdapterUnsup},
		{"adapter version mismatch", func(c *signing.Command) { c.AdapterID, c.AdapterVersion = sp("simulator"), sp("2") }, CodeAdapterUnsup},
		{"missing param", func(c *signing.Command) { c.Params = map[string]any{} }, CodeInvalidParams},
		{"unknown param", func(c *signing.Command) { c.Params = map[string]any{"message": "x", "extra": "y"} }, CodeInvalidParams},
		{"param too long", func(c *signing.Command) { c.Params = map[string]any{"message": strings.Repeat("x", 257)} }, CodeInvalidParams},
		{"param type", func(c *signing.Command) { c.Params = map[string]any{"message": int64(3)} }, CodeInvalidParams},
		{"timeout too long", func(c *signing.Command) { c.TimeoutSeconds = 11 }, CodeTimeoutTooLong},
	}
	for _, tc := range cases {
		a, env, sig := f.offer(tc.edit)
		if a.Status != AckRejected || a.Code != tc.code {
			t.Errorf("%s: %v want %s", tc.name, a, tc.code)
			continue
		}
		// An authentic rejected command spends its nonce and id: re-offering gives the stored rejection, and the same
		// nonce under another id is a replay.
		if d := f.core.Offer(context.Background(), env, sig); d.Status != AckDuplicate || d.State != StateRejected || d.Code != tc.code {
			t.Errorf("%s: re-offer %v", tc.name, d)
		}
		cmd, _ := signing.ParseCommand(env)
		env2, sig2 := f.command(func(c *signing.Command) { c.Nonce = cmd.Nonce })
		if r := f.core.Offer(context.Background(), env2, sig2); r.Code != CodeReplay {
			t.Errorf("%s: nonce reuse %v", tc.name, r)
		}
	}
	if f.cnt.runs.Load() != 0 {
		t.Error("an action ran")
	}
	// The allow-list is separate from the registry: the action is implemented but not allowed.
	f2 := newFixture(t, func(c *Config) { c.Allow = nil })
	if a, _, _ := f2.offer(nil); a.Code != CodeActionNotAllow {
		t.Fatal(a)
	}
}

func TestOpenRefusesUnimplementedAllow(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0o700)
	ts, _ := signing.NewTrustSet(pub(keyA))
	_, err := Open(d, Config{Trust: ts, HostID: hostID, Actions: action.DefaultWith(action.Options{Simulator: true}), Allow: []AllowedAction{{"linux.reboot.status", 1}}})
	if err == nil {
		t.Fatal("must refuse")
	}
	if _, err := Open(d, Config{Trust: ts, HostID: hostID}); err == nil {
		t.Fatal("must refuse an empty registry")
	}
}

func TestDuplicateTamperReplay(t *testing.T) {
	f := newFixture(t, nil)
	a, env, sig := f.offer(nil)
	f.core.Wait(a.CommandID)
	for i := 0; i < 3; i++ {
		d := f.core.Offer(context.Background(), env, sig)
		if d.Status != AckDuplicate || d.State != StateSucceeded || d.Result == nil || d.Result.Outputs["echo"] != "hello" {
			t.Fatalf("duplicate %v", d)
		}
	}
	if n := f.cnt.runs.Load(); n != 1 {
		t.Fatalf("executed %d times", n)
	}
	// Redelivery after the envelope expired asks for the stored status, not a re-execution.
	f.clk.Add(10 * time.Minute)
	if d := f.core.Offer(context.Background(), env, sig); d.Status != AckDuplicate || d.State != StateSucceeded {
		t.Fatalf("after expiry %v", d)
	}
	f.clk.Add(-10 * time.Minute)
	// Same command_id, different (validly signed) bytes: tamper.
	cmd, _ := signing.ParseCommand(env)
	if r, _, _ := f.offer(func(c *signing.Command) {
		c.CommandID = cmd.CommandID
		c.Params = map[string]any{"message": "other"}
	}); r.Status != AckRejected || r.Code != CodeTamper {
		t.Fatalf("tamper %v", r)
	}
	// Another command id with the used nonce: replay.
	if r, _, _ := f.offer(func(c *signing.Command) { c.Nonce = cmd.Nonce }); r.Code != CodeReplay {
		t.Fatalf("replay %v", r)
	}
	if n := f.cnt.runs.Load(); n != 1 {
		t.Fatalf("executed %d times", n)
	}
	// All of it also survives a restart.
	f.reopen()
	if d := f.core.Offer(context.Background(), env, sig); d.Status != AckDuplicate || d.State != StateSucceeded {
		t.Fatalf("after restart %v", d)
	}
	if r, _, _ := f.offer(func(c *signing.Command) { c.Nonce = cmd.Nonce }); r.Code != CodeReplay {
		t.Fatalf("replay after restart %v", r)
	}
}

// crashAt returns a Crash hook that kills the executor at the named point.
func crashAt(point string) func(string) error {
	return func(p string) error {
		if p == point {
			return errors.New("simulated crash")
		}
		return nil
	}
}

func TestCrashAtEveryKillPoint(t *testing.T) {
	t.Run("after accepted, before running: failed, never run", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.Crash = crashAt("accepted") })
		a, env, sig := f.offer(nil)
		f.core.Wait(a.CommandID)
		if st, _, _ := f.core.Status(a.CommandID); st != StateAccepted {
			t.Fatalf("before restart %s", st)
		}
		f.cfg.Crash = nil
		f.reopen()
		st, res, _ := f.core.Status(a.CommandID)
		if st != StateFailed || res.Code != CodeAgentRestarted || res.Effect != EffectNone {
			t.Fatal(st, res)
		}
		if d := f.core.Offer(context.Background(), env, sig); d.Status != AckDuplicate || f.cnt.runs.Load() != 0 {
			t.Fatalf("%v runs=%d", d, f.cnt.runs.Load())
		}
	})
	t.Run("after accepted, envelope expired during the outage: expired", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.Crash = crashAt("accepted") })
		a, _, _ := f.offer(nil)
		f.core.Wait(a.CommandID)
		f.cfg.Crash = nil
		f.clk.Add(200 * time.Second)
		f.reopen()
		if st, res, _ := f.core.Status(a.CommandID); st != StateExpired || res.Code != CodeExpiredBefore {
			t.Fatal(st, res)
		}
		if f.cnt.runs.Load() != 0 {
			t.Fatal("ran")
		}
	})
	t.Run("after running, before the action ends: unknown, never re-run", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.Crash = crashAt("running") })
		a, env, sig := f.offer(nil)
		f.core.Wait(a.CommandID)
		if st, _, _ := f.core.Status(a.CommandID); st != StateRunning {
			t.Fatalf("before restart %s", st)
		}
		f.cfg.Crash = nil
		f.reopen()
		st, res, _ := f.core.Status(a.CommandID)
		if st != StateUnknown || res.Outcome != StateUnknown || res.Effect != EffectUnknown || res.Code != CodeAgentRestarted {
			t.Fatal(st, res)
		}
		if !f.core.HasUnknown() {
			t.Fatal("unknown must be visible")
		}
		d := f.core.Offer(context.Background(), env, sig)
		if d.Status != AckDuplicate || d.State != StateUnknown {
			t.Fatal(d)
		}
		time.Sleep(20 * time.Millisecond)
		if f.cnt.runs.Load() != 0 {
			t.Fatal("re-run after a crash")
		}
		p := f.core.Pending(10)
		if len(p) != 2 || p[0].Kind != "started" || p[1].Result.Outcome != StateUnknown {
			t.Fatalf("outbox %+v", p)
		}
		if err := f.core.AckResult(a.CommandID, 2); err != nil || f.core.HasUnknown() {
			t.Fatal(err)
		}
	})
	t.Run("result persisted, not yet acked: still pending after restart", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.Crash = crashAt("result") })
		a, _, _ := f.offer(nil)
		f.core.Wait(a.CommandID)
		f.cfg.Crash = nil
		f.reopen()
		if st, res, _ := f.core.Status(a.CommandID); st != StateSucceeded || res == nil {
			t.Fatal(st, res)
		}
		if p := f.core.Pending(10); len(p) != 2 {
			t.Fatalf("%+v", p)
		}
		if f.cnt.runs.Load() != 1 {
			t.Fatal("runs")
		}
	})
	t.Run("result acked: released after restart, tombstone stays", func(t *testing.T) {
		f := newFixture(t, nil)
		a, env, sig := f.offer(nil)
		f.core.Wait(a.CommandID)
		if err := f.core.AckResult(a.CommandID, 2); err != nil {
			t.Fatal(err)
		}
		f.reopen()
		if len(f.core.Pending(10)) != 0 {
			t.Fatal("pending after acked")
		}
		if d := f.core.Offer(context.Background(), env, sig); d.Status != AckDuplicate {
			t.Fatal(d)
		}
		if f.cnt.runs.Load() != 1 {
			t.Fatal("re-run")
		}
	})
}

func TestJournalFailuresFailClosed(t *testing.T) {
	t.Run("accepted record cannot be written: rejected, nonce not spent", func(t *testing.T) {
		f := newFixture(t, nil)
		f.core.j.SetFault(func([]byte) error { return errors.New("disk full") })
		a, env, sig := f.offer(nil)
		if a.Status != AckRejected || a.Code != CodeJournalError {
			t.Fatal(a)
		}
		f.core.j.SetFault(nil)
		if d := f.core.Offer(context.Background(), env, sig); d.Status != AckAccepted {
			t.Fatalf("retry of the same valid bytes: %v", d)
		}
		f.core.Wait(a.CommandID)
	})
	t.Run("running record cannot be written: the action never starts", func(t *testing.T) {
		f := newFixture(t, func(c *Config) { c.Crash = nil })
		n := 0
		f.core.j.SetFault(func(p []byte) error {
			n++
			if n == 2 { // 1 = accepted, 2 = running
				return errors.New("disk full")
			}
			return nil
		})
		a, _, _ := f.offer(nil)
		f.core.Wait(a.CommandID)
		if f.cnt.runs.Load() != 0 {
			t.Fatal("the action ran without a durable running record")
		}
		if st, res, _ := f.core.Status(a.CommandID); st != StateFailed || res.Code != CodeJournalError {
			t.Fatal(st, res)
		}
	})
}

func TestSpoolFullAndBusy(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxUnacked = 2 })
	var ids []string
	for i := 0; i < 2; i++ {
		a, _, _ := f.offer(nil)
		if a.Status != AckAccepted {
			t.Fatal(a)
		}
		f.core.Wait(a.CommandID)
		ids = append(ids, a.CommandID)
	}
	env, sig := f.command(nil)
	if a := f.core.Offer(context.Background(), env, sig); a.Code != CodeSpoolFull || a.Status != AckRejected {
		t.Fatalf("%v", a)
	}
	if err := f.core.AckResult(ids[0], 2); err != nil {
		t.Fatal(err)
	}
	// Refusal recorded nothing: the same bytes are accepted now.
	if a := f.core.Offer(context.Background(), env, sig); a.Status != AckAccepted {
		t.Fatalf("%v", a)
	}
	f.core.Wait(uuidOf(f.seqNo))
	// Nothing was dropped silently.
	if len(f.core.Pending(100)) < 4 {
		t.Fatal("unacked results lost")
	}
}

func TestJournalFull(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxJournalBytes = 600 })
	a, _, _ := f.offer(nil)
	f.core.Wait(a.CommandID)
	if r, _, _ := f.offer(nil); r.Code != CodeJournalFull {
		t.Fatal(r)
	}
}

func TestBusyAndConcurrency(t *testing.T) {
	f := newFixture(t, nil)
	f.cnt.block = make(chan struct{})
	a, _, _ := f.offer(nil)
	if a.Status != AckAccepted {
		t.Fatal(a)
	}
	waitState(t, f, a.CommandID, StateRunning)
	env, sig := f.command(nil)
	if b := f.core.Offer(context.Background(), env, sig); b.Status != AckRejected || b.Code != CodeBusy {
		t.Fatalf("%v", b)
	}
	if got := f.core.Active(); len(got) != 1 || got[0] != a.CommandID {
		t.Fatal(got)
	}
	close(f.cnt.block)
	f.core.Wait(a.CommandID)
	// busy recorded nothing: the same bytes are accepted afterwards.
	if b := f.core.Offer(context.Background(), env, sig); b.Status != AckAccepted {
		t.Fatalf("%v", b)
	}
}

func waitState(t *testing.T, f *fixture, id string, want State) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if st, _, _ := f.core.Status(id); st == want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("command never reached %s", want)
}

func TestConcurrentOffers(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxConcurrent = 1 })
	// Same command from many goroutines: one accepted, the rest duplicates, one execution.
	env, sig := f.command(nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	counts := map[AckStatus]int{}
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := f.core.Offer(context.Background(), env, sig)
			mu.Lock()
			counts[a.Status]++
			mu.Unlock()
		}()
	}
	wg.Wait()
	f.core.Wait(uuidOf(f.seqNo))
	if counts[AckAccepted] != 1 || counts[AckDuplicate] != 15 || f.cnt.runs.Load() != 1 {
		t.Fatalf("%v runs=%d", counts, f.cnt.runs.Load())
	}
	// Distinct commands at once: never more than one active, never lost.
	f.cnt.block = make(chan struct{})
	accepted := 0
	for i := 0; i < 8; i++ {
		e, s := f.command(nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := f.core.Offer(context.Background(), e, s)
			mu.Lock()
			if a.Status == AckAccepted {
				accepted++
			} else if a.Code != CodeBusy {
				t.Errorf("%v", a)
			}
			mu.Unlock()
			if n := len(f.core.Active()); n > 1 {
				t.Errorf("%d active", n)
			}
		}()
	}
	wg.Wait()
	close(f.cnt.block)
	if accepted != 1 {
		t.Fatalf("accepted %d with one slot", accepted)
	}
}

func TestCancel(t *testing.T) {
	t.Run("running", func(t *testing.T) {
		f := newFixture(t, nil)
		f.cnt.block = make(chan struct{})
		a, _, _ := f.offer(nil)
		waitState(t, f, a.CommandID, StateRunning)
		env, sig := f.cancel(a.CommandID, nil)
		if c := f.core.Cancel(context.Background(), env, sig); c.Status != AckAccepted {
			t.Fatal(c)
		}
		f.core.Wait(a.CommandID)
		if st, res, _ := f.core.Status(a.CommandID); st != StateCancelled || res.Code != CodeCancelled {
			t.Fatal(st, res)
		}
		env, sig = f.cancel(a.CommandID, nil)
		if c := f.core.Cancel(context.Background(), env, sig); c.Status != AckDuplicate || c.Code != CodeAlreadyTerminal || c.State != StateCancelled {
			t.Fatal(c)
		}
	})
	t.Run("unknown command", func(t *testing.T) {
		f := newFixture(t, nil)
		env, sig := f.cancel(uuidOf(99), nil)
		if c := f.core.Cancel(context.Background(), env, sig); c.Status != AckRejected || c.Code != CodeUnknownCommand {
			t.Fatal(c)
		}
		if f.cnt.runs.Load() != 0 || len(f.core.entries) != 0 {
			t.Fatal("a cancel started or recorded something")
		}
	})
	t.Run("verification", func(t *testing.T) {
		f := newFixture(t, nil)
		a, cmdEnv, cmdSig := f.offer(nil)
		f.core.Wait(a.CommandID)
		env, sig := f.cancel(a.CommandID, nil)
		bad := append([]byte(nil), sig...)
		bad[3] ^= 1
		for name, c := range map[string]Ack{
			"bad signature":        f.core.Cancel(context.Background(), env, bad),
			"command as cancel":    f.core.Cancel(context.Background(), cmdEnv, cmdSig),
			"cancel signed as cmd": f.core.Cancel(context.Background(), env, ed25519.Sign(keyA, signing.SignedBytes(signing.DomainCommand, env))),
		} {
			if c.Status != AckRejected {
				t.Errorf("%s: %v", name, c)
			}
		}
		e2, s2 := f.cancel(a.CommandID, func(c *signing.Cancel) { c.AgentID = nil })
		if c := f.core.Cancel(context.Background(), e2, s2); c.Code != "wrong_agent" {
			t.Errorf("%v", c)
		}
		// A cancel signature is not a command signature either.
		cmdAsCancelSigned := f.core.Offer(context.Background(), env, sig)
		if cmdAsCancelSigned.Status != AckRejected {
			t.Errorf("a cancel was taken as a command: %v", cmdAsCancelSigned)
		}
	})
	t.Run("before start", func(t *testing.T) {
		gate := make(chan struct{})
		f := newFixture(t, func(c *Config) {
			c.Crash = func(p string) error {
				if p == "accepted" {
					<-gate
				}
				return nil
			}
		})
		a, _, _ := f.offer(nil)
		env, sig := f.cancel(a.CommandID, nil)
		if c := f.core.Cancel(context.Background(), env, sig); c.Status != AckAccepted || c.State != StateAccepted {
			t.Fatal(c)
		}
		close(gate)
		f.core.Wait(a.CommandID)
		if st, res, _ := f.core.Status(a.CommandID); st != StateCancelled || res.Code != CodeCancelBefore || f.cnt.runs.Load() != 0 {
			t.Fatal(st, res, f.cnt.runs.Load())
		}
	})
	t.Run("expired command", func(t *testing.T) {
		gate := make(chan struct{})
		f := newFixture(t, func(c *Config) {
			c.Crash = func(p string) error {
				if p == "accepted" {
					<-gate
				}
				return nil
			}
		})
		a, _, _ := f.offer(nil)
		f.clk.Add(130 * time.Second) // expires before the executor starts
		close(gate)
		f.core.Wait(a.CommandID)
		if st, res, _ := f.core.Status(a.CommandID); st != StateExpired || res.Code != CodeExpiredBefore || f.cnt.runs.Load() != 0 {
			t.Fatal(st, res)
		}
		env, sig := f.cancel(a.CommandID, nil)
		if c := f.core.Cancel(context.Background(), env, sig); c.Status != AckDuplicate || c.State != StateExpired {
			t.Fatal(c)
		}
	})
}

func TestTimeoutAndShutdown(t *testing.T) {
	f := newFixture(t, nil)
	f.cnt.block = make(chan struct{})
	a, _, _ := f.offer(func(c *signing.Command) { c.TimeoutSeconds = 1 })
	f.core.Wait(a.CommandID)
	if st, res, _ := f.core.Status(a.CommandID); st != StateTimedOut || res.Code != CodeTimeout {
		t.Fatal(st, res)
	}
	b, _, _ := f.offer(nil)
	waitState(t, f, b.CommandID, StateRunning)
	f.core.Close() // graceful: the running action is cancelled and the result journaled
	f.open()
	if st, res, _ := f.core.Status(b.CommandID); st != StateCancelled || res.Code != CodeAgentShutdown {
		t.Fatal(st, res)
	}
}

func TestPruneKeepsUnackedAndNonceWindow(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.CompactAbove = 1 })
	a, env, sig := f.offer(nil)
	f.core.Wait(a.CommandID)
	b, _, _ := f.offer(nil)
	f.core.Wait(b.CommandID)
	f.clk.Add(30 * time.Minute)
	if err := f.core.AckResult(a.CommandID, 2); err != nil { // acked, but inside the retention window
		t.Fatal(err)
	}
	if _, _, ok := f.core.Status(a.CommandID); !ok {
		t.Fatal("tombstone dropped inside the window")
	}
	f.clk.Add(2 * time.Hour)
	if err := f.core.Prune(); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := f.core.Status(a.CommandID); ok {
		t.Fatal("settled command kept past retention")
	}
	if _, _, ok := f.core.Status(b.CommandID); !ok || len(f.core.Pending(10)) != 2 {
		t.Fatal("an unacknowledged result was pruned")
	}
	// The old envelope is simply expired now (the verifier's window, not a nonce record, stops it).
	if r := f.core.Offer(context.Background(), env, sig); r.Code != "expired" {
		t.Fatal(r)
	}
	f.reopen()
	if _, _, ok := f.core.Status(b.CommandID); !ok || len(f.core.Pending(10)) != 2 {
		t.Fatal("compaction lost data")
	}
}

func TestSecondCoreOnSameStateDirRefused(t *testing.T) {
	f := newFixture(t, nil)
	if _, err := Open(f.dir, f.cfg); !errors.Is(err, journal.ErrLocked) {
		t.Fatalf("%v", err)
	}
}

func TestCorruptJournalRefusesToStart(t *testing.T) {
	f := newFixture(t, nil)
	a, _, _ := f.offer(nil)
	f.core.Wait(a.CommandID)
	f.core.Close()
	p := filepath.Join(f.dir, journal.FileName)
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	// delete the first record line (the cmd record): later records now refer to an unknown command
	forged := strings.Join(append(lines[:1], lines[2:]...), "\n") + "\n"
	os.WriteFile(p, []byte(forged), 0o600)
	if _, err := Open(f.dir, f.cfg); err == nil || !errors.Is(err, journal.ErrCorrupt) {
		t.Fatalf("%v", err)
	}
}

func TestDrainAndClockUnsynced(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.ClockSynced = func() bool { return false } })
	if a, _, _ := f.offer(nil); a.Code != CodeClockUnsynced {
		t.Fatal(a)
	}
	g := newFixture(t, nil)
	g.core.Drain()
	if a, _, _ := g.offer(nil); a.Code != CodeDraining {
		t.Fatal(a)
	}
}

func TestCapabilities(t *testing.T) {
	f := newFixture(t, nil)
	c := f.core.Capabilities()
	if len(c) != 1 || c[0].ActionID != echoID || c[0].AdapterID != "simulator" {
		t.Fatal(c)
	}
}

func FuzzOffer(f *testing.F) {
	dir := f.TempDir()
	_ = os.Chmod(dir, 0o700)
	ts, _ := signing.NewTrustSet(pub(keyA))
	clk := &clock{t: t0}
	cnt := &counting{}
	sim, _ := action.DefaultWith(action.Options{Simulator: true}).Lookup(echoID, 1)
	cnt.inner = sim.Impl
	cfg := Config{Trust: ts, HostID: hostID, AgentID: agentID, Allow: []AllowedAction{{echoID, 1}}, Actions: registry(f, cnt), Clock: clk.Now}
	c, err := Open(dir, cfg)
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { c.Close() })
	f.Add([]byte(`{}`), []byte("x"))
	f.Add([]byte(`{"protocol_version":1}`), make([]byte, 64))
	f.Fuzz(func(t *testing.T, env, sig []byte) {
		a := c.Offer(context.Background(), env, sig)
		if a.Status == AckAccepted {
			t.Fatalf("garbage was accepted: %q", env)
		}
		if cnt.runs.Load() != 0 {
			t.Fatal("an action ran")
		}
	})
}
