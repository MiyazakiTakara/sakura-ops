package plans

import (
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

var t0 = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

func sampleInput() DocInput {
	return DocInput{
		ID: "11111111-1111-4111-8111-111111111111", CreatedBy: "22222222-2222-4222-8222-222222222222",
		CreatedAt: t0, ExpiresAt: t0.Add(15 * time.Minute), Risk: "D0",
		TaskSlug: "echo-lab", TaskVersion: 1, TaskDigest: "sha256:" + strings.Repeat("a", 64), InputsDigest: "sha256:" + strings.Repeat("b", 64),
		Targets: []Target{
			{HostID: "33333333-3333-4333-8333-333333333333", Env: "lab", State: "active", PolicyRev: 2, MembershipDigest: "sha256:" + strings.Repeat("c", 64)},
			{HostID: "00000000-0000-4000-8000-000000000001", Env: "lab", State: "active", PolicyRev: 1,
				ProfileVersionID: "44444444-4444-4444-8444-444444444444", ProfileDigest: "sha256:" + strings.Repeat("d", 64),
				MembershipDigest: "sha256:" + strings.Repeat("e", 64)},
		},
	}
}

// The canonical bytes are a contract: a later stage signs commands against the digest. This golden fixture
// fails on any change of field names, order, formats or canonicalisation.
func TestPlanDocumentGolden(t *testing.T) {
	t.Parallel()
	canon, digest, err := BuildDocument(sampleInput())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"apiVersion":"sakuraops/v1","created_at":"2026-03-04T05:06:07Z","created_by":"22222222-2222-4222-8222-222222222222",` +
		`"expires_at":"2026-03-04T05:21:07Z","id":"11111111-1111-4111-8111-111111111111",` +
		`"inputs_digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","kind":"Plan","risk":"D0",` +
		`"targets":[{"adapter":null,"env":"lab","host_id":"00000000-0000-4000-8000-000000000001",` +
		`"membership_digest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","policy_rev":1,` +
		`"profile":{"digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","version_id":"44444444-4444-4444-8444-444444444444"},"state":"active"},` +
		`{"adapter":null,"env":"lab","host_id":"33333333-3333-4333-8333-333333333333",` +
		`"membership_digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","policy_rev":2,"profile":null,"state":"active"}],` +
		`"task":{"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","id":"echo-lab","version":1}}`
	if string(canon) != want {
		t.Fatalf("canonical document changed:\n%s\nwant\n%s", canon, want)
	}
	if digest != DigestOf(canon) {
		t.Fatal("digest does not cover the canonical bytes")
	}
}

func TestDigestIsStableAndSensitive(t *testing.T) {
	t.Parallel()
	a, da, _ := BuildDocument(sampleInput())
	rev := sampleInput()
	rev.Targets[0], rev.Targets[1] = rev.Targets[1], rev.Targets[0] // input order does not matter
	b, db, _ := BuildDocument(rev)
	if string(a) != string(b) || da != db {
		t.Fatal("target order changed the digest")
	}
	mutations := map[string]func(*DocInput){
		"id":         func(d *DocInput) { d.ID = "99999999-9999-4999-8999-999999999999" },
		"creator":    func(d *DocInput) { d.CreatedBy = "99999999-9999-4999-8999-999999999999" },
		"expiry":     func(d *DocInput) { d.ExpiresAt = d.ExpiresAt.Add(time.Second) },
		"created":    func(d *DocInput) { d.CreatedAt = d.CreatedAt.Add(time.Second) },
		"task":       func(d *DocInput) { d.TaskDigest = "sha256:" + strings.Repeat("f", 64) },
		"inputs":     func(d *DocInput) { d.InputsDigest = "sha256:" + strings.Repeat("f", 64) },
		"policy rev": func(d *DocInput) { d.Targets[0].PolicyRev++ },
		"env":        func(d *DocInput) { d.Targets[0].Env = "prod" },
		"profile":    func(d *DocInput) { d.Targets[1].ProfileDigest = "sha256:" + strings.Repeat("f", 64) },
		"membership": func(d *DocInput) { d.Targets[1].MembershipDigest = "sha256:" + strings.Repeat("f", 64) },
		"adapter":    func(d *DocInput) { d.Targets[0].Adapter = "simulator" },
		"host":       func(d *DocInput) { d.Targets[0].HostID = "33333333-3333-4333-8333-333333333334" },
		"drop":       func(d *DocInput) { d.Targets = d.Targets[:1] },
	}
	for name, m := range mutations {
		d := sampleInput()
		m(&d)
		_, dd, err := BuildDocument(d)
		if err != nil || dd == da {
			t.Errorf("%s did not change the digest", name)
		}
	}
}

func samplePlan(t *testing.T) Plan {
	t.Helper()
	d := sampleInput()
	inputs := []byte(`{}`)
	d.InputsDigest = DigestOf(inputs)
	canon, digest, err := BuildDocument(d)
	if err != nil {
		t.Fatal(err)
	}
	return Plan{ID: d.ID, TaskSlug: d.TaskSlug, TaskVersion: d.TaskVersion, TaskDigest: d.TaskDigest, Risk: d.Risk, InputsBytes: inputs, InputsDigest: d.InputsDigest,
		CreatedBy: d.CreatedBy, CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt, Digest: digest, Canonical: canon, Status: StatusReady, Targets: sortedTargets(d.Targets)}
}

func TestVerify(t *testing.T) {
	t.Parallel()
	p := samplePlan(t)
	if err := p.Verify(); err != nil {
		t.Fatal(err)
	}
	bad := map[string]func(*Plan){
		"digest":        func(p *Plan) { p.Digest = "sha256:" + strings.Repeat("0", 64) },
		"canonical":     func(p *Plan) { p.Canonical = append([]byte(nil), p.Canonical...); p.Canonical[10] ^= 1 },
		"inputs":        func(p *Plan) { p.InputsBytes = []byte(`{"a":1}`) },
		"column task":   func(p *Plan) { p.TaskSlug = "other" },
		"column expiry": func(p *Plan) { p.ExpiresAt = p.ExpiresAt.Add(time.Hour) },
		"column risk":   func(p *Plan) { p.Risk = "D1" },
		"target env":    func(p *Plan) { p.Targets = append([]Target(nil), p.Targets...); p.Targets[0].Env = "prod" },
		"target count":  func(p *Plan) { p.Targets = p.Targets[:1] },
		"column id":     func(p *Plan) { p.ID = "99999999-9999-4999-8999-999999999999" },
	}
	for name, m := range bad {
		q := samplePlan(t)
		m(&q)
		if err := q.Verify(); err == nil {
			t.Errorf("%s: tampered plan verified", name)
		}
	}
	// Non-canonical (pretty-printed) bytes with a matching digest still fail: the form is part of the contract.
	q := samplePlan(t)
	q.Canonical = []byte(strings.Replace(string(q.Canonical), `{"apiVersion"`, `{ "apiVersion"`, 1))
	q.Digest = DigestOf(q.Canonical)
	if err := q.Verify(); err == nil {
		t.Error("non canonical bytes verified")
	}
}

func TestMembershipDigest(t *testing.T) {
	t.Parallel()
	a, _ := MembershipDigest([]GroupRev{{"b", 1}, {"a", 3}})
	b, _ := MembershipDigest([]GroupRev{{"a", 3}, {"b", 1}})
	c, _ := MembershipDigest([]GroupRev{{"a", 4}, {"b", 1}})
	d, _ := MembershipDigest([]GroupRev{{"a", 3}})
	none, _ := MembershipDigest(nil)
	_, empty, _ := task.Canonicalize([]any{})
	if a != b || a == c || a == d || none != empty || none == a {
		t.Fatalf("membership digest: %s %s %s %s %s", a, b, c, d, none)
	}
}

func TestCheckTarget(t *testing.T) {
	t.Parallel()
	sim := TaskRule{Slug: "echo-lab", Version: 1, Digest: "sha256:x", Actions: []string{"sakura.simulator.echo"}, ActionRefs: []string{"sakura.simulator.echo@1"}}
	real := TaskRule{Slug: "linux-facts", Version: 1, Digest: "sha256:r", Actions: []string{"linux.facts"}, ActionRefs: []string{"linux.facts@1"}}
	mixed := TaskRule{Slug: "mix", Version: 1, Digest: "sha256:m", Actions: []string{"linux.facts", "sakura.simulator.echo"}, ActionRefs: []string{"linux.facts@1", "sakura.simulator.echo@1"}}
	pin := []PinnedTask{{Slug: "linux-facts", Version: 1, Digest: "sha256:r"}}
	cases := []struct {
		name string
		rule TaskRule
		h    HostFacts
		want string
	}{
		{"simulator on active lab host, no profile", sim, HostFacts{ID: "h", Env: "lab", State: "active"}, ""},
		{"simulator on prod host", sim, HostFacts{ID: "h", Env: "prod", State: "active"}, CodeSimulatorLabOnly},
		{"pending host", sim, HostFacts{ID: "h", Env: "lab", State: "pending"}, CodeHostNotActive},
		{"suspended host", sim, HostFacts{ID: "h", Env: "lab", State: "suspended"}, CodeHostNotActive},
		{"retired host", sim, HostFacts{ID: "h", Env: "lab", State: "retired"}, CodeHostNotActive},
		{"real action with pinned task", real, HostFacts{ID: "h", Env: "prod", State: "active", HasProfile: true, Pinned: pin, CapabilitiesReported: true, Capabilities: []string{"linux.facts@1"}}, ""},
		// Issue #97: what the agent reported.
		{"real action, capabilities never reported", real, HostFacts{ID: "h", Env: "prod", State: "active", HasProfile: true, Pinned: pin}, CodeCapabilityUnknown},
		{"real action, reported set lacks the action", real, HostFacts{ID: "h", Env: "prod", State: "active", HasProfile: true, Pinned: pin, CapabilitiesReported: true, Capabilities: []string{"agent.version@1"}}, CodeCapabilityMissing},
		{"real action, reported set is empty", real, HostFacts{ID: "h", Env: "prod", State: "active", HasProfile: true, Pinned: pin, CapabilitiesReported: true, Capabilities: []string{}}, CodeCapabilityMissing},
		{"real action, other version reported", real, HostFacts{ID: "h", Env: "prod", State: "active", HasProfile: true, Pinned: pin, CapabilitiesReported: true, Capabilities: []string{"linux.facts@2"}}, CodeCapabilityMissing},
		{"simulator, never reported, lab host (test double)", sim, HostFacts{ID: "h", Env: "lab", State: "active"}, ""},
		{"simulator, reported set lacks it", sim, HostFacts{ID: "h", Env: "lab", State: "active", CapabilitiesReported: true, Capabilities: []string{"linux.facts@1"}}, CodeCapabilityMissing},
		{"simulator, reported set has it", sim, HostFacts{ID: "h", Env: "lab", State: "active", CapabilitiesReported: true, Capabilities: []string{"sakura.simulator.echo@1"}}, ""},
		{"mixed task: the simulator part does not excuse the real action", mixed, HostFacts{ID: "h", Env: "lab", State: "active", HasProfile: true, Pinned: []PinnedTask{{Slug: "mix", Version: 1, Digest: "sha256:m"}}}, CodeCapabilityUnknown},
		{"mixed task, one of two reported", mixed, HostFacts{ID: "h", Env: "lab", State: "active", HasProfile: true, Pinned: []PinnedTask{{Slug: "mix", Version: 1, Digest: "sha256:m"}}, CapabilitiesReported: true, Capabilities: []string{"linux.facts@1"}}, CodeCapabilityMissing},
		{"real action, no profile", real, HostFacts{ID: "h", Env: "lab", State: "active"}, CodeHostWithoutProf},
		{"real action, not pinned", real, HostFacts{ID: "h", Env: "lab", State: "active", HasProfile: true, Pinned: []PinnedTask{{Slug: "agent-ping", Version: 1, Digest: "sha256:p"}}}, CodeTaskNotInProfile},
		{"real action, other version pinned", real, HostFacts{ID: "h", Env: "lab", State: "active", HasProfile: true, Pinned: []PinnedTask{{Slug: "linux-facts", Version: 2, Digest: "sha256:r"}}}, CodeTaskNotInProfile},
		{"real action, other digest pinned", real, HostFacts{ID: "h", Env: "lab", State: "active", HasProfile: true, Pinned: []PinnedTask{{Slug: "linux-facts", Version: 1, Digest: "sha256:zz"}}}, CodeTaskNotInProfile},
		{"mixed on prod host", mixed, HostFacts{ID: "h", Env: "prod", State: "active", HasProfile: true, Pinned: []PinnedTask{{Slug: "mix", Version: 1, Digest: "sha256:m"}}}, CodeSimulatorLabOnly},
		{"mixed on lab host without profile", mixed, HostFacts{ID: "h", Env: "lab", State: "active"}, CodeHostWithoutProf},
	}
	for _, c := range cases {
		c.h.Simulator = true // these cases are the rules with the simulator ON (issue #105); simulator_off_test.go has the OFF ones
		got := CheckTarget(c.rule, c.h)
		switch {
		case c.want == "" && got != nil:
			t.Errorf("%s: refused %s", c.name, got.Code)
		case c.want != "" && (got == nil || got.Code != c.want):
			t.Errorf("%s: got %v, want %s", c.name, got, c.want)
		case got != nil && got.HostID != "h":
			t.Errorf("%s: refusal does not name the host", c.name)
		}
	}
}

func TestNormalizeHosts(t *testing.T) {
	t.Parallel()
	ok := "33333333-3333-4333-8333-333333333333"
	if got, err := normalizeHosts([]string{strings.ToUpper(ok), "00000000-0000-4000-8000-000000000001"}); err != nil || got[0] != "00000000-0000-4000-8000-000000000001" || got[1] != ok {
		t.Fatalf("got %v %v", got, err)
	}
	many := make([]string, MaxTargets+1)
	for i := range many {
		many[i] = ok
	}
	for name, tc := range map[string]struct {
		in   []string
		want string
	}{
		"none":      {nil, CodeNoTargets},
		"too many":  {many, CodeTooManyTargets},
		"duplicate": {[]string{ok, ok}, CodeDuplicateTarget},
		"malformed": {[]string{"not-a-uuid"}, CodeInvalidTarget},
		"traversal": {[]string{"../etc"}, CodeInvalidTarget},
	} {
		if _, err := normalizeHosts(tc.in); err == nil || err.Code != tc.want {
			t.Errorf("%s: %v, want %s", name, err, tc.want)
		}
	}
	exact := make([]string, MaxTargets)
	for i := range exact {
		exact[i] = "00000000-0000-4000-8000-" + strings.Repeat("0", 12-len(itoa(i))) + itoa(i)
	}
	if _, err := normalizeHosts(exact); err != nil {
		t.Errorf("exactly %d targets refused: %v", MaxTargets, err)
	}
}

func itoa(i int) string {
	const d = "0123456789"
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{d[i%10]}, b...)
	}
	return string(b)
}

func goodLive(p Plan) Live {
	l := Live{PlanIntact: true, TaskDigest: p.TaskDigest, TaskIntact: true, Actions: []string{"sakura.simulator.echo"}, ActorActive: true, Hosts: map[string]LiveHost{}}
	for _, t := range p.Targets {
		l.Hosts[t.HostID] = LiveHost{Exists: true, Env: t.Env, State: t.State, PolicyRev: t.PolicyRev, ProfileVersionID: t.ProfileVersionID,
			MembershipDigest: t.MembershipDigest, Readable: true, Plannable: true}
	}
	return l
}

// accept is the availability rule of a process with the simulator ON; the OFF rule is task.Availability (simulator_off_test.go).
func accept(a []string) (bool, string) { return task.AvailabilityFor(task.SimulatorLab)(a) }

func TestEvaluateReasons(t *testing.T) {
	t.Parallel()
	p := samplePlan(t)
	now := p.CreatedAt.Add(time.Minute)
	if r := Evaluate(p, goodLive(p), now, accept); !r.OK || r.Reason != "" || len(r.Reasons) != 0 || len(r.Targets) != 2 {
		t.Fatalf("fresh plan is stale: %+v", r)
	}
	h0, h1 := p.Targets[0].HostID, p.Targets[1].HostID
	cases := []struct {
		name   string
		mut    func(*Plan, *Live, *time.Time)
		want   Reason
		target string // host id expected to carry the reason, "" for plan level
	}{
		{"expired", func(p *Plan, l *Live, n *time.Time) { *n = p.ExpiresAt }, ReasonExpired, ""},
		{"cancelled", func(p *Plan, l *Live, n *time.Time) { p.Status = StatusCancelled }, ReasonCancelled, ""},
		{"integrity", func(p *Plan, l *Live, n *time.Time) { l.PlanIntact = false }, ReasonIntegrity, ""},
		{"task retired", func(p *Plan, l *Live, n *time.Time) { l.TaskRetired = true }, ReasonTaskRetired, ""},
		{"task digest", func(p *Plan, l *Live, n *time.Time) { l.TaskDigest = "sha256:other" }, ReasonTaskDigestMismatch, ""},
		{"task bytes", func(p *Plan, l *Live, n *time.Time) { l.TaskIntact = false }, ReasonTaskDigestMismatch, ""},
		{"action unavailable", func(p *Plan, l *Live, n *time.Time) { l.Actions = []string{"linux.reboot.status"} }, ReasonActionUnavailable, ""},
		{"actor disabled", func(p *Plan, l *Live, n *time.Time) { l.ActorActive = false }, ReasonActorLostPermission, h0},
		{"host gone", func(p *Plan, l *Live, n *time.Time) { l.Hosts[h0] = LiveHost{} }, ReasonActorLostPermission, h0},
		{"not readable", func(p *Plan, l *Live, n *time.Time) { x := l.Hosts[h1]; x.Readable = false; l.Hosts[h1] = x }, ReasonActorLostPermission, h1},
		{"not plannable", func(p *Plan, l *Live, n *time.Time) { x := l.Hosts[h1]; x.Plannable = false; l.Hosts[h1] = x }, ReasonActorLostPermission, h1},
		{"state", func(p *Plan, l *Live, n *time.Time) {
			x := l.Hosts[h0]
			x.State = "suspended"
			x.PolicyRev++
			l.Hosts[h0] = x
		}, ReasonHostStateChanged, h0},
		{"env", func(p *Plan, l *Live, n *time.Time) { x := l.Hosts[h0]; x.Env = "prod"; x.PolicyRev++; l.Hosts[h0] = x }, ReasonHostPolicyChanged, h0},
		{"policy rev only", func(p *Plan, l *Live, n *time.Time) { x := l.Hosts[h0]; x.PolicyRev += 2; l.Hosts[h0] = x }, ReasonHostPolicyChanged, h0},
		{"profile", func(p *Plan, l *Live, n *time.Time) {
			x := l.Hosts[h1]
			x.ProfileVersionID = "other"
			x.PolicyRev++
			l.Hosts[h1] = x
		}, ReasonProfileChanged, h1},
		{"profile removed", func(p *Plan, l *Live, n *time.Time) { x := l.Hosts[h0]; x.ProfileVersionID = ""; l.Hosts[h0] = x }, ReasonProfileChanged, h0},
		{"membership", func(p *Plan, l *Live, n *time.Time) {
			x := l.Hosts[h0]
			x.MembershipDigest = "sha256:new"
			x.PolicyRev++
			l.Hosts[h0] = x
		}, ReasonMembershipChanged, h0},
	}
	for _, c := range cases {
		q := samplePlan(t)
		l := goodLive(q)
		n := now
		c.mut(&q, &l, &n)
		r := Evaluate(q, l, n, accept)
		if r.OK || r.Reason == "" {
			t.Errorf("%s: plan not stale", c.name)
			continue
		}
		found := false
		for _, x := range r.Reasons {
			found = found || x == c.want
		}
		if !found {
			t.Errorf("%s: reasons %v lack %s", c.name, r.Reasons, c.want)
		}
		if c.target != "" {
			for _, tr := range r.Targets {
				has := false
				for _, x := range tr.Reasons {
					has = has || x == c.want
				}
				if has != (tr.HostID == c.target) && c.name != "actor disabled" {
					t.Errorf("%s: reason on the wrong target %s", c.name, tr.HostID)
				}
			}
		}
	}
	// A suspend explains the policy revision bump: no second, redundant reason.
	q := samplePlan(t)
	l := goodLive(q)
	x := l.Hosts[h0]
	x.State, x.PolicyRev = "suspended", x.PolicyRev+1
	l.Hosts[h0] = x
	r := Evaluate(q, l, now, accept)
	if len(r.Targets[0].Reasons) != 1 && len(r.Targets[1].Reasons) != 1 {
		t.Errorf("redundant reasons: %+v", r.Targets)
	}
	// Priority order: cancelled and expired come before host changes; every applicable reason is kept.
	q = samplePlan(t)
	q.Status = StatusCancelled
	l = goodLive(q)
	x = l.Hosts[h0]
	x.State = "retired"
	l.Hosts[h0] = x
	r = Evaluate(q, l, q.ExpiresAt.Add(time.Hour), accept)
	want := []Reason{ReasonCancelled, ReasonExpired, ReasonHostStateChanged}
	if len(r.Reasons) != 3 || r.Reasons[0] != want[0] || r.Reasons[1] != want[1] || r.Reasons[2] != want[2] || r.Reason != ReasonCancelled {
		t.Errorf("reasons = %v", r.Reasons)
	}
}

func TestEffectiveStatus(t *testing.T) {
	t.Parallel()
	p := samplePlan(t)
	if p.EffectiveStatus(p.CreatedAt) != StatusReady || p.EffectiveStatus(p.ExpiresAt.Add(-time.Second)) != StatusReady || p.EffectiveStatus(p.ExpiresAt) != StatusExpired {
		t.Fatal("expiry boundary")
	}
	p.Status = StatusCancelled
	if p.EffectiveStatus(p.ExpiresAt.Add(time.Hour)) != StatusCancelled {
		t.Fatal("cancelled wins over expired")
	}
}

func TestNewIDIsV4(t *testing.T) {
	t.Parallel()
	a, err := NewID()
	if err != nil || !IsUUID(a) || a[14] != '4' {
		t.Fatalf("%q %v", a, err)
	}
	if b, _ := NewID(); a == b {
		t.Fatal("not random")
	}
}
