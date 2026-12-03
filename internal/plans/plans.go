// Package plans implements immutable Plans with frozen targets (NEXT-015a).
//
// A plan binds one published task version (by digest), the BOUND inputs (defaults applied once, at plan
// creation), the hosts it will run on, and a snapshot of every target host (environment, state, policy
// revision, pinned profile version, group membership digest) into one canonical document whose SHA-256 is the
// plan digest. The digest is what a later stage signs commands against. A plan is created in one database
// transaction that rechecks the actor's permission on every target and audits the creation, it never
// changes afterwards (only a cancellation is recorded), and it expires by time.
//
// Nothing here runs anything: a plan is a frozen intent. Before it is used (run creation, command signing) it
// is rechecked against the live state (Evaluate); any drift makes it stale, never silently valid.
//
// Document format and recheck reasons: docs/dev/plans.md.
package plans

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Document identity.
const (
	APIVersion = "sakuraops/v1"
	KindPlan   = "Plan"
)

// Audit actions, mirrored by the CHECK constraint of migration 00010.
const (
	ActionCreate = "plan.create"
	ActionCancel = "plan.cancel"
)

// Limits (MVP).
const (
	MaxTargets      = 100
	MaxReadyPerUser = 50
	DefaultTTL      = 15 * time.Minute
	MinTTL          = time.Minute
	MaxTTL          = 24 * time.Hour
	// MaxRunnableRisk is the highest risk a plan may carry in the MVP. D1 and above need an approval flow
	// that does not exist yet; they are refused at the API and by a CHECK on plans.risk.
	MaxRunnableRisk = task.RiskD0
)

// Stored and effective status of a plan. 'expired' is never stored: it is derived from expires_at.
const (
	StatusReady     = "ready"
	StatusCancelled = "cancelled"
	StatusExpired   = "expired"
)

// SimulatorPrefix is the action namespace of the test simulator (task.SimulatorEchoID). A task with such an
// action may only be planned against lab hosts.
const SimulatorPrefix = task.SimulatorPrefix

// Environments and states mirrored from the host registry (this package does not import it).
const (
	EnvLab      = "lab"
	StateActive = "active"
)

var (
	// ErrNotFound: the plan does not exist or the caller may not see it (indistinguishable).
	ErrNotFound = errors.New("plan not found")
	// ErrTaskNotFound: no such published task version.
	ErrTaskNotFound = errors.New("task version not found")
	// ErrTaskRetired: the task is retired; it takes no new plan.
	ErrTaskRetired = errors.New("task is retired")
	// ErrTaskChanged: the task version the plan was prepared from is not the stored one any more (digest).
	ErrTaskChanged = errors.New("task version changed")
	// ErrPlanLimit: the creator already holds MaxReadyPerUser ready plans.
	ErrPlanLimit = errors.New("too many ready plans")
	// ErrIntegrity: a stored plan does not match its own digest. It is never served.
	ErrIntegrity = errors.New("stored plan failed its integrity check")
	// ErrBadCursor is a malformed list cursor.
	ErrBadCursor = errors.New("invalid cursor")
)

// Refusal codes (HTTP 422 unless noted; the two capability codes are 424). They are part of the API contract.
const (
	CodeRiskNotAllowed    = "risk_not_allowed"
	CodeActionUnavailable = "action_unavailable"
	CodeHostNotActive     = "host_not_active"
	CodeSimulatorLabOnly  = "simulator_lab_only"
	// CodeSimulatorDisabled: this process runs with -simulator=off, the default (issue #105). Not a property of the host or the task but
	// of the deployment, so it is refused before any host rule.
	CodeSimulatorDisabled = task.ReasonSimulatorDisabled
	CodeHostWithoutProf   = "host_without_profile"
	// CodeCapabilityMissing: the host's agent reported its actions and the task needs one it did not report (issue #97).
	CodeCapabilityMissing = "capability_missing"
	// CodeCapabilityUnknown: the host's agent has never reported its actions, so support cannot be established (fail closed).
	CodeCapabilityUnknown = "capability_unknown"
	CodeTaskNotInProfile  = "task_not_in_profile"
	CodeTooManyTargets    = "too_many_targets"
	CodeNoTargets         = "no_targets"
	CodeDuplicateTarget   = "duplicate_target"
	CodeInvalidTarget     = "invalid_target"
	CodeInvalidTTL        = "invalid_ttl"
)

// RefusedError is a plan that policy refuses (HTTP 422). HostID and Action are set when the refusal is about
// one host or action; a host is named only after the actor was authorized on every target.
type RefusedError struct {
	Code    string
	Message string
	HostID  string
	Action  string
}

func (e *RefusedError) Error() string { return "plan refused: " + e.Code }

// InvalidInputsError is a set of supplied inputs that do not bind (HTTP 422).
type InvalidInputsError struct{ Issues []task.Issue }

func (e *InvalidInputsError) Error() string {
	if len(e.Issues) == 0 {
		return "plan: invalid inputs"
	}
	return "plan: invalid inputs: " + e.Issues[0].String()
}

// TimeFormat is the format of the timestamps in the plan document: UTC, whole seconds.
const TimeFormat = "2006-01-02T15:04:05Z"

var (
	uuidRE   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// IsUUID reports whether s is a canonical lower-case UUID.
func IsUUID(s string) bool { return uuidRE.MatchString(s) }

// NewID returns a random (version 4) UUID.
func NewID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// Target is the frozen snapshot of one host.
type Target struct {
	HostID           string
	Env              string
	State            string
	PolicyRev        int64
	ProfileVersionID string // empty: the host had no profile
	ProfileDigest    string // empty with ProfileVersionID
	MembershipDigest string
	Adapter          string // empty until facts exist (a later stage)
}

// Plan is a stored plan.
type Plan struct {
	ID            string
	TaskVersionID string // the task_versions row (not part of the document; the digest is)
	TaskSlug      string
	TaskVersion   int
	TaskDigest    string
	Risk          string
	Inputs        map[string]any // the bound inputs (string, int64, bool, []string)
	InputsBytes   []byte         // canonical bytes the digest covers
	InputsDigest  string
	CreatedBy     string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	Digest        string
	Canonical     []byte
	Status        string // stored: ready or cancelled; the service turns ready into expired by the clock
	CancelledBy   string
	CancelledAt   *time.Time
	Targets       []Target // sorted by host id
}

// EffectiveStatus is the status at now: a ready plan past its expiry is expired.
func (p Plan) EffectiveStatus(now time.Time) string {
	switch {
	case p.Status == StatusCancelled:
		return StatusCancelled
	case !now.Before(p.ExpiresAt):
		return StatusExpired
	}
	return StatusReady
}

// ---- the plan document -------------------------------------------------------------------------------------

// DocInput is everything the plan digest covers.
type DocInput struct {
	ID           string
	CreatedBy    string
	CreatedAt    time.Time
	ExpiresAt    time.Time
	Risk         string
	TaskSlug     string
	TaskVersion  int
	TaskDigest   string
	InputsDigest string
	Targets      []Target
}

func sortedTargets(in []Target) []Target {
	out := append([]Target(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].HostID < out[j].HostID }) // byte order, like COLLATE "C"
	return out
}

func (d DocInput) model() map[string]any {
	ts := sortedTargets(d.Targets)
	tl := make([]any, 0, len(ts))
	for _, t := range ts {
		var profile any
		if t.ProfileVersionID != "" {
			profile = map[string]any{"version_id": t.ProfileVersionID, "digest": t.ProfileDigest}
		}
		var adapter any
		if t.Adapter != "" {
			adapter = t.Adapter
		}
		tl = append(tl, map[string]any{
			"host_id": t.HostID, "env": t.Env, "state": t.State, "policy_rev": t.PolicyRev,
			"profile": profile, "membership_digest": t.MembershipDigest, "adapter": adapter,
		})
	}
	return map[string]any{
		"apiVersion": APIVersion, "kind": KindPlan, "id": d.ID,
		"created_by": d.CreatedBy, "created_at": d.CreatedAt.UTC().Format(TimeFormat), "expires_at": d.ExpiresAt.UTC().Format(TimeFormat),
		"risk":          d.Risk,
		"task":          map[string]any{"id": d.TaskSlug, "version": int64(d.TaskVersion), "digest": d.TaskDigest},
		"inputs_digest": d.InputsDigest,
		"targets":       tl,
	}
}

// BuildDocument freezes the plan as RFC 8785 canonical bytes and returns the digest over them
// ("sha256:" + hex). Targets are sorted by host id.
func BuildDocument(d DocInput) (canonical []byte, digest string, err error) {
	return task.Canonicalize(d.model())
}

// document is the typed form of the plan document, for verification.
type document struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	CreatedBy  string `json:"created_by"`
	CreatedAt  string `json:"created_at"`
	ExpiresAt  string `json:"expires_at"`
	Risk       string `json:"risk"`
	Task       struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
		Digest  string `json:"digest"`
	} `json:"task"`
	InputsDigest string `json:"inputs_digest"`
	Targets      []struct {
		HostID    string `json:"host_id"`
		Env       string `json:"env"`
		State     string `json:"state"`
		PolicyRev int64  `json:"policy_rev"`
		Profile   *struct {
			VersionID string `json:"version_id"`
			Digest    string `json:"digest"`
		} `json:"profile"`
		MembershipDigest string  `json:"membership_digest"`
		Adapter          *string `json:"adapter"`
	} `json:"targets"`
}

// ParseDocument decodes a plan document strictly (unknown fields refused) into the inputs that built it.
func ParseDocument(canonical []byte) (DocInput, error) {
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.DisallowUnknownFields()
	var doc document
	if err := dec.Decode(&doc); err != nil || dec.More() {
		return DocInput{}, ErrIntegrity
	}
	if doc.APIVersion != APIVersion || doc.Kind != KindPlan {
		return DocInput{}, ErrIntegrity
	}
	ca, err1 := time.Parse(TimeFormat, doc.CreatedAt)
	ea, err2 := time.Parse(TimeFormat, doc.ExpiresAt)
	if err1 != nil || err2 != nil {
		return DocInput{}, ErrIntegrity
	}
	out := DocInput{ID: doc.ID, CreatedBy: doc.CreatedBy, CreatedAt: ca, ExpiresAt: ea, Risk: doc.Risk,
		TaskSlug: doc.Task.ID, TaskVersion: doc.Task.Version, TaskDigest: doc.Task.Digest, InputsDigest: doc.InputsDigest}
	for _, t := range doc.Targets {
		tg := Target{HostID: t.HostID, Env: t.Env, State: t.State, PolicyRev: t.PolicyRev, MembershipDigest: t.MembershipDigest}
		if t.Profile != nil {
			tg.ProfileVersionID, tg.ProfileDigest = t.Profile.VersionID, t.Profile.Digest
		}
		if t.Adapter != nil {
			tg.Adapter = *t.Adapter
		}
		out.Targets = append(out.Targets, tg)
	}
	return out, nil
}

// DigestOf returns "sha256:" + hex(SHA-256(b)).
func DigestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func digestEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// Verify checks a plan read from storage: the digest of the canonical bytes, the canonical form itself
// (re-building the document from its parsed content must give the same bytes), the inputs digest, and that
// every column agrees with the document. Any mismatch is ErrIntegrity and the plan must not be served.
func (p Plan) Verify() error {
	if !digestRE.MatchString(p.Digest) || !digestEqual(DigestOf(p.Canonical), p.Digest) {
		return ErrIntegrity
	}
	if !digestEqual(DigestOf(p.InputsBytes), p.InputsDigest) {
		return ErrIntegrity
	}
	d, err := ParseDocument(p.Canonical)
	if err != nil {
		return err
	}
	again, _, err := BuildDocument(d)
	if err != nil || !bytes.Equal(again, p.Canonical) {
		return ErrIntegrity
	}
	if d.ID != p.ID || d.CreatedBy != p.CreatedBy || d.Risk != p.Risk || d.TaskSlug != p.TaskSlug || d.TaskVersion != p.TaskVersion ||
		d.TaskDigest != p.TaskDigest || d.InputsDigest != p.InputsDigest ||
		!d.CreatedAt.Equal(p.CreatedAt.Truncate(time.Second)) || !d.ExpiresAt.Equal(p.ExpiresAt.Truncate(time.Second)) {
		return ErrIntegrity
	}
	if len(d.Targets) != len(p.Targets) {
		return ErrIntegrity
	}
	for i, t := range sortedTargets(d.Targets) {
		if t != p.Targets[i] {
			return ErrIntegrity
		}
	}
	return nil
}

// GroupRev is one group of a host with the group's revision.
type GroupRev struct {
	GroupID  string
	Revision int64
}

// MembershipDigest is the digest over the host's groups (id and revision), sorted by group id. A host in no
// group has the digest of the empty list. Any membership change bumps a group revision, so it changes the digest.
func MembershipDigest(groups []GroupRev) (string, error) {
	gs := append([]GroupRev(nil), groups...)
	sort.Slice(gs, func(i, j int) bool { return gs[i].GroupID < gs[j].GroupID })
	l := make([]any, 0, len(gs))
	for _, g := range gs {
		l = append(l, map[string]any{"group_id": g.GroupID, "revision": g.Revision})
	}
	_, d, err := task.Canonicalize(l)
	return d, err
}

// ---- policy rules ------------------------------------------------------------------------------------------

// TaskRule is what the target rules need to know about the task version.
type TaskRule struct {
	Slug    string
	Version int
	Digest  string
	Actions []string
	// ActionRefs are the distinct "<action id>@<version>" pairs the steps use, sorted: what an agent must support (issue #97).
	ActionRefs []string
}

// ActionRefsOf returns the sorted distinct "<action id>@<version>" pairs of the steps of a task.
func ActionRefsOf(steps []task.Step) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(steps))
	for _, st := range steps {
		k := st.Action + "@" + strconv.Itoa(st.Version)
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// IsSimulatorAction reports whether the action belongs to the test simulator.
func IsSimulatorAction(a string) bool { return strings.HasPrefix(a, SimulatorPrefix) }

// HasSimulator: at least one action is a simulator action.
func (r TaskRule) HasSimulator() bool {
	for _, a := range r.Actions {
		if IsSimulatorAction(a) {
			return true
		}
	}
	return false
}

// HasReal: at least one action is not a simulator action.
func (r TaskRule) HasReal() bool {
	for _, a := range r.Actions {
		if !IsSimulatorAction(a) {
			return true
		}
	}
	return false
}

// PinnedTask is one task reference of a profile version.
type PinnedTask struct {
	Slug    string
	Version int
	Digest  string
}

// HostFacts is what the target rules know about a host at planning time.
type HostFacts struct {
	ID, Env, State string
	HasProfile     bool
	Pinned         []PinnedTask
	// CapabilitiesReported: the host's agent reported its action set in a Hello (it may be empty). False: never reported, or the
	// host has no active agent identity. Capabilities is the set ("<id>@<version>") when reported.
	CapabilitiesReported bool
	Capabilities         []string
	// Simulator: this process runs with -simulator=lab. The zero value is OFF: a caller that forgets it fails closed.
	Simulator bool
}

// CheckTarget applies the per-host rules of plan creation, after the actor was authorized on every target:
//   - the host must be active (a pending, suspended or retired host is never planned against);
//   - a task with a simulator action is refused while the simulator is off (simulator_disabled, the default), and then may only
//     target a lab host;
//   - a task with a real (non-simulator) action needs the host's profile to pin exactly this task version
//     (slug, version and digest); a host without a profile is refused.
//
// The first violated rule is returned.
func CheckTarget(r TaskRule, h HostFacts) *RefusedError {
	if h.State != StateActive {
		return &RefusedError{Code: CodeHostNotActive, Message: "The host is not active.", HostID: h.ID}
	}
	if r.HasSimulator() && !h.Simulator {
		return &RefusedError{Code: CodeSimulatorDisabled, Message: "The simulator is disabled on this server.", HostID: h.ID}
	}
	if r.HasSimulator() && h.Env != EnvLab {
		return &RefusedError{Code: CodeSimulatorLabOnly, Message: "A simulator task may only target lab hosts.", HostID: h.ID}
	}
	if r.HasReal() {
		if !h.HasProfile {
			return &RefusedError{Code: CodeHostWithoutProf, Message: "The host has no profile.", HostID: h.ID}
		}
		pinned := false
		for _, p := range h.Pinned {
			if p.Slug == r.Slug && p.Version == r.Version && p.Digest == r.Digest {
				pinned = true
				break
			}
		}
		if !pinned {
			return &RefusedError{Code: CodeTaskNotInProfile, Message: "The host's profile does not pin this task version.", HostID: h.ID}
		}
	}
	return CheckCapabilities(r.ActionRefs, h)
}

// CheckCapabilities refuses a host whose agent does not support an action@version in refs (issue #97). It is THE capability rule: plan
// creation (CheckTarget), run creation, the worker before a command is signed and the gateway before a command is offered all call
// it, so the four stages cannot disagree. The agent keeps its own allow-list refusal (action_not_allowed); this is the earlier,
// visible one.
//   - reported set without the pair: capability_missing;
//   - never reported (or no active identity): capability_unknown (fail closed), EXCEPT for a simulator action on a host whose
//     environment is lab (h.Env == EnvLab): the simulator is a lab-only test double with no effect on a host, and the lab and test
//     hosts that run it have no agent identity. The exemption is the same condition as simulator_lab_only, evaluated here again
//     from h.Env, so a caller that does not know the environment (h.Env == "") or a non-lab host never gets it. A reported set is
//     enforced for simulator actions too, and a real action is never excused.
//
// With the simulator off (h.Simulator false, the zero value) a simulator action is refused first with simulator_disabled, whatever the
// agent reported and whatever the host's environment: the exemption above does not exist then, and a reported set does not revive it.
func CheckCapabilities(refs []string, h HostFacts) *RefusedError {
	have := make(map[string]bool, len(h.Capabilities))
	for _, c := range h.Capabilities {
		have[c] = true
	}
	for _, ref := range refs {
		id, _, _ := strings.Cut(ref, "@")
		if IsSimulatorAction(id) && !h.Simulator {
			return &RefusedError{Code: CodeSimulatorDisabled, HostID: h.ID, Action: ref, Message: "The simulator is disabled on this server."}
		}
		if have[ref] {
			continue
		}
		switch {
		case h.CapabilitiesReported:
			return &RefusedError{Code: CodeCapabilityMissing, HostID: h.ID, Action: ref,
				Message: "The agent on this host does not support " + ref + "."}
		case IsSimulatorAction(id) && h.Env == EnvLab:
			continue
		default:
			return &RefusedError{Code: CodeCapabilityUnknown, HostID: h.ID, Action: ref,
				Message: "The agent on this host has not reported its supported actions, so support for " + ref + " cannot be confirmed."}
		}
	}
	return nil
}

// ---- recheck -----------------------------------------------------------------------------------------------

// Reason is why a plan is stale. The codes are part of the API contract.
type Reason string

// Recheck reasons, in priority order (the first present one is Result.Reason).
const (
	ReasonIntegrity          Reason = "plan_integrity_failed"
	ReasonCancelled          Reason = "cancelled"
	ReasonExpired            Reason = "expired"
	ReasonTaskRetired        Reason = "task_retired"
	ReasonTaskDigestMismatch Reason = "task_digest_mismatch"
	ReasonActionUnavailable  Reason = "action_unavailable"
	// ReasonSimulatorDisabled: the task has a simulator action and this process runs with the simulator off (issue #105).
	ReasonSimulatorDisabled   Reason = task.ReasonSimulatorDisabled
	ReasonActorLostPermission Reason = "actor_lost_permission"
	ReasonHostStateChanged    Reason = "host_state_changed"
	ReasonHostPolicyChanged   Reason = "host_policy_changed"
	ReasonProfileChanged      Reason = "profile_changed"
	ReasonMembershipChanged   Reason = "membership_changed"
)

var reasonOrder = []Reason{ReasonIntegrity, ReasonCancelled, ReasonExpired, ReasonTaskRetired, ReasonTaskDigestMismatch,
	ReasonActionUnavailable, ReasonSimulatorDisabled, ReasonActorLostPermission, ReasonHostStateChanged, ReasonHostPolicyChanged, ReasonProfileChanged,
	ReasonMembershipChanged}

// AllReasons lists the vocabulary in priority order.
func AllReasons() []Reason { return append([]Reason(nil), reasonOrder...) }

func sortReasons(rs []Reason) []Reason {
	rank := func(r Reason) int {
		for i, x := range reasonOrder {
			if x == r {
				return i
			}
		}
		return len(reasonOrder)
	}
	seen := map[Reason]bool{}
	out := make([]Reason, 0, len(rs))
	for _, r := range rs {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

// LiveHost is the current state of one target host and the plan creator's current decisions on it.
type LiveHost struct {
	Exists           bool
	Env, State       string
	PolicyRev        int64
	ProfileVersionID string
	MembershipDigest string
	Readable         bool // the creator may read the host now (host.read)
	Plannable        bool // the creator holds run.plan on the host now
}

// Live is the current state a plan is compared with.
type Live struct {
	PlanIntact  bool     // the stored plan verified (digest, document, columns)
	TaskRetired bool     // the task is retired now
	TaskDigest  string   // digest stored for the task version now
	TaskIntact  bool     // the stored task bytes match the stored digest
	Actions     []string // actions of the task version
	ActorActive bool     // the creator exists and is enabled
	Hosts       map[string]LiveHost
}

// AvailabilityFunc says whether every action has an accepted adapter (task.Availability).
type AvailabilityFunc func(actions []string) (bool, string)

// TargetResult is the recheck of one target.
type TargetResult struct {
	HostID  string
	Reasons []Reason
}

// OK reports whether the target has no reason.
func (t TargetResult) OK() bool { return len(t.Reasons) == 0 }

// Result is the recheck of a plan: OK only when there is no reason anywhere. Reasons are the distinct reasons of
// the plan and of all targets in priority order; Reason is the first one.
type Result struct {
	PlanID     string
	PlanDigest string
	CheckedAt  time.Time
	OK         bool
	Reason     Reason
	Reasons    []Reason
	Targets    []TargetResult
}

// Evaluate compares the plan with the live state. It is pure: the store gathers Live inside a transaction.
// Every reason that applies is reported (a stale plan is never reported as merely "expired" when the host also
// changed). Cancelled and expired are time and status facts of the plan itself.
func Evaluate(p Plan, l Live, now time.Time, avail AvailabilityFunc) Result {
	var planReasons []Reason
	if !l.PlanIntact {
		planReasons = append(planReasons, ReasonIntegrity)
	}
	if p.Status == StatusCancelled {
		planReasons = append(planReasons, ReasonCancelled)
	}
	if !now.Before(p.ExpiresAt) {
		planReasons = append(planReasons, ReasonExpired)
	}
	if l.TaskRetired {
		planReasons = append(planReasons, ReasonTaskRetired)
	}
	if !l.TaskIntact || l.TaskDigest != p.TaskDigest {
		planReasons = append(planReasons, ReasonTaskDigestMismatch)
	}
	if ok, why := avail(l.Actions); !ok {
		if why == task.ReasonSimulatorDisabled {
			planReasons = append(planReasons, ReasonSimulatorDisabled)
		} else {
			planReasons = append(planReasons, ReasonActionUnavailable)
		}
	}
	if !l.ActorActive {
		planReasons = append(planReasons, ReasonActorLostPermission)
	}

	res := Result{PlanID: p.ID, PlanDigest: p.Digest, CheckedAt: now.UTC(), Targets: make([]TargetResult, 0, len(p.Targets))}
	all := append([]Reason(nil), planReasons...)
	for _, t := range p.Targets {
		h := l.Hosts[t.HostID]
		var rs []Reason
		if !h.Exists || !h.Readable || !h.Plannable || !l.ActorActive {
			rs = append(rs, ReasonActorLostPermission)
		}
		if h.Exists {
			stateChanged := h.State != t.State
			profileChanged := h.ProfileVersionID != t.ProfileVersionID
			memberChanged := h.MembershipDigest != t.MembershipDigest
			if stateChanged {
				rs = append(rs, ReasonHostStateChanged)
			}
			if profileChanged {
				rs = append(rs, ReasonProfileChanged)
			}
			if memberChanged {
				rs = append(rs, ReasonMembershipChanged)
			}
			// The environment is policy; a bumped policy revision that no more specific reason explains is policy too.
			if h.Env != t.Env || (h.PolicyRev != t.PolicyRev && !stateChanged && !profileChanged && !memberChanged) {
				rs = append(rs, ReasonHostPolicyChanged)
			}
		}
		rs = sortReasons(rs)
		res.Targets = append(res.Targets, TargetResult{HostID: t.HostID, Reasons: rs})
		all = append(all, rs...)
	}
	res.Reasons = sortReasons(all)
	res.OK = len(res.Reasons) == 0
	if !res.OK {
		res.Reason = res.Reasons[0]
	}
	if res.Reasons == nil {
		res.Reasons = []Reason{}
	}
	return res
}
