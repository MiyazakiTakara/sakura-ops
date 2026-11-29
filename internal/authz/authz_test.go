package authz

import (
	"fmt"
	"slices"
	"testing"
)

const (
	gOwn     = "00000000-0000-0000-0000-00000000000a"
	gForeign = "00000000-0000-0000-0000-00000000000b"
)

// expected is written out independently of rolePermissions, straight from the
// table in docs/15-permissions.md.
var expected = map[Role][]Permission{
	Viewer:       {"host.read"},
	Operator:     {"host.read", "run.plan", "run.plan.change", "run.cancel.own"},
	Approver:     {"host.read", "run.approve"},
	Admin:        {"host.read", "run.cancel.any", "task.write", "task.publish", "enrollment.manage", "policy.manage", "rbac.manage"},
	RemoteAccess: {"ssh.session"},
}

func sub(grants ...Grant) Subject { return Subject{UserID: "u1", Revision: 7, Grants: grants} }

func TestRolesAreFixedSetsNotAHierarchy(t *testing.T) {
	for _, r := range AllRoles() {
		got := RolePermissions(r)
		if !slices.Equal(sortedCopy(got), sortedCopy(expected[r])) {
			t.Errorf("%s: got %v want %v", r, got, expected[r])
		}
	}
	// Admin has neither run.plan nor run.approve ("z Operator", "z Approver").
	for _, p := range []Permission{RunPlan, RunApprove, SSHSession} {
		if Decide(sub(Grant{Role: Admin, Effect: Allow}), p, Global()).Allow {
			t.Errorf("admin alone must not have %s", p)
		}
	}
	// Roles add up only when granted explicitly.
	both := sub(Grant{Role: Admin, Effect: Allow}, Grant{Role: Operator, Effect: Allow})
	if !Decide(both, RunPlan, Global()).Allow {
		t.Error("admin + operator must be able to plan")
	}
	if got := RolePermissions("nope"); got != nil {
		t.Errorf("unknown role has permissions %v", got)
	}
}

func sortedCopy[T ~string](s []T) []T {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// TestMatrix: every role x permission x resource x grant state.
func TestMatrix(t *testing.T) {
	type grantCase struct {
		name  string
		grant func(Role) []Grant
		// reach says whether the grant covers the resource (before the role check).
		reach func(res string) bool
	}
	grants := []grantCase{
		{"global active", func(r Role) []Grant { return []Grant{{Role: r, Effect: Allow}} }, func(string) bool { return true }},
		{"own group active", func(r Role) []Grant { return []Grant{{Role: r, Effect: Allow, GroupID: gOwn}} },
			func(res string) bool { return res == "own" || res == "own+foreign" }},
		{"global revoked", func(r Role) []Grant { return []Grant{{Role: r, Effect: Allow, Revoked: true}} }, func(string) bool { return false }},
		{"own group revoked", func(r Role) []Grant { return []Grant{{Role: r, Effect: Allow, GroupID: gOwn, Revoked: true}} }, func(string) bool { return false }},
		{"no grant", func(Role) []Grant { return nil }, func(string) bool { return false }},
	}
	resources := map[string]Resource{
		"own":         InGroups(gOwn),
		"foreign":     InGroups(gForeign),
		"own+foreign": InGroups(gOwn, gForeign),
		"ungrouped":   InGroups(),
		"global":      Global(),
	}
	for _, role := range AllRoles() {
		for _, perm := range AllPermissions() {
			for _, gc := range grants {
				for rn, res := range resources {
					want := slices.Contains(expected[role], perm) && gc.reach(rn)
					// Group-scoped grants never satisfy a global-only permission; "ungrouped" and
					// "global" are reached only by global grants (reach already says so).
					if perm.GlobalOnly() && gc.name == "own group active" {
						want = false
					}
					got := Decide(sub(gc.grant(role)...), perm, res)
					if got.Allow != want {
						t.Errorf("%s %s | %s | %s: allow=%v want %v (%s)", role, perm, gc.name, rn, got.Allow, want, got.Code)
					}
					if got.Revision != 7 || got.Code == "" || got.Reason == "" {
						t.Errorf("decision lacks code/reason/revision: %+v", got)
					}
					if !got.Allow && want == false && got.Code != CodeNoGrant {
						t.Errorf("%s %s | %s | %s: deny code %s, want no_grant", role, perm, gc.name, rn, got.Code)
					}
				}
			}
		}
	}
}

func TestDefaultDenyAndInvalidSubjects(t *testing.T) {
	if d := Decide(Subject{}, HostRead, Global()); d.Allow || d.Code != CodeSubjectInvalid {
		t.Errorf("empty subject: %+v", d)
	}
	dis := sub(Grant{Role: Admin, Effect: Allow})
	dis.Disabled = true
	if d := Decide(dis, RBACManage, Global()); d.Allow || d.Code != CodeSubjectInvalid {
		t.Errorf("disabled subject: %+v", d)
	}
	if d := Decide(sub(Grant{Role: Admin, Effect: Allow}), "made.up", Global()); d.Allow || d.Code != CodeUnknownPermission {
		t.Errorf("unknown permission: %+v", d)
	}
	if d := Decide(sub(Grant{Role: "ghost", Effect: Allow}), HostRead, Global()); d.Allow {
		t.Errorf("unknown role granted something: %+v", d)
	}
	if d := Decide(sub(Grant{Role: Viewer, Effect: "maybe"}), HostRead, Global()); d.Allow {
		t.Errorf("unknown effect granted something: %+v", d)
	}
}

func TestDenyWins(t *testing.T) {
	cases := []struct {
		name   string
		grants []Grant
		res    Resource
		want   bool
	}{
		{"deny in same group beats global allow", []Grant{{Role: Viewer, Effect: Allow}, {Role: Viewer, Effect: Deny, GroupID: gOwn}}, InGroups(gOwn), false},
		{"deny elsewhere does not matter", []Grant{{Role: Viewer, Effect: Allow}, {Role: Viewer, Effect: Deny, GroupID: gForeign}}, InGroups(gOwn), true},
		{"host in two groups, one denied", []Grant{{Role: Viewer, Effect: Allow, GroupID: gOwn}, {Role: Viewer, Effect: Deny, GroupID: gForeign}}, InGroups(gOwn, gForeign), false},
		{"global deny beats group allow", []Grant{{Role: Viewer, Effect: Allow, GroupID: gOwn}, {Role: Viewer, Effect: Deny}}, InGroups(gOwn), false},
		{"deny is per role permission set", []Grant{{Role: Operator, Effect: Allow, GroupID: gOwn}, {Role: Approver, Effect: Deny, GroupID: gOwn}}, InGroups(gOwn), false}, // host.read is in both
		{"revoked deny is ignored", []Grant{{Role: Viewer, Effect: Allow}, {Role: Viewer, Effect: Deny, GroupID: gOwn, Revoked: true}}, InGroups(gOwn), true},
	}
	for _, c := range cases {
		d := Decide(sub(c.grants...), HostRead, c.res)
		if d.Allow != c.want {
			t.Errorf("%s: %+v", c.name, d)
		}
		if !c.want && d.Code != CodeExplicitDeny {
			t.Errorf("%s: code %s", c.name, d.Code)
		}
	}
	// A deny of the approver role does not touch run.plan of an operator grant.
	s := sub(Grant{Role: Operator, Effect: Allow, GroupID: gOwn}, Grant{Role: Approver, Effect: Deny, GroupID: gOwn})
	if !Decide(s, RunPlan, InGroups(gOwn)).Allow {
		t.Error("approver deny must not remove operator-only permissions")
	}
}

func TestAnyScopeGate(t *testing.T) {
	// A deny in one group does not hide the permission held in another.
	s := sub(Grant{Role: Viewer, Effect: Allow, GroupID: gOwn}, Grant{Role: Viewer, Effect: Allow, GroupID: gForeign}, Grant{Role: Viewer, Effect: Deny, GroupID: gOwn})
	if !Decide(s, HostRead, AnyScope()).Allow {
		t.Error("allow in the second group must pass the gate")
	}
	s = sub(Grant{Role: Viewer, Effect: Allow, GroupID: gOwn}, Grant{Role: Viewer, Effect: Deny, GroupID: gOwn})
	if Decide(s, HostRead, AnyScope()).Allow {
		t.Error("the only allow is denied")
	}
	s = sub(Grant{Role: Viewer, Effect: Allow}, Grant{Role: Viewer, Effect: Deny})
	if Decide(s, HostRead, AnyScope()).Allow {
		t.Error("global deny must close the gate")
	}
	// A group grant never opens a global-only gate.
	if Decide(sub(Grant{Role: Admin, Effect: Allow, GroupID: gOwn}), RBACManage, AnyScope()).Allow {
		t.Error("group admin must not pass rbac.manage")
	}
	if !Decide(sub(Grant{Role: Admin, Effect: Allow, GroupID: gOwn}), HostRead, AnyScope()).Allow {
		t.Error("group admin reads in its group")
	}
	if Decide(sub(Grant{Role: Viewer, Effect: Allow, Revoked: true}), HostRead, AnyScope()).Allow {
		t.Error("revoked grant opens the gate")
	}
}

func TestTokenLimitIsIntersection(t *testing.T) {
	s := sub(Grant{Role: Operator, Effect: Allow})
	s.Limited, s.Limit = true, []Permission{HostRead, RunApprove}
	if !Decide(s, HostRead, Global()).Allow {
		t.Error("in both sets")
	}
	if d := Decide(s, RunPlan, Global()); d.Allow || d.Code != CodeTokenScope {
		t.Errorf("not in token scope: %+v", d)
	}
	if d := Decide(s, RunApprove, Global()); d.Allow || d.Code != CodeNoGrant {
		t.Errorf("in token scope but the user lost it: %+v", d)
	}
	s.Limit = nil // limited with an empty set can do nothing
	if Decide(s, HostRead, Global()).Allow {
		t.Error("empty token scope allowed something")
	}
}

func TestVisibleAndEffective(t *testing.T) {
	s := sub(
		Grant{Role: Viewer, Effect: Allow, GroupID: gOwn},
		Grant{Role: Operator, Effect: Allow, GroupID: gForeign},
		Grant{Role: Operator, Effect: Deny, GroupID: gForeign}, // deny wins: foreign group is invisible
		Grant{Role: Admin, Effect: Allow, GroupID: gOwn},
	)
	v := Visible(s, HostRead)
	if v.All || !slices.Equal(v.Groups, []string{gOwn}) || v.Contains(gForeign) || !v.Contains(gOwn) {
		t.Errorf("visibility %+v", v)
	}
	if v := Visible(s, RBACManage); v.All || len(v.Groups) != 0 {
		t.Errorf("group admin sees global-only scope: %+v", v)
	}
	g := sub(Grant{Role: Viewer, Effect: Allow}, Grant{Role: Viewer, Effect: Deny, GroupID: gForeign})
	v = Visible(g, HostRead)
	if !v.All || v.Contains(gForeign) || !v.Contains(gOwn) {
		t.Errorf("global minus except: %+v", v)
	}
	if v := Visible(sub(Grant{Role: Viewer, Effect: Allow}, Grant{Role: Viewer, Effect: Deny}), HostRead); v.All || v.Contains(gOwn) {
		t.Errorf("global deny: %+v", v)
	}
	if v := Visible(sub(), HostRead); v.All || v.Contains(gOwn) {
		t.Errorf("no grants: %+v", v)
	}

	e := EffectivePermissions(s)
	if len(e.Global) != 0 {
		t.Errorf("global %v", e.Global)
	}
	if got := e.Groups[gOwn]; !slices.Contains(got, HostRead) || !slices.Contains(got, TaskWrite) || slices.Contains(got, RBACManage) {
		t.Errorf("own group %v", got)
	}
	if _, ok := e.Groups[gForeign]; ok {
		t.Errorf("denied group appears: %v", e.Groups[gForeign])
	}
	// The summary is exactly what Decide says.
	for _, id := range []string{gOwn, gForeign} {
		for _, p := range AllPermissions() {
			if p.GlobalOnly() {
				continue
			}
			if slices.Contains(e.Groups[id], p) != Decide(s, p, InGroups(id)).Allow {
				t.Errorf("summary disagrees with Decide for %s in %s", p, id)
			}
		}
	}
	if !IsGlobalAdmin(sub(Grant{Role: Admin, Effect: Allow})) || IsGlobalAdmin(sub(Grant{Role: Admin, Effect: Allow, GroupID: gOwn})) ||
		IsGlobalAdmin(sub(Grant{Role: Admin, Effect: Allow, Revoked: true})) {
		t.Error("IsGlobalAdmin")
	}
}

func TestTokenEligibility(t *testing.T) {
	for _, p := range []Permission{RBACManage, PolicyManage, EnrollmentManage, "bogus"} {
		if p.TokenEligible() {
			t.Errorf("%s must not be token eligible", p)
		}
	}
	if !HostRead.TokenEligible() || !RunPlan.TokenEligible() {
		t.Error("read and plan tokens must be possible")
	}
	_ = fmt.Sprint(AllRoles())
}
