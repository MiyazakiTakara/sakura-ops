// Package authz is the pure policy engine of the hub (docs/15-permissions.md): roles
// are fixed sets of permissions, never a hierarchy; a user holds grants (role, scope,
// effect); a decision is default deny and an explicit deny always wins. The package
// has no I/O, so the whole matrix is table-tested.
package authz

import "sort"

// Permission is one verb of the hub. The vocabulary is closed: it is mirrored by the
// api_tokens permission check in the database and by the OpenAPI enum.
type Permission string

// The permission vocabulary. "Own" and "any" cancel are separate because Operator may
// cancel only its own runs while Admin may cancel any run in scope.
const (
	HostRead         Permission = "host.read"         // read hosts and runs in scope
	RunPlan          Permission = "run.plan"          // plan and start D0 diagnostics
	RunPlanChange    Permission = "run.plan.change"   // plan D1/Z1/Z2 (also needs the feature to be activated)
	RunApprove       Permission = "run.approve"       // approve a change in scope
	RunCancelOwn     Permission = "run.cancel.own"    // cancel a run the user started
	RunCancelAny     Permission = "run.cancel.any"    // cancel any run in scope
	TaskWrite        Permission = "task.write"        // import a draft task
	TaskPublish      Permission = "task.publish"      // publish a custom task version (global only)
	EnrollmentManage Permission = "enrollment.manage" // enrollment, revoke (global only)
	PolicyManage     Permission = "policy.manage"     // profile policy (global only)
	RBACManage       Permission = "rbac.manage"       // users, roles, groups (global only, reauth)
	SSHSession       Permission = "ssh.session"       // open an SSH session to a granted host
)

// AllPermissions is the closed vocabulary in a stable order.
func AllPermissions() []Permission {
	return []Permission{HostRead, RunPlan, RunPlanChange, RunApprove, RunCancelOwn, RunCancelAny,
		TaskWrite, TaskPublish, EnrollmentManage, PolicyManage, RBACManage, SSHSession}
}

// Valid reports whether p is in the vocabulary.
func (p Permission) Valid() bool {
	for _, q := range AllPermissions() {
		if p == q {
			return true
		}
	}
	return false
}

// GlobalOnly permissions can never be satisfied by a group-scoped grant: they act on
// the installation, not on a set of hosts.
func (p Permission) GlobalOnly() bool {
	switch p {
	case TaskPublish, EnrollmentManage, PolicyManage, RBACManage:
		return true
	}
	return false
}

// TokenEligible permissions may be placed in a scoped API token. Administration is
// session-only (it needs a fresh password confirmation, which a token cannot give).
func (p Permission) TokenEligible() bool {
	return p.Valid() && p != RBACManage && p != PolicyManage && p != EnrollmentManage
}

// Role is a fixed named set of permissions. Roles do not inherit from each other.
type Role string

// The built-in roles (seeded into the roles table).
const (
	Viewer       Role = "viewer"
	Operator     Role = "operator"
	Approver     Role = "approver"
	Admin        Role = "admin"
	RemoteAccess Role = "remote_access"
)

// AllRoles in a stable order.
func AllRoles() []Role { return []Role{Viewer, Operator, Approver, Admin, RemoteAccess} }

// Valid reports whether r is a built-in role.
func (r Role) Valid() bool {
	_, ok := rolePermissions[r]
	return ok
}

// rolePermissions follows the table in docs/15. Admin does not include run.plan or
// run.approve ("z Operator", "z Approver": the same user needs those roles too),
// secret management and SSH ("osobne"/"nie domyślnie").
var rolePermissions = map[Role][]Permission{
	Viewer:       {HostRead},
	Operator:     {HostRead, RunPlan, RunPlanChange, RunCancelOwn},
	Approver:     {HostRead, RunApprove},
	Admin:        {HostRead, RunCancelAny, TaskWrite, TaskPublish, EnrollmentManage, PolicyManage, RBACManage},
	RemoteAccess: {SSHSession},
}

// RolePermissions returns a copy of the permission set of r (nil for an unknown role).
func RolePermissions(r Role) []Permission {
	return append([]Permission(nil), rolePermissions[r]...)
}

func (r Role) has(p Permission) bool {
	for _, q := range rolePermissions[r] {
		if q == p {
			return true
		}
	}
	return false
}

// Effect of a grant.
type Effect string

// Grant effects. Deny wins over allow.
const (
	Allow Effect = "allow"
	Deny  Effect = "deny"
)

// Grant is one role assignment. GroupID is empty for the explicit global scope.
// Revoked grants are ignored by the engine (the store normally does not load them).
type Grant struct {
	ID      string
	Role    Role
	Effect  Effect
	GroupID string
	Revoked bool
}

// Global reports whether the grant has global scope.
func (g Grant) Global() bool { return g.GroupID == "" }

// Subject is the authenticated principal at decision time. Revision is the user's
// revision the grants were read under; it is echoed in every decision.
type Subject struct {
	UserID   string
	Revision int64
	Disabled bool
	Grants   []Grant
	// Limited marks a scoped token: Limit is then the token's permission set and the
	// effective permissions are intersection(Limit, grants). A session is not limited.
	Limited bool
	Limit   []Permission
}

type resourceKind int

const (
	kindGlobal resourceKind = iota
	kindGroups
	kindAny
)

// Resource is what a decision is about: the installation (Global), a resource that is
// a member of the listed groups (InGroups; a host in several groups lists them all), or
// "somewhere" (AnyScope, used only to gate a list endpoint whose rows are then filtered).
type Resource struct {
	kind   resourceKind
	groups []string
}

// Global is the installation itself, or a resource that is in no group.
func Global() Resource { return Resource{kind: kindGlobal} }

// InGroups is a resource that belongs to the given groups. With no groups it behaves
// like Global: only a global grant can reach a resource that is in no group.
func InGroups(ids ...string) Resource {
	if len(ids) == 0 {
		return Global()
	}
	return Resource{kind: kindGroups, groups: append([]string(nil), ids...)}
}

// AnyScope asks whether the subject holds the permission in at least one scope.
func AnyScope() Resource { return Resource{kind: kindAny} }

// Decision codes.
const (
	CodeOK                = "ok"
	CodeNoGrant           = "no_grant"
	CodeExplicitDeny      = "explicit_deny"
	CodeTokenScope        = "token_scope"
	CodeUnknownPermission = "unknown_permission"
	CodeSubjectInvalid    = "subject_invalid"
	CodeStaleRevision     = "stale_revision"
	CodeReauthRequired    = "reauth_required"
)

// Decision is the result of Decide. Revision is the subject's revision at decision time.
type Decision struct {
	Allow    bool
	Code     string
	Reason   string
	Revision int64
}

// Decide answers whether sub may exercise perm on res. Default deny; no hierarchy;
// an explicit deny that matches the resource wins over every allow.
func Decide(sub Subject, perm Permission, res Resource) Decision {
	d := func(allow bool, code, reason string) Decision {
		return Decision{Allow: allow, Code: code, Reason: reason, Revision: sub.Revision}
	}
	switch {
	case !perm.Valid():
		return d(false, CodeUnknownPermission, "permission is not in the vocabulary")
	case sub.UserID == "" || sub.Disabled:
		return d(false, CodeSubjectInvalid, "subject is missing or disabled")
	}
	if sub.Limited && !contains(sub.Limit, perm) {
		return d(false, CodeTokenScope, "token scope does not include the permission")
	}
	var allowed *Grant
	for i := range sub.Grants {
		g := &sub.Grants[i]
		if g.Revoked || !g.Role.has(perm) || !g.Effect.valid() {
			continue
		}
		if !matches(g, perm, res) {
			continue
		}
		if g.Effect == Deny {
			return d(false, CodeExplicitDeny, "a deny grant matches")
		}
		if allowed == nil {
			allowed = g
		}
	}
	if allowed == nil {
		return d(false, CodeNoGrant, "no grant gives the permission in this scope")
	}
	if res.kind == kindAny && !survivesDeny(sub, perm, allowed) {
		// Any-scope: pick another allow if this one is cancelled by a deny.
		return anyScope(sub, perm, d)
	}
	return d(true, CodeOK, "role "+string(allowed.Role))
}

func (e Effect) valid() bool { return e == Allow || e == Deny }

// matches reports whether grant g applies to (perm, res). A global grant covers every
// resource. A group grant covers resources that are in that group, never a global-only
// permission and never the installation itself.
func matches(g *Grant, perm Permission, res Resource) bool {
	if g.Global() {
		return true
	}
	if perm.GlobalOnly() {
		return false
	}
	switch res.kind {
	case kindGroups:
		return contains(res.groups, g.GroupID)
	case kindAny:
		return g.Effect == Allow // for the any-scope gate deny is applied per allow grant
	}
	return false
}

// survivesDeny: an allow grant is cancelled by a global deny of the permission or a deny
// of the same group.
func survivesDeny(sub Subject, perm Permission, a *Grant) bool {
	for i := range sub.Grants {
		g := &sub.Grants[i]
		if g.Revoked || g.Effect != Deny || !g.Role.has(perm) {
			continue
		}
		if g.Global() || g.GroupID == a.GroupID {
			return false
		}
	}
	return true
}

func anyScope(sub Subject, perm Permission, d func(bool, string, string) Decision) Decision {
	for i := range sub.Grants {
		g := &sub.Grants[i]
		if g.Revoked || g.Effect != Allow || !g.Role.has(perm) || (!g.Global() && perm.GlobalOnly()) {
			continue
		}
		if survivesDeny(sub, perm, g) {
			return d(true, CodeOK, "role "+string(g.Role))
		}
	}
	return d(false, CodeExplicitDeny, "every matching grant is denied")
}

func contains[T comparable](s []T, v T) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Visibility is the set of groups a list endpoint may show for one permission. It is
// meant to be turned into a filter applied BEFORE counting and pagination.
// Row visible when (All and not in Except) or in Groups.
type Visibility struct {
	All    bool
	Groups []string // groups granted explicitly (sorted, unique)
	Except []string // groups denied (sorted, unique); only relevant when All
}

// Visible computes where sub holds perm. A group-scoped grant of a global-only
// permission contributes nothing.
func Visible(sub Subject, perm Permission) Visibility {
	var v Visibility
	if !perm.Valid() || sub.UserID == "" || sub.Disabled || (sub.Limited && !contains(sub.Limit, perm)) {
		return v
	}
	allow, deny := map[string]bool{}, map[string]bool{}
	globalAllow, globalDeny := false, false
	for _, g := range sub.Grants {
		if g.Revoked || !g.Role.has(perm) {
			continue
		}
		switch {
		case g.Effect == Deny && g.Global():
			globalDeny = true
		case g.Effect == Deny:
			deny[g.GroupID] = true
		case g.Global():
			globalAllow = true
		case !perm.GlobalOnly():
			allow[g.GroupID] = true
		}
	}
	if globalDeny {
		return v
	}
	v.All = globalAllow
	for id := range allow {
		if !deny[id] {
			v.Groups = append(v.Groups, id)
		}
	}
	for id := range deny {
		v.Except = append(v.Except, id)
	}
	sort.Strings(v.Groups)
	sort.Strings(v.Except)
	return v
}

// Contains reports whether a resource in group id is visible.
func (v Visibility) Contains(id string) bool {
	if contains(v.Groups, id) {
		return true
	}
	return v.All && !contains(v.Except, id)
}

// Effective is a summary of what a subject can do, derived from Decide so that the
// GUI and the server can never disagree.
type Effective struct {
	Global []Permission
	Groups map[string][]Permission
}

// EffectivePermissions evaluates every permission on the installation and on every
// group the subject has a grant for.
func EffectivePermissions(sub Subject) Effective {
	e := Effective{Groups: map[string][]Permission{}}
	seen := map[string]bool{}
	for _, g := range sub.Grants {
		if !g.Revoked && !g.Global() {
			seen[g.GroupID] = true
		}
	}
	for _, p := range AllPermissions() {
		if Decide(sub, p, Global()).Allow {
			e.Global = append(e.Global, p)
		}
	}
	for id := range seen {
		var ps []Permission
		for _, p := range AllPermissions() {
			if !p.GlobalOnly() && Decide(sub, p, InGroups(id)).Allow {
				ps = append(ps, p)
			}
		}
		if len(ps) > 0 {
			e.Groups[id] = ps
		}
	}
	return e
}

// IsGlobalAdmin reports whether sub holds an active global allow grant of the admin role.
func IsGlobalAdmin(sub Subject) bool {
	return !sub.Disabled && Decide(sub, RBACManage, Global()).Allow
}
