package apitoken

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
)

type fakeStore struct {
	rec    Record
	grants []authz.Grant
	hash   []byte
}

func (f *fakeStore) TokenCreate(_ context.Context, _ string, _ int64, name string, hash []byte, p []authz.Permission, now, exp time.Time, _ auth.AuditEvent) (Meta, error) {
	f.hash = hash
	return Meta{ID: "id", Name: name, Permissions: p, CreatedAt: now, ExpiresAt: exp}, nil
}
func (f *fakeStore) TokenList(context.Context, string) ([]Meta, error) { return nil, nil }
func (f *fakeStore) TokenRevoke(context.Context, string, string, time.Time, auth.AuditEvent) error {
	return nil
}
func (f *fakeStore) TokenGetByHash(_ context.Context, h []byte) (Record, error) {
	if string(h) != string(f.hash) {
		return Record{}, ErrNotFound
	}
	return f.rec, nil
}
func (f *fakeStore) TokenTouch(context.Context, string, time.Time) error { return nil }
func (f *fakeStore) ActiveGrants(context.Context, string) ([]authz.Grant, error) {
	return f.grants, nil
}

func TestShape(t *testing.T) {
	good := Prefix + strings.Repeat("A", 43)
	if !ValidShape(good) {
		t.Fatal("good shape rejected")
	}
	for _, bad := range []string{"", Prefix, good + "A", good[:len(good)-1], "xxx_" + good[4:], Prefix + strings.Repeat("!", 43), Prefix + strings.Repeat("A", 42) + "B="} {
		if ValidShape(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCreateAndAuthenticate(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	f := &fakeStore{grants: []authz.Grant{{Role: authz.Viewer, Effect: authz.Allow}}}
	s := New(f, func() time.Time { return now }, nil)
	sub := authz.Subject{UserID: "u", Revision: 3, Grants: f.grants}
	tok, m, err := s.Create(context.Background(), sub, CreateInput{Name: "ci", Permissions: []string{"host.read"}, ExpiresDays: 90})
	if err != nil || m.ExpiresAt.Sub(now) != 90*24*time.Hour || !ValidShape(tok) {
		t.Fatalf("create: %v %+v", err, m)
	}
	f.rec = Record{ID: "id", UserID: "u", Permissions: m.Permissions, UserRevision: 3, ExpiresAt: m.ExpiresAt, CurrentRevision: 3}
	p, err := s.Authenticate(context.Background(), tok)
	if err != nil || !p.Subject.Limited || !authz.Decide(p.Subject, authz.HostRead, authz.Global()).Allow || authz.Decide(p.Subject, authz.RunPlan, authz.Global()).Allow {
		t.Fatalf("auth: %v %+v", err, p)
	}
	for name, mut := range map[string]func(*Record){
		"expired":  func(r *Record) { r.ExpiresAt = now },
		"revoked":  func(r *Record) { r.RevokedAt = now },
		"disabled": func(r *Record) { r.Disabled = true },
		"revision": func(r *Record) { r.CurrentRevision = 4 },
	} {
		r := f.rec
		mut(&r)
		g := &fakeStore{rec: r, hash: f.hash}
		if _, err := New(g, func() time.Time { return now }, nil).Authenticate(context.Background(), tok); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.Authenticate(context.Background(), Prefix+strings.Repeat("B", 43)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("unknown: %v", err)
	}
	for name, in := range map[string]CreateInput{
		"admin permission": {Name: "x", Permissions: []string{"rbac.manage"}, ExpiresDays: 1},
		"not held":         {Name: "x", Permissions: []string{"run.plan"}, ExpiresDays: 1},
		"91 days":          {Name: "x", Permissions: []string{"host.read"}, ExpiresDays: 91},
		"bad name":         {Name: "-x", Permissions: []string{"host.read"}, ExpiresDays: 1},
		"duplicate":        {Name: "x", Permissions: []string{"host.read", "host.read"}, ExpiresDays: 1},
	} {
		var v *ValidationError
		if _, _, err := s.Create(context.Background(), sub, in); !errors.As(err, &v) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
