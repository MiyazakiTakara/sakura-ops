package httpserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/MiyazakiTakara/sakura-ops/internal/api/apitypes"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/authz"
)

func peekServer(sess auth.Session, err error) *server {
	return &server{
		log:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		peek: func(context.Context, string) (auth.Session, error) { return sess, err },
	}
}

// A transient failure of the session lookup must hand back the subject the stream already has, never an empty one: an empty
// subject makes the next read answer "not found" and ends a healthy stream as not_visible (finding of the PR #88 review).
func TestRecheckKeepsTheCurrentSubjectOnATransientFailure(t *testing.T) {
	cur := authz.Subject{UserID: "u1", Revision: 7}
	s := peekServer(auth.Session{}, errors.New("connection reset"))
	got, reason, transient := s.recheckStream(context.Background(), "tok", cur)
	if reason != "" || !transient {
		t.Fatalf("reason %q transient %v", reason, transient)
	}
	if got.UserID != "u1" || got.Revision != 7 {
		t.Fatalf("the subject must be returned unchanged, got %+v", got)
	}
}

func TestRecheckEndsOnAnEndedSession(t *testing.T) {
	cur := authz.Subject{UserID: "u1", Revision: 7}
	s := peekServer(auth.Session{}, auth.ErrUnauthenticated)
	if _, reason, _ := s.recheckStream(context.Background(), "tok", cur); reason != apitypes.RunEventClosedReasonSessionEnded {
		t.Fatalf("reason %q", reason)
	}
}

// A user who must change the password reaches nothing but the change itself; a stream must not outlive that state.
func TestRecheckEndsWhenThePasswordMustBeChanged(t *testing.T) {
	cur := authz.Subject{UserID: "u1", Revision: 7}
	s := peekServer(auth.Session{UserID: "u1", Revision: 7, MustChange: true}, nil)
	if _, reason, _ := s.recheckStream(context.Background(), "tok", cur); reason != apitypes.RunEventClosedReasonSessionEnded {
		t.Fatalf("reason %q", reason)
	}
}

func TestRecheckTakesTheFreshSubject(t *testing.T) {
	cur := authz.Subject{UserID: "u1", Revision: 7}
	s := peekServer(auth.Session{UserID: "u1", Revision: 8}, nil)
	got, reason, transient := s.recheckStream(context.Background(), "tok", cur)
	if reason != "" || transient || got.Revision != 8 {
		t.Fatalf("%+v %q %v", got, reason, transient)
	}
}
