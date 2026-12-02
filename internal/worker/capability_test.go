package worker

import (
	"context"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
)

// capStore: Prepare answers PrepareUnsupported with a capability reason; the worker must end the host run as blocked with exactly that
// reason and sign nothing (issue #106).
type capStore struct {
	Store
	reasons []string
	refused []string
}

func (s *capStore) StartRuns(context.Context, time.Time) (int, error) { return 0, nil }
func (s *capStore) Reconcile(context.Context, time.Time, time.Duration, []string) (Reconciled, error) {
	return Reconciled{}, nil
}

func (s *capStore) Claim(context.Context, string, time.Duration, time.Time) (Claim, bool, error) {
	if len(s.refused) > 0 {
		return Claim{}, false, nil
	}
	return Claim{HostRunID: "hr", RunID: "r", HostID: "h", Owner: "w", Fence: 1}, true, nil
}

func (s *capStore) Prepare(context.Context, Claim, time.Time, plans.AvailabilityFunc) (Prepared, error) {
	return Prepared{Kind: PrepareUnsupported, PlanID: "p", StepID: "one", Reasons: s.reasons}, nil
}

func (s *capStore) Refuse(_ context.Context, _ Claim, _ Prepared, state, reason string, _ time.Time) error {
	s.refused = append(s.refused, state+":"+reason)
	return nil
}

type signCounter struct{ n int }

func (s *signCounter) SignCommand(context.Context, string, string, string, string) (signerclient.Signed, error) {
	s.n++
	return signerclient.Signed{}, nil
}

func (s *signCounter) SignCancel(context.Context, string, string) (signerclient.Signed, error) {
	s.n++
	return signerclient.Signed{}, nil
}

func TestPrepareUnsupportedBlocksWithTheCapabilityReasonAndNeverSigns(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		reasons []string
		want    string
	}{
		"missing":              {[]string{plans.CodeCapabilityMissing}, "blocked:capability_missing"},
		"unknown":              {[]string{plans.CodeCapabilityUnknown}, "blocked:capability_unknown"},
		"no reason is unknown": {nil, "blocked:capability_unknown"},
	} {
		st := &capStore{reasons: tc.reasons}
		sg := &signCounter{}
		w, err := New(st, sg, Config{InstanceID: "w"})
		if err != nil {
			t.Fatal(err)
		}
		if !w.Step(context.Background()) {
			t.Fatalf("%s: nothing was done", name)
		}
		if len(st.refused) != 1 || st.refused[0] != tc.want {
			t.Errorf("%s: refused %v, want %s", name, st.refused, tc.want)
		}
		if sg.n != 0 {
			t.Errorf("%s: the signer was called %d times", name, sg.n)
		}
		if w.Stats().CapabilityBlocked != 1 {
			t.Errorf("%s: stats %+v", name, w.Stats())
		}
	}
}
