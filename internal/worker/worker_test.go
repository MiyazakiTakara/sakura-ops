package worker

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/signerclient"
)

type nopStore struct{ Store }
type nopSigner struct{}

func (nopSigner) SignCommand(context.Context, string, string, string, string) (signerclient.Signed, error) {
	return signerclient.Signed{}, nil
}

func (nopSigner) SignCancel(context.Context, string, string) (signerclient.Signed, error) {
	return signerclient.Signed{}, nil
}

func TestNewValidatesTheConfiguration(t *testing.T) {
	t.Parallel()
	ok := Config{InstanceID: "worker-1"}
	if _, err := New(nopStore{}, nopSigner{}, ok); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Config{
		"no instance":      {},
		"whitespace":       {InstanceID: "a b"},
		"long instance":    {InstanceID: strings.Repeat("x", 65)},
		"concurrency high": {InstanceID: "w", Concurrency: MaxConcurrency + 1},
		"concurrency neg":  {InstanceID: "w", Concurrency: -1},
		"short lease":      {InstanceID: "w", Lease: time.Second},
		"long lease":       {InstanceID: "w", Lease: time.Hour},
		"fast poll":        {InstanceID: "w", Poll: time.Millisecond},
		"slow poll":        {InstanceID: "w", Poll: time.Hour},
	} {
		if _, err := New(nopStore{}, nopSigner{}, c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New(nil, nopSigner{}, ok); err == nil {
		t.Error("nil store accepted")
	}
	if _, err := New(nopStore{}, nil, ok); err == nil {
		t.Error("nil signer accepted")
	}
}

func TestCheckEnvelopeRejectsGarbage(t *testing.T) {
	t.Parallel()
	if _, err := checkEnvelope(signerclient.Signed{Envelope: []byte("{}"), Signature: make([]byte, 64), KeyID: "k"}, Prepared{}, "h"); err == nil {
		t.Fatal("an envelope that does not parse must be refused")
	}
}

func TestOrderedFirstFollowsThePriorityOfTheRecheck(t *testing.T) {
	t.Parallel()
	if got := orderedFirst([]string{"membership_changed", "host_state_changed", "expired"}); got != "expired" {
		t.Fatalf("got %s", got)
	}
	if got := orderedFirst([]string{"something_new"}); got != "something_new" {
		t.Fatalf("got %s", got)
	}
}
