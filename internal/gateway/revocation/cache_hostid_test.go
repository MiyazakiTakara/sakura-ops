package revocation

import (
	"context"
	"testing"
	"time"
)

// A cached good answer equals a fresh one, HostID included (Renew compares it with the certificate's host).
func TestCachedGoodAnswerKeepsTheHostID(t *testing.T) {
	ck := &clock{time.Now()}
	src := &fakeSource{rows: map[[2]string]Row{}}
	src.set(good(ck.t))
	c, err := New(src, Options{CacheTTL: 5 * time.Second, Now: ck.Now})
	if err != nil {
		t.Fatal(err)
	}
	fresh, _ := c.Lookup(context.Background(), issuer, serial, agent)
	hit, _ := c.Lookup(context.Background(), issuer, serial, agent)
	if src.calls != 1 || fresh.HostID != host || hit != fresh {
		t.Fatalf("calls %d fresh %+v hit %+v", src.calls, fresh, hit)
	}
}
