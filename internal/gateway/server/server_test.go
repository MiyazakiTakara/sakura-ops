package server_test

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
)

func TestHandshakeAndHello(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	c := r.dial(a)
	sh := c.hello(agentA, hostA, "boot-1", 1)
	if sh.Status != pb.ServerHello_STATUS_OK || sh.ConnectionEpoch != 1 || sh.MaxFrameBytes != server.MaxFrame || sh.HeartbeatIntervalSeconds != 1 ||
		sh.Negotiated.GetMajor() != 1 || sh.ServerTime == nil {
		t.Fatalf("%+v", sh)
	}
	time.Sleep(300 * time.Millisecond) // past the minimum gap between two database writes of one stream
	if err := c.st.Send(hbMsg(1, 1, "boot-1", "cmd-1")); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, "heartbeat recorded", func() bool { return r.st.Snapshot(agentA).Heartbeats >= 1 })
	// A reconnect gets the next epoch; the old stream (same boot id) is fenced and closed.
	c2 := r.dial(a)
	sh2 := c2.hello(agentA, hostA, "boot-1", 2)
	if sh2.ConnectionEpoch != 2 {
		t.Fatalf("epoch %d", sh2.ConnectionEpoch)
	}
	ms, err := c.drain(5 * time.Second)
	if err == nil || codeOf(err) != "Aborted" || !hasCode(ms, pb.ProtocolError_CODE_STALE_EPOCH) {
		t.Fatalf("old stream: %v %v", ms, err)
	}
}

func TestHelloDeadline(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	start := time.Now()
	ms, err := c.drain(5 * time.Second)
	if codeOf(err) != "DeadlineExceeded" || !hasCode(ms, pb.ProtocolError_CODE_HANDSHAKE_TIMEOUT) {
		t.Fatalf("%v %v", ms, err)
	}
	if d := time.Since(start); d < 500*time.Millisecond || d > 3*time.Second {
		t.Fatalf("closed after %s", d)
	}
	eventually(t, 2*time.Second, "reject recorded", func() bool { return r.st.Snapshot(agentA).RejectWhy == "handshake_timeout" })
}

func TestVersionMismatch(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	m := helloMsg(agentA, hostA, "b", 1)
	m.Version = &pb.ProtocolVersion{Major: 2}
	if err := c.st.Send(m); err != nil {
		t.Fatal(err)
	}
	ms, err := c.drain(5 * time.Second)
	if codeOf(err) != "FailedPrecondition" || !hasCode(ms, pb.ProtocolError_CODE_INCOMPATIBLE_VERSION) {
		t.Fatalf("%v %v", ms, err)
	}
	sh := ms[0].GetServerHello()
	if sh == nil || sh.Status != pb.ServerHello_STATUS_INCOMPATIBLE_VERSION || sh.Reason == "" || sh.Negotiated.GetMajor() != 1 {
		t.Fatalf("%v", ms[0])
	}
	eventually(t, 2*time.Second, "reject recorded", func() bool { return r.st.Snapshot(agentA).RejectWhy == "version_incompatible" })
	if got := r.st.Snapshot(agentA); got.Epoch != 0 || got.Open {
		t.Fatalf("an incompatible agent must not get an epoch: %+v", got)
	}
}

func TestIdentityFromCertificateOnly(t *testing.T) {
	for name, h := range map[string][2]string{"agent mismatch": {agentB, hostA}, "host mismatch": {agentA, hostB}, "empty host": {agentA, ""}} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c := r.dial(r.agent(agentA, hostA))
			if err := c.st.Send(helloMsg(h[0], h[1], "b", 1)); err != nil {
				t.Fatal(err)
			}
			ms, err := c.drain(5 * time.Second)
			if codeOf(err) != "PermissionDenied" || !hasCode(ms, pb.ProtocolError_CODE_UNAUTHENTICATED) {
				t.Fatalf("%v %v", ms, err)
			}
			eventually(t, 2*time.Second, "reject recorded", func() bool { return r.st.Snapshot(agentA).RejectWhy == "identity_mismatch" })
			if r.st.Snapshot(agentB).Epoch != 0 {
				t.Fatal("the Hello's agent id must never be used as the identity")
			}
		})
	}
}

func TestInvalidHello(t *testing.T) {
	bad := map[string]func(*pb.Hello){
		"short nonce":    func(h *pb.Hello) { h.ConnectionNonce = []byte{1, 2, 3} },
		"empty boot id":  func(h *pb.Hello) { h.BootId = "" },
		"long boot id":   func(h *pb.Hello) { h.BootId = strings.Repeat("a", 65) },
		"no version":     func(h *pb.Hello) { h.AgentVersion = "" },
		"many caps":      func(h *pb.Hello) { h.Capabilities = make([]string, 129) },
		"control chars":  func(h *pb.Hello) { h.AgentVersion = "a\x00b" },
		"huge cap":       func(h *pb.Hello) { h.Capabilities = []string{strings.Repeat("x", 300)} },
		"cap control":    func(h *pb.Hello) { h.Capabilities = []string{"action/a.b@1\n"} },
		"cap NUL":        func(h *pb.Hello) { h.Capabilities = []string{"action/a.b@1\x00"} },
		"cap space":      func(h *pb.Hello) { h.Capabilities = []string{"action/a.b @1"} },
		"cap non ASCII":  func(h *pb.Hello) { h.Capabilities = []string{"action/a.b@1\u00e9"} },
		"empty cap":      func(h *pb.Hello) { h.Capabilities = []string{""} },
		"resume too big": func(h *pb.Hello) { h.Resume = make([]*pb.ResumeEntry, 65) },
	}
	for name, mod := range bad {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c := r.dial(r.agent(agentA, hostA))
			m := helloMsg(agentA, hostA, "b", 1)
			mod(m.GetHello())
			for i, e := range m.GetHello().Resume {
				if e == nil {
					m.GetHello().Resume[i] = &pb.ResumeEntry{CommandId: "x"}
				}
			}
			_ = c.st.Send(m)
			ms, err := c.drain(5 * time.Second)
			if err == nil || !hasCode(ms, pb.ProtocolError_CODE_INVALID_FIELD) {
				t.Fatalf("%v %v", ms, err)
			}
			if r.st.Snapshot(agentA).Epoch != 0 {
				t.Fatal("an invalid Hello got an epoch")
			}
		})
	}
}

func TestFirstFrameMustBeHello(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	_ = c.st.Send(hbMsg(1, 1, "b"))
	ms, err := c.drain(5 * time.Second)
	if err == nil || !hasCode(ms, pb.ProtocolError_CODE_INVALID_FIELD) {
		t.Fatalf("%v %v", ms, err)
	}
}

func TestUnknownMessageFailsClosed(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	// An envelope with no known body (what a newer minor's new case looks like to this receiver).
	if err := c.st.Send(&pb.AgentMessage{Version: ver()}); err != nil {
		t.Fatal(err)
	}
	ms, err := c.drain(5 * time.Second)
	if err == nil || !hasCode(ms, pb.ProtocolError_CODE_UNKNOWN_MESSAGE) {
		t.Fatalf("%v %v", ms, err)
	}
	eventually(t, 2*time.Second, "close recorded", func() bool { return r.st.Snapshot(agentA).CloseReason == "protocol_error" })
}

func TestHeartbeatValidation(t *testing.T) {
	cases := map[string]struct {
		m    func() *pb.AgentMessage
		want pb.ProtocolError_Code
	}{
		"stale epoch":   {func() *pb.AgentMessage { return hbMsg(9, 1, "b") }, pb.ProtocolError_CODE_STALE_EPOCH},
		"zero seq":      {func() *pb.AgentMessage { return hbMsg(1, 0, "b") }, pb.ProtocolError_CODE_INVALID_FIELD},
		"boot change":   {func() *pb.AgentMessage { return hbMsg(1, 1, "other") }, pb.ProtocolError_CODE_INVALID_FIELD},
		"many active":   {func() *pb.AgentMessage { return hbMsg(1, 1, "b", make([]string, 65)...) }, pb.ProtocolError_CODE_INVALID_FIELD},
		"bad active id": {func() *pb.AgentMessage { return hbMsg(1, 1, "b", "a b") }, pb.ProtocolError_CODE_INVALID_FIELD},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			c := r.dial(r.agent(agentA, hostA))
			c.hello(agentA, hostA, "b", 1)
			_ = c.st.Send(tc.m())
			ms, err := c.drain(5 * time.Second)
			if err == nil || !hasCode(ms, tc.want) {
				t.Fatalf("%v %v", ms, err)
			}
		})
	}
	t.Run("seq must increase", func(t *testing.T) {
		r := newRig(t)
		c := r.dial(r.agent(agentA, hostA))
		c.hello(agentA, hostA, "b", 1)
		_ = c.st.Send(hbMsg(1, 5, "b"))
		_ = c.st.Send(hbMsg(1, 5, "b"))
		ms, err := c.drain(5 * time.Second)
		if err == nil || !hasCode(ms, pb.ProtocolError_CODE_INVALID_FIELD) {
			t.Fatalf("%v %v", ms, err)
		}
	})
}

func TestHeartbeatTimeoutClosesStream(t *testing.T) {
	r := newRig(t, func(c *server.Config) { c.HeartbeatInterval, c.OfflineAfter = 500*time.Millisecond, time.Second })
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	start := time.Now()
	_, err := c.drain(5 * time.Second)
	if codeOf(err) != "DeadlineExceeded" {
		t.Fatalf("%v", err)
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 2500*time.Millisecond {
		t.Fatalf("closed after %s, want about OfflineAfter (1s)", d)
	}
	eventually(t, 2*time.Second, "close recorded", func() bool { return r.st.Snapshot(agentA).CloseReason == "heartbeat_timeout" })
}

func TestHeartbeatKeepsStreamAlive(t *testing.T) {
	r := newRig(t, func(c *server.Config) {
		c.HeartbeatInterval, c.OfflineAfter = 300*time.Millisecond, 700*time.Millisecond
	})
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	for i := uint64(1); i <= 8; i++ {
		time.Sleep(250 * time.Millisecond)
		if err := c.st.Send(hbMsg(1, i, "b")); err != nil {
			t.Fatalf("heartbeat %d: %v", i, err)
		}
	}
	if r.st.Snapshot(agentA).CloseReason != "" {
		t.Fatal("a heartbeating stream was closed")
	}
}

// --- revocation, retire, expiry (Gate 3d) ---------------------------------------------------------

func TestRevokedCertificateRefusedAtHandshake(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	r.chk.Set(a.Serial, revocation.CertRevoked)
	cc, err := tlsDialAndRead(r, a)
	if err == nil {
		t.Fatalf("a revoked certificate completed the handshake and a read: %v", cc)
	}
	if r.srv.Stats().HandshakesDeny.Load() == 0 {
		t.Fatal("the denial was not counted")
	}
	// A registry failure is a denial too (fail closed).
	b := r.agent(agentB, hostB)
	r.chk.Fail(true)
	if _, err := tlsDialAndRead(r, b); err == nil {
		t.Fatal("a certificate was accepted while the registry was down")
	}
	r.chk.Fail(false)
	if _, err := tlsDialAndRead(r, b); err != nil && !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("a good certificate must connect once the registry is back: %v", err)
	}
}

// tlsDialAndRead completes a TLS handshake as the agent and then reads: in TLS 1.3 the server's verdict arrives after the
// client considers the handshake finished, so the first read reveals a refusal.
func tlsDialAndRead(r *rig, a interface{ TLS() tls.Certificate }) (string, error) {
	tc := r.tlsConf(nil)
	tc.Certificates = []tls.Certificate{a.TLS()}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", r.addr, tc)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	_, err = conn.Read(buf)
	if err != nil && strings.Contains(err.Error(), "timeout") {
		return conn.ConnectionState().NegotiatedProtocol, nil // the server waits for our HTTP/2 preface: accepted
	}
	return conn.ConnectionState().NegotiatedProtocol, err
}

func TestRevocationClosesAnOpenStream(t *testing.T) {
	cases := map[string]struct {
		st     revocation.Status
		reason string
		pe     pb.ProtocolError_Code
	}{
		"certificate revoked": {revocation.CertRevoked, "certificate_revoked", pb.ProtocolError_CODE_UNAUTHENTICATED},
		"identity revoked":    {revocation.IdentityRevoked, "identity_revoked", pb.ProtocolError_CODE_UNAUTHENTICATED},
		"host retired":        {revocation.HostRetired, "host_retired", pb.ProtocolError_CODE_UNAUTHENTICATED},
		"expired in registry": {revocation.Expired, "certificate_expired", pb.ProtocolError_CODE_UNAUTHENTICATED},
		"unknown":             {revocation.Unknown, "certificate_revoked", pb.ProtocolError_CODE_UNAUTHENTICATED},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t) // RecheckInterval 250 ms
			a := r.agent(agentA, hostA)
			c := r.dial(a)
			c.hello(agentA, hostA, "b", 1)
			time.Sleep(100 * time.Millisecond)
			t0 := time.Now()
			r.chk.Set(a.Serial, tc.st)
			ms, err := c.drain(3 * time.Second)
			took := time.Since(t0)
			if codeOf(err) != "Unauthenticated" || !hasCode(ms, tc.pe) {
				t.Fatalf("%v %v", ms, err)
			}
			// The documented bound: one recheck interval plus a lookup.
			if took > 250*time.Millisecond+500*time.Millisecond {
				t.Fatalf("closed after %s, bound is the recheck interval (250ms) plus a lookup", took)
			}
			eventually(t, 2*time.Second, "close recorded", func() bool { return r.st.Snapshot(agentA).CloseReason == tc.reason })
		})
	}
}

func TestRegistryOutageClosesStreams(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	r.chk.Fail(true)
	_, err := c.drain(3 * time.Second)
	if codeOf(err) != "Unavailable" {
		t.Fatalf("%v", err)
	}
	eventually(t, 2*time.Second, "close recorded", func() bool { return r.st.Snapshot(agentA).CloseReason == "lookup_failed" })
}

func TestHelloRefusedForRevokedAgent(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	c := r.dial(a)                                  // passes the handshake...
	r.chk.Set(a.Serial, revocation.IdentityRevoked) // ...and is revoked before its Hello
	_ = c.st.Send(helloMsg(agentA, hostA, "b", 1))
	ms, err := c.drain(3 * time.Second)
	if codeOf(err) != "Unauthenticated" || ms[0].GetServerHello().GetStatus() != pb.ServerHello_STATUS_REJECTED {
		t.Fatalf("%v %v", ms, err)
	}
	if r.st.Snapshot(agentA).Epoch != 0 {
		t.Fatal("a revoked agent got an epoch")
	}
}

func TestCertificateExpiryClosesALongLivedConnection(t *testing.T) {
	r := newRig(t, func(c *server.Config) { c.RecheckInterval = 30 * time.Second }) // the timer, not the recheck, must do it
	a := r.ca.Issue(t, agentA, hostA, time.Now().Add(-time.Minute), time.Now().Add(2*time.Second))
	c := r.dial(a)
	c.hello(agentA, hostA, "b", 1)
	_, err := c.drain(6 * time.Second)
	if codeOf(err) != "Unauthenticated" {
		t.Fatalf("%v", err)
	}
	eventually(t, 2*time.Second, "close recorded", func() bool { return r.st.Snapshot(agentA).CloseReason == "certificate_expired" })
	// Closed at NotAfter (certificates have whole-second resolution), not later.
	if r.st.Snapshot(agentA).Heartbeats != 0 {
		t.Fatal("unexpected heartbeat")
	}
}

func TestExpiredAndNotYetValidCertificatesRefused(t *testing.T) {
	r := newRig(t)
	for name, a := range map[string]interface{ TLS() tls.Certificate }{
		"expired":       r.ca.Issue(t, agentA, hostA, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)),
		"not yet valid": r.ca.Issue(t, agentA, hostA, time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)),
	} {
		if _, err := tlsDialAndRead(r, a); err == nil {
			t.Errorf("%s certificate was accepted", name)
		}
	}
}

func TestTLSRequirements(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	other := newRig(t) // another agent CA
	foreign := other.agent(agentA, hostA)
	try := func(mod func(*tls.Config), cert interface{ TLS() tls.Certificate }) error {
		tc := r.tlsConf(nil)
		if cert != nil {
			tc.Certificates = []tls.Certificate{cert.TLS()}
		}
		mod(tc)
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", r.addr, tc)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		_, err = conn.Read(make([]byte, 1))
		if err != nil && strings.Contains(err.Error(), "timeout") {
			return nil
		}
		return err
	}
	if err := try(func(*tls.Config) {}, a); err != nil {
		t.Fatalf("a valid client was refused: %v", err)
	}
	if err := try(func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12; c.MinVersion = tls.VersionTLS12 }, a); err == nil {
		t.Error("TLS 1.2 was accepted")
	}
	if err := try(func(*tls.Config) {}, nil); err == nil {
		t.Error("a client without a certificate was accepted")
	}
	if err := try(func(*tls.Config) {}, foreign); err == nil {
		t.Error("a certificate of another CA was accepted")
	}
	if err := try(func(c *tls.Config) { c.NextProtos = []string{"http/1.1"} }, a); err == nil {
		t.Error("a client offering no h2 was accepted")
	}
	if err := try(func(c *tls.Config) { c.ServerName = "other.lab.test" }, a); err == nil {
		t.Error("the client did not verify the server name")
	}
}

// --- ALPN (Gate 3i, direct topology) ----------------------------------------------------------------

func TestALPNNegotiatesH2(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	tc := r.tlsConf(nil)
	tc.Certificates = []tls.Certificate{a.TLS()}
	conn, err := tls.Dial("tcp", r.addr, tc)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cs := conn.ConnectionState()
	if cs.NegotiatedProtocol != "h2" || cs.Version != tls.VersionTLS13 {
		t.Fatalf("ALPN %q version %x", cs.NegotiatedProtocol, cs.Version)
	}
	if cs.DidResume {
		t.Fatal("resumption must be off")
	}
}

// --- duplicate streams and fencing ----------------------------------------------------------------

func TestDuplicateStreamFreezesAndClosesTheNewOne(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	c1 := r.dial(a)
	c1.hello(agentA, hostA, "boot-one", 1)
	c2 := r.dial(a) // the same certificate, another process (another boot id)
	if err := c2.st.Send(helloMsg(agentA, hostA, "boot-two", 2)); err != nil {
		t.Fatal(err)
	}
	ms, err := c2.drain(5 * time.Second)
	if codeOf(err) != "AlreadyExists" || !hasCode(ms, pb.ProtocolError_CODE_DUPLICATE_STREAM) {
		t.Fatalf("%v %v", ms, err)
	}
	if sh := ms[0].GetServerHello(); sh == nil || sh.Status != pb.ServerHello_STATUS_REJECTED {
		t.Fatalf("%v", ms[0])
	}
	got := r.st.Snapshot(agentA)
	if !got.Frozen || got.Epoch != 1 || !got.Open || got.Boot != "boot-one" {
		t.Fatalf("the old stream must stay (not evicted), epoch unchanged, agent frozen: %+v", got)
	}
	// The old stream is still served.
	time.Sleep(300 * time.Millisecond)
	if err := c1.st.Send(hbMsg(1, 1, "boot-one")); err != nil {
		t.Fatal(err)
	}
	eventually(t, 3*time.Second, "old stream heartbeat", func() bool { return r.st.Snapshot(agentA).Heartbeats >= 1 })
	// Reconnecting while frozen keeps the freeze (nothing here clears it).
	c1.close()
	eventually(t, 3*time.Second, "old stream closed", func() bool { return !r.st.Snapshot(agentA).Open })
	c3 := r.dial(a)
	if sh := c3.hello(agentA, hostA, "boot-two", 3); sh.ConnectionEpoch != 2 {
		t.Fatalf("%+v", sh)
	}
	if !r.st.Snapshot(agentA).Frozen {
		t.Fatal("a freeze must survive a reconnect until an operator clears it")
	}
}

func TestNonceReuseRefused(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	c1 := r.dial(a)
	c1.hello(agentA, hostA, "b", 7)
	c1.close()
	eventually(t, 3*time.Second, "closed", func() bool { return !r.st.Snapshot(agentA).Open })
	c2 := r.dial(a)
	_ = c2.st.Send(helloMsg(agentA, hostA, "b", 7))
	ms, err := c2.drain(5 * time.Second)
	if err == nil || ms[0].GetServerHello().GetStatus() != pb.ServerHello_STATUS_REJECTED {
		t.Fatalf("%v %v", ms, err)
	}
	if got := r.st.Snapshot(agentA); got.RejectWhy != "nonce_reuse" {
		t.Fatalf("%+v", got)
	}
}

func TestFencedStreamIsClosedOnItsNextHeartbeat(t *testing.T) {
	r := newRig(t, func(c *server.Config) { c.RecheckInterval = 30 * time.Second })
	a := r.agent(agentA, hostA)
	c := r.dial(a)
	c.hello(agentA, hostA, "b", 1)
	// Another gateway instance takes over the connection (epoch 2): the state is shared, this process never sees a Hello.
	if _, err := r.st.Open(context.Background(), server.OpenParams{AgentID: agentA, HostID: hostA, InstanceID: "gw-other", BootID: "b", KeyFingerprint: a.Fingerprint(), OfflineAfter: time.Minute}); err != nil {
		t.Fatal(err)
	}
	// The old stream has no way to learn of it except the fence: its heartbeat is refused.
	_ = c.st.Send(hbMsg(1, 1, "b"))
	// Writes are skipped for a very recent previous write; wait past the minimum gap and heartbeat again.
	time.Sleep(300 * time.Millisecond)
	_ = c.st.Send(hbMsg(1, 2, "b"))
	ms, err := c.drain(5 * time.Second)
	if codeOf(err) != "Aborted" || !hasCode(ms, pb.ProtocolError_CODE_STALE_EPOCH) {
		t.Fatalf("%v %v", ms, err)
	}
}

func TestFencedStreamIsClosedByTheRecheck(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	c := r.dial(a)
	c.hello(agentA, hostA, "b", 1)
	if _, err := r.st.Open(context.Background(), server.OpenParams{AgentID: agentA, HostID: hostA, InstanceID: "gw-other", BootID: "b", KeyFingerprint: a.Fingerprint(), OfflineAfter: time.Minute}); err != nil {
		t.Fatal(err)
	}
	_, err := c.drain(3 * time.Second)
	if codeOf(err) != "Aborted" {
		t.Fatalf("%v", err)
	}
}

// --- bounds -------------------------------------------------------------------------------------

func TestOversizedFrameRefused(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	big := &pb.AgentMessage{Version: ver(), Body: &pb.AgentMessage_CommandResult{CommandResult: &pb.CommandResult{CommandId: "c", EventSeq: 1, Result: make([]byte, server.MaxFrame+10)}}}
	_ = c.st.Send(big)
	ms, err := c.drain(5 * time.Second)
	if err == nil || (codeOf(err) != "ResourceExhausted" && codeOf(err) != "Internal") {
		t.Fatalf("%v %v", ms, err)
	}
	// The gRPC server answers the oversized frame itself and closes the stream, so no ProtocolError can follow; the status is
	// the signal (docs/dev/gateway.md).
	t.Logf("oversized frame: client saw %v, protocol errors %v", codeOf(err), protocolErrors(ms))
	eventually(t, 2*time.Second, "close recorded", func() bool { return r.st.Snapshot(agentA).CloseReason == "protocol_error" })
}

func TestMaxStreamsBounded(t *testing.T) {
	r := newRig(t, func(c *server.Config) { c.MaxStreams = 2 })
	var cs []*client
	for i := 0; i < 2; i++ {
		c := r.dial(r.agent(agentA, hostA))
		_ = c
		cs = append(cs, c)
	}
	eventually(t, 3*time.Second, "two streams open", func() bool { return r.srv.ActiveStreams() == 2 })
	c3 := r.dial(r.agent(agentB, hostB))
	_, err := c3.drain(3 * time.Second)
	if codeOf(err) != "ResourceExhausted" {
		t.Fatalf("%v", err)
	}
	if r.srv.Stats().OverCapacity.Load() == 0 || r.srv.PeakStreams() != 2 {
		t.Fatalf("over=%d peak=%d", r.srv.Stats().OverCapacity.Load(), r.srv.PeakStreams())
	}
	cs[0].close()
	eventually(t, 3*time.Second, "slot released", func() bool { return r.srv.ActiveStreams() < 2 })
}

func TestMaxConnectionsBounded(t *testing.T) {
	r := newRig(t, func(c *server.Config) { c.MaxStreams = 1; c.MaxConns = 3 })
	var conns []net.Conn
	for i := 0; i < 8; i++ {
		c, err := net.DialTimeout("tcp", r.addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	eventually(t, 3*time.Second, "surplus refused", func() bool { return r.srv.Stats().ConnsRefused.Load() >= 5 })
	if r.srv.PeakConns() > 3 {
		t.Fatalf("peak connections %d exceeds the bound 3", r.srv.PeakConns())
	}
}

func TestCommandAckValidation(t *testing.T) {
	ack := func(id string, d pb.CommandAck_Disposition, code string) *pb.AgentMessage {
		return &pb.AgentMessage{Version: ver(), Body: &pb.AgentMessage_CommandAck{CommandAck: &pb.CommandAck{CommandId: id, Disposition: d, Code: code}}}
	}
	ok := []*pb.AgentMessage{
		ack("11111111-1111-4111-8111-111111111111", pb.CommandAck_DISPOSITION_ACCEPTED, ""),
		ack("", pb.CommandAck_DISPOSITION_REJECTED, "bad_signature"), // refused before the envelope could be read
	}
	bad := []*pb.AgentMessage{
		ack("", pb.CommandAck_DISPOSITION_ACCEPTED, ""),
		ack("", pb.CommandAck_DISPOSITION_REJECTED, ""),
		ack("a b", pb.CommandAck_DISPOSITION_ACCEPTED, ""),
	}
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	for _, m := range ok {
		if err := c.st.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if r.st.Snapshot(agentA).CloseReason != "" {
		t.Fatal("a valid CommandAck closed the stream")
	}
	for i, m := range bad {
		r := newRig(t)
		c := r.dial(r.agent(agentA, hostA))
		c.hello(agentA, hostA, "b", 1)
		_ = c.st.Send(m)
		if ms, err := c.drain(3 * time.Second); err == nil || !hasCode(ms, pb.ProtocolError_CODE_INVALID_FIELD) {
			t.Errorf("bad ack %d accepted: %v %v", i, ms, err)
		}
	}
}

func TestInboundRateLimit(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	for i := 0; i < 400; i++ {
		if err := c.st.Send(&pb.AgentMessage{Version: ver(), Body: &pb.AgentMessage_CommandAck{CommandAck: &pb.CommandAck{CommandId: "c"}}}); err != nil {
			break
		}
	}
	ms, err := c.drain(5 * time.Second)
	if err == nil || !hasCode(ms, pb.ProtocolError_CODE_RATE_LIMITED) {
		t.Fatalf("%v %v", ms, err)
	}
}

func TestMaxConnectionAgeForcesReconnect(t *testing.T) {
	r := newRig(t, func(c *server.Config) {
		c.MaxConnectionAge = 1500 * time.Millisecond
		c.ConnectionGrace = 500 * time.Millisecond
	})
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	start := time.Now()
	_, err := c.drain(8 * time.Second)
	if err == nil {
		t.Fatal("expected the stream to end")
	}
	if d := time.Since(start); d > 6*time.Second {
		t.Fatalf("the connection outlived MaxConnectionAge+grace: %s", d)
	}
	t.Logf("closed by connection age after %s (%s)", time.Since(start).Round(time.Millisecond), codes.Code(0))
}

func TestShutdownClosesStreamsAndReleases(t *testing.T) {
	r := newRig(t)
	c := r.dial(r.agent(agentA, hostA))
	c.hello(agentA, hostA, "b", 1)
	go r.srv.Shutdown(3 * time.Second)
	_, err := c.drain(6 * time.Second)
	if err == nil {
		t.Fatal("expected the stream to end")
	}
	eventually(t, 3*time.Second, "released", func() bool { return !r.st.Snapshot(agentA).Open })
	if r.st.Snapshot(agentA).CloseReason != "gateway_shutdown" {
		t.Fatalf("%+v", r.st.Snapshot(agentA))
	}
}

func TestConfigValidation(t *testing.T) {
	r := newRig(t)
	base := server.Config{Roots: r.ca.Roots(t), Checker: r.chk, State: r.st, ServerCert: r.ssl.Cert, InstanceID: "gw"}
	for name, mod := range map[string]func(*server.Config){
		"no roots":          func(c *server.Config) { c.Roots = nil },
		"no state":          func(c *server.Config) { c.State = nil },
		"bad instance":      func(c *server.Config) { c.InstanceID = "Bad Id" },
		"recheck too long":  func(c *server.Config) { c.RecheckInterval = 31 * time.Second },
		"age too long":      func(c *server.Config) { c.MaxConnectionAge = 25 * time.Hour },
		"offline < 2 beats": func(c *server.Config) { c.HeartbeatInterval = 30 * time.Second; c.OfflineAfter = 40 * time.Second },
		"negative streams":  func(c *server.Config) { c.MaxStreams = -1 },
	} {
		c := base
		mod(&c)
		if _, err := server.New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := server.New(base); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	if server.DefaultRecheckInterval != 5*time.Second || server.DefaultRecheckInterval > server.MaxRecheckInterval || server.DefaultHelloTimeout != 10*time.Second ||
		server.DefaultHeartbeatInterval != 30*time.Second || server.DefaultOfflineAfter != 90*time.Second || server.MaxFrame != 256<<10 ||
		server.DefaultMaxConnectionAge > 24*time.Hour {
		t.Fatal("production defaults changed: docs/13 and docs/dev/gateway.md name these values")
	}
}

// Shutdown before Serve has started (a race a test cleanup can hit) must leave nothing listening: this hung CI once.
func TestShutdownBeforeServeDoesNotLeaveAServer(t *testing.T) {
	for i := 0; i < 50; i++ {
		r := newRigNoServe(t)
		r.srv.Shutdown(time.Second)
		err := r.srv.Serve(r.lis)
		if err == nil {
			t.Fatal("Serve after Shutdown returned nil")
		}
		if _, derr := net.DialTimeout("tcp", r.addr, 200*time.Millisecond); derr == nil {
			t.Fatal("the listener is still open after Serve refused")
		}
	}
}

// TestHelloCapabilitiesAreStoredAndReplaced (issue #97): the validated action set of an accepted Hello is what Open stores; adapter
// entries and malformed or unknown entries are dropped without closing the stream; a later Hello replaces the set, also with an
// empty one; a refused Hello changes nothing.
func TestHelloCapabilitiesAreStoredAndReplaced(t *testing.T) {
	r := newRig(t)
	a := r.agent(agentA, hostA)
	send := func(boot string, nonce byte, caps ...string) *client {
		c := r.dial(a)
		m := helloMsg(agentA, hostA, boot, nonce)
		m.GetHello().Capabilities = caps
		if err := c.st.Send(m); err != nil {
			t.Fatal(err)
		}
		ms, err := c.recv(5 * time.Second)
		if err != nil || ms.GetServerHello().GetStatus() != pb.ServerHello_STATUS_OK {
			t.Fatalf("hello not accepted: %v %v", ms, err)
		}
		return c
	}
	if got := r.st.Snapshot(agentA).ActionCapabilities; got != nil {
		t.Fatalf("before any Hello: %v", got)
	}
	c1 := send("boot-1", 1, "adapter/linux-common@1", "action/linux.facts@1", "action/agent.ping@1", "action/linux.facts@1", "action/bad", "feature/x@9")
	if got := strings.Join(r.st.Snapshot(agentA).ActionCapabilities, ","); got != "agent.ping@1,linux.facts@1" {
		t.Fatalf("first set: %q", got)
	}
	// A reconnect replaces the set (the old stream of the same boot id is fenced).
	c2 := send("boot-1", 2, "action/agent.version@1")
	if got := strings.Join(r.st.Snapshot(agentA).ActionCapabilities, ","); got != "agent.version@1" {
		t.Fatalf("replaced set: %q", got)
	}
	// A refused Hello (invalid) leaves the stored set alone.
	bad := r.dial(a)
	m := helloMsg(agentA, hostA, "boot-1", 3)
	m.GetHello().Capabilities = make([]string, 129)
	_ = bad.st.Send(m)
	if _, err := bad.drain(5 * time.Second); err == nil {
		t.Fatal("an invalid Hello must close the stream")
	}
	if got := strings.Join(r.st.Snapshot(agentA).ActionCapabilities, ","); got != "agent.version@1" {
		t.Fatalf("a refused Hello changed the set: %q", got)
	}
	// An agent that supports nothing reports an empty set: stored as empty (not "never reported").
	c3 := send("boot-1", 4)
	if got := r.st.Snapshot(agentA).ActionCapabilities; got == nil || len(got) != 0 {
		t.Fatalf("empty report: %#v", got)
	}
	c1.close()
	c2.close()
	c3.close()
}
