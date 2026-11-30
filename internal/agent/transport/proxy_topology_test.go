package transport_test

// Gate 3i (docs/dev/gateway.md "Topology and ports"): the agent endpoint behind a proxy. These tests use test-only, in-process
// proxies on loopback. They prove the topology semantics for an L4 (TCP passthrough) forwarder and the refusal of an L7
// (TLS-terminating) proxy. No real third-party proxy (HAProxy, nginx, Envoy) is run.

import (
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/testpki"
)

// forwarder is a minimal L4 proxy: it copies bytes both ways and never terminates TLS.
type forwarder struct {
	lis      net.Listener
	target   string
	toServer atomic.Int64
	toClient atomic.Int64
	conns    atomic.Int64
	wg       sync.WaitGroup
}

func newForwarder(t *testing.T, target string) *forwarder {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &forwarder{lis: lis, target: target}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			f.conns.Add(1)
			f.wg.Add(1)
			go func() { defer f.wg.Done(); f.pipe(c) }()
		}
	}()
	t.Cleanup(func() { lis.Close(); f.wg.Wait() })
	return f
}

func (f *forwarder) addr() string { return f.lis.Addr().String() }

func (f *forwarder) pipe(down net.Conn) {
	defer down.Close()
	up, err := net.DialTimeout("tcp", f.target, 2*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	var wg sync.WaitGroup
	cp := func(dst, src net.Conn, n *atomic.Int64) {
		defer wg.Done()
		w, _ := io.Copy(dst, src)
		n.Add(w)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite() // half-close: propagate the FIN, keep the other direction open
		}
	}
	wg.Add(2)
	go cp(up, down, &f.toServer)
	go cp(down, up, &f.toClient)
	wg.Wait()
}

// terminator is a test-only L7-style proxy: it terminates the agent's TLS with its own certificate and re-originates TLS to
// the gateway with upstreamCert (or none), relaying the plaintext in between.
type terminator struct {
	lis          net.Listener
	upstreamCert *tls.Certificate
	upstreamPool *testpki.Server
	upstreamName string
	target       string
	agentSawCert atomic.Int64 // downstream handshakes that completed with a client certificate presented
	downOK       atomic.Int64 // downstream (agent side) handshakes completed
	downFail     atomic.Int64
	upFail       atomic.Int64
	toClient     atomic.Int64 // bytes relayed from the gateway to the agent
	wg           sync.WaitGroup
}

func newTerminator(t *testing.T, own *testpki.Server, upstreamPool *testpki.Server, upstreamCert *tls.Certificate, target string) *terminator {
	t.Helper()
	p := &terminator{upstreamCert: upstreamCert, upstreamPool: upstreamPool, upstreamName: srvDNS, target: target}
	lis, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{own.Cert},
		ClientAuth: tls.RequestClientCert, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	p.lis = lis
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			p.wg.Add(1)
			go func() { defer p.wg.Done(); p.serve(c.(*tls.Conn)) }()
		}
	}()
	t.Cleanup(func() { lis.Close(); p.wg.Wait() })
	return p
}

func (p *terminator) addr() string { return p.lis.Addr().String() }

func (p *terminator) serve(down *tls.Conn) {
	defer down.Close()
	_ = down.SetDeadline(time.Now().Add(5 * time.Second))
	if err := down.Handshake(); err != nil {
		p.downFail.Add(1)
		return
	}
	p.downOK.Add(1)
	if len(down.ConnectionState().PeerCertificates) > 0 {
		p.agentSawCert.Add(1)
	}
	uc := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: p.upstreamPool.Pool, ServerName: p.upstreamName, NextProtos: []string{"h2"}}
	if p.upstreamCert != nil {
		uc.Certificates = []tls.Certificate{*p.upstreamCert}
	}
	up, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", p.target, uc)
	if err != nil {
		p.upFail.Add(1)
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, down); done <- struct{}{} }()
	go func() { n, _ := io.Copy(down, up); p.toClient.Add(n); done <- struct{}{} }()
	<-done
}

// --- L4 passthrough ---------------------------------------------------------------------------------

func TestGate3iL4PassthroughKeepsMutualTLSAndALPNEndToEnd(t *testing.T) {
	e := newEnv(t)
	// The gateway certificate names ONLY the DNS name (no IP SAN): through the forwarder the dial address (127.0.0.1:port) is
	// not the gateway's name, so success proves the agent verifies the configured server name, not the address.
	e.ssl = testpki.NewServer(t, srvDNS)
	e.cfg.ServerCert = e.ssl.Cert
	e.start()
	defer e.stop()
	fw := newForwarder(t, e.addr)

	// ALPN, TLS version and the certificate chain as seen by a client behind the forwarder.
	tc := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.ssl.Pool, ServerName: srvDNS, NextProtos: []string{"h2"},
		Certificates: []tls.Certificate{e.agent.TLS()}}
	conn, err := tls.Dial("tcp", fw.addr(), tc)
	if err != nil {
		t.Fatalf("handshake through the forwarder: %v", err)
	}
	cs := conn.ConnectionState()
	conn.Close()
	if cs.NegotiatedProtocol != "h2" || cs.Version != tls.VersionTLS13 || cs.DidResume {
		t.Fatalf("through L4: ALPN %q version %x resumed %v", cs.NegotiatedProtocol, cs.Version, cs.DidResume)
	}
	if len(cs.PeerCertificates) == 0 || string(cs.PeerCertificates[0].Raw) != string(e.ssl.Cert.Certificate[0]) {
		t.Fatal("the client did not receive the gateway's own certificate through the forwarder")
	}

	// The real agent transport: connects through the forwarder, the gateway sees the agent's certificate identity.
	cfg := e.clientCfg(e.newCore())
	cfg.Address = fw.addr()
	cl, _ := e.run(cfg)
	eventually(t, 5*time.Second, "established through the forwarder", func() bool { return cl.Stats().Established.Load() == 1 })
	eventually(t, 6*time.Second, "heartbeats recorded", func() bool { return e.st.Snapshot(agentID).Heartbeats >= 2 })
	if got := e.st.Snapshot(agentID); !got.Open || got.Boot != cl.BootID() || got.Epoch != 1 {
		t.Fatalf("%+v", got)
	}
	if e.srv.Stats().HandshakesDeny.Load() != 0 || e.chk.Lookups() == 0 {
		t.Fatal("the gateway did not verify the client certificate against the registry")
	}
	if fw.toServer.Load()+fw.toClient.Load() == 0 && fw.conns.Load() == 0 {
		t.Fatal("the traffic did not pass through the forwarder")
	}

	// Revocation through the forwarder closes the stream and the agent cannot come back.
	e.chk.Set(e.agent.Serial, revocation.IdentityRevoked)
	eventually(t, 5*time.Second, "stream closed after revocation", func() bool { return !e.st.Snapshot(agentID).Open })
	before := cl.Stats().Established.Load()
	time.Sleep(600 * time.Millisecond)
	if cl.Stats().Established.Load() != before {
		t.Fatal("a revoked identity re-established through the forwarder")
	}
}

func TestGate3iL4PassthroughStillPinsTheConfiguredServerName(t *testing.T) {
	e := newEnv(t)
	e.ssl = testpki.NewServer(t, srvDNS) // DNS name only
	e.cfg.ServerCert = e.ssl.Cert
	e.start()
	defer e.stop()
	fw := newForwarder(t, e.addr)
	for name, serverName := range map[string]string{"the dial address as the name": "127.0.0.1", "another name": "other.lab.test"} {
		t.Run(name, func(t *testing.T) {
			cfg := e.clientCfg(e.newCore())
			cfg.Address = fw.addr()
			cfg.ServerName = serverName
			cl, _ := e.run(cfg)
			eventually(t, 3*time.Second, "attempts", func() bool { return cl.Stats().Attempts.Load() >= 3 })
			if cl.Stats().Established.Load() != 0 || e.srv.Stats().Accepted.Load() != 0 {
				t.Fatal("the agent talked to a server whose name it could not verify")
			}
		})
	}
}

// --- L7 termination is refused ----------------------------------------------------------------------

func TestGate3iL7TerminationRefusedByTheAgentPin(t *testing.T) {
	e := newEnv(t)
	e.start()
	defer e.stop()
	own := testpki.NewServer(t, srvDNS, net.ParseIP("127.0.0.1")) // the proxy's certificate, from a CA the agent does not pin
	other := testpki.NewCA(t).Issue(t, agentID, hostID, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	oc := other.TLS()
	for name, up := range map[string]*tls.Certificate{"proxy without client certificate": nil, "proxy with its own client certificate": &oc} {
		t.Run(name, func(t *testing.T) {
			p := newTerminator(t, own, e.ssl, up, e.addr)
			cfg := e.clientCfg(e.newCore()) // pins the REAL server CA: the proxy's certificate is not signed by it
			cfg.Address = p.addr()
			cl, _ := e.run(cfg)
			eventually(t, 3*time.Second, "attempts", func() bool { return cl.Stats().Attempts.Load() >= 3 })
			if cl.Stats().Established.Load() != 0 {
				t.Fatal("the agent established a session through a TLS-terminating proxy (no insecure fallback allowed)")
			}
			if p.downOK.Load() != 0 && p.toClient.Load() != 0 {
				t.Fatal("application data flowed to the agent")
			}
			if e.srv.Stats().Accepted.Load() != 0 || e.st.Snapshot(agentID).Epoch != 0 {
				t.Fatal("the gateway saw the agent")
			}
		})
	}
}

func TestGate3iL7TerminationRefusedByTheGatewayEvenIfTheAgentTrustsTheProxy(t *testing.T) {
	e := newEnv(t)
	e.start()
	defer e.stop()
	own := testpki.NewServer(t, srvDNS, net.ParseIP("127.0.0.1"))
	// A client certificate the proxy owns, issued by a CA the gateway does not trust.
	foreign := testpki.NewCA(t).Issue(t, agentID, hostID, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	fc := foreign.TLS()
	for name, up := range map[string]*tls.Certificate{"proxy without client certificate": nil, "proxy with a foreign client certificate": &fc} {
		t.Run(name, func(t *testing.T) {
			p := newTerminator(t, own, e.ssl, up, e.addr)
			cfg := e.clientCfg(e.newCore())
			cfg.ServerCAs = own.Pool // misconfigured agent: trusts the proxy's CA
			cfg.Address = p.addr()
			cl, _ := e.run(cfg)
			eventually(t, 3*time.Second, "attempts", func() bool { return cl.Stats().Attempts.Load() >= 3 })
			eventually(t, 3*time.Second, "the proxy's downstream handshake completed", func() bool { return p.downOK.Load() >= 1 })
			if cl.Stats().Established.Load() != 0 {
				t.Fatal("a session was established through a TLS-terminating proxy")
			}
			if e.srv.Stats().Accepted.Load() != 0 || e.st.Snapshot(agentID).Epoch != 0 || e.st.Snapshot(agentID).Open {
				t.Fatal("the gateway accepted the proxy's identity")
			}
			if p.toClient.Load() != 0 {
				t.Fatalf("the gateway sent %d bytes of application data to the proxy", p.toClient.Load())
			}
		})
	}
}

// --- ALPN ---------------------------------------------------------------------------------------------

// fakeGateway is a server presenting the pinned server certificate with the given ALPN list.
func fakeGateway(t *testing.T, e *env, protos []string) (addr string, sawPreface *atomic.Bool) {
	t.Helper()
	lis, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{e.ssl.Cert},
		ClientAuth: tls.RequestClientCert, NextProtos: protos})
	if err != nil {
		t.Fatal(err)
	}
	saw := &atomic.Bool{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 24)
				if _, err := io.ReadFull(c, buf); err == nil && strings.HasPrefix(string(buf), "PRI * HTTP/2.0") {
					saw.Store(true)
				}
			}()
		}
	}()
	t.Cleanup(func() { lis.Close(); wg.Wait() })
	return lis.Addr().String(), saw
}

func TestGate3iAgentRefusesAServerThatDoesNotNegotiateH2(t *testing.T) {
	e := newEnv(t)
	for name, protos := range map[string][]string{"http/1.1 only": {"http/1.1"}, "no ALPN": nil} {
		t.Run(name, func(t *testing.T) {
			addr, saw := fakeGateway(t, e, protos)
			cfg := e.clientCfg(e.newCore())
			cfg.Address = addr
			cl, _ := e.run(cfg)
			eventually(t, 3*time.Second, "attempts", func() bool { return cl.Stats().Attempts.Load() >= 3 })
			if cl.Stats().Established.Load() != 0 {
				t.Fatal("the agent established a session without ALPN h2")
			}
			if saw.Load() {
				t.Fatal("the agent spoke HTTP/2 to a server that did not negotiate h2")
			}
		})
	}
}

func TestGate3iGatewayRefusesAClientWithoutH2(t *testing.T) {
	e := newEnv(t)
	e.start()
	defer e.stop()
	base := func() *tls.Config {
		return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.ssl.Pool, ServerName: srvDNS, Certificates: []tls.Certificate{e.agent.TLS()}}
	}
	// Offering only http/1.1: refused in the handshake.
	c := base()
	c.NextProtos = []string{"http/1.1"}
	// (TLS 1.3: the client finishes first, so the verdict shows on the first read.)
	if conn, err := tls.Dial("tcp", e.addr, c); err == nil {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, rerr := conn.Read(make([]byte, 1))
		conn.Close()
		if rerr == nil {
			t.Fatal("a client offering only http/1.1 was served")
		}
	}
	// Offering no ALPN at all: nothing is served (no HTTP/2 SETTINGS comes back for the preface).
	conn, err := tls.Dial("tcp", e.addr, base())
	if err != nil {
		return // refused at the handshake: fine
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	buf := make([]byte, 9)
	if n, err := io.ReadFull(conn, buf); err == nil && n == 9 && buf[3] == 0x4 {
		t.Fatal("the gateway served HTTP/2 to a client that negotiated no ALPN")
	}
	if e.srv.Stats().Accepted.Load() != 0 {
		t.Fatal("a session was accepted without ALPN h2")
	}
}

// --- PROXY protocol -------------------------------------------------------------------------------------

func TestGate3iProxyProtocolIsNotSupported(t *testing.T) {
	e := newEnv(t)
	e.start()
	defer e.stop()
	raw, err := net.DialTimeout("tcp", e.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(2 * time.Second))
	// A PROXY protocol v1 header ahead of the TLS handshake (what an HAProxy "send-proxy" would add) is not a ClientHello.
	if _, err := raw.Write([]byte("PROXY TCP4 192.0.2.1 192.0.2.2 51000 443\r\n")); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(raw, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: e.ssl.Pool, ServerName: srvDNS, NextProtos: []string{"h2"},
		Certificates: []tls.Certificate{e.agent.TLS()}})
	if err := tc.Handshake(); err == nil {
		t.Fatal("the gateway accepted a connection that began with a PROXY protocol header")
	}
	if e.srv.Stats().Accepted.Load() != 0 {
		t.Fatal("a session was accepted")
	}
}
