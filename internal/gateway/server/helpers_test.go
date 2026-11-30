package server_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	pb "github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/gwtest"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/server"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/testpki"
)

const (
	agentA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	hostA  = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	agentB = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	hostB  = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	srvDNS = "gateway.lab.test"
)

type rig struct {
	t    *testing.T
	ca   *testpki.CA
	srv  *server.Server
	st   *gwtest.FakeState
	chk  *gwtest.FakeChecker
	ssl  *testpki.Server
	addr string
	done chan struct{}
}

type rigOpt func(*server.Config)

type rigNS struct {
	*rig
	lis net.Listener
}

// newRigNoServe builds the server and the listener but does not start Serve.
func newRigNoServe(t *testing.T) *rigNS {
	t.Helper()
	ca := testpki.NewCA(t)
	ssl := testpki.NewServer(t, srvDNS, net.ParseIP("127.0.0.1"))
	st, chk := gwtest.NewState(), gwtest.NewChecker(map[string]string{agentA: hostA})
	srv, err := server.New(server.Config{Roots: ca.Roots(t), Checker: chk, State: st, ServerCert: ssl.Cert, InstanceID: "gw-ns"})
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &rigNS{rig: &rig{t: t, srv: srv, st: st, chk: chk, addr: lis.Addr().String()}, lis: lis}
}

func newRig(t *testing.T, opts ...rigOpt) *rig {
	t.Helper()
	ca := testpki.NewCA(t)
	ssl := testpki.NewServer(t, srvDNS, net.ParseIP("127.0.0.1"))
	r := &rig{t: t, ca: ca, st: gwtest.NewState(), chk: gwtest.NewChecker(map[string]string{agentA: hostA, agentB: hostB}), ssl: ssl, done: make(chan struct{})}
	cfg := server.Config{Roots: ca.Roots(t), Checker: r.chk, State: r.st, ServerCert: ssl.Cert, InstanceID: "gw-test",
		HelloTimeout: 600 * time.Millisecond, HeartbeatInterval: time.Second, OfflineAfter: 3 * time.Second, RecheckInterval: 250 * time.Millisecond,
		LookupTimeout: 2 * time.Second}
	for _, o := range opts {
		o(&cfg)
	}
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.srv = srv
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.addr = lis.Addr().String()
	go func() { defer close(r.done); _ = srv.Serve(lis) }()
	t.Cleanup(func() { srv.Shutdown(2 * time.Second); <-r.done })
	return r
}

func (r *rig) agent(agentID, hostID string) *testpki.Agent {
	return r.ca.Issue(r.t, agentID, hostID, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
}

func (r *rig) tlsConf(a *testpki.Agent) *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: r.ssl.Pool, ServerName: srvDNS, NextProtos: []string{"h2"}}
	if a != nil {
		c.Certificates = []tls.Certificate{a.TLS()}
	}
	return c
}

type client struct {
	t      *testing.T
	cc     *grpc.ClientConn
	st     pb.AgentHub_ConnectClient
	cancel context.CancelFunc
}

func (r *rig) dial(a *testpki.Agent) *client {
	r.t.Helper()
	return r.dialConf(r.tlsConf(a))
}

func (r *rig) dialConf(tc *tls.Config) *client {
	r.t.Helper()
	cc, err := grpc.NewClient(r.addr, grpc.WithTransportCredentials(credentials.NewTLS(tc)))
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	st, err := pb.NewAgentHubClient(cc).Connect(ctx)
	if err != nil {
		cancel()
		cc.Close()
		r.t.Fatalf("open stream: %v", err)
	}
	c := &client{t: r.t, cc: cc, st: st, cancel: cancel}
	r.t.Cleanup(c.close)
	return c
}

func (c *client) close() { c.cancel(); c.cc.Close() }

func ver() *pb.ProtocolVersion { return &pb.ProtocolVersion{Major: 1} }

func helloMsg(agentID, hostID, boot string, nonce byte) *pb.AgentMessage {
	n := make([]byte, 32)
	for i := range n {
		n[i] = nonce
	}
	return &pb.AgentMessage{Version: ver(), Body: &pb.AgentMessage_Hello{Hello: &pb.Hello{AgentId: agentID, HostId: hostID, AgentVersion: "test", BootId: boot, ConnectionNonce: n,
		Capabilities: []string{"action/sakura.simulator.echo@1"}}}}
}

func hbMsg(epoch, seq uint64, boot string, active ...string) *pb.AgentMessage {
	return &pb.AgentMessage{Version: ver(), Body: &pb.AgentMessage_Heartbeat{Heartbeat: &pb.Heartbeat{Epoch: epoch, Seq: seq, BootId: boot, ActiveCommandIds: active}}}
}

// recv reads one hub message with a bound.
func (c *client) recv(d time.Duration) (*pb.HubMessage, error) {
	type res struct {
		m   *pb.HubMessage
		err error
	}
	ch := make(chan res, 1)
	go func() { m, err := c.st.Recv(); ch <- res{m, err} }()
	select {
	case r := <-ch:
		return r.m, r.err
	case <-time.After(d):
		c.t.Helper()
		c.t.Fatalf("no message within %s", d)
		return nil, nil
	}
}

// hello performs the handshake and returns the ServerHello.
func (c *client) hello(agentID, hostID, boot string, nonce byte) *pb.ServerHello {
	c.t.Helper()
	if err := c.st.Send(helloMsg(agentID, hostID, boot, nonce)); err != nil {
		c.t.Fatalf("send hello: %v", err)
	}
	m, err := c.recv(5 * time.Second)
	if err != nil {
		c.t.Fatalf("recv server hello: %v", err)
	}
	if m.GetServerHello() == nil {
		c.t.Fatalf("not a ServerHello: %v", m)
	}
	return m.GetServerHello()
}

// drain reads until the stream ends (error) or max wait; it returns the messages seen and the final error.
func (c *client) drain(d time.Duration) ([]*pb.HubMessage, error) {
	c.t.Helper()
	var out []*pb.HubMessage
	deadline := time.Now().Add(d)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			c.t.Fatalf("the stream did not end within %s", d)
		}
		m, err := c.recv(left)
		if err != nil {
			return out, err
		}
		out = append(out, m)
	}
}

func protocolErrors(ms []*pb.HubMessage) []pb.ProtocolError_Code {
	var out []pb.ProtocolError_Code
	for _, m := range ms {
		if pe := m.GetProtocolError(); pe != nil {
			out = append(out, pe.GetCode())
		}
	}
	return out
}

func hasCode(ms []*pb.HubMessage, c pb.ProtocolError_Code) bool {
	for _, x := range protocolErrors(ms) {
		if x == c {
			return true
		}
	}
	return false
}

func codeOf(err error) string { return status.Code(err).String() }

var _ = x509.NewCertPool
var _ = agentident.CodeChain

func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}
