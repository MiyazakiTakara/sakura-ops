package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/agentproto/agentv1"
	"github.com/MiyazakiTakara/sakura-ops/internal/gateway/revocation"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

// Checker is the revocation lookup (internal/gateway/revocation.Checker).
type Checker interface {
	Lookup(ctx context.Context, issuerKeyID, serial, agentID string) (revocation.Result, error)
}

// Sink receives what an agent reports. It is the seam of the future worker (P07): a Sink stores a CommandEvent/CommandResult
// durably and only then returns the ResultAck to send. Without a Sink (the production binary of this release) reports are
// validated and dropped and no ResultAck is sent, so the agent keeps its spool.
type Sink interface {
	// Report is called from the stream's goroutine; it must be quick or hand off. A non-nil return is sent as ResultAck.
	Report(agentID string, epoch uint64, msg *agentv1.AgentMessage) *agentv1.ResultAck
}

var instanceRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Config configures a Server. Roots, Checker, State, ServerCert and InstanceID are required; durations default as documented in
// limits.go. Production code leaves the timing fields zero; tests shorten them.
type Config struct {
	Roots      *agentident.Roots
	Checker    Checker
	State      State
	ServerCert tls.Certificate
	InstanceID string // stable across restarts, unique among running gateways
	Logger     *slog.Logger
	Now        func() time.Time
	Sink       Sink
	// Commands is the queue of signed commands (NEXT-018b): when set, the stream delivers them and ingests what the agent
	// reports, durably, before every ResultAck. It replaces Sink; with neither, reports are validated and dropped.
	Commands Commands
	// Renewer, when set, enables AgentHub.Renew (NEXT-027): the certificate renewal of an agent over a new mTLS connection presenting its current certificate. Without it the
	// call is Unimplemented.
	Renewer Renewer

	HelloTimeout      time.Duration
	HeartbeatInterval time.Duration // advertised to agents in ServerHello
	OfflineAfter      time.Duration // no heartbeat for this long closes the stream
	RecheckInterval   time.Duration // MinRecheckInterval..MaxRecheckInterval
	ProbeTimeout      time.Duration // MinProbeTimeout..MaxProbeTimeout
	LookupTimeout     time.Duration
	MaxStreams        int
	MaxConns          int
	MaxConnectionAge  time.Duration // at most MaxMaxConnectionAge
	ConnectionGrace   time.Duration
}

// Server is the gateway.
type Server struct {
	cfg  Config
	log  *slog.Logger
	now  func() time.Time
	sink atomic.Pointer[Sink]
	reg  task.Registry // the action contracts a result is checked against

	hs chan struct{} // handshake lookup slots

	renew renewState

	mu       sync.Mutex
	streams  int                 // open Connect calls (including before Hello)
	sessions map[string]*session // by agent id: the established streams of this process
	stopping bool

	stop     chan struct{}
	stopOnce sync.Once
	grpc     *grpc.Server

	stats Stats
}

// Stats are monotonic counters and gauges for tests and logs.
type Stats struct {
	Accepted       atomic.Int64 // Hellos accepted
	Rejected       atomic.Int64 // Hellos refused
	Closed         atomic.Int64
	HandshakesDeny atomic.Int64
	OverCapacity   atomic.Int64
	ConnsRefused   atomic.Int64
	HeartbeatsSeen atomic.Int64
	OffersSent     atomic.Int64 // CommandOffers written (including re-offers of the same bytes)
	OffersFenced   atomic.Int64 // offers refused by the fence (stale epoch, closed, frozen, no validity left)
	// OffersCapabilityRefused counts offers refused because the agent's reported actions do not contain the command's action (issue #106).
	OffersCapabilityRefused atomic.Int64
	CancelsSent             atomic.Int64
	AcksApplied             atomic.Int64
	EventsStored            atomic.Int64
	ResultAcks              atomic.Int64
	ReportsIgnored          atomic.Int64 // reports for a command that is not this agent's
	IngestErrors            atomic.Int64
	ProbesDead              atomic.Int64 // liveness probes that got no answer: the old stream was closed and fenced
	ProbesAnswered          atomic.Int64 // liveness probes the old stream answered: a real duplicate
	ProbesUnproven          atomic.Int64 // streams that could not be probed (fail closed)
	Renewals                atomic.Int64 // certificates renewed over mTLS
	RenewalsRefused         atomic.Int64 // renewals the issuer refused
	RenewalsFailed          atomic.Int64 // renewals that failed for another reason (issuer unreachable)
	peakStreams             atomic.Int64
	currentConns            atomic.Int64
	peakConnections         atomic.Int64
}

// New validates the configuration and builds a Server. It does not listen.
func New(cfg Config) (*Server, error) {
	if cfg.Roots == nil || cfg.Checker == nil || cfg.State == nil || len(cfg.ServerCert.Certificate) == 0 {
		return nil, errors.New("gateway: Roots, Checker, State and ServerCert are required")
	}
	if !instanceRE.MatchString(cfg.InstanceID) {
		return nil, errors.New("gateway: InstanceID must match [a-z0-9][a-z0-9._-]{0,63}")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&cfg.HelloTimeout, DefaultHelloTimeout)
	def(&cfg.HeartbeatInterval, DefaultHeartbeatInterval)
	def(&cfg.OfflineAfter, DefaultOfflineAfter)
	def(&cfg.RecheckInterval, DefaultRecheckInterval)
	def(&cfg.LookupTimeout, DefaultLookupTimeout)
	def(&cfg.ProbeTimeout, DefaultProbeTimeout)
	def(&cfg.MaxConnectionAge, DefaultMaxConnectionAge)
	def(&cfg.ConnectionGrace, DefaultConnectionAgeGrace)
	if cfg.MaxStreams == 0 {
		cfg.MaxStreams = DefaultMaxStreams
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = cfg.MaxStreams + cfg.MaxStreams/4 + 16
	}
	switch {
	case cfg.HelloTimeout < 0 || cfg.HeartbeatInterval < 0 || cfg.OfflineAfter < 0 || cfg.LookupTimeout < 0 || cfg.MaxStreams < 0 || cfg.MaxConns < 0:
		return nil, errors.New("gateway: negative limit")
	case cfg.RecheckInterval < MinRecheckInterval || cfg.RecheckInterval > MaxRecheckInterval:
		return nil, fmt.Errorf("gateway: RecheckInterval must be between %s and %s", MinRecheckInterval, MaxRecheckInterval)
	case cfg.ProbeTimeout < MinProbeTimeout || cfg.ProbeTimeout > MaxProbeTimeout:
		return nil, fmt.Errorf("gateway: ProbeTimeout must be between %s and %s", MinProbeTimeout, MaxProbeTimeout)
	case cfg.MaxConnectionAge < 0 || cfg.MaxConnectionAge > MaxMaxConnectionAge:
		return nil, fmt.Errorf("gateway: MaxConnectionAge must be at most %s", MaxMaxConnectionAge)
	case cfg.OfflineAfter < 2*cfg.HeartbeatInterval:
		return nil, errors.New("gateway: OfflineAfter must be at least two heartbeat intervals")
	}
	s := &Server{cfg: cfg, reg: task.BuiltinRegistry(), log: cfg.Logger, now: cfg.Now, hs: make(chan struct{}, MaxHandshakes), sessions: map[string]*session{}, stop: make(chan struct{}),
		renew: renewState{last: map[string]time.Time{}, sem: make(chan struct{}, maxRenewInFlight)}}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(discard{}, nil))
	}
	if s.now == nil {
		s.now = time.Now
	}
	if cfg.Sink != nil {
		sk := cfg.Sink
		s.sink.Store(&sk)
	}
	return s, nil
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// Stats returns the counters.
func (s *Server) Stats() *Stats { return &s.stats }

// ActiveStreams is the number of open Connect calls right now.
func (s *Server) ActiveStreams() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams
}

// PeakStreams is the highest number of simultaneous Connect calls seen.
func (s *Server) PeakStreams() int { return int(s.stats.peakStreams.Load()) }

// PeakConns is the highest number of simultaneous TCP connections seen.
func (s *Server) PeakConns() int { return int(s.stats.peakConnections.Load()) }

// TLSConfig is the listener's TLS configuration: TLS 1.3 only, a client certificate required and verified against the pinned
// agent CAs, the agent profile and the registry checked in VerifyConnection (every failure, including a lookup error, refuses
// the handshake), ALPN h2, no session resumption (every connection is verified from scratch).
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{s.cfg.ServerCert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              s.cfg.Roots.Pool(),
		NextProtos:             []string{"h2"},
		SessionTicketsDisabled: true,
		VerifyConnection:       s.verifyConnection,
	}
}

func (s *Server) verifyConnection(cs tls.ConnectionState) error {
	err := s.authorise(cs)
	if err != nil {
		s.stats.HandshakesDeny.Add(1)
	}
	return err
}

func (s *Server) authorise(cs tls.ConnectionState) error {
	id, err := s.cfg.Roots.VerifyPeer(cs.PeerCertificates, s.now())
	if err != nil {
		return err
	}
	// A bounded number of lookups at once: a reconnect storm queues here instead of exhausting the database.
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.LookupTimeout)
	defer cancel()
	select {
	case s.hs <- struct{}{}:
		defer func() { <-s.hs }()
	case <-ctx.Done():
		return errors.New("gateway: too many handshakes in flight")
	}
	res, err := s.cfg.Checker.Lookup(ctx, id.IssuerKeyID, id.Serial, id.AgentID)
	if err != nil {
		return errors.New("gateway: the registry is unavailable (deny)")
	}
	if !res.Allowed() {
		return fmt.Errorf("gateway: certificate refused (%s)", res.Status)
	}
	if res.HostID != id.HostID {
		return errors.New("gateway: the certificate names another host than the registry")
	}
	return nil
}

// Serve runs the gRPC server on lis until Stop or GracefulStop. The listener is wrapped to bound the open connections.
func (s *Server) Serve(lis net.Listener) error {
	s.mu.Lock()
	if s.stopping {
		// Shutdown won the race against Serve: never start listening afterwards.
		s.mu.Unlock()
		_ = lis.Close()
		return errors.New("gateway: stopped before serving")
	}
	if s.grpc != nil {
		s.mu.Unlock()
		return errors.New("gateway: already serving")
	}
	g := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(s.TLSConfig())),
		grpc.MaxRecvMsgSize(MaxFrame), grpc.MaxSendMsgSize(MaxFrame),
		grpc.ConnectionTimeout(DefaultHelloTimeout),
		grpc.MaxConcurrentStreams(4),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionAge: s.cfg.MaxConnectionAge, MaxConnectionAgeGrace: s.cfg.ConnectionGrace,
			Time: 20 * time.Second, Timeout: 10 * time.Second,
		}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: false}),
	)
	agentv1.RegisterAgentHubServer(g, &hub{s: s})
	s.grpc = g
	s.mu.Unlock()
	return g.Serve(&limitListener{Listener: lis, s: s})
}

// Shutdown closes every stream with reason gateway_shutdown, stops the listener (graceful for at most grace) and releases
// this instance's rows in the registry.
func (s *Server) Shutdown(grace time.Duration) {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stopping = true
		g := s.grpc
		s.mu.Unlock()
		close(s.stop)
		if g != nil {
			done := make(chan struct{})
			go func() { g.GracefulStop(); close(done) }()
			select {
			case <-done:
			case <-time.After(grace):
				g.Stop()
				<-done
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.LookupTimeout)
		defer cancel()
		if n, err := s.cfg.State.Release(ctx, s.cfg.InstanceID); err != nil {
			s.log.Error("releasing the instance's streams failed", "err", err)
		} else if n > 0 {
			s.log.Info("released streams", "count", n)
		}
	})
}

// ReleaseStale marks the streams a previous run of this instance id left open as closed. Call it once before Serve.
func (s *Server) ReleaseStale(ctx context.Context) (int, error) {
	return s.cfg.State.Release(ctx, s.cfg.InstanceID)
}

func (s *Server) opCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), s.cfg.LookupTimeout)
}

func (s *Server) acquireStream() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping || s.streams >= s.cfg.MaxStreams {
		return false
	}
	s.streams++
	if int64(s.streams) > s.stats.peakStreams.Load() {
		s.stats.peakStreams.Store(int64(s.streams))
	}
	return true
}

func (s *Server) releaseStream() {
	s.mu.Lock()
	s.streams--
	s.mu.Unlock()
}

// register makes ss the live session of its agent in this process and returns the one it replaces (same boot id, as decided
// by the registry: the old stream is fenced and is closed right away).
func (s *Server) register(ss *session) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.sessions[ss.id.AgentID]
	s.sessions[ss.id.AgentID] = ss
	return old
}

// localSession is the established stream of an agent in this process, if any.
func (s *Server) localSession(agentID string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[agentID]
}

func (s *Server) unregister(ss *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[ss.id.AgentID] == ss {
		delete(s.sessions, ss.id.AgentID)
	}
}

// limitListener bounds the open TCP connections: the surplus is closed before any TLS work.
type limitListener struct {
	net.Listener
	s *Server
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		n := l.s.stats.currentConns.Add(1)
		if n > int64(l.s.cfg.MaxConns) {
			l.s.stats.currentConns.Add(-1)
			l.s.stats.ConnsRefused.Add(1)
			_ = c.Close()
			continue
		}
		if n > l.s.stats.peakConnections.Load() {
			l.s.stats.peakConnections.Store(n)
		}
		return &countedConn{Conn: c, s: l.s}, nil
	}
}

type countedConn struct {
	net.Conn
	s    *Server
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.s.stats.currentConns.Add(-1) })
	return c.Conn.Close()
}
