package issuer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/MiyazakiTakara/sakura-ops/internal/agentident"
	"github.com/MiyazakiTakara/sakura-ops/internal/issuerwire"
)

// ServerConfig configures the socket server (the same rules as the signer's socket).
type ServerConfig struct {
	// Socket is the path of the Unix domain socket. Its directory must exist and must not be world-writable.
	Socket string
	// AllowedUIDs are the peer uids that may talk to the issuer. It must not be empty: not even the issuer's own uid is
	// implicitly allowed.
	AllowedUIDs []uint32
	// MaxConns bounds concurrent connections (default 16); an excess connection is closed unanswered.
	MaxConns int
	// RequestTimeout bounds one request from accept to reply (default 10 s).
	RequestTimeout time.Duration
	Logger         *slog.Logger
}

// Server serves the issuer protocol on a Unix domain socket and nothing else: there is no TCP listener.
type Server struct {
	svc     *Service
	cfg     ServerConfig
	allowed map[uint32]bool
	ln      *net.UnixListener
	sem     chan struct{}
	log     *slog.Logger
}

var umaskMu sync.Mutex

// NewServer validates the configuration.
func NewServer(svc *Service, cfg ServerConfig) (*Server, error) {
	if svc == nil {
		return nil, errors.New("issuer: service is required")
	}
	if len(cfg.AllowedUIDs) == 0 {
		return nil, errors.New("issuer: at least one allowed uid is required")
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 16
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 10 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	al := map[uint32]bool{}
	for _, u := range cfg.AllowedUIDs {
		al[u] = true
	}
	if !filepath.IsAbs(cfg.Socket) || len(cfg.Socket) >= 100 {
		return nil, errors.New("issuer: the socket path must be absolute and shorter than 100 bytes")
	}
	return &Server{svc: svc, cfg: cfg, allowed: al, sem: make(chan struct{}, cfg.MaxConns), log: cfg.Logger}, nil
}

// Listen creates the socket with mode 0660. It refuses a world-writable directory, a path that exists and is not a
// socket, and a socket that another issuer still serves; a stale socket file is removed.
func (s *Server) Listen() error {
	dir := filepath.Dir(s.cfg.Socket)
	di, err := os.Stat(dir)
	if err != nil || !di.IsDir() {
		return fmt.Errorf("issuer: socket directory %q is not usable", dir)
	}
	if di.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("issuer: socket directory %q is world-writable", dir)
	}
	if st, err := os.Lstat(s.cfg.Socket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("issuer: %q exists and is not a socket", s.cfg.Socket)
		}
		if c, err := net.DialTimeout("unix", s.cfg.Socket, time.Second); err == nil {
			_ = c.Close()
			return fmt.Errorf("issuer: %q is served by another process", s.cfg.Socket)
		}
		if err := os.Remove(s.cfg.Socket); err != nil {
			return err
		}
	}
	umaskMu.Lock()
	old := syscall.Umask(0o117)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.cfg.Socket, Net: "unix"})
	syscall.Umask(old)
	umaskMu.Unlock()
	if err != nil {
		return fmt.Errorf("issuer: listen: %w", err)
	}
	if err := os.Chmod(s.cfg.Socket, 0o660); err != nil {
		_ = ln.Close()
		return err
	}
	s.ln = ln
	return nil
}

// Serve accepts connections until ctx is cancelled, then closes the listener, waits for the requests in flight
// (they have their own deadline) and removes the socket.
func (s *Server) Serve(ctx context.Context) error {
	if s.ln == nil {
		return errors.New("issuer: Listen was not called")
	}
	go func() { <-ctx.Done(); _ = s.ln.Close() }()
	var wg sync.WaitGroup
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			wg.Wait()
			_ = os.Remove(s.cfg.Socket)
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case s.sem <- struct{}{}:
		default:
			s.log.Warn("issuer: too many connections, closing one")
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-s.sem }()
			s.handle(ctx, conn)
		}()
	}
}

// peerUID reads the credentials of the process on the other end (SO_PEERCRED).
func peerUID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return cred.Uid, nil
}

func (s *Server) handle(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	uid, err := peerUID(conn)
	if err != nil || !s.allowed[uid] {
		// No reply: an unauthorized caller learns nothing, not even a refusal code.
		s.log.Warn("issuer: connection from a uid that is not allowed was closed", "uid", uid)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(s.cfg.RequestTimeout))
	body, err := issuerwire.ReadFrame(conn)
	if err != nil {
		s.reply(conn, issuerwire.Reply{Code: issuerwire.CodeInvalidRequest})
		return
	}
	req, err := issuerwire.ParseRequest(body)
	if err != nil {
		s.reply(conn, issuerwire.Reply{Code: issuerwire.CodeInvalidRequest})
		return
	}
	if req.Op == issuerwire.OpInfo {
		if s.svc.IsRenewPeer(uid) { // a renewal peer does exactly one thing (review F6)
			s.reply(conn, issuerwire.Reply{Code: issuerwire.CodeOpNotAllowed})
			return
		}
		s.reply(conn, issuerwire.Reply{OK: true, IssuerKeyID: s.svc.IssuerKeyID(), ChainPEM: string(s.svc.CAPEM())})
		return
	}
	rctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
	defer cancel()
	var out Issued
	if req.Op == issuerwire.OpRenew {
		out, err = s.svc.Renew(rctx, uid, req.AgentID, req.CSRPEM, req.CertIssuerKeyID, req.CertSerial)
	} else {
		out, err = s.svc.Issue(rctx, uid, req.AgentID, req.CSRPEM)
	}
	if err != nil {
		var ref *issuerwire.Refusal
		if errors.As(err, &ref) {
			// The agent id is a well-formed UUID or the request was refused as invalid before it mattered; never log the CSR.
			s.log.Info("issuer: refused", "op", req.Op, "agent_id", logID(req.AgentID), "code", ref.Code)
			s.reply(conn, issuerwire.Reply{Code: ref.Code})
			return
		}
		// Never leak a database or internal message to the caller.
		s.log.Error("issuer: internal error", "agent_id", logID(req.AgentID), "error", errClass(err))
		s.reply(conn, issuerwire.Reply{Code: issuerwire.CodeInternal})
		return
	}
	s.log.Info("issuer: issued", "op", req.Op, "agent_id", req.AgentID, "serial", out.Serial, "issuer_key_id", out.IssuerKeyID, "not_after", out.NotAfter.Format(time.RFC3339))
	s.reply(conn, issuerwire.Reply{OK: true, CertPEM: string(out.CertPEM), ChainPEM: string(out.ChainPEM), Serial: out.Serial,
		IssuerKeyID: out.IssuerKeyID, NotBefore: out.NotBefore.Format(time.RFC3339), NotAfter: out.NotAfter.Format(time.RFC3339)})
}

// logID logs an agent id only when it is a canonical UUID (an arbitrary string from a caller is never copied into a log line).
func logID(s string) string {
	if agentident.IsUUID(s) {
		return s
	}
	return "invalid"
}

func errClass(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	var st interface{ SQLState() string }
	if errors.As(err, &st) {
		return "sqlstate " + st.SQLState()
	}
	if m := err.Error(); strings.HasPrefix(m, "issuer: ") && len(m) < 200 {
		return m // our own messages: no database text, no request content
	}
	return fmt.Sprintf("%T", err)
}

func (s *Server) reply(conn net.Conn, r issuerwire.Reply) {
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	_ = issuerwire.WriteFrame(conn, b)
}
