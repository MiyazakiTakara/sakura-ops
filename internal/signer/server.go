package signer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// ServerConfig configures the socket server.
type ServerConfig struct {
	// Socket is the path of the Unix domain socket. Its directory must exist and must not be world-writable.
	Socket string
	// AllowedUIDs are the peer uids that may talk to the signer. It must not be empty: not even the signer's own uid
	// is implicitly allowed.
	AllowedUIDs []uint32
	// MaxConns bounds concurrent connections (default 16); an excess connection is closed unanswered.
	MaxConns int
	// RequestTimeout bounds one request from accept to reply (default 10 s).
	RequestTimeout time.Duration
	Logger         *slog.Logger
}

// Server serves the signer protocol on a Unix domain socket and nothing else: there is no TCP listener.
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
		return nil, errors.New("signer: service is required")
	}
	if len(cfg.AllowedUIDs) == 0 {
		return nil, errors.New("signer: at least one allowed uid is required")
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
		return nil, errors.New("signer: the socket path must be absolute and shorter than 100 bytes")
	}
	return &Server{svc: svc, cfg: cfg, allowed: al, sem: make(chan struct{}, cfg.MaxConns), log: cfg.Logger}, nil
}

// Listen creates the socket with mode 0660. It refuses a world-writable directory, a path that exists and is not a
// socket, and a socket that another signer still serves; a stale socket file is removed.
func (s *Server) Listen() error {
	dir := filepath.Dir(s.cfg.Socket)
	di, err := os.Stat(dir)
	if err != nil || !di.IsDir() {
		return fmt.Errorf("signer: socket directory %q is not usable", dir)
	}
	if di.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("signer: socket directory %q is world-writable", dir)
	}
	if st, err := os.Lstat(s.cfg.Socket); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("signer: %q exists and is not a socket", s.cfg.Socket)
		}
		if c, err := net.DialTimeout("unix", s.cfg.Socket, time.Second); err == nil {
			_ = c.Close()
			return fmt.Errorf("signer: %q is served by another process", s.cfg.Socket)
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
		return fmt.Errorf("signer: listen: %w", err)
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
		return errors.New("signer: Listen was not called")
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
			s.log.Warn("signer: too many connections, closing one")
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
		s.log.Warn("signer: connection from a uid that is not allowed was closed", "uid", uid)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(s.cfg.RequestTimeout))
	body, err := ReadFrame(conn)
	if err != nil {
		s.reply(conn, Reply{Code: CodeInvalidRequest})
		return
	}
	req, err := ParseRequest(body)
	if err != nil {
		s.reply(conn, Reply{Code: CodeInvalidRequest})
		return
	}
	rctx, cancel := context.WithTimeout(ctx, s.cfg.RequestTimeout)
	defer cancel()
	var resp Response
	switch req.Op {
	case OpInfo:
		s.reply(conn, Reply{OK: true, KeyID: s.svc.KeyID(), PublicKey: s.svc.PublicKey()})
		return
	case OpSignCommand:
		resp, err = s.svc.SignCommand(rctx, req.Command)
	case OpSignCancel:
		resp, err = s.svc.SignCancel(rctx, req.Cancel)
	}
	id := req.Command.CommandID
	if req.Op == OpSignCancel {
		id = req.Cancel.CommandID
	}
	if err != nil {
		var ref *Refusal
		if errors.As(err, &ref) {
			s.log.Info("signer: refused", "op", req.Op, "command_id", id, "code", ref.Code, "reasons", ref.Reasons)
			s.reply(conn, Reply{Code: ref.Code, Reasons: ref.Reasons})
			return
		}
		// Never leak a database or internal message to the caller.
		s.log.Error("signer: internal error", "op", req.Op, "command_id", id, "error", errClass(err))
		s.reply(conn, Reply{Code: CodeInternal})
		return
	}
	s.log.Info("signer: signed", "op", req.Op, "command_id", id, "key_id", resp.KeyID, "replay", resp.Replay)
	s.reply(conn, Reply{OK: true, Envelope: resp.Envelope, Signature: resp.Signature, KeyID: resp.KeyID, ExpiresAt: resp.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"), Replay: resp.Replay})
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
	return fmt.Sprintf("%T", err)
}

func (s *Server) reply(conn net.Conn, r Reply) {
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	_ = WriteFrame(conn, b)
}
