package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func newHandler(up *url.URL, publicHost string, log *slog.Logger, lim *limiter) http.Handler {
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(up)
			r.Out.Host = r.In.Host
			for _, h := range forwardingHeaders {
				r.Out.Header.Del(h)
			}
			// The hub's trusted-proxy contract: ONE header, one value, the actual TCP peer as an IP literal. Any inbound copy was removed
			// above (clientIPHeader is in forwardingHeaders), so the hub only ever sees this value.
			if ip, ok := peerIP(r.In.RemoteAddr); ok {
				r.Out.Header.Set(clientIPHeader, ip)
			}
		},
		FlushInterval: -1, // stream as the hub writes (SSE)
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ResponseHeaderTimeout: 60 * time.Second,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
			DisableCompression:    true,
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Server")
			resp.Header.Del("X-Powered-By")
			resp.Header.Del("Strict-Transport-Security") // the front's own value (set once, in the handler below) is the only one
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			log.Warn("upstream error", "class", errorClass(err)) // never the URL or the message: they name the upstream
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", hsts) // the only place HSTS is set
		if strings.ToLower(r.Host) != publicHost {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		if r.Header.Get("Upgrade") != "" || strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
			http.Error(w, "upgrade is not supported", http.StatusNotImplemented)
			return
		}
		if _, ok := peerIP(r.RemoteAddr); !ok {
			http.Error(w, "bad request", http.StatusBadRequest) // cannot name the client: never forward without the header
			return
		}
		if r.ContentLength > maxBodySize {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)
		// The same decoded, cleaned path the hub's router matches (so /api/v1/auth/%6cogin and //api/... are limited too).
		if lim != nil && limitedPaths[path.Clean("/"+r.URL.Path)] {
			key := clientKey(r.RemoteAddr)
			if ok, retry := lim.take(key); !ok {
				secs := int(retry.Round(time.Second) / time.Second)
				if secs < 1 {
					secs = 1
				}
				w.Header().Set("Retry-After", strconv.Itoa(secs))
				http.Error(w, "too many attempts", http.StatusTooManyRequests)
				return
			}
			rec := &statusRecorder{ResponseWriter: w}
			rp.ServeHTTP(rec, r)
			if rec.status >= 200 && rec.status < 300 {
				lim.refund(key)
			}
			return
		}
		rp.ServeHTTP(w, r)
	})
}

// clientIPHeader is the header the hub reads from its trusted proxy (internal/httpserver.ClientIPHeader; a test keeps the two equal).
const clientIPHeader = "X-SakuraOps-Client-IP"

// peerIP is the TCP peer of the connection as an IP literal (IPv4-mapped IPv6 becomes IPv4), never a port or a name.
func peerIP(remoteAddr string) (string, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return "", false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return "", false
	}
	return a.Unmap().WithZone("").String(), true
}

// statusRecorder remembers the status the hub answered; Unwrap keeps Flush and the other optional interfaces reachable.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// errorClass names what went wrong without the upstream address or message.
func errorClass(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "client_gone"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	default:
		return "other"
	}
}

// limitListener allows at most n simultaneous connections; Accept waits for a free slot (the kernel queue holds the rest).
func limitListener(l net.Listener, n int) net.Listener {
	return &capListener{Listener: l, sem: make(chan struct{}, n)}
}

type capListener struct {
	net.Listener
	sem chan struct{}
}

func (l *capListener) Accept() (net.Conn, error) {
	l.sem <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &capConn{Conn: c, release: func() { <-l.sem }}, nil
}

type capConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *capConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
