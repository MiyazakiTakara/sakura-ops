package httpserver

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIPHeader is the ONE header a trusted proxy may use to tell the hub the address of the client it accepted the connection from. The
// hub reads it only from the configured trusted proxy (WithTrustedProxy); every other peer's copy is ignored, and no other forwarding header
// (Forwarded, X-Forwarded-*, X-Real-IP, ...) is ever read.
const ClientIPHeader = "X-SakuraOps-Client-IP"

// ParseTrustedProxy validates the value of the hub's -trusted-proxy flag: empty (the default, no trusted proxy) or exactly ONE IP literal.
// It refuses CIDRs, ranges, lists, host names, ports and zones, and addresses that can never be a proxy's own address: unspecified
// (0.0.0.0, ::), multicast and loopback. Loopback is refused on purpose: the trusted proxy is another container on a private network, and
// trusting 127.0.0.1/::1 would trust every process that shares the hub's own network namespace (and anything a local port forwarder
// presents as loopback). An IPv4-mapped IPv6 literal is normalised to its IPv4 form.
func ParseTrustedProxy(v string) (netip.Addr, error) {
	if v == "" {
		return netip.Addr{}, nil
	}
	if v != strings.TrimSpace(v) || strings.ContainsAny(v, "/,; \t%[]") {
		return netip.Addr{}, errors.New("must be exactly one IP address (no CIDR, list, port, zone or whitespace)")
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Addr{}, errors.New("must be an IP address literal, not a host name")
	}
	a = a.Unmap()
	switch {
	case a.IsUnspecified():
		return netip.Addr{}, errors.New("the unspecified address is not a proxy address")
	case a.IsLoopback():
		return netip.Addr{}, errors.New("loopback is refused: it would trust every process in the hub's own network namespace")
	case a.IsMulticast():
		return netip.Addr{}, errors.New("a multicast address is not a proxy address")
	case a.IsLinkLocalUnicast():
		return netip.Addr{}, errors.New("a link-local address is refused: it is only meaningful together with an interface, which the peer comparison drops")
	case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return netip.Addr{}, errors.New("the limited broadcast address is not a proxy address")
	}
	return a, nil
}

// WithTrustedProxy makes the hub trust ClientIPHeader from the immediate TCP peer proxy (an address validated by ParseTrustedProxy) and from
// nobody else. The zero Addr is the default: no trusted proxy, the TCP peer is always the client. log receives one line for every rejected request.
func WithTrustedProxy(proxy netip.Addr, log *slog.Logger) Option {
	return func(s *server) {
		s.trustedProxy = proxy
		if log != nil {
			s.proxyLog = log
		}
	}
}

type clientAddrKey struct{}

// clientAddr is THE client address of a request: the one resolved by the middleware (TCP peer, or the trusted proxy's header), used by the
// login, reauth and password throttle, the audit trail and the session metadata. A request that did not pass the middleware (a unit test
// calling a handler directly) falls back to the TCP peer, never to a header.
func clientAddr(r *http.Request) string {
	if v, ok := r.Context().Value(clientAddrKey{}).(string); ok {
		return v
	}
	return peerAddr(r)
}

// peerAddr is the TCP peer's address, normalised (IPv4-mapped IPv6 becomes IPv4) when it parses.
func peerAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().WithZone("").String()
	}
	return host
}

// resolveClient returns the client address, or a short class when the trusted proxy's request is malformed (the caller answers 400).
func (s *server) resolveClient(r *http.Request) (addr, badClass string) {
	peer := peerAddr(r)
	if !s.trustedProxy.IsValid() {
		return peer, ""
	}
	if pa, err := netip.ParseAddr(peer); err != nil || pa != s.trustedProxy {
		return peer, "" // any other peer: its copy of the header is ignored, the peer stays the client
	}
	vals := r.Header.Values(ClientIPHeader)
	switch {
	case len(vals) == 0:
		return "", "missing"
	case len(vals) > 1:
		return "", "multiple"
	}
	v := vals[0]
	if v == "" || v != strings.TrimSpace(v) || strings.ContainsAny(v, " \t,;/%[]") {
		return "", "malformed"
	}
	a, err := netip.ParseAddr(v)
	if err != nil {
		return "", "malformed"
	}
	if a.IsUnspecified() || a.IsMulticast() {
		return "", "malformed"
	}
	return a.Unmap().String(), ""
}

func withClientAddr(r *http.Request, addr string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), clientAddrKey{}, addr))
}
