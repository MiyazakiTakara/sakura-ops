package labdeploy

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
)

// checkTrustedProxy pins the hub's trusted-proxy setting (owner decision of 2026-12-03). The hub trusts the client-address header of ONE
// address, the TLS front's address on front_hub, and nothing else, so:
//   - front_hub has one fixed subnet and a dynamic ip_range inside it, and the front's ipv4_address on front_hub lies in the subnet, outside the
//     ip_range (nothing else can be handed that address) and is not the network, gateway or broadcast address;
//   - the hub's command carries `-trusted-proxy ADDR` exactly once, ADDR is a single address that the hub itself accepts (httpserver.ParseTrustedProxy:
//     no CIDR, list, name, wildcard, loopback or multicast) and equals the front's ipv4_address;
//   - no other service has the flag, and no other service has a fixed address on front_hub.
//
// The one variable the front_hub addresses may use: the first three octets, so that a second (restored) stack can run beside the first on its
// own subnet. Every address must use it with the SAME default.
var prefixVar = regexp.MustCompile(`\$\{SAKURAOPS_LAB_FRONT_HUB_PREFIX:-([0-9]{1,3}(?:\.[0-9]{1,3}){2})\}`)

func checkTrustedProxy(services, networks map[string]any, bad func(string, ...any)) {
	defaults := map[string]bool{}
	// exp replaces the variable by its default; anything else with a "$" in it is refused (it would not be pinned).
	exp := func(v any) string {
		s, _ := v.(string)
		s = prefixVar.ReplaceAllStringFunc(s, func(m string) string {
			d := prefixVar.FindStringSubmatch(m)[1]
			defaults[d] = true
			return d
		})
		if strings.Contains(s, "$") {
			bad("front_hub addresses may only use ${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-a.b.c}, got %q", s)
			return ""
		}
		return s
	}
	defer func() {
		if len(defaults) > 1 {
			bad("the front_hub addresses use different SAKURAOPS_LAB_FRONT_HUB_PREFIX defaults: %v", defaults)
		}
	}()
	front, _ := services["front"].(map[string]any)
	hub, _ := services["hub"].(map[string]any)

	// The network.
	fh, _ := networks["front_hub"].(map[string]any)
	var subnet, ipRange netip.Prefix
	if ipam, _ := fh["ipam"].(map[string]any); ipam != nil {
		cfg := anyList(ipam["config"])
		for k := range ipam {
			if k != "config" {
				bad("network front_hub: ipam key %q is not allowed", k)
			}
		}
		if len(cfg) != 1 {
			bad("network front_hub: ipam.config must have exactly one entry, found %d", len(cfg))
		}
		if len(cfg) >= 1 {
			c, _ := cfg[0].(map[string]any)
			for k := range c {
				if k != "subnet" && k != "ip_range" {
					bad("network front_hub: ipam.config key %q is not allowed", k)
				}
			}
			subnet = parsePrefix(exp(c["subnet"]))
			ipRange = parsePrefix(exp(c["ip_range"]))
		}
	}
	if !subnet.IsValid() || !subnet.Addr().IsPrivate() || subnet.Addr().Is6() || subnet.Bits() < 24 {
		bad("network front_hub: ipam subnet must be one private IPv4 subnet of /24 or smaller, got %v", subnet)
	}
	if !ipRange.IsValid() || !subnet.IsValid() || !subnet.Contains(ipRange.Addr()) || ipRange.Bits() < subnet.Bits() {
		bad("network front_hub: ipam ip_range must be a part of the subnet (the dynamic addresses), got %v in %v", ipRange, subnet)
	}

	// The front's fixed address.
	var frontAddr netip.Addr
	nets, _ := front["networks"].(map[string]any)
	for name, v := range nets {
		m, _ := v.(map[string]any)
		for k := range m {
			if k != "ipv4_address" {
				bad("service front: network %s key %q is not allowed", name, k)
			}
		}
		if name != "front_hub" && m["ipv4_address"] != nil {
			bad("service front: only front_hub may have a fixed address, not %s", name)
		}
	}
	if m, _ := nets["front_hub"].(map[string]any); m != nil {
		s := exp(m["ipv4_address"])
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			bad("service front: front_hub needs an ipv4_address that is one IPv4 literal, got %q", s)
		} else {
			frontAddr = a
		}
	} else {
		bad("service front: front_hub must be a map with ipv4_address (the address the hub trusts)")
	}
	if frontAddr.IsValid() && subnet.IsValid() {
		last := lastAddr(subnet)
		switch {
		case !subnet.Contains(frontAddr):
			bad("service front: ipv4_address %v is not in the front_hub subnet %v", frontAddr, subnet)
		case ipRange.IsValid() && ipRange.Contains(frontAddr):
			bad("service front: ipv4_address %v is inside the dynamic ip_range %v (another container could take it first)", frontAddr, ipRange)
		case frontAddr == subnet.Masked().Addr() || frontAddr == subnet.Masked().Addr().Next() || frontAddr == last:
			bad("service front: ipv4_address %v is the network, gateway or broadcast address", frontAddr)
		}
	}

	// The hub's flag.
	var found []string
	cmd := strList(hub["command"])
	for i, a := range cmd {
		if a == "-trusted-proxy" || (len(a) > 15 && a[:15] == "-trusted-proxy=") {
			if a != "-trusted-proxy" || i+1 >= len(cmd) {
				bad("service hub: -trusted-proxy must be a separate flag and value, never the = form (got %q)", a)
				continue
			}
			found = append(found, exp(cmd[i+1]))
		}
	}
	if len(found) != 1 {
		bad("service hub: the command must contain -trusted-proxy exactly once, found %d", len(found))
	} else {
		v, err := httpserver.ParseTrustedProxy(found[0])
		switch {
		case err != nil || !v.IsValid():
			bad("service hub: -trusted-proxy %q is not accepted by the hub: %v", found[0], err)
		case found[0] != v.String():
			bad("service hub: -trusted-proxy %q is not in canonical form (%s)", found[0], v)
		case frontAddr.IsValid() && v != frontAddr:
			bad("service hub: -trusted-proxy %s must equal the front's front_hub ipv4_address %s", v, frontAddr)
		}
	}
	for name, raw := range services {
		if name == "hub" {
			continue
		}
		s, _ := raw.(map[string]any)
		for _, a := range append(strList(s["command"]), strList(s["entrypoint"])...) {
			if a == "-trusted-proxy" || (len(a) > 15 && a[:15] == "-trusted-proxy=") {
				bad("service %s: only the hub takes -trusted-proxy", name)
			}
		}
		if name != "front" {
			if m, ok := s["networks"].(map[string]any); ok {
				for n, v := range m {
					if vm, _ := v.(map[string]any); vm != nil && vm["ipv4_address"] != nil && n == "front_hub" {
						bad("service %s: must not have a fixed address on front_hub", name)
					}
				}
			}
		}
	}
}

func parsePrefix(s string) netip.Prefix {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	for i := 0; i < host; i++ {
		a[3-i/8] |= 1 << (i % 8)
	}
	return netip.AddrFrom4(a)
}
