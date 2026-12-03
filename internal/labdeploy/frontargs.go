package labdeploy

import "regexp"

// The TLS front's whole command line is pinned: it may forward to the hub and nowhere else, and it may load only its own secrets.
var publicHostArg = regexp.MustCompile(`^\$\{SAKURAOPS_LAB_PUBLIC_HOST:-[a-z0-9.-]+(:[0-9]+)?\}$`)

// checkFrontArgs: the command of the service "front" is exactly
//
//	-listen 0.0.0.0:9443 -upstream http://hub:8080 -public-host ${SAKURAOPS_LAB_PUBLIC_HOST:-host[:port]} -tls-cert /run/secrets/front_tls_crt -tls-key /run/secrets/front_tls_key
//
// (flag order free, no other flag, no repeated flag). An upstream that is not the hub, a TLS path that is not its own secret, or an extra flag fails.
func checkFrontArgs(args []string, bad func(string, ...any)) {
	want := map[string]string{"-listen": "0.0.0.0:9443", "-upstream": "http://hub:8080", "-tls-cert": "/run/secrets/front_tls_crt", "-tls-key": "/run/secrets/front_tls_key"}
	seen := map[string]int{}
	if len(args)%2 != 0 {
		bad("service front: the command must be flag/value pairs, got %v", args)
		return
	}
	for i := 0; i+1 < len(args); i += 2 {
		flag, val := args[i], args[i+1]
		seen[flag]++
		switch {
		case flag == "-public-host":
			if !publicHostArg.MatchString(val) {
				bad("service front: -public-host must be ${SAKURAOPS_LAB_PUBLIC_HOST:-<lower-case host[:port]>}, got %q", val)
			}
		case want[flag] == "":
			bad("service front: flag %q is not allowed", flag)
		case want[flag] != val:
			bad("service front: %s must be %q, got %q", flag, want[flag], val)
		}
	}
	for _, f := range []string{"-listen", "-upstream", "-public-host", "-tls-cert", "-tls-key"} {
		if seen[f] != 1 {
			bad("service front: %s must appear exactly once, found %d", f, seen[f])
		}
	}
}
