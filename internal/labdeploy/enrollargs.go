package labdeploy

import "strings"

// The enrollment process's whole command line is pinned (like the TLS front's): it may listen on its own port, load only its own TLS
// files and its own database URL, and reach the issuer only through the issuer's socket directory. An extra flag, another secret path or
// another socket fails.
//
// checkEnrollArgs: the command of the service "enroll" is exactly
//
//	serve -listen 0.0.0.0:8444 -tls-cert-file /run/secrets/enroll_tls_crt -tls-key-file /run/secrets/enroll_tls_key
//	      -database-url-file /run/secrets/enroll_database_url -issuer-socket /run/sakuraops/issuer/issuer.sock
//
// (the verb first, then flag/value pairs in any order, no other flag, no repeated flag). Go's flag package also accepts --f, -f=v and --f=v and
// the LAST value wins, so the check is not about one spelling: ANY argument of the command OR the entrypoint that mentions a pinned flag name (any
// case, any dashes, with or without =value) counts as a mention, and every pinned flag must have exactly one mention, which must be the exact
// separate argument followed by its pinned value. The entrypoint of the service must be empty (policy.go refuses it for every service but db-bootstrap).
func checkEnrollArgs(args, entrypoint []string, bad func(string, ...any)) {
	want := map[string]string{
		"-listen": "0.0.0.0:8444", "-tls-cert-file": "/run/secrets/enroll_tls_crt", "-tls-key-file": "/run/secrets/enroll_tls_key",
		"-database-url-file": "/run/secrets/enroll_database_url", "-issuer-socket": "/run/sakuraops/issuer/issuer.sock",
	}
	if len(entrypoint) > 0 {
		bad("service enroll: an entrypoint override is not allowed (%v)", entrypoint)
	}
	all := append(append([]string(nil), args...), entrypoint...)
	for flag := range want {
		name := strings.ToLower(strings.TrimLeft(flag, "-"))
		n := 0
		for _, a := range all {
			if strings.Contains(strings.ToLower(a), name) {
				n++
			}
		}
		if n != 1 {
			bad("service enroll: %s must be mentioned exactly once (any spelling counts: --%s, -%s=value, other case), found %d", flag, name, name, n)
		}
	}
	if len(args) == 0 || args[0] != "serve" {
		bad("service enroll: the command must start with serve, got %v", args)
		return
	}
	args = args[1:]
	if len(args)%2 != 0 {
		bad("service enroll: the command must be serve and flag/value pairs, got %v", args)
		return
	}
	seen := map[string]int{}
	for i := 0; i+1 < len(args); i += 2 {
		flag, val := args[i], args[i+1]
		seen[flag]++
		switch {
		case want[flag] == "":
			bad("service enroll: flag %q is not allowed", flag)
		case want[flag] != val:
			bad("service enroll: %s must be %q, got %q", flag, want[flag], val)
		}
	}
	for f := range want {
		if seen[f] != 1 {
			bad("service enroll: %s must appear exactly once as a separate argument with its value, found %d", f, seen[f])
		}
	}
}
