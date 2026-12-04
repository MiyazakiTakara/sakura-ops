package labdeploy

import "strings"

// checkPinnedFlags pins the value of selected flags of a service's command (NEXT-027: the issuer's peers, the gateway's issuer socket) with the
// same rule as checkEnrollArgs: ANY argument of the command or the entrypoint that mentions a pinned flag name (any case, any dashes, with or
// without =value) counts as a mention, every pinned flag must be mentioned exactly once, and that mention must be the exact separate argument
// followed by exactly the pinned value (Go's flag package takes -f v, --f v, -f=v and --f=v and the last one wins). Other flags are not judged here.
func checkPinnedFlags(service string, args, entrypoint []string, want map[string]string, bad func(string, ...any)) {
	all := append(append([]string(nil), args...), entrypoint...)
	for flag, val := range want {
		name := strings.ToLower(strings.TrimLeft(flag, "-"))
		mentions := 0
		for _, a := range all {
			if strings.Contains(strings.ToLower(a), name) {
				mentions++
			}
		}
		if mentions != 1 {
			bad("service %s: %s must be mentioned exactly once (any spelling counts), found %d", service, flag, mentions)
			continue
		}
		ok := false
		for i := 0; i+1 < len(args); i++ {
			if args[i] == flag {
				ok = args[i+1] == val
			}
		}
		if !ok {
			bad("service %s: %s must be the separate argument %q followed by %q", service, flag, flag, val)
		}
	}
}
