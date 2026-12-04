package main

import (
	"flag"
	"fmt"
	"log/slog"

	"github.com/MiyazakiTakara/sakura-ops/internal/admin"
	"github.com/MiyazakiTakara/sakura-ops/internal/agents"
	"github.com/MiyazakiTakara/sakura-ops/internal/apitoken"
	"github.com/MiyazakiTakara/sakura-ops/internal/audit"
	"github.com/MiyazakiTakara/sakura-ops/internal/auth"
	"github.com/MiyazakiTakara/sakura-ops/internal/catalog"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollinfo"
	"github.com/MiyazakiTakara/sakura-ops/internal/enrollment"
	"github.com/MiyazakiTakara/sakura-ops/internal/hosts"
	"github.com/MiyazakiTakara/sakura-ops/internal/httpserver"
	"github.com/MiyazakiTakara/sakura-ops/internal/passwd"
	"github.com/MiyazakiTakara/sakura-ops/internal/plans"
	"github.com/MiyazakiTakara/sakura-ops/internal/profiles"
	"github.com/MiyazakiTakara/sakura-ops/internal/runs"
	"github.com/MiyazakiTakara/sakura-ops/internal/settings"
	"github.com/MiyazakiTakara/sakura-ops/internal/store"
	"github.com/MiyazakiTakara/sakura-ops/internal/task"
)

var (
	publicOrigin    = flag.String("public-origin", "", "exact browser origin, e.g. https://hub.example.test; enables local login (needs -database-url-file)")
	insecureCookies = flag.Bool("insecure-dev-cookies", false, "development only: session cookie without Secure and __Host- (refused unless -listen is loopback)")
	idleTTL         = flag.Duration("session-idle-ttl", auth.DefaultIdleTTL, "sliding idle timeout of a session")
	absoluteTTL     = flag.Duration("session-absolute-ttl", auth.DefaultAbsoluteTTL, "hard lifetime of a session")
	argonMemory     = flag.Uint("argon2-memory-kib", uint(passwd.DefaultParams().MemoryKiB), "Argon2id memory in KiB for new password hashes")
	argonTime       = flag.Uint("argon2-time", uint(passwd.DefaultParams().Time), "Argon2id passes for new password hashes")
	argonThreads    = flag.Uint("argon2-threads", uint(passwd.DefaultParams().Threads), "Argon2id parallelism for new password hashes")
	reauthWindow    = flag.Duration("reauth-window", admin.DefaultReauthWindow, "how long a password confirmation unlocks administrative mutations (1m to 15m)")
	trustedProxy    = flag.String("trusted-proxy", "", "ONE IP address of a reverse proxy whose "+httpserver.ClientIPHeader+" header names the client (the TLS front on its private network); empty = none (default). No CIDR, list, host name, 0.0.0.0, ::, loopback or multicast")
	hashConcurrency = flag.Int("argon2-concurrency", 4, "maximum concurrent password hash operations (each uses -argon2-memory-kib)")
	enrollInfoFile  = flag.String("enrollment-info-file", "", "JSON file with the PUBLIC values the Add server wizard builds the host command from (enrollment URL, gateway address, CA fingerprints, command-signing keys, release key id, verifier SHA-256, minimum version); no secret belongs in it. Absent: the wizard says every value is not configured")
	simulatorFlag   = flag.String("simulator", "off", "off or lab: whether the test simulator (sakura.simulator.* actions) may be planned and run. Default off (fail closed): a deployed hub must never enable it; the worker, signer and gateway have the same flag and must agree")
)

// validateAuthFlags runs before anything listens: an insecure cookie configuration on
// a non-loopback listener, or a bad public origin, stops the server.
// simulatorMode is the parsed -simulator flag. Anything but "off" or "lab" is an error, never a silent default.
func simulatorMode() (task.SimulatorMode, error) { return task.ParseSimulatorMode(*simulatorFlag) }

func validateAuthFlags(listen string) error {
	if _, err := simulatorMode(); err != nil {
		return fmt.Errorf("-simulator: %w", err)
	}
	if *publicOrigin == "" {
		if *insecureCookies {
			return fmt.Errorf("-insecure-dev-cookies needs -public-origin")
		}
		return nil
	}
	if err := httpserver.ValidateAuthConfig(listen, httpserver.AuthConfig{PublicOrigin: *publicOrigin, InsecureCookies: *insecureCookies}); err != nil {
		return fmt.Errorf("auth configuration: %w", err)
	}
	return nil
}

func authOptions(st *store.Store, cat *catalog.Service, prof *profiles.Service, listen string, log *slog.Logger) ([]httpserver.Option, error) {
	if err := validateAuthFlags(listen); err != nil {
		return nil, err
	}
	p := passwd.DefaultParams()
	p.MemoryKiB, p.Time, p.Threads = uint32(*argonMemory), uint32(*argonTime), uint8(*argonThreads)
	hasher, err := passwd.NewHasher(p, *hashConcurrency)
	if err != nil {
		return nil, fmt.Errorf("argon2 parameters: %w", err)
	}
	svc, err := auth.New(st, hasher, auth.Config{IdleTTL: *idleTTL, AbsoluteTTL: *absoluteTTL}, log)
	if err != nil {
		return nil, err
	}
	adm, err := admin.New(st, hasher, admin.Config{ReauthWindow: *reauthWindow}, log)
	if err != nil {
		return nil, err
	}
	hostsSvc, err := hosts.New(st, hosts.Config{ReauthWindow: *reauthWindow}, log)
	if err != nil {
		return nil, err
	}
	agentsSvc, err := agents.New(st, agents.Config{ReauthWindow: *reauthWindow}, log)
	if err != nil {
		return nil, err
	}
	enrollSvc, err := enrollment.New(st, enrollment.Config{ReauthWindow: *reauthWindow}, log)
	if err != nil {
		return nil, err
	}
	simMode, err := simulatorMode()
	if err != nil {
		return nil, fmt.Errorf("-simulator: %w", err)
	}
	var info enrollinfo.Info
	if *enrollInfoFile != "" {
		if info, err = enrollinfo.Load(*enrollInfoFile); err != nil {
			return nil, fmt.Errorf("-enrollment-info-file: %w", err)
		}
	}
	planComp, err := task.NewCompiler(task.BuiltinRegistry())
	if err != nil {
		return nil, fmt.Errorf("task compiler: %w", err)
	}
	log.Info("local authentication enabled", "origin", *publicOrigin, "secure_cookies", !*insecureCookies,
		"simulator", string(simMode), "idle_ttl", (*idleTTL).String(), "absolute_ttl", (*absoluteTTL).String())
	return []httpserver.Option{
		httpserver.WithAuth(svc, httpserver.AuthConfig{PublicOrigin: *publicOrigin, InsecureCookies: *insecureCookies}, log),
		httpserver.WithAdmin(adm),
		httpserver.WithTokens(apitoken.New(st, nil, log)),
		httpserver.WithSettings(settings.New(st, settings.Config{ReauthWindow: *reauthWindow}, log)),
		httpserver.WithHosts(hostsSvc),
		httpserver.WithAgents(agentsSvc),
		httpserver.WithEnrollments(enrollSvc),
		httpserver.WithEnrollInfo(info),
		httpserver.WithTasks(cat),
		httpserver.WithProfiles(prof),
		httpserver.WithAudit(audit.New(st)),
		httpserver.WithPlans(plans.New(st, planComp, plans.Config{Simulator: simMode}, log)),
		httpserver.WithRuns(runs.New(st, planComp, runs.Config{Simulator: simMode}, log)),
	}, nil
}
