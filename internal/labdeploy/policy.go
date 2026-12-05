// Package labdeploy holds the static policy of the LAB Compose deployment (deployment/compose/compose.lab.yaml, docs/dev/lab-deploy.md).
// It runs without docker: the compose file, the lab Dockerfile and scripts/lab-secrets.sh are parsed and checked against the rules the
// deployment promises (loopback only ports, no privileges, read-only root, one uid per service, secrets as files owned by the one service
// that reads them, per-service database networks, no simulator and no lab seam). It is test tooling, linked by no product binary.
package labdeploy

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v4"
)

// Spec is what the deployment is allowed to look like. It is deliberately explicit: a new service, secret or network needs a change
// here (and review), never an accident in the YAML.
type serviceSpec struct {
	secrets  []string // exactly these, in any order
	networks []string // exactly these
	oneShot  bool
	ports    []string // allowed container ports that may be published (loopback only)
}

var spec = map[string]serviceSpec{
	"postgres":     {secrets: []string{"postgres_password"}, networks: []string{"db_setup", "db_hub", "db_worker", "db_signer", "db_issuer", "db_gateway", "db_enroll"}},
	"db-bootstrap": {secrets: []string{"postgres_pgpass", "migrator_password", "app_password", "signer_password", "issuer_password", "gateway_password", "worker_password", "enroll_password"}, networks: []string{"db_setup"}, oneShot: true},
	"migrate":      {secrets: []string{"migrator_database_url"}, networks: []string{"db_setup"}, oneShot: true},
	"hub":          {secrets: []string{"app_database_url"}, networks: []string{"db_hub", "front_hub"}},
	"front":        {secrets: []string{"front_tls_crt", "front_tls_key"}, networks: []string{"front_hub", "front_edge"}, ports: []string{"9443"}},
	"signer":       {secrets: []string{"signer_key", "signer_database_url"}, networks: []string{"db_signer"}},
	"issuer":       {secrets: []string{"issuer_database_url", "issuer_ca_key", "issuer_ca_crt"}, networks: []string{"db_issuer"}},
	"gateway":      {secrets: []string{"gateway_database_url", "gateway_tls_crt", "gateway_tls_key", "gateway_client_ca"}, networks: []string{"db_gateway", "gw_edge"}, ports: []string{"8443"}},
	"worker":       {secrets: []string{"worker_database_url"}, networks: []string{"db_worker"}},
	"enroll":       {secrets: []string{"enroll_database_url", "enroll_tls_crt", "enroll_tls_key"}, networks: []string{"db_enroll", "enroll_edge"}, ports: []string{"8444"}},
}

// Networks that carry a published loopback port: not internal, but without IP masquerading.
var edgeNetworks = map[string]bool{"front_edge": true, "gw_edge": true, "enroll_edge": true}

// portEnv names the one variable family that may move the bind address of a published port (an explicit LAN opt-in, always HTTPS or mTLS,
// never plain HTTP: the hub publishes nothing). The default of every one of them is 127.0.0.1.
var portEnv = map[string]string{"front": "FRONT", "gateway": "GATEWAY", "enroll": "ENROLL"}

func portAllowed(service, p string) bool {
	cp := firstOr(spec[service].ports)
	host := regexp.MustCompile(`^127\.0\.0\.1:(\$\{SAKURAOPS_LAB_` + portEnv[service] + `_PORT:-[0-9]+\}|[0-9]+):` + cp + `$`)
	lan := regexp.MustCompile(`^\$\{SAKURAOPS_LAB_` + portEnv[service] + `_BIND:-127\.0\.0\.1\}:(\$\{SAKURAOPS_LAB_` + portEnv[service] + `_PORT:-[0-9]+\}|[0-9]+):` + cp + `$`)
	return host.MatchString(p) || lan.MatchString(p)
}

// socketGroup: the one supplementary group a service may join (the group of the Unix socket it connects to).
var socketGroup = map[string]string{"worker": "10010", "enroll": "10011", "gateway": "10011"}

var namedVolumes = map[string]bool{"pgdata": true, "signer_run": true, "issuer_run": true}

// Allowlists: anything not named here is refused (a denylist cannot know the next compose feature).
var topLevelKeys = map[string]bool{"name": true, "services": true, "networks": true, "volumes": true, "secrets": true}
var serviceKeys = map[string]bool{"build": true, "image": true, "user": true, "restart": true, "read_only": true, "entrypoint": true, "command": true,
	"environment": true, "secrets": true, "volumes": true, "tmpfs": true, "networks": true, "ports": true, "cap_drop": true, "security_opt": true,
	"pids_limit": true, "depends_on": true, "healthcheck": true, "group_add": true}
var networkKeys = map[string]bool{"internal": true, "driver_opts": true, "ipam": true}

const maxPids = 1024

// The exact volume entries each service may have: a named volume belongs to its service(s) only.
var allowedVolumes = map[string][]string{
	"postgres":     {"pgdata:/var/lib/postgresql"},
	"signer":       {"signer_run:/run/sakuraops/signer"},
	"worker":       {"signer_run:/run/sakuraops/signer:ro"},
	"issuer":       {"issuer_run:/run/sakuraops/issuer"},
	"enroll":       {"issuer_run:/run/sakuraops/issuer:ro"}, // connect to the issuer socket only (read-only mount)
	"gateway":      {"issuer_run:/run/sakuraops/issuer:ro"}, // NEXT-027: renewal peer; connect only (read-only mount)
	"db-bootstrap": {"../../db/bootstrap/roles.sql:/bootstrap/roles.sql:ro"},
	// The hub reads ONE public file (the wizard's host command values): written by scripts/lab-enroll-info.sh, mounted read-only.
	"hub": {"${SAKURAOPS_LAB_SECRETS_DIR:?set SAKURAOPS_LAB_SECRETS_DIR to the directory made by scripts/lab-secrets.sh}/public/enrollment-info.json:/etc/sakuraops-enrollment-info.json:ro"},
}

// Keys that must never appear on a service (any of them widens the container's reach).
var forbiddenServiceKeys = []string{"privileged", "network_mode", "pid", "ipc", "uts", "userns_mode", "cap_add", "devices", "device_cgroup_rules",
	"sysctls", "extra_hosts", "dns", "cgroup", "cgroup_parent", "env_file", "volumes_from", "external_links", "links", "expose", "profiles"}

var sensitiveName = regexp.MustCompile(`(?i)(PASS|SECRET|TOKEN|KEY|DSN|DATABASE_URL|CREDENTIAL)`)
var credentialLike = regexp.MustCompile(`://[^/\s:@]*:[^/\s@]+@`)
var digitsOnly = regexp.MustCompile(`^[0-9]+$`)
var goBuildTags = regexp.MustCompile(`go\s+(build|install|test|run)\b.*-tags`)

// CheckCompose returns every violation of the deployment policy found in the compose document. secretOwners maps each secret file name
// to the uid that scripts/lab-secrets.sh makes its owner (see SecretOwners).
func CheckCompose(raw []byte, secretOwners map[string]int) []string {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return []string{"compose: not valid YAML: " + err.Error()}
	}
	var v []string
	bad := func(f string, a ...any) { v = append(v, fmt.Sprintf(f, a...)) }

	for k := range doc {
		if !topLevelKeys[k] {
			bad("top-level key %q is not allowed (include, configs, extends and the like are refused)", k)
		}
	}
	services, _ := doc["services"].(map[string]any)
	networks, _ := doc["networks"].(map[string]any)
	secrets, _ := doc["secrets"].(map[string]any)
	volumes, _ := doc["volumes"].(map[string]any)
	if len(services) == 0 {
		return append(v, "compose: no services")
	}
	for name := range services {
		if _, ok := spec[name]; !ok {
			bad("service %s: not in the allowed set (a new service needs a design change in internal/labdeploy)", name)
		}
	}
	for name := range spec {
		if _, ok := services[name]; !ok {
			bad("service %s: missing", name)
		}
	}

	// Top level: networks, volumes and secrets.
	for n, raw := range networks {
		m, _ := raw.(map[string]any)
		switch {
		case edgeNetworks[n]:
			opts, _ := m["driver_opts"].(map[string]any)
			if m["internal"] == true || opts["com.docker.network.bridge.enable_ip_masquerade"] != "false" {
				bad("network %s: an edge network must have enable_ip_masquerade \"false\" (no route to the internet)", n)
			}
		case strings.HasPrefix(n, "db_") || n == "front_hub":
			if m["internal"] != true {
				bad("network %s: a database network must be internal: true", n)
			}
		default:
			bad("network %s: unknown network", n)
		}
		for k := range m {
			if !networkKeys[k] {
				bad("network %s: key %q is not allowed", n, k)
			}
		}
		if m["external"] != nil || m["driver"] != nil && m["driver"] != "bridge" {
			bad("network %s: external networks and other drivers are not allowed", n)
		}
	}
	for n := range volumes {
		if !namedVolumes[n] {
			bad("volume %s: not an allowed named volume", n)
		}
	}
	secretUsers := map[string][]string{}
	for sname, raw := range secrets {
		m, _ := raw.(map[string]any)
		f, _ := m["file"].(string)
		if len(m) != 1 || f == "" {
			bad("secret %s: must be exactly {file: ...} (no environment or external secrets)", sname)
			continue
		}
		want := "${SAKURAOPS_LAB_SECRETS_DIR:?"
		if !strings.HasPrefix(f, want) || !strings.HasSuffix(f, "}/"+sname) {
			bad("secret %s: the file must be ${SAKURAOPS_LAB_SECRETS_DIR:?...}/%s (required variable, no default, no repository path), got %q", sname, sname, f)
		}
		if _, ok := secretOwners[sname]; !ok {
			bad("secret %s: scripts/lab-secrets.sh does not generate it", sname)
		}
	}

	uids := map[int]string{}
	for name, raw := range services {
		sp, known := spec[name]
		s, _ := raw.(map[string]any)
		if !known || s == nil {
			continue
		}
		for k := range s {
			if !serviceKeys[k] {
				bad("service %s: key %q is not allowed", name, k)
			}
		}
		for _, k := range forbiddenServiceKeys {
			if _, ok := s[k]; ok {
				bad("service %s: %q is not allowed", name, k)
			}
		}
		if s["read_only"] != true {
			bad("service %s: read_only must be true", name)
		}
		if !contains(strList(s["cap_drop"]), "ALL") {
			bad("service %s: cap_drop must contain ALL", name)
		}
		if !contains(strList(s["security_opt"]), "no-new-privileges:true") {
			bad("service %s: security_opt must contain no-new-privileges:true", name)
		}
		for _, o := range strList(s["security_opt"]) {
			if o != "no-new-privileges:true" {
				bad("service %s: security_opt %q is not allowed", name, o)
			}
		}
		if n, ok := s["pids_limit"].(int); !ok || n < 1 || n > maxPids {
			bad("service %s: pids_limit must be an integer between 1 and %d", name, maxPids)
		}
		uid := checkUser(name, s, bad)
		if uid > 0 {
			if other, dup := uids[uid]; dup && !(sp.oneShot || spec[other].oneShot) {
				bad("service %s: uid %d is also used by %s", name, uid, other)
			}
			uids[uid] = name
		}
		// Supplementary groups: the worker joins the signer socket group, the enrollment process the issuer socket group, nobody else any.
		wantGroup, mayJoin := socketGroup[name]
		if g := strList(s["group_add"]); len(g) > 0 && !(mayJoin && len(g) == 1 && g[0] == wantGroup) {
			bad("service %s: group_add %v is not allowed (only the worker: %s, the enrollment process: %s, the gateway: %s)", name, g, socketGroup["worker"], socketGroup["enroll"], socketGroup["gateway"])
		}
		for _, g := range strList(s["group_add"]) {
			if g == "0" || g == "root" || !digitsOnly.MatchString(g) {
				bad("service %s: group_add %q must be a numeric non-root gid", name, g)
			}
		}

		// Restart, health and start order.
		if sp.oneShot {
			if s["restart"] != "no" {
				bad("service %s: a one-shot job must have restart: \"no\"", name)
			}
		} else {
			if s["restart"] != "unless-stopped" {
				bad("service %s: restart must be unless-stopped", name)
			}
			hc, _ := s["healthcheck"].(map[string]any)
			if hc == nil || len(strList(hc["test"])) < 2 {
				bad("service %s: a healthcheck is required", name)
			}
		}
		deps, _ := s["depends_on"].(map[string]any)
		for dep, raw := range deps {
			c, _ := raw.(map[string]any)
			want := "service_healthy"
			if d, ok := spec[dep]; ok && d.oneShot {
				want = "service_completed_successfully"
			}
			if c["condition"] != want {
				bad("service %s: depends_on %s must use condition %s", name, dep, want)
			}
		}
		if name != "postgres" && len(deps) == 0 {
			bad("service %s: depends_on is required (start order)", name)
		}

		// Ports: loopback only, only where the design publishes one.
		ports := anyList(s["ports"])
		if len(sp.ports) == 0 && len(ports) > 0 {
			bad("service %s: must not publish a port", name)
		}
		for _, p := range ports {
			if len(sp.ports) == 0 {
				break
			}
			ps, ok := p.(string)
			if !ok || !portAllowed(name, ps) {
				bad("service %s: published port %v must be 127.0.0.1:<host port>:%s (or the documented ${SAKURAOPS_LAB_%s_BIND:-127.0.0.1} form)", name, p, firstOr(sp.ports), portEnv[name])
			}
		}
		if len(sp.ports) > 0 && len(ports) != 1 {
			bad("service %s: must publish exactly one port, found %d", name, len(ports))
		}

		// Networks: exactly the allowed ones, all internal or edge.
		nets := mapKeysOrList(s["networks"])
		if !sameSet(nets, sp.networks) {
			bad("service %s: networks %v, want exactly %v", name, nets, sp.networks)
		}
		for _, n := range nets {
			if _, ok := networks[n]; !ok {
				bad("service %s: network %s is not defined", name, n)
			}
		}

		// Secrets: exactly this service's own.
		var got []string
		for _, e := range anyList(s["secrets"]) {
			switch t := e.(type) {
			case string:
				got = append(got, t)
				secretUsers[t] = append(secretUsers[t], name)
			case map[string]any:
				src, _ := t["source"].(string)
				got = append(got, src)
				secretUsers[src] = append(secretUsers[src], name)
				for k := range t {
					if k != "source" && k != "target" {
						bad("service %s: secret %s: key %q is not allowed", name, src, k)
					}
				}
			default:
				bad("service %s: unsupported secrets entry %v", name, e)
			}
		}
		if !sameSet(got, sp.secrets) {
			bad("service %s: secrets %v, want exactly %v", name, sorted(got), sorted(sp.secrets))
		}
		if uid > 0 {
			for _, sec := range got {
				if owner, ok := secretOwners[sec]; ok && owner != uid {
					bad("service %s runs as uid %d but lab-secrets.sh makes %s owned by uid %d", name, uid, sec, owner)
				}
			}
		}

		// Environment: names of files only, never a value that is a secret.
		for k, val := range envMap(s["environment"]) {
			if sensitiveName.MatchString(k) && !strings.HasPrefix(val, "/run/secrets/") {
				bad("service %s: environment %s holds a value; a secret must be a file under /run/secrets", name, k)
			}
			if credentialLike.MatchString(val) {
				bad("service %s: environment %s looks like a DSN with a password", name, k)
			}
		}
		for _, a := range append(strList(s["command"]), strList(s["entrypoint"])...) {
			if credentialLike.MatchString(a) {
				bad("service %s: a command argument looks like a DSN with a password", name)
			}
		}
		checkNoSimulator(name, s, bad)
		if name == "front" {
			checkFrontArgs(strList(s["command"]), bad)
		}
		if name == "enroll" {
			checkEnrollArgs(strList(s["command"]), strList(s["entrypoint"]), bad)
		}
		if name == "hub" {
			// The wizard's public values: one file, the path the read-only mount provides (a different path would read nothing, or something else).
			checkPinnedFlags("hub", strList(s["command"]), strList(s["entrypoint"]), map[string]string{"-enrollment-info-file": "/etc/sakuraops-enrollment-info.json"}, bad)
		}
		if name == "gateway" {
			checkPinnedFlags("gateway", strList(s["command"]), strList(s["entrypoint"]), map[string]string{"-issuer-socket": "/run/sakuraops/issuer/issuer.sock"}, bad)
		}
		if name == "issuer" {
			// NEXT-027: exactly two peers, the enrollment process (issue, bound) and the gateway (renew only); nobody else, nobody direct.
			checkPinnedFlags("issuer", strList(s["command"]), strList(s["entrypoint"]), map[string]string{"-allowed-uid": "10008,10005", "-renew-uid": "10005"}, bad)
		}
		// The issuer binds its peers to approved enrollment attempts (issue #99 review F1): no uid of the deployment is a direct uid.
		if name == "issuer" && contains(strList(s["command"]), "-direct-uid") {
			bad("service issuer: -direct-uid lets a peer have certificates issued without an approved enrollment; the deployment binds every peer")
		}

		// Volumes: named volumes of the design, the roles.sql bind, nothing else. Never the docker socket or a host path.
		for _, vol := range anyList(s["volumes"]) {
			vs, ok := vol.(string)
			if !ok {
				bad("service %s: volumes must use the short string form", name)
				continue
			}
			if !contains(allowedVolumes[name], vs) {
				bad("service %s: volume %q is not allowed (allowed: %v)", name, vs, allowedVolumes[name])
			}
		}
		for _, t := range strList(s["tmpfs"]) {
			if !strings.Contains(t, "noexec") || !strings.Contains(t, "nosuid") {
				bad("service %s: tmpfs %q must be noexec and nosuid", name, t)
			}
		}

		// Image: built here, tagged locally; never a registry image, never latest.
		img, _ := s["image"].(string)
		// The tag is the release (the git commit, 12 hex characters), required: there is no default, so a hand-made `docker compose up` cannot run
		// an unrecorded image. `:local`, `:latest`, `:previous` and a defaulted tag are refused.
		if !strings.HasPrefix(img, "sakuraops-lab-") || !strings.HasSuffix(img, ":${SAKURAOPS_LAB_TAG:?set by scripts/lab-install.sh}") {
			bad("service %s: image %q must be a locally built sakuraops-lab-*:${SAKURAOPS_LAB_TAG:?...} image (the tag is the release and has no default)", name, img)
		}
		if b, ok := s["build"].(map[string]any); ok {
			checkBuild(name, b, bad)
		} else {
			bad("service %s: build is required (images are built from the repository, and up --build must find them)", name)
		}
	}

	// Every secret is mounted by exactly one service (db-bootstrap and postgres share nothing: they list different files).
	for sname := range secrets {
		if n := len(secretUsers[sname]); n != 1 {
			bad("secret %s: mounted by %d services (%v), want exactly one", sname, n, secretUsers[sname])
		}
	}
	// A database network connects PostgreSQL and the service(s) it is named for, and no other.
	for n := range networks {
		if !strings.HasPrefix(n, "db_") && n != "front_hub" {
			continue
		}
		var members []string
		for name, raw := range services {
			s, _ := raw.(map[string]any)
			if contains(mapKeysOrList(s["networks"]), n) {
				members = append(members, name)
			}
		}
		sort.Strings(members)
		want := map[string][]string{
			"db_setup": {"db-bootstrap", "migrate", "postgres"}, "db_hub": {"hub", "postgres"}, "front_hub": {"front", "hub"}, "db_worker": {"postgres", "worker"},
			"db_signer": {"postgres", "signer"}, "db_issuer": {"issuer", "postgres"}, "db_gateway": {"gateway", "postgres"}, "db_enroll": {"enroll", "postgres"},
		}[n]
		if !sameSet(members, want) {
			bad("network %s: members %v, want %v", n, members, want)
		}
	}
	checkTrustedProxy(services, networks, bad)
	sort.Strings(v)
	return v
}

func checkUser(name string, s map[string]any, bad func(string, ...any)) int {
	u, _ := s["user"].(string)
	parts := strings.Split(u, ":")
	if len(parts) != 2 || !digitsOnly.MatchString(parts[0]) || !digitsOnly.MatchString(parts[1]) {
		bad("service %s: user must be numeric uid:gid, got %q", name, u)
		return 0
	}
	uid, _ := strconv.Atoi(parts[0])
	gid, _ := strconv.Atoi(parts[1])
	if uid < 10000 || gid < 10000 {
		bad("service %s: uid and gid must be >= 10000 (never root, never a system account), got %s", name, u)
	}
	return uid
}

func checkBuild(name string, b map[string]any, bad func(string, ...any)) {
	for k := range b {
		if k != "context" && k != "dockerfile" && k != "target" && k != "args" {
			bad("service %s: build key %q is not allowed", name, k)
		}
	}
	df, _ := b["dockerfile"].(string)
	switch df {
	case "deployment/docker/hub.Dockerfile", "deployment/docker/lab.Dockerfile", "deployment/docker/postgres.Dockerfile":
	default:
		bad("service %s: dockerfile %q is not an allowed one", name, df)
	}
	if b["context"] != "../.." {
		bad("service %s: the build context must be the repository root", name)
	}
	if args, _ := b["args"].(map[string]any); len(args) > 0 {
		for k := range args {
			if k != "POSTGRES_UID" && k != "POSTGRES_GID" {
				bad("service %s: build arg %s is not allowed (only the postgres ownership args)", name, k)
			}
		}
	}
}

// simulatorServices are the services whose binary has the -simulator switch (issue #105). Each MUST say `-simulator off` explicitly (the
// default is off as well; the explicit pair makes the deployment's intent reviewable and the check below able to fail).
var simulatorServices = map[string]bool{"hub": true, "signer": true, "gateway": true, "worker": true}

// checkNoSimulator: the simulator and every lab seam are off. The hub, signer, gateway and worker carry the explicit pair `-simulator`,
// `off` in their command (exactly once, never `lab`, never the `=` form, never in the environment); no other service or argument mentions
// the simulator. Nothing turns a lab convenience on: no dev cookies, no build tags, no lab flags.
func checkNoSimulator(name string, s map[string]any, bad func(string, ...any)) {
	var all []string
	cmd := strList(s["command"])
	explicit := 0
	for i := 0; i < len(cmd); i++ {
		if cmd[i] != "-simulator" {
			all = append(all, cmd[i])
			continue
		}
		if i+1 < len(cmd) && cmd[i+1] == "off" {
			explicit++
			i++ // the pair is the one allowed mention
			continue
		}
		bad("service %s: -simulator must be followed by exactly \"off\"", name)
	}
	if simulatorServices[name] && explicit != 1 {
		bad("service %s: the command must contain `-simulator`, `off` exactly once (the simulator is off in a deployment, stated explicitly), found %d", name, explicit)
	}
	if !simulatorServices[name] && explicit != 0 {
		bad("service %s: has no -simulator flag", name)
	}
	all = append(all, strList(s["entrypoint"])...)
	for k, v := range envMap(s["environment"]) {
		all = append(all, k+"="+v)
	}
	for _, a := range all {
		l := strings.ToLower(a)
		for _, w := range []string{"simulator", "gatewaylab", "insecure-dev-cookies", "-tags", "lab-seam", "labseam", "-envs", "dev-mode", "devmode"} {
			if strings.Contains(l, w) {
				bad("service %s: %q enables a lab or simulator feature (%s)", name, a, w)
			}
		}
		if strings.Contains(a, "0.0.0.0") && !(name == "hub" && a == "0.0.0.0:8080") && !(name == "gateway" && a == "0.0.0.0:8443") && !(name == "front" && a == "0.0.0.0:9443") && !(name == "enroll" && a == "0.0.0.0:8444") {
			bad("service %s: %q listens on all interfaces", name, a)
		}
	}
}

// CheckDockerfile checks the lab Dockerfile text: every FROM pinned by digest, only distroless runtime stages, a non-root USER in each
// runtime stage matching the uid of the compose file, no build tags, no secrets copied in.
func CheckDockerfile(text string, composeUser map[string]string) []string {
	var v []string
	bad := func(f string, a ...any) { v = append(v, fmt.Sprintf(f, a...)) }
	from := regexp.MustCompile(`(?m)^FROM\s+(\S+)(?:\s+AS\s+(\S+))?\s*$`)
	stage := ""
	stages := 0
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if m := from.FindStringSubmatch(t); m != nil {
			stages++
			stage = m[2]
			isLocal := m[1] == "build" || m[1] == "dirs"
			if !isLocal && !regexp.MustCompile(`@sha256:[0-9a-f]{64}$`).MatchString(m[1]) {
				bad("Dockerfile: base %q is not pinned by digest", m[1])
			}
			if stage != "build" && stage != "dirs" && !isLocal && !strings.HasPrefix(m[1], "gcr.io/distroless/static-debian13@") {
				bad("Dockerfile: runtime stage %s must be distroless/static", stage)
			}
			if stage == "" {
				bad("Dockerfile: every stage needs a name (AS ...)")
			}
			if stage != "build" && stage != "dirs" && isLocal {
				bad("Dockerfile: stage %s: runtime stages are built FROM distroless, not from %s", stage, m[1])
			}
		}
		l := strings.ToLower(t)
		switch {
		case strings.HasPrefix(l, "user "):
			u := strings.TrimSpace(t[5:])
			if u == "root" || u == "0" || strings.HasPrefix(u, "0:") || strings.HasPrefix(u, "root:") {
				bad("Dockerfile: stage %s runs as root", stage)
			}
			if want, ok := composeUser[stage]; ok && want != u {
				bad("Dockerfile: stage %s has USER %s, compose.lab.yaml runs it as %s", stage, u, want)
			}
		case strings.HasPrefix(l, "add "):
			bad("Dockerfile: ADD is not allowed (use COPY)")
		case goBuildTags.MatchString(l):
			bad("Dockerfile: build tags are not allowed: %s", t)
		case strings.HasPrefix(l, "copy ") && regexp.MustCompile(`\.(pem|key|crt|p12|pfx)\b|secret|\.env`).MatchString(l):
			bad("Dockerfile: COPY of key or secret material: %s", t)
		case strings.HasPrefix(l, "env ") && sensitiveName.MatchString(strings.Fields(t)[1]) && !strings.Contains(l, "gotoolchain"):
			bad("Dockerfile: ENV with a sensitive name: %s", t)
		}
	}
	if stages == 0 {
		bad("Dockerfile: no stages")
	}
	return v
}

// --- helpers ---

func anyList(x any) []any {
	l, _ := x.([]any)
	return l
}

func strList(x any) []string {
	var out []string
	for _, e := range anyList(x) {
		if s, ok := e.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func mapKeysOrList(x any) []string {
	if m, ok := x.(map[string]any); ok {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		return out
	}
	return strList(x)
}

// envMap returns the environment as a map for both the map and the "K=V" list form.
func envMap(x any) map[string]string {
	out := map[string]string{}
	switch t := x.(type) {
	case map[string]any:
		for k, v := range t {
			out[k] = fmt.Sprint(v)
		}
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				k, v, _ := strings.Cut(s, "=")
				out[k] = v
			}
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, e := range l {
		if e == s {
			return true
		}
	}
	return false
}

func sorted(l []string) []string {
	c := append([]string(nil), l...)
	sort.Strings(c)
	return c
}

func sameSet(a, b []string) bool {
	x, y := sorted(a), sorted(b)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func firstOr(l []string) string {
	if len(l) == 0 {
		return "-"
	}
	return l[0]
}

// SecretOwners reads scripts/lab-secrets.sh and returns, for every file it creates with place or put_text, the uid it chowns it to
// (the UID_* constants are resolved from the script itself).
func SecretOwners(script string) (map[string]int, error) {
	consts := map[string]int{}
	for _, m := range regexp.MustCompile(`(?m)readonly\s+(.+)$`).FindAllStringSubmatch(script, -1) {
		for _, kv := range strings.Fields(m[1]) {
			if k, v, ok := strings.Cut(kv, "="); ok {
				if n, err := strconv.Atoi(v); err == nil {
					consts[k] = n
				}
			}
		}
	}
	owners := map[string]int{}
	uid := func(tok string) (int, error) {
		tok = strings.Trim(tok, `"`)
		tok = strings.TrimSuffix(strings.TrimPrefix(tok, "${"), "}")
		n, ok := consts[tok]
		if !ok {
			return 0, fmt.Errorf("lab-secrets.sh: unknown uid constant %q", tok)
		}
		return n, nil
	}
	// printf ... | put_text NAME "${UID_X}"   /   place SRC NAME "${UID_X}" ["${GID_Y}"]
	put := regexp.MustCompile(`put_text\s+(\S+)\s+("\$\{UID_[A-Z]+\}")`)
	place := regexp.MustCompile(`(?m)^\s*place\s+\S+\s+(\S+)\s+("\$\{UID_[A-Z]+\}")`)
	for _, re := range []*regexp.Regexp{put, place} {
		for _, m := range re.FindAllStringSubmatch(script, -1) {
			n, err := uid(m[2])
			if err != nil {
				return nil, err
			}
			if !strings.Contains(m[1], "$") {
				owners[m[1]] = n
			}
		}
	}
	// Names built in a loop: ${role}_password -> postgres uid.
	if m := regexp.MustCompile(`put_text "\$\{role\}_password" "(\$\{UID_[A-Z]+\})"`).FindStringSubmatch(script); m != nil {
		n, err := uid(m[1])
		if err != nil {
			return nil, err
		}
		for _, r := range []string{"migrator", "app", "signer", "issuer", "gateway", "worker", "enroll"} {
			owners[r+"_password"] = n
		}
	}
	return owners, nil
}
