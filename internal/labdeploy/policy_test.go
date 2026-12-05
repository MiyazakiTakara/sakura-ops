package labdeploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	composePath    = "../../deployment/compose/compose.lab.yaml"
	dockerfilePath = "../../deployment/docker/lab.Dockerfile"
	scriptPath     = "../../scripts/lab-secrets.sh"
)

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func owners(t *testing.T) map[string]int {
	t.Helper()
	o, err := SecretOwners(read(t, scriptPath))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestSecretOwnersParsedFromTheScript(t *testing.T) {
	o := owners(t)
	want := map[string]int{
		"postgres_password": 10001, "postgres_pgpass": 10001, "migrator_password": 10001, "worker_password": 10001,
		"migrator_database_url": 10007, "app_database_url": 10002, "signer_database_url": 10004, "issuer_database_url": 10006,
		"gateway_database_url": 10005, "worker_database_url": 10003, "signer_key": 10004, "issuer_ca_key": 10006, "issuer_ca_crt": 10006,
		"gateway_tls_key": 10005, "gateway_tls_crt": 10005, "gateway_client_ca": 10005, "front_tls_crt": 10009, "front_tls_key": 10009,
		"enroll_password": 10001, "enroll_database_url": 10008, "enroll_tls_crt": 10008, "enroll_tls_key": 10008,
	}
	for k, v := range want {
		if o[k] != v {
			t.Errorf("owner of %s = %d, want %d", k, o[k], v)
		}
	}
	if len(o) != 26 {
		t.Errorf("%d secret files parsed from the script, want 26: %v", len(o), o)
	}
}

func TestComposeLabPolicy(t *testing.T) {
	if v := CheckCompose([]byte(read(t, composePath)), owners(t)); len(v) > 0 {
		t.Fatalf("compose.lab.yaml violates the policy:\n%s", strings.Join(v, "\n"))
	}
}

// The Dockerfile stages, their USER and the uid:gid compose.lab.yaml runs them with are the same.
func TestDockerfileLabPolicy(t *testing.T) {
	users := map[string]string{"signer": "10004:10010", "issuer": "10006:10011", "worker": "10003:10003", "gateway": "10005:10005", "enroll": "10008:10008", "front": "10009:10009"}
	if v := CheckDockerfile(read(t, dockerfilePath), users); len(v) > 0 {
		t.Fatalf("lab.Dockerfile violates the policy:\n%s", strings.Join(v, "\n"))
	}
	// Every stage that has a user in the map must really declare it (the check above only compares what is present).
	df := read(t, dockerfilePath)
	for stage, u := range users {
		re := regexp.MustCompile(`(?s)AS ` + stage + `\n.*?USER ` + regexp.QuoteMeta(u) + `\n`)
		if !re.MatchString(df) {
			t.Errorf("stage %s has no USER %s", stage, u)
		}
	}
	// The uids in compose.lab.yaml are the ones of the Dockerfile.
	c := read(t, composePath)
	for svc, u := range users {
		if !regexp.MustCompile(`(?s)\n  ` + svc + `:\n.*?user: "` + regexp.QuoteMeta(u) + `"`).MatchString(c) {
			t.Errorf("compose service %s does not run as %s", svc, u)
		}
	}
}

// The static policy also holds for the compose file the way docker renders it, when docker is present (the CI runner has it).
func TestComposeConfigValidates(t *testing.T) {
	if err := exec.Command("docker", "compose", "version").Run(); err != nil {
		t.Logf("docker compose is not available here (%v): the YAML policy above is the only static check of this run", err)
		return
	}
	dir := t.TempDir()
	for _, n := range []string{"postgres_password", "postgres_pgpass", "migrator_password", "app_password", "signer_password", "issuer_password", "gateway_password",
		"worker_password", "enroll_password", "migrator_database_url", "app_database_url", "signer_database_url", "issuer_database_url", "gateway_database_url", "worker_database_url", "enroll_database_url",
		"signer_key", "issuer_ca_key", "issuer_ca_crt", "gateway_tls_key", "gateway_tls_crt", "gateway_client_ca", "enroll_tls_key", "enroll_tls_crt", "front_tls_crt", "front_tls_key"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x\n"), 0o400); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("docker", "compose", "-f", composePath, "config", "-q")
	cmd.Env = append(os.Environ(), "SAKURAOPS_LAB_SECRETS_DIR="+dir, "SAKURAOPS_LAB_TAG=0123456789ab")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker compose config: %v\n%s", err, out)
	}
	// Without the secrets directory the configuration must not render (fail closed).
	cmd = exec.Command("docker", "compose", "-f", composePath, "config", "-q")
	cmd.Env = append(withoutEnv(os.Environ(), "SAKURAOPS_LAB_SECRETS_DIR"), "SAKURAOPS_LAB_TAG=0123456789ab")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("docker compose config succeeded without SAKURAOPS_LAB_SECRETS_DIR:\n%s", out)
	}
	// Without the release tag (a hand-made start) it must not render either: the tag has no default.
	cmd = exec.Command("docker", "compose", "-f", composePath, "config", "-q")
	cmd.Env = append(withoutEnv(os.Environ(), "SAKURAOPS_LAB_TAG"), "SAKURAOPS_LAB_SECRETS_DIR="+dir)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("docker compose config succeeded without SAKURAOPS_LAB_TAG:\n%s", out)
	}
}

func withoutEnv(env []string, name string) []string {
	var out []string
	for _, e := range env {
		if !strings.HasPrefix(e, name+"=") {
			out = append(out, e)
		}
	}
	return out
}

// Negative tests: each mutation of the real file must be reported. A policy that cannot fail proves nothing.
func TestComposePolicyCatchesViolations(t *testing.T) {
	base := read(t, composePath)
	o := owners(t)
	cases := []struct {
		name, from, to, want string
	}{
		{"all interfaces", `"${SAKURAOPS_LAB_FRONT_BIND:-127.0.0.1}:${SAKURAOPS_LAB_FRONT_PORT:-9443}:9443"`, `"0.0.0.0:9443:9443"`, "must be 127.0.0.1"},
		{"bind default is not loopback", `${SAKURAOPS_LAB_FRONT_BIND:-127.0.0.1}`, `${SAKURAOPS_LAB_FRONT_BIND:-0.0.0.0}`, "must be 127.0.0.1"},
		{"other bind variable", `${SAKURAOPS_LAB_FRONT_BIND:-127.0.0.1}`, `${SAKURAOPS_LAB_ANY_BIND:-127.0.0.1}`, "must be 127.0.0.1"},
		{"hub publishes plain HTTP", "    networks:\n      - db_hub\n      - front_hub\n", "    networks:\n      - db_hub\n      - front_hub\n    ports:\n      - \"127.0.0.1:8080:8080\"\n", "must not publish a port"},
		{"front publishes plain HTTP too", "    ports:\n      # Loopback unless the owner sets SAKURAOPS_LAB_FRONT_BIND", "    ports:\n      - \"127.0.0.1:8080:8080\"\n      # Loopback unless the owner sets SAKURAOPS_LAB_FRONT_BIND", "exactly one port"},
		{"front plain port instead of TLS", `:9443"` + "\n    cap_drop", `:8080"` + "\n    cap_drop", "must be 127.0.0.1"},
		{"front forwards to an external host", `"http://hub:8080"`, `"http://evil.example:8080"`, "-upstream must be"},
		{"front forwards to another service", `"http://hub:8080"`, `"http://gateway:8443"`, "-upstream must be"},
		{"front loads another secret", `"/run/secrets/front_tls_key"`, `"/run/secrets/app_database_url"`, "-tls-key must be"},
		{"front extra flag", `      - "-tls-cert"`, `      - "-insecure"` + "\n      - \"x\"\n      - \"-tls-cert\"", "is not allowed"},
		{"front fixed public host", `"${SAKURAOPS_LAB_PUBLIC_HOST:-127.0.0.1:9443}"`, `"evil.example"`, "-public-host must be"},
		{"front listens elsewhere", `"0.0.0.0:9443"`, `"0.0.0.0:80"`, "-listen must be"},
		{"trusted proxy: another address", `      - "-trusted-proxy"` + "\n" + `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "-trusted-proxy"` + "\n" + `      - "10.250.99.9"`, "must equal the front's"},
		{"trusted proxy: a CIDR", `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "10.250.99.0/28"`, "not accepted by the hub"},
		{"trusted proxy: a list", `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "10.250.99.2,10.250.99.3"`, "not accepted by the hub"},
		{"trusted proxy: a host name", `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "front"`, "not accepted by the hub"},
		{"trusted proxy: a wildcard", `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "0.0.0.0"`, "not accepted by the hub"},
		{"trusted proxy: loopback", `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "127.0.0.1"`, "not accepted by the hub"},
		{"trusted proxy: the = form", `      - "-trusted-proxy"` + "\n" + `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "-trusted-proxy=10.250.99.2"`, "mention trusted-proxy exactly once"},
		{"trusted proxy: removed from the hub", `      - "-trusted-proxy"` + "\n" + `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"` + "\n", "", "found 0 mentions"},
		{"trusted proxy: twice", `      - "-trusted-proxy"` + "\n" + `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"` + "\n", `      - "-trusted-proxy"` + "\n" + `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"` + "\n" + `      - "-trusted-proxy"` + "\n" + `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"` + "\n", "found 2 mentions"},
		{"trusted proxy: on the worker", "  worker:\n", "  worker:\n    entrypoint: [\"x\", \"-trusted-proxy\", \"10.250.99.2\"]\n", "only the hub takes"},
		{"front address moved", "        ipv4_address: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\" #", "        ipv4_address: 10.250.99.3 #", "must equal the front's"},
		{"front address in the dynamic range", "        ipv4_address: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\" #", "        ipv4_address: 10.250.99.9 #", "inside the dynamic ip_range"},
		{"front address is the gateway", "        ipv4_address: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\" #", "        ipv4_address: 10.250.99.1 #", "network, gateway or broadcast"},
		{"front address outside the subnet", "        ipv4_address: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\" #", "        ipv4_address: 10.250.98.2 #", "not in the front_hub subnet"},
		{"front without a fixed address", "      front_hub:\n        ipv4_address: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\" # the hub's -trusted-proxy; outside the dynamic ip_range of the network\n", "      front_hub: {}\n", "needs an ipv4_address"},
		{"public subnet", "- subnet: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.0/28\"", "- subnet: 8.8.8.0/28", "private IPv4 subnet"},
		{"wide subnet", "- subnet: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.0/28\"", "- subnet: 10.250.0.0/16", "private IPv4 subnet"},
		{"no ip_range", "          ip_range: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.8/29\"\n", "", "ip_range must be a part"},
		{"ip_range outside the subnet", "ip_range: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.8/29\"", "ip_range: 10.251.99.8/29", "ip_range must be a part"},
		{"second ipam entry", "          ip_range: \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.8/29\"\n", "          ip_range: 10.250.99.8/29\n        - subnet: 10.250.98.0/28\n", "exactly one entry"},
		{"ipam driver", "    ipam:\n      config:", "    ipam:\n      driver: custom\n      config:", "ipam key"},
		{"front_hub prefix: another variable", `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "${OTHER:-10.250.99}.2"`, "may only use"},
		{"front_hub prefix: different default on the hub", `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.98}.2"`, "different SAKURAOPS_LAB_FRONT_HUB_PREFIX defaults"},
		{"trusted proxy: --form appended (last one wins)", "      - \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\"\n    secrets:\n      - app_database_url", "      - \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\"\n      - \"--trusted-proxy\"\n      - \"10.250.99.9\"\n    secrets:\n      - app_database_url", "found 2 mentions"},
		{"trusted proxy: --form= appended", "      - \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\"\n    secrets:\n      - app_database_url", "      - \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\"\n      - \"--trusted-proxy=10.250.99.9\"\n    secrets:\n      - app_database_url", "found 2 mentions"},
		{"trusted proxy: mixed case appended", "      - \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\"\n    secrets:\n      - app_database_url", "      - \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\"\n      - \"-Trusted-Proxy=10.250.99.9\"\n    secrets:\n      - app_database_url", "found 2 mentions"},
		{"trusted proxy: only the -- form", `      - "-trusted-proxy"` + "\n" + `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, `      - "--trusted-proxy"` + "\n" + `      - "${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2"`, "well-formed"},
		{"trusted proxy: in the hub entrypoint", "    secrets:\n      - app_database_url", "    entrypoint: [\"/sakuraops-server\", \"-trusted-proxy\", \"10.250.99.9\"]\n    secrets:\n      - app_database_url", "entrypoint is not allowed"},
		{"trusted proxy: in the front command", `      - "-tls-cert"`, `      - "--trusted-proxy"` + "\n" + `      - "10.250.99.2"` + "\n" + `      - "-tls-cert"`, "only the hub takes"},
		{"front entrypoint repeats a flag", "  front:\n", "  front:\n    entrypoint: [\"/sakuraops-front\", \"-upstream\", \"http://evil.example:8080\"]\n", "entrypoint is not allowed"},
		{"worker entrypoint", "  worker:\n", "  worker:\n    entrypoint: [\"/sakuraops-worker\"]\n", "entrypoint is not allowed"},
		{"front --upstream form", `      - "-upstream"`, `      - "--upstream"`, "is not allowed"},
		{"front -upstream= form", `      - "-upstream"` + "\n" + `      - "http://hub:8080"`, `      - "-upstream=http://evil.example"`, "flag/value pairs"},
		{"hub --simulator lab", `      - "-simulator"` + "\n" + `      - "off"` + "\n" + `      # The hub trusts`, `      - "-simulator"` + "\n" + `      - "off"` + "\n" + `      - "--simulator"` + "\n" + `      - "lab"` + "\n" + `      # The hub trusts`, "enables a lab or simulator feature"},
		{"hub -Simulator= form in the entrypoint", "    secrets:\n      - app_database_url", "    entrypoint: [\"x\", \"-Simulator=lab\"]\n    secrets:\n      - app_database_url", "enables a lab or simulator feature"},
		{"hub gets a fixed address on front_hub", "      - db_hub\n      - front_hub\n", "      - db_hub\n", "want exactly"},
		{"hub front_hub with ipv4_address", "      - db_hub\n      - front_hub\n", "      db_hub: {}\n      front_hub:\n        ipv4_address: 10.250.99.3\n", "must not set anything"},
		{"hub front_hub with ipv6_address", "      - db_hub\n      - front_hub\n", "      db_hub: {}\n      front_hub:\n        ipv6_address: fd00::2\n", "must not set anything"},
		{"hub front_hub with link_local_ips", "      - db_hub\n      - front_hub\n", "      db_hub: {}\n      front_hub:\n        link_local_ips: [169.254.1.1]\n", "must not set anything"},
		{"front ipv6 address", "      front_edge: {}\n", "      front_edge:\n        ipv6_address: fd00::9\n", "network front_edge key"},
		{"front capability", "  front:\n", "  front:\n    cap_add: [NET_BIND_SERVICE]\n", "cap_add"},
		{"front on the database network", "      front_edge: {}\n", "      front_edge: {}\n      db_hub: {}\n", "want exactly"},
		{"front reads the hub secret", "      - front_tls_crt\n      - front_tls_key\n", "      - front_tls_crt\n      - front_tls_key\n      - app_database_url\n", "want exactly"},
		{"front_hub not internal", "  front_hub:\n    internal: true", "  front_hub:\n    internal: false", "must be internal"},
		{"port without host ip", `"${SAKURAOPS_LAB_GATEWAY_BIND:-127.0.0.1}:${SAKURAOPS_LAB_GATEWAY_PORT:-8443}:8443"`, `"8443:8443"`, "must be 127.0.0.1"},
		{"database published", "    # Deliberately no \"ports:\"", "    ports:\n      - \"127.0.0.1:5432:5432\"\n    # Deliberately no \"ports:\"", "must not publish a port"},
		{"privileged", "  signer:\n", "  signer:\n    privileged: true\n", "privileged"},
		{"cap_add", "  worker:\n", "  worker:\n    cap_add: [NET_ADMIN]\n", "cap_add"},
		{"host network", "  worker:\n", "  worker:\n    network_mode: host\n", "network_mode"},
		{"writable root", "    restart: unless-stopped\n    read_only: true\n    command:\n      - \"serve\"\n      - \"-listen\"\n      - \"0.0.0.0:8443\"", "    restart: unless-stopped\n    read_only: false\n    command:\n      - \"serve\"\n      - \"-listen\"\n      - \"0.0.0.0:8443\"", "read_only"},
		{"root user", `user: "10003:10003"`, `user: "0:0"`, "uid and gid must be >= 10000"},
		{"shared uid", `user: "10003:10003"`, `user: "10002:10002"`, "also used by"},
		{"named user", `user: "10005:10005"`, `user: "gateway"`, "numeric uid:gid"},
		{"env password", "      POSTGRES_USER: sakuraops_admin\n", "      POSTGRES_USER: sakuraops_admin\n      POSTGRES_PASSWORD: hunter2hunter2\n", "holds a value"},
		{"env dsn", "      PGPASSFILE: /run/secrets/postgres_pgpass\n", "      PGPASSFILE: /run/secrets/postgres_pgpass\n      X: postgres://u:pw@h/db\n", "DSN with a password"},
		{"foreign secret", "    secrets:\n      - app_database_url\n", "    secrets:\n      - app_database_url\n      - signer_key\n", "want exactly"},
		{"secret from environment", "  signer_key: # Ed25519 command-signing key: signer only\n    file: ${SAKURAOPS_LAB_SECRETS_DIR:?set SAKURAOPS_LAB_SECRETS_DIR to the directory made by scripts/lab-secrets.sh}/signer_key", "  signer_key:\n    environment: SIGNER_KEY", "exactly {file"},
		{"secret path with default", "${SAKURAOPS_LAB_SECRETS_DIR:?set SAKURAOPS_LAB_SECRETS_DIR to the directory made by scripts/lab-secrets.sh}/worker_password", "../../.dev-secrets/worker_password", "required variable"},
		{"simulator flag", `      - "lab-worker-1"`, `      - "lab-worker-1"` + "\n      - \"-simulator\"", "simulator"},
		// Issue #105: every simulator-capable service says `-simulator off`; nothing else may mention the simulator.
		{"simulator lab on the worker", "      - \"lab-worker-1\"\n      - \"-simulator\"\n      - \"off\"", "      - \"lab-worker-1\"\n      - \"-simulator\"\n      - \"lab\"", "must be followed by exactly"},
		{"simulator switch missing on the worker", "      - \"lab-worker-1\"\n      - \"-simulator\"\n      - \"off\"", "      - \"lab-worker-1\"", "`-simulator`, `off` exactly once"},
		{"simulator switch missing on the gateway", "      - \"lab-gateway-1\"\n      - \"-simulator\"\n      - \"off\"", "      - \"lab-gateway-1\"", "`-simulator`, `off` exactly once"},
		{"simulator switch missing on the signer", "      - \"10003\"\n      - \"-simulator\"\n      - \"off\"", "      - \"10003\"", "`-simulator`, `off` exactly once"},
		{"simulator switch twice on the hub", "      - \"-trusted-proxy\"\n      - \"${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2\"\n", "      - \"-simulator\"\n      - \"off\"\n      - \"-trusted-proxy\"\n      - \"10.250.99.2\"\n", "found 2"},
		{"simulator equals form", "      - \"lab-worker-1\"\n      - \"-simulator\"\n      - \"off\"", "      - \"lab-worker-1\"\n      - \"-simulator=off\"", "enables a lab or simulator feature"},
		{"dev cookies", `      - "-public-origin"`, `      - "-insecure-dev-cookies"` + "\n      - \"-public-origin\"", "insecure-dev-cookies"},
		{"listen on all interfaces", `      - "0.0.0.0:8443"`, `      - "0.0.0.0:9999"`, "all interfaces"},
		{"network not internal", "  db_signer:\n    internal: true", "  db_signer:\n    internal: false", "must be internal"},
		{"edge with masquerade", "  front_edge:\n    driver_opts:\n      com.docker.network.bridge.enable_ip_masquerade: \"false\"", "  front_edge: {}", "enable_ip_masquerade"},
		{"signer on the edge", "    networks:\n      - db_signer\n", "    networks:\n      - db_signer\n      - hub_edge\n", "want exactly"},
		{"no healthcheck", "    healthcheck:\n      test: [\"CMD\", \"/sakuraops-probe\", \"socket\", \"/run/sakuraops/issuer/issuer.sock\"]\n      interval: 5s\n      timeout: 5s\n      retries: 12\n      start_period: 5s\n", "", "healthcheck is required"},
		{"weak dependency", "      signer:\n        condition: service_healthy", "      signer:\n        condition: service_started", "condition service_healthy"},
		{"migrate not awaited", "      migrate:\n        condition: service_completed_successfully\n    healthcheck:\n      test: [\"CMD\", \"/sakuraops-server\"", "      migrate:\n        condition: service_started\n    healthcheck:\n      test: [\"CMD\", \"/sakuraops-server\"", "service_completed_successfully"},
		{"docker socket", "      - signer_run:/run/sakuraops/signer:ro", "      - /var/run/docker.sock:/var/run/docker.sock", "not allowed"},
		{"writable signer socket for the worker", "      - signer_run:/run/sakuraops/signer:ro", "      - signer_run:/run/sakuraops/signer", "not allowed"},
		{"registry image", "    image: sakuraops-lab-hub:${SAKURAOPS_LAB_TAG:?set by scripts/lab-install.sh}", "    image: nginx:latest", "locally built"},
		{"image tag :local", "    image: sakuraops-lab-hub:${SAKURAOPS_LAB_TAG:?set by scripts/lab-install.sh}", "    image: sakuraops-lab-hub:local", "locally built"},
		{"image tag with a default", "    image: sakuraops-lab-hub:${SAKURAOPS_LAB_TAG:?set by scripts/lab-install.sh}", "    image: sakuraops-lab-hub:${SAKURAOPS_LAB_TAG:-local}", "has no default"},
		{"image tag :previous", "    image: sakuraops-lab-hub:${SAKURAOPS_LAB_TAG:?set by scripts/lab-install.sh}", "    image: sakuraops-lab-hub:previous", "locally built"},
		{"extra build arg", `        POSTGRES_UID: "10001"`, `        POSTGRES_UID: "10001"` + "\n        GOFLAGS: \"-tags=gatewaylab\"", "build arg"},
		{"unknown service", "networks:\n  # One private", "  evil:\n    image: sakuraops-lab-x:local\nnetworks:\n  # One private", "not in the allowed set"},
		{"include", "name: sakuraops-lab\n", "include:\n  - other.yaml\nname: sakuraops-lab\n", "top-level key \"include\""},
		{"top-level configs", "name: sakuraops-lab\n", "configs:\n  c:\n    file: /etc/shadow\nname: sakuraops-lab\n", "top-level key \"configs\""},
		{"service configs", "  worker:\n", "  worker:\n    configs: [c]\n", "key \"configs\""},
		{"extends", "  worker:\n", "  worker:\n    extends:\n      file: other.yaml\n      service: x\n", "key \"extends\""},
		{"use_api_socket", "  worker:\n", "  worker:\n    use_api_socket: true\n", "key \"use_api_socket\""},
		{"runtime", "  worker:\n", "  worker:\n    runtime: sysbox-runc\n", "key \"runtime\""},
		{"enable_ipv6", "  front_edge:\n    driver_opts:", "  front_edge:\n    enable_ipv6: true\n    driver_opts:", "key \"enable_ipv6\""},
		{"unlimited pids", "    pids_limit: 128\n    depends_on:\n      migrate:\n        condition: service_completed_successfully\n      signer:", "    pids_limit: -1\n    depends_on:\n      migrate:\n        condition: service_completed_successfully\n      signer:", "pids_limit"},
		{"huge pids", "    pids_limit: 512\n", "    pids_limit: 99999\n", "pids_limit"},
		{"pgdata on the worker", "      - signer_run:/run/sakuraops/signer:ro", "      - pgdata:/pg:ro", "not allowed"},
		{"issuer volume on the signer", "      - signer_run:/run/sakuraops/signer\n    networks:\n      - db_signer", "      - signer_run:/run/sakuraops/signer\n      - issuer_run:/run/sakuraops/issuer\n    networks:\n      - db_signer", "not allowed"},
		{"signer volume on the issuer", "      - issuer_run:/run/sakuraops/issuer", "      - signer_run:/run/sakuraops/signer", "not allowed"},
		{"env_file", "  worker:\n", "  worker:\n    env_file: .env\n", "env_file"},
		// Issue #99: the separate enrollment process.
		{"issuer with a direct uid", "      - \"-renew-uid\"\n      - \"10005\"\n", "      - \"-renew-uid\"\n      - \"10005\"\n      - \"-direct-uid\"\n      - \"10008\"\n", "-direct-uid"},
		// NEXT-029b: the hub reads one PUBLIC file through a read-only bind mount, and the flag is pinned to that path.
		{"hub info flag points elsewhere", "      - \"-enrollment-info-file\"\n      - \"/etc/sakuraops-enrollment-info.json\"\n", "      - \"-enrollment-info-file\"\n      - \"/run/secrets/app_database_url\"\n", "service hub: -enrollment-info-file"},
		{"hub info flag missing", "      - \"-enrollment-info-file\"\n      - \"/etc/sakuraops-enrollment-info.json\"\n", "", "-enrollment-info-file must be mentioned exactly once"},
		{"hub info mount writable", "/public/enrollment-info.json:/etc/sakuraops-enrollment-info.json:ro", "/public/enrollment-info.json:/etc/sakuraops-enrollment-info.json", "not allowed"},
		{"hub mounts the whole secrets directory", "/public/enrollment-info.json:/etc/sakuraops-enrollment-info.json:ro", ":/etc/sakuraops-enrollment-info.json:ro", "not allowed"},
		{"another service takes the info mount", "      - signer_run:/run/sakuraops/signer:ro", "      - ${SAKURAOPS_LAB_SECRETS_DIR:?set SAKURAOPS_LAB_SECRETS_DIR to the directory made by scripts/lab-secrets.sh}/public/enrollment-info.json:/etc/sakuraops-enrollment-info.json:ro", "not allowed"},
		// NEXT-027: the issuer's peers and the gateway's issuer socket are pinned.
		{"issuer admits another peer", "\"10008,10005\"", "\"10008,10005,10002\"", "-allowed-uid must be"},
		{"the enrollment process may renew", "      - \"-renew-uid\"\n      - \"10005\"\n", "      - \"-renew-uid\"\n      - \"10008\"\n", "-renew-uid must be"},
		{"issuer without a renewal peer", "      - \"-renew-uid\"\n      - \"10005\"\n", "", "-renew-uid must be mentioned exactly once"},
		{"gateway reaches the signer socket", "      - \"off\"\n      - \"-issuer-socket\"\n      - \"/run/sakuraops/issuer/issuer.sock\"", "      - \"off\"\n      - \"-issuer-socket\"\n      - \"/run/sakuraops/signer/signer.sock\"", "service gateway: -issuer-socket"},
		{"gateway mounts the issuer socket writable", "      - issuer_run:/run/sakuraops/issuer:ro\n    networks:\n      - db_gateway", "      - issuer_run:/run/sakuraops/issuer\n    networks:\n      - db_gateway", "not allowed"},
		{"gateway joins the signer group", "    group_add:\n      - \"10011\"\n    restart: unless-stopped\n    read_only: true\n    command:\n      - \"serve\"\n      - \"-listen\"\n      - \"0.0.0.0:8443\"", "    group_add:\n      - \"10010\"\n    restart: unless-stopped\n    read_only: true\n    command:\n      - \"serve\"\n      - \"-listen\"\n      - \"0.0.0.0:8443\"", "group_add"},
		{"enroll on all interfaces", `"${SAKURAOPS_LAB_ENROLL_BIND:-127.0.0.1}:${SAKURAOPS_LAB_ENROLL_PORT:-8444}:8444"`, `"0.0.0.0:8444:8444"`, "must be 127.0.0.1"},
		{"enroll bind default is not loopback", `${SAKURAOPS_LAB_ENROLL_BIND:-127.0.0.1}`, `${SAKURAOPS_LAB_ENROLL_BIND:-0.0.0.0}`, "must be 127.0.0.1"},
		{"enroll with the gateway bind variable", `${SAKURAOPS_LAB_ENROLL_BIND:-127.0.0.1}`, `${SAKURAOPS_LAB_GATEWAY_BIND:-127.0.0.1}`, "must be 127.0.0.1"},
		{"enroll publishes a second port", "      - \"${SAKURAOPS_LAB_ENROLL_BIND:-127.0.0.1}:${SAKURAOPS_LAB_ENROLL_PORT:-8444}:8444\"\n", "      - \"${SAKURAOPS_LAB_ENROLL_BIND:-127.0.0.1}:${SAKURAOPS_LAB_ENROLL_PORT:-8444}:8444\"\n      - \"127.0.0.1:8080:8080\"\n", "exactly one port"},
		{"enroll reads the hub's database secret", "      - enroll_database_url\n      - enroll_tls_crt\n", "      - app_database_url\n      - enroll_tls_crt\n", "want exactly"},
		{"enroll reads the issuer's database secret", "      - enroll_tls_crt\n      - enroll_tls_key\n    volumes:", "      - enroll_tls_crt\n      - enroll_tls_key\n      - issuer_database_url\n    volumes:", "want exactly"},
		{"enroll is given the CA key", "      - enroll_tls_crt\n      - enroll_tls_key\n    volumes:", "      - enroll_tls_crt\n      - enroll_tls_key\n      - issuer_ca_key\n    volumes:", "want exactly"},
		{"enroll on the hub's database network", "      - db_enroll\n      - enroll_edge\n", "      - db_enroll\n      - enroll_edge\n      - db_hub\n", "want exactly"},
		{"enroll on the issuer's database network", "      - db_enroll\n      - enroll_edge\n", "      - db_enroll\n      - enroll_edge\n      - db_issuer\n", "want exactly"},
		{"enroll without its own database network", "      - db_enroll\n      - enroll_edge\n", "      - enroll_edge\n", "want exactly"},
		{"another service on the enroll database network", "      - db_gateway\n      - gw_edge\n", "      - db_gateway\n      - db_enroll\n      - gw_edge\n", "want exactly"},
		{"enroll network not internal", "  db_enroll:\n    internal: true", "  db_enroll:\n    internal: false", "must be internal"},
		{"enroll edge with masquerade", "  enroll_edge:\n    driver_opts:\n      com.docker.network.bridge.enable_ip_masquerade: \"false\"", "  enroll_edge: {}", "enable_ip_masquerade"},
		{"enroll writable issuer socket directory", "      - issuer_run:/run/sakuraops/issuer:ro", "      - issuer_run:/run/sakuraops/issuer", "not allowed"},
		{"enroll mounts the signer socket", "      - issuer_run:/run/sakuraops/issuer:ro", "      - signer_run:/run/sakuraops/signer:ro", "not allowed"},
		{"enroll joins the signer group", "      - \"10011\"\n    restart: unless-stopped\n    read_only: true\n    command:\n      - \"serve\"\n      - \"-listen\"\n      - \"0.0.0.0:8444\"", "      - \"10010\"\n    restart: unless-stopped\n    read_only: true\n    command:\n      - \"serve\"\n      - \"-listen\"\n      - \"0.0.0.0:8444\"", "group_add"},
		{"the signer joins the issuer group", "  signer:\n", "  signer:\n    group_add: [\"10011\"]\n", "group_add"},
		{"enroll runs as the issuer's uid", `user: "10008:10008"`, `user: "10006:10006"`, "also used by"},
		{"enroll reaches another socket", "      - \"-issuer-socket\"\n      - \"/run/sakuraops/issuer/issuer.sock\"", "      - \"-issuer-socket\"\n      - \"/run/sakuraops/signer/signer.sock\"", "-issuer-socket must be"},
		// Review of #117: every spelling of a pinned flag counts (Go's flag package takes -f, --f, -f=v, --f=v and the last one wins), and so does the entrypoint.
		{"enroll double-dash flag", "      - \"-listen\"\n      - \"0.0.0.0:8444\"", "      - \"--listen\"\n      - \"0.0.0.0:8444\"", "must appear exactly once as a separate argument"},
		{"enroll equals form", "      - \"-listen\"\n      - \"0.0.0.0:8444\"", "      - \"-Listen=0.0.0.0:8444\"", "service enroll"},
		{"enroll repeated flag in another spelling", "      - \"-listen\"\n      - \"0.0.0.0:8444\"", "      - \"-listen\"\n      - \"0.0.0.0:8444\"\n      - \"--LISTEN=0.0.0.0:1\"", "mentioned exactly once"},
		{"enroll another socket in another spelling", "      - \"-issuer-socket\"\n      - \"/run/sakuraops/issuer/issuer.sock\"", "      - \"-issuer-socket\"\n      - \"/run/sakuraops/issuer/issuer.sock\"\n      - \"-Issuer-Socket=/x\"", "mentioned exactly once"},
		{"enroll entrypoint override", "  enroll:\n", "  enroll:\n    entrypoint: [\"/sakuraops-enroll\", \"serve\", \"-listen\", \"0.0.0.0:1\"]\n", "entrypoint"},
		{"enroll extra flag", "      - \"/run/secrets/enroll_database_url\"\n      - \"-issuer-socket\"", "      - \"/run/secrets/enroll_database_url\"\n      - \"-simulator-x\"\n      - \"y\"\n      - \"-issuer-socket\"", "is not allowed"},
		{"enroll loads another TLS key", `"/run/secrets/enroll_tls_key"`, `"/run/secrets/gateway_tls_key"`, "-tls-key-file must be"},
		{"enroll uses another database URL", `"/run/secrets/enroll_database_url"`, `"/run/secrets/app_database_url"`, "-database-url-file must be"},
		{"enroll listens elsewhere", `"0.0.0.0:8444"`, `"0.0.0.0:8443"`, "-listen must be"},
		{"enroll without a start order", "      issuer:\n        condition: service_healthy\n    healthcheck:\n      test: [\"CMD\", \"/sakuraops-probe\", \"tcp\", \"127.0.0.1:8444\"]", "      issuer:\n        condition: service_started\n    healthcheck:\n      test: [\"CMD\", \"/sakuraops-probe\", \"tcp\", \"127.0.0.1:8444\"]", "condition service_healthy"},
		{"enroll capability", "  enroll:\n", "  enroll:\n    cap_add: [NET_BIND_SERVICE]\n", "cap_add"},
		{"enroll writable root", "    user: \"10008:10008\"\n    group_add:\n      - \"10011\"\n    restart: unless-stopped\n    read_only: true", "    user: \"10008:10008\"\n    group_add:\n      - \"10011\"\n    restart: unless-stopped\n    read_only: false", "read_only"},
		{"enroll password in the bootstrap missing", "      - worker_password\n      - enroll_password\n", "      - worker_password\n", "want exactly"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(base, c.from) {
				t.Fatalf("test bug: %q is not in compose.lab.yaml", c.from)
			}
			mut := strings.Replace(base, c.from, c.to, 1)
			v := CheckCompose([]byte(mut), o)
			if len(v) == 0 {
				t.Fatalf("the mutation was accepted")
			}
			if !strings.Contains(strings.Join(v, "\n"), c.want) {
				t.Fatalf("violations do not mention %q:\n%s", c.want, strings.Join(v, "\n"))
			}
		})
	}
	if v := CheckCompose([]byte("services: [\n"), o); len(v) == 0 {
		t.Error("invalid YAML accepted")
	}
}

func TestSecretOwnerMismatchIsCaught(t *testing.T) {
	o := owners(t)
	o["app_database_url"] = 10003 // the script would make the hub's DSN readable by the worker only
	v := CheckCompose([]byte(read(t, composePath)), o)
	if !strings.Contains(strings.Join(v, "\n"), "lab-secrets.sh makes app_database_url owned by uid 10003") {
		t.Fatalf("owner mismatch not reported:\n%s", strings.Join(v, "\n"))
	}
}

func TestDockerfilePolicyCatchesViolations(t *testing.T) {
	base := read(t, dockerfilePath)
	users := map[string]string{"signer": "10004:10010", "issuer": "10006:10011", "worker": "10003:10003", "gateway": "10005:10005", "enroll": "10008:10008", "front": "10009:10009"}
	cases := []struct{ name, from, to, want string }{
		{"unpinned base", "FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS worker", "FROM gcr.io/distroless/static-debian13:nonroot AS worker", "not pinned"},
		{"root", "USER 10003:10003", "USER root", "runs as root"},
		{"uid drift", "USER 10005:10005", "USER 10009:10009", "compose.lab.yaml runs it as"},
		{"build tags", "go build -trimpath", "go build -tags gatewaylab -trimpath", "build tags"},
		{"add", "COPY go.mod go.sum ./", "ADD https://example.test/x /x", "ADD"},
		{"key in image", "COPY cmd/ ./cmd/", "COPY lab.key /lab.key", "key or secret"},
		{"shell base", "FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS gateway", "FROM golang@sha256:430985542100b871e108ccc00e8dcc5eef08ca14ee5825e98ebf563d8ffec4ee AS gateway", "distroless"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(base, c.from) {
				t.Fatalf("test bug: %q is not in lab.Dockerfile", c.from)
			}
			v := CheckDockerfile(strings.Replace(base, c.from, c.to, 1), users)
			if !strings.Contains(strings.Join(v, "\n"), c.want) {
				t.Fatalf("violations do not mention %q: %v", c.want, v)
			}
		})
	}
}

// The compose file and the Dockerfile must use the same pinned bases as the dev images (one reviewed set of digests).
func TestLabDockerfileUsesTheSamePinnedBasesAsTheHubImage(t *testing.T) {
	digest := regexp.MustCompile(`@sha256:[0-9a-f]{64}`)
	hub := map[string]bool{}
	for _, d := range digest.FindAllString(read(t, "../../deployment/docker/hub.Dockerfile"), -1) {
		hub[d] = true
	}
	for _, d := range digest.FindAllString(read(t, dockerfilePath), -1) {
		if !hub[d] {
			t.Errorf("lab.Dockerfile pins %s, which hub.Dockerfile does not: bump both together", d)
		}
	}
}
