#!/usr/bin/env bash
# Checks of the running LAB Compose deployment (deployment/compose/compose.lab.yaml, docs/dev/lab-deploy.md). Used by the "Lab Compose"
# CI job on a disposable runner; it needs docker, sudo (passwordless), jq, curl, openssl and go. It prints no secret value.
#
#   scripts/lab-compose-check.sh STEP
#   STEP: preflight | health | ports | hardening | secrets | networks | gateway-tls | enroll | simulator | front | rekey | persistence | release | lifecycle | repro | negative
#
# Environment: SAKURAOPS_LAB_SECRETS_DIR (the directory made by scripts/lab-secrets.sh; the stack is up), LAB_WORK (an existing
# scratch directory the script may write to; default: a new mktemp directory), SAKURAOPS_LAB_FRONT_PORT / SAKURAOPS_LAB_GATEWAY_PORT / SAKURAOPS_LAB_ENROLL_PORT as
# in the stack. "persistence" needs what "simulator" leaves in LAB_WORK (the administrator and the host it created). Nothing here is a
# production check and nothing touches anything but the lab project (sakuraops-lab) and two throwaway ones (sakuraops-labneg and
# sakuraops-labneg2) that "negative" removes again.
# SC2016: the single-quoted programs are deliberate (they are run by bash -c, a container shell or docker --format, not by this shell).
# SC2024: the redirects of the sudo commands are deliberately done by this (unprivileged) shell, so the logs belong to the runner user.
# shellcheck disable=SC2016,SC2024
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose_file="${root}/deployment/compose/compose.lab.yaml"
proj="sakuraops-lab"
front_port="${SAKURAOPS_LAB_FRONT_PORT:-9443}"
gw_port="${SAKURAOPS_LAB_GATEWAY_PORT:-8443}"
enroll_port="${SAKURAOPS_LAB_ENROLL_PORT:-8444}"
secdir="${SAKURAOPS_LAB_SECRETS_DIR:?set SAKURAOPS_LAB_SECRETS_DIR}"
work="${LAB_WORK:-$(mktemp -d)}"
state_dir="${SAKURAOPS_LAB_STATE_DIR:-}"
pg_image=""
public_origin="${SAKURAOPS_LAB_PUBLIC_ORIGIN:-https://127.0.0.1:9443}"
public_hp="${public_origin#https://}"
fail=0
cd "${root}"

# The release in use is the one the pointer file of the state directory names (the git sha, 12 hex characters): every image is tagged with it.
refresh_tag() {
  if [[ -n "${state_dir}" && -f "${state_dir}/current" ]]; then
    SAKURAOPS_LAB_TAG="$(tr -d '\n' <"${state_dir}/current")"
    export SAKURAOPS_LAB_TAG
    pg_image="sakuraops-lab-postgres:${SAKURAOPS_LAB_TAG}"
  fi
}
refresh_tag

ok()  { echo "ok   - $1"; }
bad() { echo "FAIL - $1" >&2; fail=1; }
check() { # description, command...
  local d="$1"
  shift
  if "$@" >/dev/null 2>&1; then ok "${d}"; else bad "${d}"; fi
}
check_not() { # description, command... (the command must FAIL)
  local d="$1"
  shift
  if "$@" >/dev/null 2>&1; then bad "${d}"; else ok "${d}"; fi
}
expect() { # description, got, want
  if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi
}
compose() { docker compose -f "${compose_file}" "$@"; }
# curl to the TLS front like a browser: the URL carries the public host (certificate name and Host header), the connection goes to
# wherever the front is published (it may be another port, e.g. a restored stack). The lab CA is pinned.
fcurl() { # curl options..., PATH last
  local path="${*: -1}"
  curl -sS --max-time 10 --cacert "${secdir}/public/front-ca.crt" --connect-to "${public_hp%%:*}:${public_hp##*:}:127.0.0.1:${front_port}" "${@:1:$#-1}" "${public_origin}${path}"
}
labapi() { "${work}/labapi" "$1" -addr "127.0.0.1:${front_port}" -origin "${public_origin}" -ca "${secdir}/public/front-ca.crt" -user lab-admin -password-file "${work}/admin_pw" "${@:2}"; }
cid() { compose ps -a -q "$1"; }
insp() { docker inspect --format "$1" "$2"; }
finish() {
  if [[ "${fail}" != 0 ]]; then
    echo "lab-compose-check ${step}: FAILED" >&2
    exit 1
  fi
  echo "lab-compose-check ${step}: all checks passed"
}

# service -> uid:gid it must run as, and the secrets (path under /run/secrets) it must see: exactly these.
declare -A svc_user=([postgres]=10001:10001 [db-bootstrap]=10001:10001 [migrate]=10007:10007 [hub]=10002:10002 [front]=10009:10009 [signer]=10004:10010
  [issuer]=10006:10011 [gateway]=10005:10005 [worker]=10003:10003 [enroll]=10008:10008)
declare -A svc_secrets=(
  [postgres]="postgres_password"
  [db-bootstrap]="postgres_pgpass migrator_password app_password signer_password issuer_password gateway_password worker_password enroll_password"
  [migrate]="migrator_database_url"
  [hub]="app_database_url"
  [front]="front_tls_crt front_tls_key"
  [signer]="signer_key signer_database_url"
  [issuer]="issuer_database_url issuer-ca/ca.key issuer-ca/ca.crt"
  [gateway]="gateway_database_url gateway_tls_crt gateway_tls_key gateway_client_ca"
  [worker]="worker_database_url"
  [enroll]="enroll_database_url enroll_tls_crt enroll_tls_key")
all_secret_files="postgres_password postgres_pgpass migrator_password app_password signer_password issuer_password gateway_password worker_password enroll_password
 migrator_database_url app_database_url signer_database_url issuer_database_url gateway_database_url worker_database_url enroll_database_url signer_key issuer_ca_key
 issuer_ca_crt gateway_tls_key gateway_tls_crt gateway_client_ca enroll_tls_key enroll_tls_crt front_tls_crt front_tls_key"
long_running="postgres hub front signer issuer gateway worker enroll"
one_shots="db-bootstrap migrate"

# Docker Engine >= 28.0 is required: below it an L2 neighbour of the host can reach ports published on 127.0.0.1 (moby/moby#45610), which
# would break "HTTP on loopback only". The version is printed so that it is in the CI log.
min_engine="28.0"
step_preflight() {
  local v
  v="$(docker version --format '{{.Server.Version}}')"
  echo "docker engine: ${v} (compose: $(docker compose version --short))"
  if [[ -n "${v}" && "$(printf '%s\n%s\n' "${min_engine}" "${v}" | sort -V | head -n1)" == "${min_engine}" ]]; then
    ok "docker engine ${v} is at least ${min_engine}"
  else
    bad "docker engine '${v}' is older than ${min_engine}: refusing (moby#45610, loopback-published ports reachable from the L2 segment)"
  fi
}

step_health() {
  local s state ready
  for s in ${long_running}; do
    state="$(insp '{{.State.Status}} {{.State.Health.Status}}' "$(cid "${s}")")"
    expect "${s} is running and healthy" "${state}" "running healthy"
  done
  for s in ${one_shots}; do
    state="$(insp '{{.State.Status}} {{.State.ExitCode}}' "$(cid "${s}")")"
    expect "${s} completed successfully" "${state}" "exited 0"
  done
  check "hub /healthz answers 200 through the TLS front (${public_origin})" fcurl -f /healthz
  ready="$(fcurl -o "${work}/readyz.json" -w '%{http_code}' /readyz || true)"
  expect "hub /readyz answers 200 through the TLS front (database reachable, schema current)" "${ready}" 200
  check "hub /readyz reports the schema version" grep -q schema_version "${work}/readyz.json"
  check "gateway accepts TCP on 127.0.0.1:${gw_port}" timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/${gw_port}"
  check "enroll accepts TCP on 127.0.0.1:${enroll_port}" timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/${enroll_port}"
}

step_ports() {
  # Listening sockets on the runner: the published ports are on 127.0.0.1 only; nothing of the stack listens on a wildcard address.
  local listeners c ports ip any=0
  listeners="$(sudo ss -H -ltnp)"
  awk '{print $4}' <<<"${listeners}" | sort >"${work}/listeners.txt"
  check_not "no wildcard listener on the stack's ports (8080, 8443, 8444, 9443, 5432)" grep -E '^(0\.0\.0\.0|\*|\[::\]):(8080|8443|8444|9443|5432|'"${front_port}|${gw_port}|${enroll_port}"')$' "${work}/listeners.txt"
  check_not "nothing listens on 8080 (the hub publishes no plain HTTP port at all)" grep -E ':8080$' "${work}/listeners.txt"
  check_not "no docker-proxy listens on a non-loopback address" bash -c 'grep docker-proxy <<<"$1" | awk "{print \$4}" | grep -Ev "^(127\.0\.0\.1|\[::1\]):"' _ "${listeners}"
  check_not "nothing listens on 5432 (the database is not published)" grep -E ':5432$' "${work}/listeners.txt"
  for c in ${long_running} ${one_shots}; do
    ports="$(insp '{{range $p,$b := .NetworkSettings.Ports}}{{range $b}}{{.HostIp}}:{{.HostPort}}->{{$p}} {{end}}{{end}}' "$(cid "${c}")")"
    case "${c}" in
      front) expect "docker port front" "${ports}" "127.0.0.1:${front_port}->9443/tcp " ;;
      gateway) expect "docker port gateway" "${ports}" "127.0.0.1:${gw_port}->8443/tcp " ;;
      enroll) expect "docker port enroll" "${ports}" "127.0.0.1:${enroll_port}->8444/tcp " ;;
      *) expect "docker port ${c}: nothing published" "${ports}" "" ;;
    esac
  done
  # The real test: the same ports on every non-loopback address of the runner must be closed.
  for ip in $(hostname -I); do
    any=1
    check_not "front port is closed on ${ip} (not loopback)" timeout 5 bash -c "exec 3<>/dev/tcp/${ip}/${front_port}"
    check_not "plain HTTP port 8080 is closed on ${ip}" timeout 5 bash -c "exec 3<>/dev/tcp/${ip}/8080"
    check_not "gateway port is closed on ${ip} (not loopback)" timeout 5 bash -c "exec 3<>/dev/tcp/${ip}/${gw_port}"
    check_not "enrollment port is closed on ${ip} (not loopback)" timeout 5 bash -c "exec 3<>/dev/tcp/${ip}/${enroll_port}"
  done
  if [[ "${any}" == 0 ]]; then bad "no non-loopback address found on the runner to test against"; fi
}

step_hardening() {
  local s c v pid status uid caps img
  for s in ${long_running} ${one_shots}; do
    c="$(cid "${s}")"
    expect "${s}: configured user" "$(insp '{{.Config.User}}' "${c}")" "${svc_user[${s}]}"
    expect "${s}: read-only root filesystem" "$(insp '{{.HostConfig.ReadonlyRootfs}}' "${c}")" true
    expect "${s}: not privileged" "$(insp '{{.HostConfig.Privileged}}' "${c}")" false
    expect "${s}: cap_drop" "$(insp '{{json .HostConfig.CapDrop}}' "${c}")" '["ALL"]'
    v="$(insp '{{json .HostConfig.CapAdd}}' "${c}")"
    if [[ "${v}" == null || "${v}" == '[]' ]]; then ok "${s}: no cap_add"; else bad "${s}: cap_add ${v}"; fi
    v="$(insp '{{json .HostConfig.SecurityOpt}}' "${c}")"
    if [[ "${v}" == *no-new-privileges* ]]; then ok "${s}: no-new-privileges"; else bad "${s}: security_opt ${v}"; fi
    v="$(insp '{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{.HostConfig.IpcMode}}|{{.HostConfig.UsernsMode}}' "${c}")"
    if [[ "${v}" != *host* ]]; then ok "${s}: no host network, pid, ipc or user namespace"; else bad "${s}: namespaces ${v}"; fi
    v="$(insp '{{json .HostConfig.Devices}}{{json .Mounts}}' "${c}")"
    if [[ "${v}" != *docker.sock* && "${v}" != *'"/dev/'* ]]; then ok "${s}: no device and no docker socket"; else bad "${s}: device or docker socket mounted"; fi
  done
  # The running processes themselves (read from the host): uid, capabilities, no_new_privs.
  for s in ${long_running}; do
    pid="$(insp '{{.State.Pid}}' "$(cid "${s}")")"
    status="$(sudo cat "/proc/${pid}/status")"
    uid="${svc_user[${s}]%%:*}"
    expect "${s}: process uid (real, effective, saved, fs)" "$(awk '/^Uid:/ {print $2,$3,$4,$5}' <<<"${status}")" "${uid} ${uid} ${uid} ${uid}"
    caps="$(awk '/^Cap(Eff|Prm|Bnd|Inh|Amb):/ {print $2}' <<<"${status}" | sort -u | tr '\n' ' ')"
    expect "${s}: no capability in any set (effective, permitted, bounding, inheritable, ambient)" "${caps}" "0000000000000000 "
    expect "${s}: no_new_privs" "$(awk '/^NoNewPrivs:/ {print $2}' <<<"${status}")" 1
  done
  # The root filesystem really is read-only (postgres has a shell: try to write).
  check_not "postgres cannot write to its root filesystem" compose exec -T postgres bash -c 'touch /lab-write-test'
  check_not "postgres has no gosu" compose exec -T postgres bash -c 'test -e /usr/local/bin/gosu'
  # Distroless images: no shell to exec.
  for img in hub front migrate signer issuer gateway worker enroll; do
    check_not "image ${img} has no shell" docker run --rm --entrypoint /bin/sh "sakuraops-lab-${img}:${SAKURAOPS_LAB_TAG}" -c true
  done
}

# What each container sees under /run/secrets. --volumes-from copies exactly the mounts of the service container; a throwaway container
# (the postgres image, which has bash) with the service's own user then tries to read every secret name there is.
step_secrets() {
  local s c user got want n p owner
  for s in ${long_running} ${one_shots}; do
    c="$(cid "${s}")"
    user="$(insp '{{.Config.User}}' "${c}")"
    # shellcheck disable=SC2086
    got="$(docker run --rm --volumes-from "${c}:ro" --user "${user}" --cap-drop ALL --network none --entrypoint bash "${pg_image}" -c \
      'for f in "$@"; do if cat "/run/secrets/$f" >/dev/null 2>&1; then echo "$f"; fi; done' _ ${all_secret_files} issuer-ca/ca.key issuer-ca/ca.crt | sort | tr '\n' ' ')"
    want="$(tr ' ' '\n' <<<"${svc_secrets[${s}]}" | sort | tr '\n' ' ')"
    expect "${s} reads exactly its own secrets" "${got}" "${want}"
    got="$(docker inspect --format '{{range .Mounts}}{{.Destination}} {{end}}' "${c}" | tr ' ' '\n' | sed -n 's#^/run/secrets/##p' | sort | tr '\n' ' ')"
    expect "${s} has exactly its own secrets mounted" "${got}" "${want}"
  done
  # A container that has a shell: the real postgres container.
  check "postgres can read its own secret" compose exec -T postgres bash -c 'test -s /run/secrets/postgres_password'
  for n in app_database_url signer_key issuer_ca_key gateway_tls_key worker_database_url enroll_database_url; do
    check_not "postgres cannot read ${n}" compose exec -T postgres bash -c "cat /run/secrets/${n}"
  done
  # File ownership alone separates the services, even if a file were mounted by mistake: for each service uid, mount ALL secret files
  # of the host directory read-only and read them with that uid, no capabilities.
  local args=()
  for n in ${all_secret_files}; do args+=(-v "${secdir}/${n}:/s/${n}:ro"); done
  for s in ${long_running} ${one_shots}; do
    user="${svc_user[${s}]}"
    got="$(docker run --rm "${args[@]}" --user "${user}" --cap-drop ALL --network none --entrypoint bash "${pg_image}" -c \
      'for f in /s/*; do if cat "$f" >/dev/null 2>&1; then basename "$f"; fi; done' | sort | tr '\n' ' ')"
    want=""
    for n in ${all_secret_files}; do
      owner="$(stat -c %u "${secdir}/${n}")"
      if [[ "${owner}" == "${user%%:*}" ]]; then want+="${n} "; fi
    done
    want="$(tr ' ' '\n' <<<"${want}" | grep -v '^$' | sort | tr '\n' ' ')"
    if [[ -n "${got}" ]]; then expect "uid ${user%%:*} (${s}) can read only the files it owns" "${got}" "${want}"; else bad "uid ${user%%:*} (${s}) read nothing at all"; fi
  done
  # Every file: mode 0400 and owned by the uid of the service that reads it.
  for s in ${long_running} ${one_shots}; do
    for p in ${svc_secrets[${s}]}; do
      n="${p}"
      case "${p}" in issuer-ca/ca.key) n=issuer_ca_key ;; issuer-ca/ca.crt) n=issuer_ca_crt ;; *) ;; esac
      expect "${n}: mode and owner for ${s}" "$(stat -c '%a %u' "${secdir}/${n}")" "400 ${svc_user[${s}]%%:*}"
    done
  done
  # No secret value in the environment of any container (the environment holds file paths only).
  for s in ${long_running} ${one_shots}; do
    v="$(insp '{{json .Config.Env}}' "$(cid "${s}")")"
    if grep -Eiq '://[^/"]*:[^/@"]+@|PASSWORD=[^"]|SECRET=[^"]|TOKEN=[^"]' <<<"${v}"; then bad "${s}: environment carries a DSN or a password value"; else ok "${s}: environment carries no DSN or password value"; fi
  done
}

step_networks() {
  local n members want c
  declare -A db_members=([db_setup]="postgres" [db_hub]="hub postgres" [front_hub]="front hub" [db_worker]="postgres worker" [db_signer]="postgres signer"
    [db_issuer]="issuer postgres" [db_gateway]="gateway postgres" [db_enroll]="enroll postgres")
  for n in "${!db_members[@]}"; do
    expect "network ${n} is internal" "$(docker network inspect --format '{{.Internal}}' "${proj}_${n}")" true
    members="$(docker network inspect --format '{{range $id,$c := .Containers}}{{$c.Name}} {{end}}' "${proj}_${n}" | tr ' ' '\n' | sed -E "s/^${proj}-//; s/-[0-9]+$//" | grep -v '^$' | sort | tr '\n' ' ' || true)"
    want="$(tr ' ' '\n' <<<"${db_members[${n}]}" | sort | tr '\n' ' ')"
    expect "network ${n} connects only its own service and postgres (running members)" "${members}" "${want}"
  done
  for n in front_edge gw_edge enroll_edge; do
    expect "network ${n} has IP masquerading off (no route to the internet)" "$(docker network inspect --format '{{index .Options "com.docker.network.bridge.enable_ip_masquerade"}}' "${proj}_${n}")" false
  done
  # Reachability, with controls. The postgres container has bash; throwaway containers of the same image sit on the network under test.
  c="$(cid postgres)"
  check "control: postgres can open a local TCP connection" docker exec "${c}" bash -c 'timeout 3 bash -c "exec 3<>/dev/tcp/127.0.0.1/5432"'
  check_not "postgres (internal networks only) has no route to the internet" docker exec "${c}" bash -c 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/53"'
  probe() { docker run --rm --network "${proj}_$1" --entrypoint bash "${pg_image}" -c "$2"; }
  check "control: a container on db_signer resolves postgres" probe db_signer 'getent hosts postgres'
  check_not "a container on db_signer cannot resolve the hub" probe db_signer 'getent hosts hub'
  check_not "a container on db_signer cannot resolve the gateway" probe db_signer 'getent hosts gateway'
  check_not "a container on db_signer cannot resolve the worker or the issuer" probe db_signer 'getent hosts worker || getent hosts issuer'
  check_not "a container on db_hub cannot resolve the signer, the gateway or the issuer" probe db_hub 'getent hosts signer || getent hosts gateway || getent hosts issuer'
  check_not "a container on db_gateway cannot resolve the hub" probe db_gateway 'getent hosts hub'
  check "control: a container on front_hub reaches the hub's plain HTTP port" probe front_hub 'timeout 3 bash -c "exec 3<>/dev/tcp/hub/8080"'
  check_not "a container on front_hub has no route to the internet" probe front_hub 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/53"'
  check_not "a container on front_hub cannot resolve postgres, the signer or the gateway" probe front_hub 'getent hosts postgres || getent hosts signer || getent hosts gateway'
  check_not "a container on db_hub cannot resolve the front" probe db_hub 'getent hosts front'
  check "control: a container on front_edge reaches the front" probe front_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/front/9443"'
  check_not "a container on front_edge cannot resolve the hub" probe front_edge 'getent hosts hub'
  check_not "a container on front_edge has no route to the internet" probe front_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/53"'
  check "control: a container on gw_edge reaches the gateway" probe gw_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/gateway/8443"'
  check_not "a container on gw_edge has no route to the internet" probe gw_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/53"'
  # The enrollment process: its own database network (PostgreSQL and nothing else), its own edge network.
  check "control: a container on db_enroll resolves postgres" probe db_enroll 'getent hosts postgres'
  check_not "a container on db_enroll cannot resolve the hub, the issuer, the signer, the gateway or the worker" probe db_enroll 'getent hosts hub || getent hosts issuer || getent hosts signer || getent hosts gateway || getent hosts worker'
  check_not "a container on db_hub cannot resolve the enrollment process" probe db_hub 'getent hosts enroll'
  check_not "a container on db_gateway cannot resolve the enrollment process" probe db_gateway 'getent hosts enroll'
  check "control: a container on enroll_edge reaches the enrollment process" probe enroll_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/enroll/8444"'
  check_not "a container on enroll_edge cannot resolve the hub, the gateway or postgres" probe enroll_edge 'getent hosts hub || getent hosts gateway || getent hosts postgres'
  check_not "a container on enroll_edge has no route to the internet" probe enroll_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/53"'
  check_not "a container on gw_edge cannot resolve the enrollment process" probe gw_edge 'getent hosts enroll'
}

# A TLS 1.3 handshake as seen by openssl: "verified" when it reports a successful verification and no verify error.
tls_verified() { grep -Eq 'Verification: OK|Verify return code: 0 \(ok\)' <<<"$1" && ! grep -Eqi 'verify error|Verification error|Verify return code: [1-9]' <<<"$1"; }

step_gateway_tls() {
  local base=(openssl s_client -connect "127.0.0.1:${gw_port}" -servername gateway.lab.invalid -tls1_3 -verify_return_error)
  local out
  out="$(timeout 20 "${base[@]}" -CAfile "${secdir}/public/gateway-server-ca.crt" -verify_hostname gateway.lab.invalid </dev/null 2>&1 || true)"
  if tls_verified "${out}"; then
    ok "gateway certificate verifies against the lab server CA and the pinned name"
  else
    bad "gateway certificate did not verify against the lab server CA"
    grep -Ei 'verif|alert|error|Protocol' <<<"${out}" | head -5 >&2 || true
  fi
  out="$(timeout 20 "${base[@]}" -CAfile "${secdir}/public/issuer-ca.crt" </dev/null 2>&1 || true)"
  if tls_verified "${out}"; then bad "gateway certificate verified against the WRONG CA (the issuer's)"; else ok "a wrong CA is refused (the issuer's agent CA is not the gateway's server CA)"; fi
  out="$(timeout 20 "${base[@]}" -CAfile "${secdir}/public/gateway-server-ca.crt" -verify_hostname other.example </dev/null 2>&1 || true)"
  if tls_verified "${out}"; then bad "gateway certificate verified for a wrong name"; else ok "a wrong server name is refused"; fi
  out="$(timeout 20 openssl s_client -connect "127.0.0.1:${gw_port}" -tls1_2 </dev/null 2>&1 || true)"
  # openssl prints a session block even for a failed handshake; only "New, TLSv1.2, Cipher is <name>" means a 1.2 session was established.
  if grep -Eq 'New, TLSv1\.2, Cipher is [A-Za-z0-9_-]+' <<<"${out}"; then
    bad "TLS 1.2 was accepted by the gateway"
  else
    ok "TLS 1.2 is refused (TLS 1.3 only)"
    grep -Ei 'alert|New, ' <<<"${out}" | head -3 || true
  fi
  # L4 passthrough: Docker only publishes the port, nothing terminates TLS. The certificate the client sees is the gateway's own leaf
  # (never the front's), the pinned CA verifies it, and a client certificate that is not from the agent CA is refused BY THE GATEWAY.
  local seen want front_seen
  seen="$(timeout 20 openssl s_client -connect "127.0.0.1:${gw_port}" -servername gateway.lab.invalid -tls1_3 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
  want="$(openssl x509 -in "${secdir}/public/gateway-server.crt" -noout -fingerprint -sha256)"
  front_seen="$(timeout 20 openssl s_client -connect "127.0.0.1:${front_port}" -servername "${public_hp%%:*}" -tls1_3 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
  if [[ -n "${seen}" && "${seen}" == "${want}" ]]; then ok "the gateway port presents the gateway's own certificate (no TLS termination in front of it)"; else bad "the gateway port presented '${seen}', want '${want}'"; fi
  if [[ -n "${front_seen}" && "${front_seen}" != "${want}" ]]; then ok "the front's UI certificate is a different certificate from the gateway's"; else bad "front and gateway present the same certificate"; fi
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "${work}/rogue.key" -out "${work}/rogue.crt" -subj "/CN=not-an-agent" -days 1 >/dev/null 2>&1
  out="$( (printf 'x'; sleep 3) | timeout 20 openssl s_client -connect "127.0.0.1:${gw_port}" -servername gateway.lab.invalid -tls1_3 -cert "${work}/rogue.crt" -key "${work}/rogue.key" -CAfile "${secdir}/public/gateway-server-ca.crt" 2>&1 || true)"
  if grep -qi 'alert' <<<"${out}" && ! grep -qi 'HTTP/' <<<"${out}"; then ok "a client certificate from another CA is refused by the gateway (TLS alert)"; else bad "a rogue client certificate was not refused with an alert"; grep -Ei 'alert|error|Verif' <<<"${out}" | head -5 >&2 || true; fi
  out="$( (printf 'x'; sleep 3) | timeout 20 openssl s_client -connect "127.0.0.1:${gw_port}" -servername gateway.lab.invalid -tls1_3 -CAfile "${secdir}/public/gateway-server-ca.crt" 2>&1 || true)"
  if grep -qi 'alert' <<<"${out}" && ! grep -qi 'HTTP/' <<<"${out}"; then ok "no client certificate: the gateway ends the connection with a TLS alert"; else bad "no client certificate: no TLS alert from the gateway"; grep -Ei 'alert|error|Verif' <<<"${out}" | head -5 >&2 || true; fi
  # No client certificate: no application data is ever served.
  out="$(printf 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' | timeout 20 openssl s_client -connect "127.0.0.1:${gw_port}" -tls1_3 -CAfile "${secdir}/public/gateway-server-ca.crt" -quiet 2>&1 || true)"
  if grep -qi 'HTTP/1\.' <<<"${out}"; then bad "the gateway answered plain HTTP without a client certificate"; else ok "no client certificate: no application data"; fi
}

# The separate enrollment process (issue #99): its own TLS certificate and its own listener, serving exactly the three agent routes; its database
# connections are the enrollment role's; the issuer socket is open to it and to nobody else; the role is refused everything outside its job.
step_enroll() {
  local base=(openssl s_client -connect "127.0.0.1:${enroll_port}" -servername enroll.lab.invalid -verify_return_error)
  local out code seen want n u
  out="$(timeout 20 "${base[@]}" -CAfile "${secdir}/public/enroll-server-ca.crt" -verify_hostname enroll.lab.invalid </dev/null 2>&1 || true)"
  if tls_verified "${out}"; then ok "the enrollment certificate verifies against its own lab CA and the pinned name"; else bad "the enrollment certificate did not verify against its lab CA"; grep -Ei 'verif|alert|error|Protocol' <<<"${out}" | head -5 >&2 || true; fi
  out="$(timeout 20 "${base[@]}" -CAfile "${secdir}/public/gateway-server-ca.crt" </dev/null 2>&1 || true)"
  if tls_verified "${out}"; then bad "the enrollment certificate verified against the WRONG CA (the gateway's)"; else ok "a wrong CA is refused (the gateway's server CA is not the enrollment listener's)"; fi
  out="$(timeout 20 "${base[@]}" -CAfile "${secdir}/public/enroll-server-ca.crt" -verify_hostname other.example </dev/null 2>&1 || true)"
  if tls_verified "${out}"; then bad "the enrollment certificate verified for a wrong name"; else ok "a wrong server name is refused"; fi
  seen="$(timeout 20 openssl s_client -connect "127.0.0.1:${enroll_port}" -servername enroll.lab.invalid </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
  want="$(openssl x509 -in "${secdir}/public/gateway-server.crt" -noout -fingerprint -sha256)"
  if [[ -n "${seen}" && "${seen}" != "${want}" ]]; then ok "the enrollment listener's certificate is not the gateway's"; else bad "the enrollment listener presents '${seen}' (the gateway's is '${want}')"; fi
  out="$(timeout 20 openssl s_client -connect "127.0.0.1:${enroll_port}" -tls1_1 </dev/null 2>&1 || true)"
  if grep -Eq 'New, TLSv1\.[01], Cipher is [A-Za-z0-9_-]+' <<<"${out}"; then bad "TLS 1.0/1.1 was accepted by the enrollment listener"; else ok "TLS 1.1 and older are refused by the enrollment listener"; fi

  # Only the three agent routes, POST only, JSON answers; nothing of the hub or the browser API.
  ecurl() { curl -sS --max-time 10 --cacert "${secdir}/public/enroll-server-ca.crt" --connect-to "enroll.lab.invalid:${enroll_port}:127.0.0.1:${enroll_port}" "$@"; }
  local url="https://enroll.lab.invalid:${enroll_port}" id=00000000-0000-4000-8000-000000000000
  code="$(ecurl -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -H 'Authorization: Bearer not-a-token' -d '{}' "${url}/enroll/v1/enrollments/${id}/claim" || true)"
  expect "claim with a malformed token is 401 (nothing about any invite leaks)" "${code}" 401
  code="$(ecurl -o /dev/null -w '%{http_code}' -X POST -d '{}' "${url}/api/v1/auth/login" || true)"
  expect "the browser API is not served on the enrollment port (404)" "${code}" 404
  code="$(ecurl -o /dev/null -w '%{http_code}' "${url}/healthz" || true)"
  expect "the hub's /healthz is not served on the enrollment port (404)" "${code}" 404
  code="$(ecurl -o /dev/null -w '%{http_code}' "${url}/enroll/v1/enrollments/${id}/claim" || true)"
  expect "a GET of a claim route is refused (405)" "${code}" 405
  # A Go TLS server answers a plain-HTTP request with its own "400 ... HTTP request to an HTTPS server" (or resets the connection): never a service answer.
  code="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${enroll_port}/healthz" || true)"
  if [[ "${code}" == 400 || "${code}" == 000 ]]; then ok "plain HTTP is not served on the enrollment port (${code})"; else bad "plain HTTP on the enrollment port answered ${code}"; fi

  # The hub no longer listens on any enrollment port: only its own 8080 (checked on its network namespace).
  check "the hub's container listens on 8080 only" bash -c 'pid="$1"; sudo nsenter -t "$pid" -n ss -H -ltn | awk "{print \$4}" | sort -u | grep -Ev "^(0\.0\.0\.0|\*|\[::\]):8080$|^127\.0\.0\.11:" | { ! grep -q .; }' _ "$(insp '{{.State.Pid}}' "$(cid hub)")"

  # The process connects as the enrollment role and nobody else's.
  u="$(compose exec -T postgres psql -X -A -t -U sakuraops_admin -d sakuraops -c "select string_agg(distinct usename, ',') from pg_stat_activity where application_name = 'sakuraops-enroll'" | tr -d '[:space:]')"
  expect "the enrollment process connects to PostgreSQL only as sakuraops_enroll" "${u}" sakuraops_enroll

  # The issuer socket: the enrollment process reaches the issuer (group 10011 and the allow-list of uid 10008) and no other uid does.
  local issuer_c enroll_c
  issuer_c="$(cid issuer)"
  enroll_c="$(cid enroll)"
  check "the enrollment container asks the issuer for its CA certificate over the socket" docker exec "${enroll_c}" /sakuraops-probe issuer-info /run/sakuraops/issuer/issuer.sock
  check "control: uid 10008 with the issuer's socket group reaches the issuer" docker run --rm --volumes-from "${issuer_c}:ro" --user 10008:10011 --cap-drop ALL --network none --entrypoint /sakuraops-probe "sakuraops-lab-enroll:${SAKURAOPS_LAB_TAG}" issuer-info /run/sakuraops/issuer/issuer.sock
  check_not "uid 10008 WITHOUT the socket group cannot connect" docker run --rm --volumes-from "${issuer_c}:ro" --user 10008:10008 --cap-drop ALL --network none --entrypoint /sakuraops-probe "sakuraops-lab-enroll:${SAKURAOPS_LAB_TAG}" issuer-info /run/sakuraops/issuer/issuer.sock
  check_not "the worker's uid with the socket group is refused by the issuer's allow-list" docker run --rm --volumes-from "${issuer_c}:ro" --user 10003:10011 --cap-drop ALL --network none --entrypoint /sakuraops-probe "sakuraops-lab-enroll:${SAKURAOPS_LAB_TAG}" issuer-info /run/sakuraops/issuer/issuer.sock
  check_not "the hub's uid with the socket group is refused by the issuer's allow-list" docker run --rm --volumes-from "${issuer_c}:ro" --user 10002:10011 --cap-drop ALL --network none --entrypoint /sakuraops-probe "sakuraops-lab-enroll:${SAKURAOPS_LAB_TAG}" issuer-info /run/sakuraops/issuer/issuer.sock
  # NEXT-027: the renewal path of a lab agent is enabled. The gateway (uid 10005, socket group 10011) is the issuer's renewal peer: the issuer ADMITS
  # `renew` from it (a refusal of the content, never op_not_allowed; ephemeral key, random identity: nothing can be certified), refuses `issue` and
  # `info` from it, and refuses `renew` from the enrollment process. Without this an agent's certificate would expire after the issuer's validity
  # (7 days by default) and the lab host would have to be enrolled again.
  local gateway_c
  gateway_c="$(cid gateway)"
  check "the gateway container reaches the issuer and the issuer admits RENEW from it (the renewal path is enabled)" docker exec "${gateway_c}" /sakuraops-probe issuer-renew-op /run/sakuraops/issuer/issuer.sock
  check_not "the gateway container may not ISSUE" docker exec "${gateway_c}" /sakuraops-probe issuer-issue-op /run/sakuraops/issuer/issuer.sock
  check_not "the gateway container may not read the issuer's info (a renewal peer does exactly one thing)" docker exec "${gateway_c}" /sakuraops-probe issuer-info /run/sakuraops/issuer/issuer.sock
  check_not "the enrollment process may not RENEW" docker exec "${enroll_c}" /sakuraops-probe issuer-renew-op /run/sakuraops/issuer/issuer.sock
  check "control: the enrollment process may issue (the issuer admits the operation; the content is refused)" docker exec "${enroll_c}" /sakuraops-probe issuer-issue-op /run/sakuraops/issuer/issuer.sock
  check_not "the gateway uid WITHOUT the socket group cannot reach the issuer" docker run --rm --volumes-from "${issuer_c}:ro" --user 10005:10005 --cap-drop ALL --network none --entrypoint /sakuraops-probe "sakuraops-lab-enroll:${SAKURAOPS_LAB_TAG}" issuer-renew-op /run/sakuraops/issuer/issuer.sock
  check_not "the gateway container mounts the issuer socket directory read-write or holds the CA key" bash -c "docker inspect --format '{{json .Mounts}}' '${gateway_c}' | grep -Eq 'issuer_ca_key|/run/sakuraops/issuer\",[^}]*\"RW\":true'"
  check_not "the hub container mounts no issuer socket" bash -c "docker inspect --format '{{json .Mounts}}' '$(cid hub)' | grep -q issuer"
  check_not "the enrollment container has no database password of another role" bash -c "docker inspect --format '{{json .Mounts}}' '${enroll_c}' | grep -Eq 'app_database_url|issuer_ca_key|signer_key'"

  # What the role may and may not do, with the enrollment role's own credentials, from its own database network.
  local pw="${secdir}/enroll_password" sql='PGPASSWORD="$(cat)" psql -X -q -h postgres -U sakuraops_enroll -d sakuraops -c "$1"'
  rolesql() { sudo cat "${pw}" | docker run --rm -i --network "${proj}_db_enroll" --entrypoint bash "${pg_image}" -c "${sql}" _ "$1"; }
  check "control: sakuraops_enroll can read the enrollment invites" rolesql 'select count(*) from sakuraops.enrollment_invites'
  check "control: sakuraops_enroll can read the public columns of the certificates" rolesql 'select count(cert_der) from sakuraops.agent_certificates'
  for n in 'select count(*) from sakuraops.users' 'select count(*) from sakuraops.sessions' 'select count(*) from sakuraops.signer_journal' 'select count(*) from sakuraops.commands' \
    'select count(*) from sakuraops.hosts' 'select count(*) from sakuraops.audit_events' "update sakuraops.hosts set state = 'active'" \
    "insert into sakuraops.hosts (alias, alias_norm, env, state) values ('Lab-X', 'lab-x', 'lab', 'pending')" "update sakuraops.enrollment_invites set approved_by = created_by" \
    "insert into sakuraops.audit_events (occurred_at, action, result, code) values (now(), 'auth.login', 'success', 'ok')" 'create table sakuraops.lab_probe(x int)'; do
    check_not "sakuraops_enroll is refused: ${n}" rolesql "${n}"
  done
  check_not "the enrollment password does not open sakuraops_app" bash -c "sudo cat '${pw}' | docker run --rm -i --network ${proj}_db_hub --entrypoint bash ${pg_image} -c 'PGPASSWORD=\"\$(cat)\" psql -X -q -h postgres -U sakuraops_app -d sakuraops -c \"select 1\"'"
}

# Creates the first administrator once with the scripted procedure (scripts/lab-bootstrap-admin.sh): password in ${work}/admin_pw (runner,
# 0600, never printed), read from a file, never in argv or env. A second attempt must be refused (exit 4).
bootstrap_admin() {
  if [[ -s "${work}/admin_pw" ]]; then return 0; fi
  (umask 077; openssl rand -hex 24 >"${work}/admin_pw")
  if ! sudo "${root}/scripts/lab-bootstrap-admin.sh" --secrets-dir "${secdir}" --state-dir "${state_dir}" --username lab-admin --password-file "${work}/admin_pw" >"${work}/bootstrap.out" 2>&1; then
    echo "FAIL - the first administrator could not be created; the (password-free) output of the script:" >&2
    cat "${work}/bootstrap.out" >&2
    rm -f "${work}/admin_pw"
    fail=1
    return 1
  fi
}

images_clean() {
  local entry name path cx img v
  mkdir -p "${work}/bin"
  for entry in "hub /sakuraops-server" "front /sakuraops-front" "migrate /sakuraops-migrate" "signer /sakuraops-signer" "issuer /sakuraops-issuer" "gateway /sakuraops-gateway" "worker /sakuraops-worker" "enroll /sakuraops-enroll"; do
    read -r name path <<<"${entry}"
    cx="$(docker create "sakuraops-lab-${name}:${SAKURAOPS_LAB_TAG}")"
    docker cp "${cx}:${path}" "${work}/bin/${name}" >/dev/null
    docker rm "${cx}" >/dev/null
    check_not "${name} image binary was built without build tags" bash -c "go version -m '${work}/bin/${name}' | grep -Eq 'build[[:space:]]+-tags'"
    check_not "${name} image binary contains no gatewaylab seam" grep -aqE 'LabPushRaw|gateway lab seam' "${work}/bin/${name}"
    v="$(docker inspect --format '{{json .Config.Cmd}}{{json .Config.Entrypoint}}{{json .Config.Env}}' "sakuraops-lab-${name}:${SAKURAOPS_LAB_TAG}")"
    if grep -Eqi 'simulator|gatewaylab|insecure-dev|lab-seam' <<<"${v}"; then bad "${name} image carries a simulator or lab flag"; else ok "${name} image carries no simulator or lab flag"; fi
  done
  for img in hub front signer issuer gateway worker enroll; do
    v="$(docker inspect --format '{{json .Config.Cmd}}{{json .Config.Entrypoint}}{{json .Config.Env}}{{json .Args}}' "$(cid "${img}")")"
    # Issue #105: hub, signer, gateway and worker run with the explicit pair `-simulator off` (the only allowed mention); the
    # issuer has no such flag. Anything else that mentions the simulator, or any lab flag, fails.
    case "${img}" in
      hub | signer | gateway | worker)
        if grep -q '"-simulator","off"' <<<"${v}"; then ok "the ${img} container runs with -simulator off"; else bad "the ${img} container does not run with an explicit -simulator off"; fi ;;
    esac
    v="${v//\"-simulator\",\"off\"/}"
    if grep -Eqi 'simulator|gatewaylab|insecure-dev|lab-seam' <<<"${v}"; then bad "the ${img} container runs with a simulator or lab flag"; else ok "the ${img} container runs without a simulator or lab flag"; fi
  done
}

step_simulator() {
  local out rc=0
  images_clean
  bootstrap_admin
  check_not "the bootstrap output holds no password" grep -qF -- "$(cat "${work}/admin_pw")" "${work}/bootstrap.out"
  # One-time: a second administrator is refused with exit 4, with the same password file and with another name.
  sudo "${root}/scripts/lab-bootstrap-admin.sh" --secrets-dir "${secdir}" --state-dir "${state_dir}" --username second-admin --password-file "${work}/admin_pw" >"${work}/bootstrap2.out" 2>&1 || rc=$?
  expect "a second bootstrap is refused because an administrator exists (exit code)" "${rc}" 4
  check_not "the refused bootstrap output holds no password" grep -qF -- "$(cat "${work}/admin_pw")" "${work}/bootstrap2.out"
  rc=0
  sudo "${root}/scripts/lab-bootstrap-admin.sh" --secrets-dir "${secdir}" --state-dir "${state_dir}" --username third-admin --password-file /nonexistent >/dev/null 2>&1 || rc=$?
  expect "a missing password file is refused (exit code)" "${rc}" 3
  (umask 022; openssl rand -hex 24 >"${work}/loose_pw"; chmod 0644 "${work}/loose_pw")
  rc=0
  sudo "${root}/scripts/lab-bootstrap-admin.sh" --secrets-dir "${secdir}" --state-dir "${state_dir}" --username third-admin --password-file "${work}/loose_pw" >/dev/null 2>&1 || rc=$?
  expect "a world-readable password file is refused (exit code)" "${rc}" 3
  # The password file must be opened safely: a symlink and a file of another owner are refused (exit 3).
  ln -s "${work}/admin_pw" "${work}/pw_link"
  rc=0
  sudo "${root}/scripts/lab-bootstrap-admin.sh" --secrets-dir "${secdir}" --state-dir "${state_dir}" --username third-admin --password-file "${work}/pw_link" >/dev/null 2>&1 || rc=$?
  expect "a symlinked password file is refused (exit code)" "${rc}" 3
  sudo install -m 0600 -o root -g root "${work}/admin_pw" "${work}/pw_root"
  rc=0
  sudo "${root}/scripts/lab-bootstrap-admin.sh" --secrets-dir "${secdir}" --state-dir "${state_dir}" --username third-admin --password-file "${work}/pw_root" >/dev/null 2>&1 || rc=$?
  expect "a password file owned by another user is refused (exit code)" "${rc}" 3
  go build -o "${work}/labapi" ./test/labdeploy/labapi
  if out="$(labapi seed -state "${work}/state" 2>&1)"; then
    ok "${out}"
  else
    bad "simulator probe: ${out}"
  fi
  # The hub's own logs must not contain the password.
  check_not "hub logs hold no password" bash -c 'docker compose -f "$1" logs --no-color hub | grep -qF -- "$(cat "$2")"' _ "${compose_file}" "${work}/admin_pw"
}

# The TLS front: HTTPS only, secure cookie, wrong host and origin refused, no plain HTTP.
step_front() {
  local out code hdr c ip_a ip_b ip_f
  bootstrap_admin
  [[ -x "${work}/labapi" ]] || go build -o "${work}/labapi" ./test/labdeploy/labapi
  hdr="$(fcurl -D - -o /dev/null /healthz)"
  if grep -qi '^strict-transport-security: max-age=' <<<"${hdr}"; then ok "the front sends Strict-Transport-Security"; else bad "no HSTS header from the front"; fi
  if grep -qi '^content-security-policy:' <<<"${hdr}"; then ok "the hub's own security headers pass through the front"; else bad "no Content-Security-Policy through the front"; fi
  out="$(fcurl / || true)"
  if grep -qi '<html' <<<"${out}"; then ok "the UI is served over HTTPS (HTML)"; else bad "the front did not serve the UI"; fi
  check "TLS 1.2 is accepted" fcurl --tlsv1.2 --tls-max 1.2 -f /healthz
  check "TLS 1.3 is accepted" fcurl --tlsv1.3 -f /healthz
  check_not "TLS 1.1 is refused" fcurl --tlsv1.0 --tls-max 1.1 /healthz
  code="$(fcurl -o /dev/null -w '%{http_code}' -H 'Host: evil.example' /healthz || true)"
  expect "a wrong Host header is refused by the front (421)" "${code}" 421
  check_not "the front certificate does not verify for another name" curl -sS --max-time 10 --cacert "${secdir}/public/front-ca.crt" --resolve "other.example:${front_port}:127.0.0.1" "https://other.example:${front_port}/healthz"
  out="$(curl -sS --max-time 5 "http://127.0.0.1:${front_port}/healthz" || true)"
  if grep -q '"status"' <<<"${out}"; then bad "plain HTTP was served on the front port"; else ok "plain HTTP is not served on the front port (no hub answer)"; fi
  check_not "plain HTTP is not served on 8080 (the hub publishes nothing)" curl -sS --max-time 5 "http://127.0.0.1:8080/healthz"
  if out="$(labapi cookie -state "${work}/state" 2>&1)"; then ok "login over the TLS front: ${out}"; else bad "login over the TLS front: ${out}"; fi
  if out="$(labapi origin -state "${work}/state" 2>&1)"; then ok "${out}"; else bad "foreign origin: ${out}"; fi
  # NEXT-029b: the wizard has everything for the host command on a fresh install (the public file written by lab-install.sh, the signer's key from lab-secrets.sh).
  if out="$(labapi enrollconfig -state "${work}/state" -want "$(tr -d '\n' <"${secdir}/public/signer-key-id.txt")" 2>&1)"; then ok "the wizard's configuration is complete: ${out}"; else bad "the wizard's configuration is not complete: ${out}"; fi
  check "the hub container mounts the public enrollment file read-only" bash -c 'docker inspect --format "{{range .Mounts}}{{.Destination}}|{{.RW}}{{println}}{{end}}" "$1" | grep -qx "/etc/sakuraops-enrollment-info.json|false"' _ "$(cid hub)"
  # One client is limited by the front, another still logs in. Two long-lived containers on the front's network have two different addresses
  # (host-side clients all look alike behind Docker's published port, so they cannot show this). The hub sees one address (the front's).
  CGO_ENABLED=0 go build -o "${work}/labapi-static" ./test/labdeploy/labapi
  local ca="${secdir}/public/front-ca.crt" a=labcheck-client-a b=labcheck-client-b
  for c in "${a}" "${b}"; do
    docker rm -f "${c}" >/dev/null 2>&1 || true
    docker run -d --name "${c}" --user "$(id -u):$(id -g)" --network "${proj}_front_edge" -v "${work}/labapi-static:/labapi:ro" -v "${ca}:/ca.crt:ro" \
      -v "${work}/admin_pw:/pw:ro" --entrypoint sleep "${pg_image}" 600 >/dev/null
  done
  cl() { docker exec "$1" /labapi "$2" -addr front:9443 -origin "${public_origin}" -ca /ca.crt -user "${3:-lab-admin}" -password-file /pw -state /dev/null "${@:4}"; }
  out="$(cl "${a}" flood nobody-flood -n 8 2>&1 || true)"
  expect "client A: 5 wrong logins reach the hub, the rest are answered 429 by the front" "${out}" "200=0 401=5 403=0 429=3"
  if cl "${b}" cookie lab-admin >/dev/null 2>&1; then ok "client B (another address) still logs in while client A is limited"; else bad "client B could not log in while only client A misbehaved"; fi
  if cl "${a}" cookie lab-admin >/dev/null 2>&1; then bad "limited client A logged in"; else ok "client A stays limited even with the right password (429 from the front)"; fi
  ip_a="$(docker inspect --format "{{(index .NetworkSettings.Networks \"${proj}_front_edge\").IPAddress}}" "${a}")"
  ip_b="$(docker inspect --format "{{(index .NetworkSettings.Networks \"${proj}_front_edge\").IPAddress}}" "${b}")"
  docker rm -f "${a}" "${b}" >/dev/null 2>&1 || true

  # Trusted proxy (owner decision 2026-12-03): the hub attributes requests to the REAL client. The audit trail must carry the addresses of
  # clients A and B (their addresses on the front's network), never the front's own address on front_hub.
  pgq() { compose exec -T postgres psql -X -A -t -U sakuraops_admin -d sakuraops -c "$1" | tr -d '[:space:]'; }
  expect "the audit records client A's real address for its failed logins" "$(pgq "select count(*) from sakuraops.audit_events where action = 'auth.login' and client_addr = '${ip_a}'")" 5
  check "the audit records client B's real address for its successful login" test "$(pgq "select count(*) from sakuraops.audit_events where action = 'auth.login' and client_addr = '${ip_b}'")" -ge 1
  expect "no audit row carries the front's own address on front_hub" "$(pgq "select count(*) from sakuraops.audit_events where client_addr = '${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}.2'")" 0
  # A forged client address sent THROUGH the front is stripped and replaced by the real peer.
  code="$(fcurl -o /dev/null -w '%{http_code}' -X POST -H "Origin: ${public_origin}" -H 'Content-Type: application/json' -H 'X-SakuraOps-Client-IP: 203.0.113.51' -H 'X-Forwarded-For: 203.0.113.52' \
    --data '{"username":"forge-via-front","password":"wrong wrong wrong"}' /api/v1/auth/login || true)"
  expect "a login with forged client-address headers through the front reaches the hub" "${code}" 401
  expect "the forged addresses never reached the audit trail through the front" "$(pgq "select count(*) from sakuraops.audit_events where client_addr in ('203.0.113.51', '203.0.113.52')")" 0
  # DIRECT access to the hub from a container that is not the front, with a forged header: ignored, the peer is the client.
  ip_f="$(docker run --rm --network "${proj}_front_hub" --entrypoint bash "${pg_image}" -c '
    body="{\"username\":\"forge-direct\",\"password\":\"wrong wrong wrong\"}"
    exec 3<>/dev/tcp/hub/8080
    printf "POST /api/v1/auth/login HTTP/1.1\r\nHost: hub\r\nOrigin: %s\r\nContent-Type: application/json\r\nX-SakuraOps-Client-IP: 203.0.113.50\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s" "$1" "${#body}" "$body" >&3
    head -n1 <&3 >&2
    hostname -i' _ "${public_origin}" 2>"${work}/direct.out" | tr -d '[:space:]')"
  check "a direct request to the hub with a forged client header is answered normally (401)" grep -q ' 401 ' "${work}/direct.out"
  expect "the forged header of a direct request is ignored: the audit holds the real peer address" "$(pgq "select count(*) from sakuraops.audit_events where action = 'auth.login' and client_addr = '${ip_f}'")" 1
  expect "the forged address of the direct request never reached the audit trail" "$(pgq "select count(*) from sakuraops.audit_events where client_addr = '203.0.113.50'")" 0
  check_not "the hub logged no refusal of a trusted-proxy request (the front always names the client)" bash -c 'docker compose -f "$1" logs --no-color hub | grep -q "request from the trusted proxy refused"' _ "${compose_file}"
  # The hub refuses a trusted-proxy value that is a CIDR, a list, a name, a wildcard or loopback, at start (flag parsing, before anything listens).
  for v in 10.250.99.0/28 "10.250.99.2,10.250.99.3" front 0.0.0.0 127.0.0.1 ::; do
    out="$(compose run --rm --no-deps hub -trusted-proxy "${v}" -listen 0.0.0.0:8080 2>&1 || true)"
    if grep -q -- '-trusted-proxy' <<<"${out}" && ! grep -q 'listening' <<<"${out}"; then ok "the hub refuses -trusted-proxy ${v} at start"; else bad "the hub did not refuse -trusted-proxy ${v}: ${out}"; fi
  done
  # The hub sees no forwarded identity: an X-Forwarded-For from the client changes nothing (the hub ignores it; the front deletes it).
  code="$(fcurl -o /dev/null -w '%{http_code}' -H 'X-Forwarded-For: 6.6.6.6' -H 'X-Forwarded-Proto: http' /healthz || true)"
  expect "forwarding headers from the client do not break or change the request" "${code}" 200
}

# rekey-server-tls (NEXT-046L): new names in the gateway and enrollment certificates on the running stack. The issuer CA, the signer key and the database
# secrets must be byte-identical, the new names must verify on the live listeners, the stack must be healthy and the wizard's configuration complete.
step_rekey() {
  local before after f n flag=() out gwn="gw-rekey.lab.invalid" enn="enroll-rekey.lab.invalid" id
  id="$(tr -d '\n' <"${secdir}/public/signer-key-id.txt")"
  untouched() { { sudo sha256sum "${secdir}/issuer_ca_key" "${secdir}/issuer_ca_crt" "${secdir}/signer_key" "${secdir}/postgres_password" "${secdir}"/*_database_url "${secdir}"/*_password; sha256sum "${secdir}/public/issuer-ca.crt"; } | sort; }
  before="$(untouched)"
  n="$(compose exec -T postgres psql -X -A -t -U sakuraops_admin -d sakuraops -c "select count(*) from sakuraops.agent_identities where state = 'active'" | tr -d '[:space:]')"
  if [[ "${n}" != 0 ]]; then flag=(--i-know-agents-must-repin); fi
  if out="$(sudo -E "${root}/scripts/lab-install.sh" rekey-server-tls --secrets-dir "${secdir}" --state-dir "${state_dir}" --gateway-name "${gwn}" --enroll-name "${enn}" "${flag[@]}" 2>&1)"; then ok "rekey-server-tls ran"; else bad "rekey-server-tls failed"; echo "${out}" | tail -15 >&2; return 0; fi
  after="$(untouched)"
  expect "the issuer CA, the signer key and the database secrets are byte-identical" "${after}" "${before}"
  check "the new gateway name is in the certificate" bash -c "openssl x509 -in '${secdir}/public/gateway-server.crt' -noout -ext subjectAltName | grep -q '${gwn}'"
  f="$(openssl x509 -in "${secdir}/public/gateway-server.crt" -noout -ext subjectAltName | tr -d '\n')"
  if grep -q 'gateway.lab.invalid' <<<"${f}"; then ok "the default gateway name is kept"; else bad "the default gateway name was lost"; fi
  out="$(timeout 20 openssl s_client -connect "127.0.0.1:${enroll_port}" -servername "${enn}" -verify_return_error -CAfile "${secdir}/public/enroll-server-ca.crt" -verify_hostname "${enn}" </dev/null 2>&1 || true)"
  if tls_verified "${out}"; then ok "the enrollment listener verifies for the new name against the new CA"; else bad "the enrollment listener does not verify for the new name"; fi
  out="$(timeout 20 openssl s_client -connect "127.0.0.1:${gw_port}" -servername "${gwn}" -verify_return_error -CAfile "${secdir}/public/gateway-server-ca.crt" -verify_hostname "${gwn}" </dev/null 2>&1 || true)"
  if tls_verified "${out}"; then ok "the gateway listener verifies for the new name against the new CA"; else bad "the gateway listener does not verify for the new name"; fi
  check "the stack is healthy and runs the manifest's images" "${root}/scripts/lab-install.sh" verify
  if [[ ! -x "${work}/labapi" ]]; then go build -o "${work}/labapi" ./test/labdeploy/labapi; fi
  if out="$(labapi enrollconfig -state "${work}/state" -want "${id}" 2>&1)"; then ok "the wizard's configuration is still complete: ${out}"; else bad "the wizard's configuration is not complete after the rekey: ${out}"; fi
}

step_persistence() {
  if [[ ! -s "${work}/state" ]]; then
    bad "no state file: run the simulator step first"
    return 0
  fi
  local api=(labapi verify -state "${work}/state")
  check "before the restart: the host and the login exist" "${api[@]}"
  compose restart
  compose up -d --wait --wait-timeout 300
  check "after docker compose restart: the object and the login survived" "${api[@]}"
  compose down --remove-orphans
  compose up -d --wait --wait-timeout 300
  check "after down and up (volumes kept; bootstrap and migrations re-run): the object survived" "${api[@]}"
  local rc=0
  sudo "${root}/scripts/lab-bootstrap-admin.sh" --secrets-dir "${secdir}" --state-dir "${state_dir}" --username fourth-admin --password-file "${work}/admin_pw" >/dev/null 2>&1 || rc=$?
  expect "after the restart a bootstrap is still refused (exit code)" "${rc}" 4
  step_health
}

# Backup, update, restore drill, rollback path, with the repository's own script. The restored stack is a second project beside the first.
step_lifecycle() {
  local rc b backups="${work}/backups" rproj="sakuraops-labrestore" rb mode id old oldm new orig_front_port="${front_port}" orig_origin="${public_origin}" orig_hp="${public_hp}"
  local install="${root}/scripts/lab-install.sh"
  if [[ ! -s "${work}/state" ]]; then bad "no state file: run the simulator step first"; return 0; fi
  check "preflight passes on this runner" "${install}" preflight
  refused() { # description, command... (run with the environment given before the call)
    local d="$1" r=0
    shift
    "$@" >/dev/null 2>&1 || r=$?
    if [[ "${r}" != 0 ]]; then ok "${d}"; else bad "${d} (it was accepted)"; fi
  }
  refused "preflight refuses a wildcard front bind address" env SAKURAOPS_LAB_FRONT_BIND=0.0.0.0 "${install}" preflight
  refused "preflight refuses a public host that differs from the public origin" env SAKURAOPS_LAB_PUBLIC_HOST=evil.example "${install}" preflight
  refused "preflight refuses a front port that differs from the port of the public host" env SAKURAOPS_LAB_FRONT_PORT=19443 "${install}" preflight
  refused "preflight refuses a wildcard enrollment bind address" env SAKURAOPS_LAB_ENROLL_BIND=0.0.0.0 "${install}" preflight
  refused "preflight refuses an enrollment port equal to the gateway port" env SAKURAOPS_LAB_ENROLL_PORT=8443 "${install}" preflight
  refused "preflight refuses a port that is not an integer in range" env SAKURAOPS_LAB_GATEWAY_PORT=70000 "${install}" preflight
  refused "preflight refuses a non-numeric port" env SAKURAOPS_LAB_FRONT_PORT=abc "${install}" preflight
  refused "preflight refuses a public front-hub prefix" env SAKURAOPS_LAB_FRONT_HUB_PREFIX=8.8.8 "${install}" preflight
  refused "preflight refuses a malformed front-hub prefix" env SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250 "${install}" preflight
  refused "preflight refuses a front-hub prefix with leading zeros" env SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250.099 "${install}" preflight
  refused "preflight refuses a front-hub prefix with an octet over 255" env SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250.300 "${install}" preflight
  refused "preflight refuses a missing secrets directory" env SAKURAOPS_LAB_SECRETS_DIR="${work}/no-such-dir" "${install}" preflight
  rc=0
  "${install}" backup --backup-dir "${root}/inside-repo-backups" >/dev/null 2>&1 || rc=$?
  if [[ "${rc}" != 0 && ! -e "${root}/inside-repo-backups" ]]; then ok "a backup directory inside the repository is refused"; else bad "a backup directory inside the repository was accepted"; fi

  # An object that exists BEFORE the backup; another is created AFTER the update.
  check "the object exists before the update" labapi verify -state "${work}/state"
  old="$(tr -d '\n' <"${state_dir}/current")"
  oldm="${state_dir}/lab-release.${old}.json"
  cp -p "${oldm}" "${work}/old-manifest.json"
  # A NEW commit that changes what the probe binary (and so six of the nine images) contains; the images of hub, migrate and postgres stay.
  sed -i 's/usage: sakuraops-probe http URL/usage: sakuraops-probe (lab ci update marker) http URL/' cmd/sakuraops-probe/main.go
  git -c user.name=ci -c user.email=ci@example.invalid -c commit.gpgsign=false commit -q -a -m "lab ci: second release"
  new="$(git rev-parse HEAD | cut -c1-12)"
  b="$("${install}" update --backup-dir "${backups}" 2>&1 | tee "${work}/update.out" | sed -n 's/^lab-install: backup before the update: //p' || true)"
  refresh_tag
  if [[ -n "${b}" && -s "${b}/db.dump" ]]; then ok "update made a backup first: ${b##*/}"; else bad "update printed no backup directory"; tail -20 "${work}/update.out" >&2; return 0; fi
  expect "update made the new release current (pointer file)" "$(tr -d '\n' <"${state_dir}/current")" "${new}"
  check "update wrote a second manifest" test -f "${state_dir}/lab-release.${new}.json"
  check "update kept the first manifest, unchanged" cmp "${oldm}" "${work}/old-manifest.json"
  expect "the index lists both manifests" "$(wc -l <"${state_dir}/lab-release.sha256" | tr -d ' ')" 2
  expect "the new manifest is mode 0600" "$(stat -c %a "${state_dir}/lab-release.${new}.json")" 600
  expect "the old hub image still has the ID the old manifest recorded" "$(docker image inspect --format "{{.Id}}" "sakuraops-lab-hub:${old}")" "$(sed -n 's/^    "hub": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "${oldm}")"
  check_not "the changed signer image has a different ID in the new release" test "$(sed -n 's/^    "signer": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "${oldm}")" = "$(sed -n 's/^    "signer": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "${state_dir}/lab-release.${new}.json")"
  check "the running stack matches the new manifest (lab-install.sh verify)" "${install}" verify
  check "update printed the schema version before and after the migrations" bash -c 'grep -q "schema version before the update: [0-9]" "$1" && grep -q "schema version after the migrations: [0-9]" "$1"' _ "${work}/update.out"
  check "update printed the sha256 of the new manifest" grep -q "manifest sha256: $(sha256sum "${state_dir}/lab-release.${new}.json" | cut -d' ' -f1)" "${work}/update.out"
  check "update refused nothing and removed nothing: the old images are still there" docker image inspect "sakuraops-lab-signer:${old}" "sakuraops-lab-hub:${old}"
  expect "the backup directory is mode 0700" "$(stat -c %a "${backups}")" 700
  for mode in db.dump manifest.txt signer_run.tar issuer_run.tar; do expect "backup file ${mode} is mode 0600" "$(stat -c %a "${b}/${mode}")" 600; done
  check "the manifest records the schema version" grep -Eq '^schema_version=[0-9]+$' "${b}/manifest.txt"
  expect "the backup records the release it was made under" "$(sed -n 's/^release=//p' "${b}/manifest.txt")" "${old}"
  check "the manifest records the volume tar hashes too" grep -Eq '^sha256_(signer_run|issuer_run).tar=[0-9a-f]{64}$' "${b}/manifest.txt"
  check "the updated stack is healthy and readiness answers" fcurl -f /readyz
  check "the object survived the update" labapi verify -state "${work}/state"
  for id in hub front gateway; do
    expect "the backup recorded the image of the OLD release for ${id}" "$(sed -n 's/^    "'"${id}"'": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "${oldm}")" "$(sed -n "s/^image_${id}=//p" "${b}/manifest.txt")"
  done
  check "a host is created after the update" labapi addhost -alias lab-ci-after-update -state "${work}/state_after"

  # Restore drill into a fresh second project (its own ports, origin and host) with EXACTLY the image IDs of the OLD release (the rollback path).
  export SAKURAOPS_LAB_FRONT_PORT=19443 SAKURAOPS_LAB_GATEWAY_PORT=19444 SAKURAOPS_LAB_ENROLL_PORT=19447 SAKURAOPS_LAB_PUBLIC_ORIGIN=https://127.0.0.1:19443 SAKURAOPS_LAB_PUBLIC_HOST=127.0.0.1:19443 SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250.98
  front_port=19443
  public_origin="https://127.0.0.1:19443"
  public_hp="127.0.0.1:19443"
  rc=0
  "${install}" restore --from "${b}" --project "${rproj}" --release "${old}" >"${work}/restore.out" 2>&1 || rc=$?
  if [[ "${rc}" == 0 ]]; then ok "restore --release ${old} into a fresh project succeeded"; else bad "restore failed (exit ${rc})"; tail -20 "${work}/restore.out" >&2; fi
  for id in signer front hub; do
    expect "the restored ${id} container runs exactly the image ID of the OLD manifest" "$(docker inspect --format '{{.Image}}' "$(docker compose -f "${compose_file}" -p "${rproj}" ps -q "${id}")")" "$(sed -n 's/^    "'"${id}"'": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "${oldm}")"
  done
  check_not "the restored signer is NOT the image of the new release" test "$(docker inspect --format '{{.Image}}' "$(docker compose -f "${compose_file}" -p "${rproj}" ps -q signer)")" = "$(sed -n 's/^    "signer": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "${state_dir}/lab-release.${new}.json")"
  expect "the restored project has its own pointer naming the OLD release" "$(tr -d '\n' <"${state_dir}/current.${rproj}")" "${old}"
  expect "the default pointer was not moved by the restore (still the new release)" "$(tr -d '\n' <"${state_dir}/current")" "${new}"
  check "the restored project verifies against its own pointer (verify --project)" "${install}" verify --project "${rproj}"
  check "a backup can be made from the restored project (backup --project)" "${install}" backup --project "${rproj}" --backup-dir "${backups}"
  check_not "restore with the images that wrote the backup printed no image warning" grep -q WARNING "${work}/restore.out"
  check "restored stack: the object from before the backup and the login are present" labapi verify -state "${work}/state"
  check_not "restored stack: the object created after the backup is NOT present (point in time)" labapi verify -alias lab-ci-after-update -state "${work}/state_after"
  check "restored stack answers readiness through its own front" fcurl -f /readyz
  refused "restore refuses a project that already has a database volume (never overwrites)" "${install}" restore --from "${b}" --project "${rproj}"
  # A changed db.dump or volume tar is caught by the corruption check (not a tamper proof: the manifest is next to the files).
  for mode in db.dump signer_run.tar; do
    rb="${work}/corrupt-${mode}"
    cp -r "${b}" "${rb}"
    printf 'x' >>"${rb}/${mode}"
    rc=0
    "${install}" restore --from "${rb}" --project sakuraops-labbad --release "${old}" >/dev/null 2>&1 || rc=$?
    if [[ "${rc}" != 0 ]] && ! docker volume inspect sakuraops-labbad_pgdata >/dev/null 2>&1; then ok "a backup whose ${mode} changed is refused by the corruption check before anything is created"; else bad "a backup with a changed ${mode} was restored"; fi
  done
  # A backup whose schema is NEWER than the images' migrations is refused (a future migration row is added to the original database for a moment).
  docker compose -f "${compose_file}" -p "${proj}" exec -T postgres psql -X -q -U sakuraops_admin -d sakuraops -c 'insert into sakuraops.goose_db_version (version_id, is_applied) values (99999, true)' >/dev/null
  public_origin="${orig_origin}"
  public_hp="${orig_hp}"
  front_port="${orig_front_port}"
  "${install}" backup --backup-dir "${backups}" >/dev/null 2>&1 || true
  b="$(find "${backups}" -mindepth 1 -maxdepth 1 -type d | sort | tail -n1)"
  docker compose -f "${compose_file}" -p "${proj}" exec -T postgres psql -X -q -U sakuraops_admin -d sakuraops -c 'delete from sakuraops.goose_db_version where version_id = 99999' >/dev/null
  export SAKURAOPS_LAB_FRONT_PORT=19445 SAKURAOPS_LAB_GATEWAY_PORT=19446 SAKURAOPS_LAB_ENROLL_PORT=19448 SAKURAOPS_LAB_PUBLIC_ORIGIN=https://127.0.0.1:19445 SAKURAOPS_LAB_PUBLIC_HOST=127.0.0.1:19445 SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250.97
  rc=0
  "${install}" restore --from "${b}" --project sakuraops-labnewer --release "${old}" >"${work}/newer.out" 2>&1 || rc=$?
  if [[ "${rc}" != 0 ]] && grep -q 'newer than the migrations' "${work}/newer.out"; then ok "a backup newer than the images' migrations is refused"; else bad "restore of a backup newer than the images was not refused"; tail -5 "${work}/newer.out" >&2; fi
  check_not "no service was started for the refused restore (the project is left for inspection)" test -n "$(docker compose -f "${compose_file}" -p sakuraops-labnewer ps -q hub)"
  docker compose -f "${compose_file}" -p sakuraops-labnewer down -v --remove-orphans >/dev/null 2>&1 || true

  export SAKURAOPS_LAB_FRONT_PORT="${front_port}" SAKURAOPS_LAB_GATEWAY_PORT="${gw_port}" SAKURAOPS_LAB_ENROLL_PORT="${enroll_port}"
  export SAKURAOPS_LAB_PUBLIC_ORIGIN="${orig_origin}" SAKURAOPS_LAB_PUBLIC_HOST="${orig_hp}"
  unset SAKURAOPS_LAB_FRONT_HUB_PREFIX
  # The original stack and its data are untouched and still serve the object created after the update.
  check "the original stack still has its database volume" docker volume inspect "${proj}_pgdata"
  check "the original stack still serves both objects" labapi verify -alias lab-ci-after-update -state "${work}/state_after"
  check "the original stack is still healthy after the future-schema marker was removed" fcurl -f /readyz
  docker compose -f "${compose_file}" -p "${rproj}" down -v --remove-orphans >/dev/null 2>&1 || true

  # Restore by release refuses a manifest that does not match its recorded sha256 and an image that is missing locally (no pull, no build).
  export SAKURAOPS_LAB_FRONT_PORT=19449 SAKURAOPS_LAB_GATEWAY_PORT=19450 SAKURAOPS_LAB_ENROLL_PORT=19451 SAKURAOPS_LAB_PUBLIC_ORIGIN=https://127.0.0.1:19449 SAKURAOPS_LAB_PUBLIC_HOST=127.0.0.1:19449 SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250.95
  printf ' ' >>"${oldm}"
  rc=0
  "${install}" restore --from "${b}" --project sakuraops-labedit --release "${old}" >"${work}/edited.out" 2>&1 || rc=$?
  if [[ "${rc}" != 0 ]] && grep -q 'was changed' "${work}/edited.out" && ! docker volume inspect sakuraops-labedit_pgdata >/dev/null 2>&1; then ok "restore refuses a release manifest that does not match its recorded sha256, before anything is created"; else bad "restore accepted an edited manifest"; fi
  cp -p "${work}/old-manifest.json" "${oldm}"
  rc=0
  "${install}" restore --from "${b}" --project sakuraops-labhash --release "${old}" --manifest-sha256 "$(printf '0%.0s' {1..64})" >"${work}/hash.out" 2>&1 || rc=$?
  if [[ "${rc}" != 0 ]] && grep -q 'does not match the sha256 you gave' "${work}/hash.out"; then ok "restore refuses a manifest whose hash differs from the one the owner stored offline"; else bad "restore ignored --manifest-sha256"; fi
  docker rmi "sakuraops-lab-front:${old}" >/dev/null
  rc=0
  "${install}" restore --from "${b}" --project sakuraops-labmiss --release "${old}" >"${work}/missing.out" 2>&1 || rc=$?
  if [[ "${rc}" != 0 ]] && grep -q 'is missing on this machine' "${work}/missing.out" && ! docker volume inspect sakuraops-labmiss_pgdata >/dev/null 2>&1; then ok "restore refuses a release whose image is missing locally (no pull, no build, nothing created)"; else bad "restore did not refuse a missing image"; tail -5 "${work}/missing.out" >&2; fi
  check_not "the refused restore pulled or built nothing" docker image inspect "sakuraops-lab-front:${old}"
  export SAKURAOPS_LAB_FRONT_PORT="${front_port}" SAKURAOPS_LAB_GATEWAY_PORT="${gw_port}" SAKURAOPS_LAB_ENROLL_PORT="${enroll_port}"
  export SAKURAOPS_LAB_PUBLIC_ORIGIN="${orig_origin}" SAKURAOPS_LAB_PUBLIC_HOST="${orig_hp}"
  unset SAKURAOPS_LAB_FRONT_HUB_PREFIX
  check "the current release still verifies after all the refused restores" "${install}" verify
}

# The release manifest: modes, hash, running IDs, and the refusals (retagged image, edited manifest, dirty tree) with the stack stopped.
step_release() {
  local install="${root}/scripts/lab-install.sh" rel m h orig_id tmpf svc out rc
  rel="$(tr -d '\n' <"${state_dir}/current")"
  m="${state_dir}/lab-release.${rel}.json"
  expect "the state directory is mode 0700" "$(stat -c %a "${state_dir}")" 700
  expect "the manifest is mode 0600" "$(stat -c %a "${m}")" 600
  expect "the index is mode 0600" "$(stat -c %a "${state_dir}/lab-release.sha256")" 600
  expect "the pointer file is mode 0600" "$(stat -c %a "${state_dir}/current")" 600
  check "the pointer file is a regular file, not a symlink" test -f "${state_dir}/current" -a ! -L "${state_dir}/current"
  check "the state directory is outside the repository" bash -c 'case "$1/" in "$2/"*) exit 1 ;; esac' _ "${state_dir}" "${root}"
  h="$(sha256sum "${m}" | cut -d' ' -f1)"
  expect "the index records the manifest's sha256" "$(awk -v n="lab-release.${rel}.json" '$2 == n {print $1}' "${state_dir}/lab-release.sha256")" "${h}"
  check "the manifest records the git sha of the checked-out commit" grep -q "\"git_sha\": \"$(git rev-parse HEAD)\"" "${m}"
  check "the manifest records the build time, the Go version and pinned base images" bash -c 'grep -q "\"build_time_utc\": \"20" "$1" && grep -q "\"go_version_declared\": \"1\." "$1" && grep -Eq "@sha256:[0-9a-f]{64}" "$1"' _ "${m}"
  for svc in postgres migrate hub front signer issuer gateway worker enroll; do
    expect "the running ${svc} container has the image ID of the manifest" "$(docker inspect --format '{{.Image}}' "$(cid "${svc}")")" "$(sed -n 's/^    "'"${svc}"'": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "${m}")"
  done
  check "lab-install.sh verify passes" "${install}" verify
  check "lab-install.sh verify passes with the hash the owner stored offline" "${install}" verify --manifest-sha256 "${h}"

  # 1a. A moved tag (no container touched): refused, stack stopped; `start` is the supported restart after fixing the cause.
  orig_id="$(sed -n 's/^    "worker": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "${m}")"
  docker tag "sakuraops-lab-front:${rel}" "sakuraops-lab-worker:${rel}"
  out="$("${install}" verify 2>&1 || true)"
  if grep -q 'tag was moved' <<<"${out}" && grep -q STOPPED <<<"${out}"; then ok "a retagged image is refused by verify (the tag check)"; else bad "verify did not refuse a retagged image: ${out}"; fi
  check_not "the stack was STOPPED after the moved tag (the hub is not running)" test "$(docker inspect --format '{{.State.Running}}' "$(cid hub)")" = true
  check "nothing was removed: the hub container still exists" test -n "$(cid hub)"
  check_not "start refuses while the tag is still moved" "${install}" start
  docker tag "${orig_id}" "sakuraops-lab-worker:${rel}"
  check "after the tag is put back, start brings the stack up again and verifies it" "${install}" start

  # 1b. A CONTAINER created from another image while the tag is right again: this hits the per-container comparison, not the tag check.
  docker tag "sakuraops-lab-front:${rel}" "sakuraops-lab-worker:${rel}"
  compose up -d --no-build --no-deps --force-recreate worker >/dev/null 2>&1 || true
  docker tag "${orig_id}" "sakuraops-lab-worker:${rel}"
  out="$("${install}" verify 2>&1 || true)"
  if grep -q 'MISMATCH worker' <<<"${out}" && grep -q STOPPED <<<"${out}"; then ok "a container created from another image is refused by the per-container comparison (MISMATCH worker)"; else bad "verify did not report MISMATCH worker: ${out}"; fi
  check_not "the stack was STOPPED after the container mismatch (the hub is not running)" test "$(docker inspect --format '{{.State.Running}}' "$(cid hub)")" = true
  compose up -d --no-build --no-deps --force-recreate worker >/dev/null 2>&1 || true
  check "after the worker is recreated from the right image, start brings the stack up and verifies it" "${install}" start

  # 2. An edited manifest.
  cp -p "${m}" "${work}/manifest.keep"
  printf ' ' >>"${m}"
  out="$("${install}" verify 2>&1 || true)"
  if grep -q 'was changed' <<<"${out}" && grep -q STOPPED <<<"${out}"; then ok "an edited manifest is refused and the stack is stopped"; else bad "an edited manifest was not refused: ${out}"; fi
  check_not "the stack is stopped after the edited manifest (the front is not running)" test "$(docker inspect --format '{{.State.Running}}' "$(cid front)")" = true
  cp -p "${work}/manifest.keep" "${m}"
  check "after the manifest is put back, start brings the stack up and verifies it" "${install}" start
  # 3. A loosened manifest stops the stack; a hash the owner did not store is refused WITHOUT stopping a healthy stack.
  chmod 0644 "${m}"
  check_not "a manifest with mode 0644 is refused" "${install}" verify
  chmod 0600 "${m}"
  check "after the mode is fixed, start brings the stack up and verifies it" "${install}" start
  out="$("${install}" verify --manifest-sha256 "$(printf '0%.0s' {1..64})" 2>&1 || true)"
  if grep -q 'NOT the manifest you recorded' <<<"${out}"; then ok "a wrong offline hash is refused"; else bad "a wrong offline hash was not refused: ${out}"; fi
  expect "a wrong offline hash did not stop a healthy stack (the hub is still running)" "$(docker inspect --format '{{.State.Running}}' "$(cid hub)")" true
  check "the stack is whole" "${install}" verify

  # 4. A dirty working tree is refused (an untracked file, a modified tracked file) and builds nothing; so are the ways of hiding changes from git status.
  tmpf="${root}/untracked-release-check.txt"
  : >"${tmpf}"
  rc=0
  out="$("${install}" build 2>&1)" || rc=$?
  rm -f -- "${tmpf}"
  if [[ "${rc}" != 0 ]] && grep -q 'working tree is not clean' <<<"${out}"; then ok "an untracked file makes the build refuse (dirty tree)"; else bad "build accepted a dirty tree (untracked file): ${out}"; fi
  printf '\n' >>"${root}/README.md"
  rc=0
  out="$("${install}" install 2>&1)" || rc=$?
  git checkout -- README.md
  if [[ "${rc}" != 0 ]] && grep -q 'working tree is not clean' <<<"${out}"; then ok "a modified tracked file makes install refuse (dirty tree)"; else bad "install accepted a dirty tree (modified file): ${out}"; fi
  # ... hidden by .git/info/exclude
  printf 'hidden-by-exclude.go\n' >>"${root}/.git/info/exclude"
  : >"${root}/hidden-by-exclude.go"
  rc=0
  out="$("${install}" build 2>&1)" || rc=$?
  rm -f -- "${root}/hidden-by-exclude.go"
  sed -i '/^hidden-by-exclude.go$/d' "${root}/.git/info/exclude"
  if [[ "${rc}" != 0 ]] && grep -q 'not clean' <<<"${out}"; then ok "a file hidden by .git/info/exclude still makes the build refuse"; else bad "build accepted a file hidden by .git/info/exclude: ${out}"; fi
  # ... hidden by skip-worktree
  git update-index --skip-worktree README.md
  printf '\n' >>"${root}/README.md"
  rc=0
  out="$("${install}" build 2>&1)" || rc=$?
  git update-index --no-skip-worktree README.md
  git checkout -- README.md
  if [[ "${rc}" != 0 ]] && grep -q 'hides changes' <<<"${out}"; then ok "a change hidden by skip-worktree makes the build refuse"; else bad "build accepted a skip-worktree change: ${out}"; fi
  expect "the working tree is clean again" "$(git status --porcelain --untracked-files=all --ignored=matching)" ""
  # A compose .env is refused (it could set a wildcard bind address behind the preflight checks).
  : >"${root}/deployment/compose/.env"
  rc=0
  out="$("${install}" preflight 2>&1)" || rc=$?
  rm -f -- "${root}/deployment/compose/.env"
  if [[ "${rc}" != 0 ]] && grep -q 'deployment/compose/.env exists' <<<"${out}"; then ok "a deployment/compose/.env makes preflight refuse"; else bad "preflight accepted a compose .env: ${out}"; fi
  # install refuses an existing stack that has no release pointer (it would migrate it without a backup) and changes nothing.
  mv "${state_dir}/current" "${work}/current.keep"
  rc=0
  out="$("${install}" install 2>&1)" || rc=$?
  mv "${work}/current.keep" "${state_dir}/current"
  if [[ "${rc}" != 0 ]] && grep -q 'already has containers or a database volume' <<<"${out}"; then ok "install refuses an existing stack without a release pointer"; else bad "install accepted an existing stack without a pointer: ${out}"; fi
  check "the stack is untouched by the refused install" "${install}" verify
}

# Optional observation: are two BuildKit builds with SOURCE_DATE_EPOCH and rewrite-timestamp bit-identical? Prints the result; never fails.
step_repro() {
  local epoch i d1 d2 dig=()
  epoch="$(git log -1 --format=%ct)"
  echo "reproducibility observation: SOURCE_DATE_EPOCH=${epoch}, docker buildx, --no-cache, OCI export with rewrite-timestamp, target worker"
  for i in 1 2; do
    if ! docker buildx build --no-cache -f deployment/docker/lab.Dockerfile --target worker --build-arg SOURCE_DATE_EPOCH="${epoch}" \
      --output "type=oci,dest=${work}/repro-${i}.tar,rewrite-timestamp=true" . >"${work}/repro-${i}.log" 2>&1; then
      echo "OBSERVATION: the buildx rewrite-timestamp build failed (not claimed as reproducible):"
      tail -5 "${work}/repro-${i}.log"
      return 0
    fi
    dig+=("$(tar -xOf "${work}/repro-${i}.tar" index.json | grep -o 'sha256:[0-9a-f]\{64\}' | head -n1)")
  done
  d1="${dig[0]}"
  d2="${dig[1]}"
  if [[ -n "${d1}" && "${d1}" == "${d2}" ]]; then echo "OBSERVATION: IDENTICAL: two builds of the worker image give the same manifest digest ${d1}"; else echo "OBSERVATION: DIFFERENT: ${d1} vs ${d2}: the build is NOT reproducible"; fi
}

neg_secrets() { # name -> a fresh secrets directory under ${work}
  sudo "${root}/scripts/lab-secrets.sh" --tag "${SAKURAOPS_LAB_TAG}" --state-dir "${state_dir}" "${work}/$1" >/dev/null
}

step_negative() {
  local neg="sakuraops-labneg" out rc=0 sc="" state="" up_pid
  local -a negc=(docker compose -f "${compose_file}")
  local dsn_probe='PGPASSWORD="$(cat)" psql -X -q -h postgres -U "$1" -d sakuraops -c "select 1"'
  local sql_probe='PGPASSWORD="$(cat)" psql -X -q -h postgres -U sakuraops_app -d sakuraops -c "$1"'
  export SAKURAOPS_LAB_FRONT_PORT=18080 SAKURAOPS_LAB_GATEWAY_PORT=18443 SAKURAOPS_LAB_ENROLL_PORT=18444 SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250.96

  # 1. A missing secret file stops the start: 'up' fails, names the file, and the hub never runs.
  neg_secrets neg1
  rm -f "${work}/neg1/app_database_url"
  out="$(SAKURAOPS_LAB_SECRETS_DIR="${work}/neg1" timeout 400 "${negc[@]}" -p "${neg}" up -d 2>&1)" || rc=$?
  if [[ "${rc}" != 0 ]]; then ok "a missing secret file makes 'up' fail (exit ${rc})"; else bad "'up' succeeded with a missing secret file"; fi
  check "the failure names the missing file" grep -q app_database_url <<<"${out}"
  check_not "the hub of the failed 'up' is not running" test -n "$(SAKURAOPS_LAB_SECRETS_DIR="${work}/neg1" "${negc[@]}" -p "${neg}" ps -q hub)"
  SAKURAOPS_LAB_SECRETS_DIR="${work}/neg1" "${negc[@]}" -p "${neg}" down -v --remove-orphans >/dev/null 2>&1 || true

  # 2. The variable itself is required.
  rc=0
  env -u SAKURAOPS_LAB_SECRETS_DIR "${negc[@]}" config -q >/dev/null 2>&1 || rc=$?
  if [[ "${rc}" != 0 ]]; then ok "without SAKURAOPS_LAB_SECRETS_DIR the configuration does not render"; else bad "configuration rendered without SAKURAOPS_LAB_SECRETS_DIR"; fi

  # 3. An empty signer key: the signer never serves (it exits with a configuration error and restarts), is never healthy, and the
  # worker, which waits for a healthy signer, never starts.
  neg_secrets neg2
  sudo truncate -s 0 "${work}/neg2/signer_key"
  # 'up -d' may wait for the signer to become healthy, which never happens: run it in the background and stop it afterwards.
  SAKURAOPS_LAB_SECRETS_DIR="${work}/neg2" timeout 400 "${negc[@]}" -p "${neg}2" up -d >/dev/null 2>&1 &
  up_pid=$!
  for _ in $(seq 1 90); do
    sc="$(SAKURAOPS_LAB_SECRETS_DIR="${work}/neg2" "${negc[@]}" -p "${neg}2" ps -a -q signer)"
    if [[ -n "${sc}" ]]; then
      state="$(docker inspect --format '{{.RestartCount}} {{.State.Health.Status}}' "${sc}" 2>/dev/null || true)"
      if [[ "${state}" =~ ^[1-9] ]]; then break; fi
    fi
    sleep 2
  done
  if [[ "${state}" =~ ^[1-9] ]]; then ok "an empty signer key makes the signer crash and restart instead of serving (${state})"; else bad "signer state '${state}' with an empty key"; fi
  check "the signer logged a configuration error" bash -c 'docker logs "$1" 2>&1 | grep -q "^serve:"' _ "${sc}"
  check_not "the signer never reported healthy" bash -c 'docker inspect --format "{{.State.Health.Status}}" "$1" | grep -qx healthy' _ "${sc}"
  check_not "the worker never started without a healthy signer" test -n "$(SAKURAOPS_LAB_SECRETS_DIR="${work}/neg2" "${negc[@]}" -p "${neg}2" ps -q worker)"
  kill "${up_pid}" 2>/dev/null || true
  wait "${up_pid}" 2>/dev/null || true
  SAKURAOPS_LAB_SECRETS_DIR="${work}/neg2" "${negc[@]}" -p "${neg}2" down -v --remove-orphans >/dev/null 2>&1 || true
  export SAKURAOPS_LAB_FRONT_PORT="${front_port}" SAKURAOPS_LAB_GATEWAY_PORT="${gw_port}" SAKURAOPS_LAB_ENROLL_PORT="${enroll_port}"
  unset SAKURAOPS_LAB_FRONT_HUB_PREFIX

  # 4. Wrong database passwords are refused (PostgreSQL authenticates every network client with scram-sha-256).
  check_not "a wrong password is refused for sakuraops_app" bash -c "echo definitely-not-the-password | docker run --rm -i --network ${proj}_db_hub --entrypoint bash ${pg_image} -c '${dsn_probe}' _ sakuraops_app"
  check_not "the signer's password does not open sakuraops_app" bash -c "sudo cat '${secdir}/signer_password' | docker run --rm -i --network ${proj}_db_hub --entrypoint bash ${pg_image} -c '${dsn_probe}' _ sakuraops_app"
  check_not "the app password does not open sakuraops_migrator" bash -c "sudo cat '${secdir}/app_password' | docker run --rm -i --network ${proj}_db_setup --entrypoint bash ${pg_image} -c '${dsn_probe}' _ sakuraops_migrator"
  check "control: the right password opens sakuraops_app" bash -c "sudo cat '${secdir}/app_password' | docker run --rm -i --network ${proj}_db_hub --entrypoint bash ${pg_image} -c '${dsn_probe}' _ sakuraops_app"
  # 5. The roles hold no more than their grants (the existing role design): the hub's role has no DDL and no access to the signer journal.
  check "control: sakuraops_app can read the users table" bash -c "sudo cat '${secdir}/app_password' | docker run --rm -i --network ${proj}_db_hub --entrypoint bash ${pg_image} -c '${sql_probe}' _ 'select count(*) from sakuraops.users'"
  check_not "sakuraops_app cannot create objects" bash -c "sudo cat '${secdir}/app_password' | docker run --rm -i --network ${proj}_db_hub --entrypoint bash ${pg_image} -c '${sql_probe}' _ 'create table sakuraops.lab_probe(x int)'"
  check_not "sakuraops_app cannot read the signer journal" bash -c "sudo cat '${secdir}/app_password' | docker run --rm -i --network ${proj}_db_hub --entrypoint bash ${pg_image} -c '${sql_probe}' _ 'select count(*) from sakuraops.signer_journal'"
}

step="${1:-}"
case "${step}" in
  preflight) step_preflight ;;
  health) step_health ;;
  ports) step_ports ;;
  hardening) step_hardening ;;
  secrets) step_secrets ;;
  networks) step_networks ;;
  gateway-tls) step_gateway_tls ;;
  enroll) step_enroll ;;
  simulator) step_simulator ;;
  front) step_front ;;
  rekey) step_rekey ;;
  persistence) step_persistence ;;
  release) step_release ;;
  repro) step_repro ;;
  lifecycle) step_lifecycle ;;
  negative) step_negative ;;
  *) echo "usage: lab-compose-check.sh preflight|health|ports|hardening|secrets|networks|gateway-tls|enroll|simulator|front|persistence|release|lifecycle|repro|negative" >&2; exit 2 ;;
esac
finish
