#!/usr/bin/env bash
# Checks of the running LAB Compose deployment (deployment/compose/compose.lab.yaml, docs/dev/lab-deploy.md). Used by the "Lab Compose"
# CI job on a disposable runner; it needs docker, sudo (passwordless), jq, curl, openssl and go. It prints no secret value.
#
#   scripts/lab-compose-check.sh STEP
#   STEP: preflight | health | ports | hardening | secrets | networks | gateway-tls | simulator | persistence | negative
#
# Environment: SAKURAOPS_LAB_SECRETS_DIR (the directory made by scripts/lab-secrets.sh; the stack is up), LAB_WORK (an existing
# scratch directory the script may write to; default: a new mktemp directory), SAKURAOPS_LAB_HUB_PORT / SAKURAOPS_LAB_GATEWAY_PORT as
# in the stack. "persistence" needs what "simulator" leaves in LAB_WORK (the administrator and the host it created). Nothing here is a
# production check and nothing touches anything but the lab project (sakuraops-lab) and two throwaway ones (sakuraops-labneg and
# sakuraops-labneg2) that "negative" removes again.
# SC2016: the single-quoted programs are deliberate (they are run by bash -c, a container shell or docker --format, not by this shell).
# shellcheck disable=SC2016
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose_file="${root}/deployment/compose/compose.lab.yaml"
proj="sakuraops-lab"
hub_port="${SAKURAOPS_LAB_HUB_PORT:-8080}"
gw_port="${SAKURAOPS_LAB_GATEWAY_PORT:-8443}"
secdir="${SAKURAOPS_LAB_SECRETS_DIR:?set SAKURAOPS_LAB_SECRETS_DIR}"
work="${LAB_WORK:-$(mktemp -d)}"
pg_image="sakuraops-lab-postgres:local"
public_origin="${SAKURAOPS_LAB_PUBLIC_ORIGIN:-https://127.0.0.1:9443}"
fail=0
cd "${root}"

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
declare -A svc_user=([postgres]=10001:10001 [db-bootstrap]=10001:10001 [migrate]=10007:10007 [hub]=10002:10002 [signer]=10004:10010
  [issuer]=10006:10011 [gateway]=10005:10005 [worker]=10003:10003)
declare -A svc_secrets=(
  [postgres]="postgres_password"
  [db-bootstrap]="postgres_pgpass migrator_password app_password signer_password issuer_password gateway_password worker_password"
  [migrate]="migrator_database_url"
  [hub]="app_database_url"
  [signer]="signer_key signer_database_url"
  [issuer]="issuer_database_url issuer-ca/ca.key issuer-ca/ca.crt"
  [gateway]="gateway_database_url gateway_tls_crt gateway_tls_key gateway_client_ca"
  [worker]="worker_database_url")
all_secret_files="postgres_password postgres_pgpass migrator_password app_password signer_password issuer_password gateway_password worker_password
 migrator_database_url app_database_url signer_database_url issuer_database_url gateway_database_url worker_database_url signer_key issuer_ca_key
 issuer_ca_crt gateway_tls_key gateway_tls_crt gateway_client_ca"
long_running="postgres hub signer issuer gateway worker"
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
  check "hub /healthz answers 200 on 127.0.0.1:${hub_port}" curl -fsS --max-time 5 "http://127.0.0.1:${hub_port}/healthz"
  ready="$(curl -sS --max-time 5 -o "${work}/readyz.json" -w '%{http_code}' "http://127.0.0.1:${hub_port}/readyz" || true)"
  expect "hub /readyz answers 200 (database reachable, schema current)" "${ready}" 200
  check "hub /readyz reports the schema version" grep -q schema_version "${work}/readyz.json"
  check "gateway accepts TCP on 127.0.0.1:${gw_port}" timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/${gw_port}"
}

step_ports() {
  # Listening sockets on the runner: the published ports are on 127.0.0.1 only; nothing of the stack listens on a wildcard address.
  local listeners c ports ip any=0
  listeners="$(sudo ss -H -ltnp)"
  awk '{print $4}' <<<"${listeners}" | sort >"${work}/listeners.txt"
  check_not "no wildcard listener on the stack's ports (8080, 8443, 9443, 5432)" grep -E '^(0\.0\.0\.0|\*|\[::\]):(8080|8443|9443|5432)$' "${work}/listeners.txt"
  check_not "no docker-proxy listens on a non-loopback address" bash -c 'grep docker-proxy <<<"$1" | awk "{print \$4}" | grep -Ev "^(127\.0\.0\.1|\[::1\]):"' _ "${listeners}"
  check_not "nothing listens on 5432 (the database is not published)" grep -E ':5432$' "${work}/listeners.txt"
  for c in ${long_running} ${one_shots}; do
    ports="$(insp '{{range $p,$b := .NetworkSettings.Ports}}{{range $b}}{{.HostIp}}:{{.HostPort}}->{{$p}} {{end}}{{end}}' "$(cid "${c}")")"
    case "${c}" in
      hub) expect "docker port hub" "${ports}" "127.0.0.1:${hub_port}->8080/tcp " ;;
      gateway) expect "docker port gateway" "${ports}" "127.0.0.1:${gw_port}->8443/tcp " ;;
      *) expect "docker port ${c}: nothing published" "${ports}" "" ;;
    esac
  done
  # The real test: the same ports on every non-loopback address of the runner must be closed.
  for ip in $(hostname -I); do
    any=1
    check_not "hub port is closed on ${ip} (not loopback)" timeout 5 bash -c "exec 3<>/dev/tcp/${ip}/${hub_port}"
    check_not "gateway port is closed on ${ip} (not loopback)" timeout 5 bash -c "exec 3<>/dev/tcp/${ip}/${gw_port}"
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
  for img in hub migrate signer issuer gateway worker; do
    check_not "image ${img} has no shell" docker run --rm --entrypoint /bin/sh "sakuraops-lab-${img}:local" -c true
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
  for n in app_database_url signer_key issuer_ca_key gateway_tls_key worker_database_url; do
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
  declare -A db_members=([db_setup]="postgres" [db_hub]="hub postgres" [db_worker]="postgres worker" [db_signer]="postgres signer"
    [db_issuer]="issuer postgres" [db_gateway]="gateway postgres")
  for n in "${!db_members[@]}"; do
    expect "network ${n} is internal" "$(docker network inspect --format '{{.Internal}}' "${proj}_${n}")" true
    members="$(docker network inspect --format '{{range $id,$c := .Containers}}{{$c.Name}} {{end}}' "${proj}_${n}" | tr ' ' '\n' | sed -E "s/^${proj}-//; s/-[0-9]+$//" | grep -v '^$' | sort | tr '\n' ' ' || true)"
    want="$(tr ' ' '\n' <<<"${db_members[${n}]}" | sort | tr '\n' ' ')"
    expect "network ${n} connects only its own service and postgres (running members)" "${members}" "${want}"
  done
  for n in hub_edge gw_edge; do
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
  check "control: a container on hub_edge reaches the hub" probe hub_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/hub/8080"'
  check_not "a container on hub_edge has no route to the internet" probe hub_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/53"'
  check "control: a container on gw_edge reaches the gateway" probe gw_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/gateway/8443"'
  check_not "a container on gw_edge has no route to the internet" probe gw_edge 'timeout 3 bash -c "exec 3<>/dev/tcp/1.1.1.1/53"'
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
  # No client certificate: no application data is ever served.
  out="$(printf 'GET / HTTP/1.1\r\nHost: x\r\n\r\n' | timeout 20 openssl s_client -connect "127.0.0.1:${gw_port}" -tls1_3 -CAfile "${secdir}/public/gateway-server-ca.crt" -quiet 2>&1 || true)"
  if grep -qi 'HTTP/1\.' <<<"${out}"; then bad "the gateway answered plain HTTP without a client certificate"; else ok "no client certificate: no application data"; fi
}

# Creates the first administrator once: password in ${work}/admin_pw (runner, 0600), a copy owned by the hub uid for the one-shot.
bootstrap_admin() {
  if [[ -s "${work}/admin_pw" ]]; then return 0; fi
  (umask 077; openssl rand -hex 24 >"${work}/admin_pw")
  # admin bootstrap refuses a password file owned by someone else or looser than 0600.
  sudo install -m 0600 -o 10002 -g 10002 "${work}/admin_pw" "${work}/admin_pw.hub"
  compose run --rm --no-deps -T -v "${work}/admin_pw.hub:/pw:ro" --entrypoint /sakuraops-server hub \
    admin bootstrap -database-url-file /run/secrets/app_database_url -username lab-admin -password-file /pw >"${work}/bootstrap.out" 2>&1
}

images_clean() {
  local entry name path cx img v
  mkdir -p "${work}/bin"
  for entry in "hub /sakuraops-server" "migrate /sakuraops-migrate" "signer /sakuraops-signer" "issuer /sakuraops-issuer" "gateway /sakuraops-gateway" "worker /sakuraops-worker"; do
    read -r name path <<<"${entry}"
    cx="$(docker create "sakuraops-lab-${name}:local")"
    docker cp "${cx}:${path}" "${work}/bin/${name}" >/dev/null
    docker rm "${cx}" >/dev/null
    check_not "${name} image binary was built without build tags" bash -c "go version -m '${work}/bin/${name}' | grep -Eq 'build[[:space:]]+-tags'"
    check_not "${name} image binary contains no gatewaylab seam" grep -aqE 'LabPushRaw|gateway lab seam' "${work}/bin/${name}"
    v="$(docker inspect --format '{{json .Config.Cmd}}{{json .Config.Entrypoint}}{{json .Config.Env}}' "sakuraops-lab-${name}:local")"
    if grep -Eqi 'simulator|gatewaylab|insecure-dev|lab-seam' <<<"${v}"; then bad "${name} image carries a simulator or lab flag"; else ok "${name} image carries no simulator or lab flag"; fi
  done
  for img in hub signer issuer gateway worker; do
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
  local out
  images_clean
  bootstrap_admin
  check_not "the bootstrap output holds no password" grep -qF -- "$(cat "${work}/admin_pw")" "${work}/bootstrap.out"
  go build -o "${work}/labapi" ./test/labdeploy/labapi
  if out="$("${work}/labapi" seed -addr "127.0.0.1:${hub_port}" -origin "${public_origin}" -user lab-admin -password-file "${work}/admin_pw" -state "${work}/state" 2>&1)"; then
    ok "${out}"
  else
    bad "simulator probe: ${out}"
  fi
  # The hub's own logs must not contain the password.
  check_not "hub logs hold no password" bash -c 'docker compose -f "$1" logs --no-color hub | grep -qF -- "$(cat "$2")"' _ "${compose_file}" "${work}/admin_pw"
}

step_persistence() {
  local rc=0
  if [[ ! -s "${work}/state" ]]; then
    bad "no state file: run the simulator step first"
    return 0
  fi
  local api=("${work}/labapi" verify -addr "127.0.0.1:${hub_port}" -origin "${public_origin}" -user lab-admin -password-file "${work}/admin_pw" -state "${work}/state")
  check "before the restart: the host and the login exist" "${api[@]}"
  compose restart
  compose up -d --wait --wait-timeout 300
  check "after docker compose restart: the object and the login survived" "${api[@]}"
  compose down --remove-orphans
  compose up -d --wait --wait-timeout 300
  check "after down and up (volumes kept; bootstrap and migrations re-run): the object survived" "${api[@]}"
  compose run --rm --no-deps -T -v "${work}/admin_pw.hub:/pw:ro" --entrypoint /sakuraops-server hub \
    admin bootstrap -database-url-file /run/secrets/app_database_url -username second-admin -password-file /pw >/dev/null 2>&1 || rc=$?
  expect "a second bootstrap is refused because users exist (exit code)" "${rc}" 4
  step_health
}

neg_secrets() { # name -> a fresh secrets directory under ${work}
  sudo "${root}/scripts/lab-secrets.sh" "${work}/$1" >/dev/null
}

step_negative() {
  local neg="sakuraops-labneg" out rc=0 sc="" state="" up_pid
  local -a negc=(docker compose -f "${compose_file}")
  local dsn_probe='PGPASSWORD="$(cat)" psql -X -q -h postgres -U "$1" -d sakuraops -c "select 1"'
  local sql_probe='PGPASSWORD="$(cat)" psql -X -q -h postgres -U sakuraops_app -d sakuraops -c "$1"'
  export SAKURAOPS_LAB_HUB_PORT=18080 SAKURAOPS_LAB_GATEWAY_PORT=18443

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
  export SAKURAOPS_LAB_HUB_PORT="${hub_port}" SAKURAOPS_LAB_GATEWAY_PORT="${gw_port}"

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
  simulator) step_simulator ;;
  persistence) step_persistence ;;
  negative) step_negative ;;
  *) echo "usage: lab-compose-check.sh preflight|health|ports|hardening|secrets|networks|gateway-tls|simulator|persistence|negative" >&2; exit 2 ;;
esac
finish
