#!/usr/bin/env bash
# SakuraOps local full-stack lab (NEXT-020, docs/dev/lab.md).
#
#   scripts/lab.sh up [-dir DIR] [-agents N] [-hub-port P] [-gateway-port P] [-enroll-port P] [-pg-bin DIR] [-no-build]
#   scripts/lab.sh status [-dir DIR]
#   scripts/lab.sh logs [-f] [-dir DIR] COMPONENT
#   scripts/lab.sh smoke [-dir DIR]
#   scripts/lab.sh down [-dir DIR] [-purge]
#   scripts/lab.sh stop|start|kill [-dir DIR] COMPONENT
#
# Starts the WHOLE stack as separate non-root processes on 127.0.0.1 and Unix sockets only: a throwaway PostgreSQL cluster
# (Unix socket, no TCP), migrator, signer, issuer, gateway, worker, enroll (the separate enrollment process), hub and N real sakuraops-agent processes. Everything lives
# under one directory (default bin/lab/default, git-ignored). Passwords and keys are generated into 0600 files and never
# printed. Lab and fictional data only; nothing here touches a network beyond loopback.
set -euo pipefail
umask 077

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "${SCRIPT_DIR}/.." && pwd)
DB_NAME=sakuraops
ADMIN_USER=lab-admin
GW_NAME=gateway.lab.test
COMPONENTS=(postgres signer issuer gateway worker enroll hub)

die() { echo "lab: $*" >&2; exit 1; }
info() { echo "lab: $*"; }

[ "$(id -u)" -ne 0 ] || die "refusing to run as root (the lab never needs it)"

usage() {
  cat >&2 <<'EOF'
usage:
  scripts/lab.sh up [-dir DIR] [-agents N] [-hub-port P] [-gateway-port P] [-enroll-port P] [-pg-bin DIR] [-no-build]
  scripts/lab.sh status [-dir DIR]
  scripts/lab.sh logs [-f] [-dir DIR] COMPONENT
  scripts/lab.sh smoke [-dir DIR]
  scripts/lab.sh down [-dir DIR] [-purge]
  scripts/lab.sh stop|start|kill [-dir DIR] COMPONENT      (one component: graceful stop, restart, SIGKILL)
components: postgres signer issuer gateway worker enroll hub agent-<alias>
EOF
  exit 2
}

# ---------------------------------------------------------------------------------------------------------------- options
LAB=${SAKURAOPS_LAB_DIR:-${ROOT}/bin/lab/default}
AGENTS=""
HUB_PORT=""
GW_PORT=""
ENROLL_PORT=""
PG_BIN=${SAKURAOPS_LAB_PG_BIN:-}
NO_BUILD=0
PURGE=0
FOLLOW=0
ARGS=()

parse_opts() {
  ARGS=()
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -dir) [ "$#" -ge 2 ] || usage; LAB=$2; shift 2 ;;
      -agents) [ "$#" -ge 2 ] || usage; AGENTS=$2; shift 2 ;;
      -hub-port) [ "$#" -ge 2 ] || usage; HUB_PORT=$2; shift 2 ;;
      -gateway-port) [ "$#" -ge 2 ] || usage; GW_PORT=$2; shift 2 ;;
      -enroll-port) [ "$#" -ge 2 ] || usage; ENROLL_PORT=$2; shift 2 ;;
      -pg-bin) [ "$#" -ge 2 ] || usage; PG_BIN=$2; shift 2 ;;
      -no-build) NO_BUILD=1; shift ;;
      -purge) PURGE=1; shift ;;
      -f) FOLLOW=1; shift ;;
      -*) usage ;;
      *) ARGS+=("$1"); shift ;;
    esac
  done
}

validate_dir() {
  case "${LAB}" in
    /*) ;;
    *) die "-dir must be an absolute path" ;;
  esac
  [[ "${LAB}" =~ ^/[A-Za-z0-9/._-]+$ ]] || die "-dir may contain only letters, digits and / . _ - (it ends up in socket paths and config files)"
  [ "${#LAB}" -le 70 ] || die "-dir is too long (${#LAB} > 70): Unix socket paths are limited to about 107 bytes"
  [ "${LAB}" != "/" ] || die "-dir must not be /"
}

validate_port() {
  [[ "$2" =~ ^[0-9]+$ ]] && [ "$2" -ge 1024 ] && [ "$2" -le 65535 ] || die "$1 must be a port between 1024 and 65535"
}

# -------------------------------------------------------------------------------------------------------- state (lab.env)
# lab.env is plain KEY=VALUE, parsed here without sourcing or eval, and read by the Go helper (test/lab/labkit).
env_get() {
  local k=$1 line
  [ -f "${LAB}/lab.env" ] || return 0
  while IFS= read -r line; do
    case "${line}" in
      "${k}="*) printf '%s' "${line#*=}"; return 0 ;;
    esac
  done <"${LAB}/lab.env"
}

write_env() {
  {
    echo "LAB_DIR=${LAB}"
    echo "HUB_PORT=${HUB_PORT}"
    echo "GW_PORT=${GW_PORT}"
    echo "ENROLL_PORT=${ENROLL_PORT}"
    echo "PG_BIN=${PG_BIN}"
    echo "PG_SOCK=${LAB}/pg/sock"
    echo "DB_NAME=${DB_NAME}"
    echo "UID=$(id -u)"
    echo "AGENTS=${AGENTS}"
    echo "ADMIN_USER=${ADMIN_USER}"
    echo "GW_NAME=${GW_NAME}"
    echo "PG_STAT=${PG_STAT}"
  } >"${LAB}/lab.env.tmp"
  mv "${LAB}/lab.env.tmp" "${LAB}/lab.env"
}

# ----------------------------------------------------------------------------------------------------------------- helpers
gen_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

# write_secret FILE: the value comes from the first line of stdin or from a fresh random token; never an argument.
new_secret() {
  local f=$1
  [ -s "${f}" ] && return 0
  printf '%s\n' "$(gen_hex 16)" >"${f}"
  chmod 600 "${f}"
}

port_in_use() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

need_free_port() {
  if port_in_use "$1"; then die "port 127.0.0.1:$1 is in use; pick another with $2"; fi
}

pidfile() { echo "${LAB}/run/$1.pid"; }
logfile() { echo "${LAB}/logs/$1.log"; }

bin_of() {
  case "$1" in
    hub) echo "${LAB}/bin/sakuraops-server" ;;
    signer|issuer|gateway|worker|enroll) echo "${LAB}/bin/sakuraops-$1" ;;
    agent-*) echo "${LAB}/bin/sakuraops-agent" ;;
    postgres) echo "${PG_BIN}/postgres" ;;
    *) die "unknown component $1" ;;
  esac
}

# running NAME: the pid file names a live process whose executable is the lab binary (a recycled pid is not "ours").
running() {
  local pf pid exe want
  pf=$(pidfile "$1")
  [ -f "${pf}" ] || return 1
  pid=$(cat "${pf}")
  [[ "${pid}" =~ ^[0-9]+$ ]] || return 1
  [ -d "/proc/${pid}" ] || return 1
  exe=$(readlink "/proc/${pid}/exe" 2>/dev/null || true)
  exe=${exe% (deleted)}
  want=$(readlink -f "$(bin_of "$1")" 2>/dev/null || true)
  [ -n "${exe}" ] && [ "${exe}" = "${want}" ]
}

# wait_dying NAME: a process that was killed is not gone at once. Its main thread can have released the address space (so `running` says
# no: /proc/PID/exe is unreadable) while another thread still holds files, the agent's journal lock among them; starting the next one
# then fails with "state directory is locked". Wait (bounded) until /proc/PID is gone.
wait_dying() {
  local pf pid i
  pf=$(pidfile "$1")
  [ -f "${pf}" ] || return 0
  pid=$(cat "${pf}")
  [[ "${pid}" =~ ^[0-9]+$ ]] || return 0
  [ -d "/proc/${pid}" ] || return 0
  # Only a process that is on its way out (no readable exe); a live process with another executable is a recycled pid and is left alone.
  [ -z "$(readlink "/proc/${pid}/exe" 2>/dev/null || true)" ] || return 0
  for i in $(seq 1 200); do [ -d "/proc/${pid}" ] || return 0; sleep 0.1; done
  die "${1}: the previous process (pid ${pid}) is still exiting after 20 s"
}

# start NAME ARGS...: detached, minimal environment, output to the component log.
start() {
  local name=$1 bin
  shift
  if running "${name}"; then info "${name} already running (pid $(cat "$(pidfile "${name}")"))"; return 0; fi
  wait_dying "${name}"
  bin=$(bin_of "${name}")
  setsid env -i PATH=/usr/bin:/bin HOME="${LAB}" "${bin}" "$@" >>"$(logfile "${name}")" 2>&1 </dev/null 9>&- &
  echo $! >"$(pidfile "${name}")"
  sleep 0.2
  running "${name}" || { tail -n 20 "$(logfile "${name}")" >&2 || true; die "${name} did not start (log: $(logfile "${name}"))"; }
}

stop_one() {
  local name=$1 pid i
  running "${name}" || { rm -f "$(pidfile "${name}")"; return 0; }
  pid=$(cat "$(pidfile "${name}")")
  kill -TERM "${pid}" 2>/dev/null || true
  for ((i = 0; i < 100; i++)); do
    [ -d "/proc/${pid}" ] || break
    sleep 0.2
  done
  if [ -d "/proc/${pid}" ]; then
    info "${name} did not stop within 20 s; sending SIGKILL"
    kill -KILL "${pid}" 2>/dev/null || true
  fi
  rm -f "$(pidfile "${name}")"
}

agent_names() {
  local f
  for f in "${LAB}"/run/agent-*.pid; do
    [ -e "${f}" ] || continue
    f=${f##*/}
    echo "${f%.pid}"
  done
}

wait_for() { # DESCRIPTION SECONDS COMMAND...
  local what=$1 secs=$2 i
  shift 2
  for ((i = 0; i < secs * 5; i++)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 0.2
  done
  die "timed out waiting for ${what}"
}

# ------------------------------------------------------------------------------------------------------------ PostgreSQL
find_pg_bin() {
  local c
  if [ -z "${PG_BIN}" ]; then
    if c=$(command -v initdb 2>/dev/null); then PG_BIN=$(dirname "${c}"); fi
  fi
  if [ -z "${PG_BIN}" ]; then
    for c in /usr/lib/postgresql/*/bin; do
      [ -x "${c}/initdb" ] && PG_BIN=${c}
    done
  fi
  [ -n "${PG_BIN}" ] || die "no PostgreSQL binaries found: set SAKURAOPS_LAB_PG_BIN or -pg-bin (the directory with initdb, pg_ctl, postgres, psql)"
  for c in initdb pg_ctl postgres psql; do
    [ -x "${PG_BIN}/${c}" ] || die "${PG_BIN}/${c} is missing or not executable"
  done
  [[ "${PG_BIN}" =~ ^/[A-Za-z0-9/._-]+$ ]] || die "-pg-bin may contain only letters, digits and / . _ -"
}

psql_super() { # DATABASE [psql args...]
  local db=$1
  shift
  PGOPTIONS="-c client_min_messages=warning" PGPASSFILE="${LAB}/secrets/pgpass" "${PG_BIN}/psql" -X -q -v ON_ERROR_STOP=1 -h "${LAB}/pg/sock" -U postgres -d "${db}" "$@"
}

pg_running() { "${PG_BIN}/pg_ctl" -D "${LAB}/pg/data" status >/dev/null 2>&1; }

pg_start() {
  if pg_running; then return 0; fi
  # listen_addresses empty = no TCP at all. fsync off: a throwaway lab cluster (a crash means "up" again from scratch).
  local opts="-c listen_addresses= -c unix_socket_directories=${LAB}/pg/sock -c unix_socket_permissions=0700 -c fsync=off -c full_page_writes=off -c max_connections=200"
  if [ "${PG_STAT}" = "1" ]; then opts="${opts} -c shared_preload_libraries=pg_stat_statements"; fi
  setsid "${PG_BIN}/pg_ctl" -D "${LAB}/pg/data" -w -t 60 -o "${opts}" -l "$(logfile postgres)" start >/dev/null 2>&1 </dev/null 9>&- \
    || { tail -n 20 "$(logfile postgres)" >&2 || true; die "PostgreSQL did not start (log: $(logfile postgres))"; }
}

pg_init() {
  mkdir -p "${LAB}/pg/sock"
  chmod 700 "${LAB}/pg" "${LAB}/pg/sock"
  if [ ! -f "${LAB}/pg/data/PG_VERSION" ]; then
    new_secret "${LAB}/secrets/pg_super_password"
    "${PG_BIN}/initdb" -D "${LAB}/pg/data" -U postgres --auth=scram-sha-256 --pwfile="${LAB}/secrets/pg_super_password" -E UTF8 --no-sync >/dev/null
    chmod 700 "${LAB}/pg/data"
  fi
  { printf '*:*:*:postgres:%s\n' "$(cat "${LAB}/secrets/pg_super_password")"; } >"${LAB}/secrets/pgpass"
  chmod 600 "${LAB}/secrets/pgpass"
  pg_start
  if [ "$(psql_super postgres -tAc "SELECT 1 FROM pg_database WHERE datname = '${DB_NAME}'")" != "1" ]; then
    psql_super postgres -c "CREATE DATABASE ${DB_NAME}"
  fi
  if [ "${PG_STAT}" = "1" ]; then psql_super "${DB_NAME}" -c "CREATE EXTENSION IF NOT EXISTS pg_stat_statements" || true; fi
}

# ---------------------------------------------------------------------------------------------------------------- build
build() {
  command -v go >/dev/null 2>&1 || die "go is not in PATH (source the toolchain first)"
  mkdir -p "${LAB}/bin"
  local pair
  for pair in sakuraops-server sakuraops-migrate sakuraops-signer sakuraops-issuer sakuraops-gateway sakuraops-worker sakuraops-enroll sakuraops-agent; do
    (cd "${ROOT}" && go build -trimpath -o "${LAB}/bin/${pair}" "./cmd/${pair}")
  done
  (cd "${ROOT}" && go build -trimpath -o "${LAB}/bin/labctl" ./test/lab/labctl)
}

# ------------------------------------------------------------------------------------------------------------------- up
roles_and_migrate() {
  local r
  for r in migrator app signer issuer gateway worker enroll; do
    new_secret "${LAB}/secrets/${r}_password"
    # DSN: unix socket, no TLS (nothing leaves the host). Rewritten on every run from the password files.
    printf 'postgres://sakuraops_%s:%s@/%s?host=%s&sslmode=disable\n' "${r}" "$(cat "${LAB}/secrets/${r}_password")" "${DB_NAME}" "${LAB}/pg/sock" >"${LAB}/secrets/${r}_database_url"
    chmod 600 "${LAB}/secrets/${r}_database_url"
  done
  SAKURAOPS_MIGRATOR_PASSWORD_FILE="${LAB}/secrets/migrator_password" SAKURAOPS_APP_PASSWORD_FILE="${LAB}/secrets/app_password" \
    SAKURAOPS_SIGNER_PASSWORD_FILE="${LAB}/secrets/signer_password" SAKURAOPS_ISSUER_PASSWORD_FILE="${LAB}/secrets/issuer_password" \
    SAKURAOPS_GATEWAY_PASSWORD_FILE="${LAB}/secrets/gateway_password" SAKURAOPS_WORKER_PASSWORD_FILE="${LAB}/secrets/worker_password" \
    SAKURAOPS_ENROLL_PASSWORD_FILE="${LAB}/secrets/enroll_password" \
    psql_super "${DB_NAME}" -f "${ROOT}/db/bootstrap/roles.sql"
  "${LAB}/bin/sakuraops-migrate" -database-url-file "${LAB}/secrets/migrator_database_url" up >>"$(logfile migrate)" 2>&1 \
    || { tail -n 20 "$(logfile migrate)" >&2; die "migration failed (log: $(logfile migrate))"; }
}

crypto_material() {
  if [ ! -f "${LAB}/signer/signer.key" ]; then
    mkdir -p "${LAB}/signer"
    chmod 700 "${LAB}/signer"
    "${LAB}/bin/sakuraops-signer" keygen -out "${LAB}/signer/signer.key" >"${LAB}/signer/pubkey.txt"
  fi
  if [ ! -f "${LAB}/issuer/ca.key" ]; then
    "${LAB}/bin/sakuraops-issuer" init-ca -out-dir "${LAB}/issuer" -name "SakuraOps lab agent CA" >/dev/null
  fi
  if [ ! -f "${LAB}/enroll-tls/server.key" ]; then
    # The enrollment process's listener has its own certificate (never the gateway's); the agent pins server-ca.crt.
    "${LAB}/bin/sakuraops-gateway" init-tls -out-dir "${LAB}/enroll-tls" -name "enroll.lab.test,127.0.0.1" -valid-days 30 >/dev/null
  fi
  if [ ! -f "${LAB}/gateway-tls/server.key" ]; then
    "${LAB}/bin/sakuraops-gateway" init-tls -out-dir "${LAB}/gateway-tls" -name "${GW_NAME},127.0.0.1" -valid-days 30 >/dev/null
  fi
}

# launch NAME: start one component with its fixed lab arguments (also used by `start NAME`).
launch() {
  local uid
  uid=$(id -u)
  case "$1" in
    signer)
      start signer serve -key "${LAB}/signer/signer.key" -database-url-file "${LAB}/secrets/signer_database_url" -socket "${LAB}/run/signer.sock" -allowed-uid "${uid}" -simulator lab
      wait_for "the signer socket" 30 test -S "${LAB}/run/signer.sock" ;;
    issuer)
      start issuer serve -ca-dir "${LAB}/issuer" -database-url-file "${LAB}/secrets/issuer_database_url" -socket "${LAB}/run/issuer.sock" -allowed-uid "${uid}" -direct-uid "${uid}"
      wait_for "the issuer socket" 30 test -S "${LAB}/run/issuer.sock" ;;
    gateway)
      start gateway serve -listen "127.0.0.1:${GW_PORT}" -tls-cert "${LAB}/gateway-tls/server.crt" -tls-key "${LAB}/gateway-tls/server.key" \
        -client-ca "${LAB}/issuer/ca.crt" -database-url-file "${LAB}/secrets/gateway_database_url" -instance-id lab-gateway-1 -heartbeat-interval 5s -simulator lab
      wait_for "the gateway" 30 port_in_use "${GW_PORT}" ;;
    worker)
      start worker run -database-url-file "${LAB}/secrets/worker_database_url" -signer-socket "${LAB}/run/signer.sock" -instance-id lab-worker-1 -concurrency 8 -poll 1s -simulator lab ;;
    enroll)
      # The separate enrollment process (issue #99): its own database role, the issuer socket, its own TLS certificate. Its uid is the
      # issuer's -allowed-uid in this lab (everything runs as the invoking user).
      start enroll serve -listen "127.0.0.1:${ENROLL_PORT}" -tls-cert-file "${LAB}/enroll-tls/server.crt" -tls-key-file "${LAB}/enroll-tls/server.key" \
        -database-url-file "${LAB}/secrets/enroll_database_url" -issuer-socket "${LAB}/run/issuer.sock"
      wait_for "the enrollment listener" 30 port_in_use "${ENROLL_PORT}" ;;
    hub)
      start hub -listen "127.0.0.1:${HUB_PORT}" -public-origin "http://127.0.0.1:${HUB_PORT}" -insecure-dev-cookies -database-url-file "${LAB}/secrets/app_database_url" \
        -simulator lab
      wait_for "the hub" 30 curl -fsS "http://127.0.0.1:${HUB_PORT}/readyz" ;;
    agent-*)
      local cfg
      cfg="${LAB}/agents/${1#agent-}/agent.json"
      [ -f "${cfg}" ] || die "no configuration ${cfg}"
      start "$1" run -config "${cfg}" ;;
    postgres) pg_start ;;
    *) die "unknown component $1" ;;
  esac
}

start_core() {
  local c
  for c in signer issuer gateway worker enroll hub; do launch "${c}"; done
}

bootstrap_admin() {
  [ -s "${LAB}/secrets/admin_password" ] && return 0
  new_secret "${LAB}/secrets/admin_password"
  local rc=0
  "${LAB}/bin/sakuraops-server" admin bootstrap -database-url-file "${LAB}/secrets/app_database_url" -username "${ADMIN_USER}" \
    -password-file "${LAB}/secrets/admin_password" >>"$(logfile admin)" 2>&1 || rc=$?
  if [ "${rc}" -ne 0 ]; then
    rm -f "${LAB}/secrets/admin_password"
    die "admin bootstrap failed with ${rc} (an administrator may exist already from an earlier lab; use down -purge). Log: $(logfile admin)"
  fi
}

# issue_and_start: certificate per agent through the REAL issuer socket (keygen-csr on the agent side, issuer request), then
# the agent process. Existing certificates are kept (the issuer refuses to certify a key twice).
issue_and_start() {
  local alias agent_id cfg cert
  while IFS=$'\t' read -r alias agent_id cfg cert; do
    [ -n "${alias}" ] || continue
    if [ ! -f "${cert}" ]; then
      AGENT_BIN="${LAB}/bin/sakuraops-agent" ISSUER_BIN="${LAB}/bin/sakuraops-issuer" \
        "${ROOT}/scripts/lab-issue-agent-cert.sh" "${cfg}" "${LAB}/run/issuer.sock" "${agent_id}" "${cert}" >>"$(logfile issue)" 2>&1 \
        || { tail -n 20 "$(logfile issue)" >&2; die "certificate for ${alias} failed (log: $(logfile issue))"; }
    fi
    launch "agent-${alias}"
  done < <("${LAB}/bin/labctl" agents -dir "${LAB}")
}

cmd_up() {
  parse_opts "$@"
  [ "${#ARGS[@]}" -eq 0 ] || usage
  validate_dir
  mkdir -p "${LAB}"
  chmod 700 "${LAB}"
  mkdir -p "${LAB}/secrets" "${LAB}/run" "${LAB}/logs" "${LAB}/agents"
  chmod 700 "${LAB}/secrets" "${LAB}/run" "${LAB}/logs" "${LAB}/agents"
  exec 9>"${LAB}/.lock"
  command -v flock >/dev/null 2>&1 && { flock -n 9 || die "another lab command is running on ${LAB}"; }
  touch "${LAB}/.sakuraops-lab"

  : "${AGENTS:=$(env_get AGENTS)}"
  : "${AGENTS:=2}"
  : "${HUB_PORT:=$(env_get HUB_PORT)}"
  : "${HUB_PORT:=18480}"
  : "${GW_PORT:=$(env_get GW_PORT)}"
  : "${GW_PORT:=18443}"
  : "${ENROLL_PORT:=$(env_get ENROLL_PORT)}"
  : "${ENROLL_PORT:=18444}"
  [[ "${AGENTS}" =~ ^[0-9]+$ ]] && [ "${AGENTS}" -le 20 ] || die "-agents must be a number from 0 to 20 (use the lab test's simulated fleet for more)"
  validate_port "-hub-port" "${HUB_PORT}"
  validate_port "-gateway-port" "${GW_PORT}"
  validate_port "-enroll-port" "${ENROLL_PORT}"
  [ "${ENROLL_PORT}" != "${HUB_PORT}" ] && [ "${ENROLL_PORT}" != "${GW_PORT}" ] || die "the enrollment listener needs its own port"
  [ "${HUB_PORT}" != "${GW_PORT}" ] || die "the hub and the gateway need different ports"
  : "${PG_BIN:=$(env_get PG_BIN)}"
  find_pg_bin
  PG_STAT=0
  [ -f "${PG_BIN}/../lib/pg_stat_statements.so" ] && PG_STAT=1

  # Anything already running keeps its port; a port that is taken by something else is refused.
  running hub || need_free_port "${HUB_PORT}" "-hub-port"
  running enroll || need_free_port "${ENROLL_PORT}" "-enroll-port"
  running gateway || need_free_port "${GW_PORT}" "-gateway-port"

  fail() {
    local rc=$?
    trap - ERR
    echo "lab: up failed (exit ${rc}); stopping what was started. Logs: ${LAB}/logs" >&2
    stop_all
    exit "${rc}"
  }
  trap fail ERR

  write_env
  [ "${NO_BUILD}" -eq 1 ] && [ -x "${LAB}/bin/sakuraops-server" ] || build
  pg_init
  roles_and_migrate
  crypto_material
  start_core
  bootstrap_admin
  "${LAB}/bin/labctl" seed -dir "${LAB}"
  # LAB ONLY, replaced by enrollment in P08: there is no API path from 'pending' to 'active' before enrollment exists, so the
  # lab marks its own fictional hosts active as the database owner (the superuser of this throwaway cluster).
  psql_super "${DB_NAME}" -c "UPDATE sakuraops.hosts SET state = 'active', policy_rev = policy_rev + 1 WHERE alias LIKE 'lab-sim-%' AND state = 'pending'"
  issue_and_start
  "${LAB}/bin/labctl" wait-online -dir "${LAB}" -timeout 60s
  trap - ERR
  print_summary
}

print_summary() {
  local n pids=""
  for n in "${COMPONENTS[@]}"; do
    if [ "${n}" = postgres ]; then
      pids="${pids} postgres=$(head -n1 "${LAB}/pg/data/postmaster.pid" 2>/dev/null || echo '?')"
    else
      pids="${pids} ${n}=$(cat "$(pidfile "${n}")" 2>/dev/null || echo '?')"
    fi
  done
  for n in $(agent_names); do pids="${pids} ${n}=$(cat "$(pidfile "${n}")")"; done
  cat <<EOF
lab is up
  hub URL        http://127.0.0.1:${HUB_PORT}   (loopback only; reach it from another machine with an SSH tunnel, docs/dev/lab.md)
  admin          ${ADMIN_USER}   password file ${LAB}/secrets/admin_password (0600, never printed)
  operator       lab-operator    password file ${LAB}/secrets/operator_password
  gateway        127.0.0.1:${GW_PORT} (mTLS, TLS 1.3)
  real agents    ${AGENTS} (hosts lab-sim-01...)
  pids          ${pids}
  logs           ${LAB}/logs/<component>.log   (scripts/lab.sh logs COMPONENT)
  next           scripts/lab.sh smoke -dir ${LAB}   |   scripts/lab.sh down -dir ${LAB}
EOF
}

# ---------------------------------------------------------------------------------------------------------------- others
stop_all() {
  local n
  for n in $(agent_names); do stop_one "${n}"; done
  stop_one hub
  stop_one enroll
  stop_one worker
  stop_one gateway
  stop_one issuer
  stop_one signer
  if [ -f "${LAB}/pg/data/PG_VERSION" ] && [ -n "${PG_BIN}" ] && pg_running; then
    "${PG_BIN}/pg_ctl" -D "${LAB}/pg/data" -m fast -w -t 60 stop >/dev/null 2>&1 || "${PG_BIN}/pg_ctl" -D "${LAB}/pg/data" -m immediate -w stop >/dev/null 2>&1 || true
  fi
}

load_existing() {
  validate_dir
  [ -f "${LAB}/lab.env" ] || die "no lab in ${LAB} (scripts/lab.sh up first)"
  HUB_PORT=$(env_get HUB_PORT)
  GW_PORT=$(env_get GW_PORT)
  PG_BIN=$(env_get PG_BIN)
  AGENTS=$(env_get AGENTS)
  PG_STAT=$(env_get PG_STAT)
}

cmd_status() {
  parse_opts "$@"
  [ "${#ARGS[@]}" -eq 0 ] || usage
  load_existing
  local n bad=0 pid
  for n in "${COMPONENTS[@]}" $(agent_names); do
    if [ "${n}" = postgres ]; then
      if pg_running; then echo "postgres   up   pid $(head -n1 "${LAB}/pg/data/postmaster.pid")  (unix socket only)"; else echo "postgres   DOWN"; bad=1; fi
    elif running "${n}"; then
      pid=$(cat "$(pidfile "${n}")")
      echo "${n}   up   pid ${pid}  uid $(awk '/^Uid:/{print $2}' "/proc/${pid}/status")"
    else
      echo "${n}   DOWN"
      bad=1
    fi
  done
  echo "hub URL http://127.0.0.1:${HUB_PORT}   gateway 127.0.0.1:${GW_PORT}"
  return "${bad}"
}

cmd_logs() {
  parse_opts "$@"
  [ "${#ARGS[@]}" -eq 1 ] || usage
  load_existing
  local c=${ARGS[0]}
  [[ "${c}" =~ ^[a-z0-9-]+$ ]] || die "bad component name"
  [ -f "$(logfile "${c}")" ] || die "no log for ${c} (components: ${COMPONENTS[*]} migrate issue admin agent-<alias>)"
  if [ "${FOLLOW}" -eq 1 ]; then tail -n 100 -f "$(logfile "${c}")"; else tail -n 100 "$(logfile "${c}")"; fi
}

# component_ctl stop|kill|start NAME: fault injection and restarts of ONE component (the lab test uses them).
cmd_component() {
  local verb=$1
  shift
  parse_opts "$@"
  [ "${#ARGS[@]}" -eq 1 ] || usage
  load_existing
  local c=${ARGS[0]} pid
  [[ "${c}" =~ ^[a-z0-9-]+$ ]] || die "bad component name"
  case "${verb}" in
    stop) stop_one "${c}" ;;
    start) launch "${c}" ;;
    kill)
      running "${c}" || die "${c} is not running"
      pid=$(cat "$(pidfile "${c}")")
      kill -KILL "${pid}"
      for _ in $(seq 1 50); do [ -d "/proc/${pid}" ] || break; sleep 0.1; done
      rm -f "$(pidfile "${c}")" ;;
    *) usage ;;
  esac
}

cmd_smoke() {
  parse_opts "$@"
  [ "${#ARGS[@]}" -eq 0 ] || usage
  load_existing
  exec "${LAB}/bin/labctl" smoke -dir "${LAB}"
}

cmd_down() {
  parse_opts "$@"
  [ "${#ARGS[@]}" -eq 0 ] || usage
  validate_dir
  [ -f "${LAB}/lab.env" ] || die "no lab in ${LAB}"
  PG_BIN=$(env_get PG_BIN)
  stop_all
  info "stopped"
  if [ "${PURGE}" -eq 1 ]; then
    # Only a directory this script created (marker file) is removed, and only its own tree.
    [ -f "${LAB}/.sakuraops-lab" ] || die "refusing to purge ${LAB}: no .sakuraops-lab marker"
    rm -rf -- "${LAB}"
    info "purged ${LAB}"
  else
    info "data kept in ${LAB} (down -purge deletes it)"
  fi
}

[ "$#" -ge 1 ] || usage
sub=$1
shift
PG_STAT=0
case "${sub}" in
  up) cmd_up "$@" ;;
  status) cmd_status "$@" ;;
  logs) cmd_logs "$@" ;;
  smoke) cmd_smoke "$@" ;;
  down) cmd_down "$@" ;;
  stop|start|kill) cmd_component "${sub}" "$@" ;;
  *) usage ;;
esac
