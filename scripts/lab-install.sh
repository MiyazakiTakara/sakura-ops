#!/usr/bin/env bash
# Install, update, backup and non-destructive restore of the LAB Compose deployment (deployment/compose/compose.lab.yaml,
# docs/dev/lab-deploy.md, part B of #105). LAB ONLY. It never changes a firewall, never installs a package, never deletes a volume,
# a backup or a secret, and never exposes anything: it only runs docker compose on this machine.
#
#   scripts/lab-install.sh preflight
#   scripts/lab-install.sh install
#   scripts/lab-install.sh backup  --backup-dir DIR
#   scripts/lab-install.sh update  --backup-dir DIR
#   scripts/lab-install.sh restore --from BACKUP --project NAME [--tag local|previous]
#
# Environment: SAKURAOPS_LAB_SECRETS_DIR (required: the directory made by scripts/lab-secrets.sh), and optionally the variables of
# compose.lab.yaml (SAKURAOPS_LAB_PUBLIC_ORIGIN, SAKURAOPS_LAB_PUBLIC_HOST, SAKURAOPS_LAB_FRONT_BIND, SAKURAOPS_LAB_FRONT_PORT,
# SAKURAOPS_LAB_GATEWAY_BIND, SAKURAOPS_LAB_GATEWAY_PORT, SAKURAOPS_LAB_TAG). Run it as the user who runs docker compose (no sudo).
#
# - preflight: Docker Engine >= 28.0, Compose >= 2.24, no rootless Docker, no userns-remap, no host user or group with an id in 10001-10011,
#   the secrets directory 0700 with exactly the expected files, each 0400 and owned by its service uid, the bind variables sane.
# - install: preflight, build the images (their bases are pinned by digest in the Dockerfiles), start, wait until healthy. Repeatable.
# - backup: pg_dump (custom format, schema sakuraops) as the admin role into DIR/<timestamp>/db.dump (0600), a tar of the signer and issuer
#   runtime volumes (they hold sockets, no data; copied so that the procedure covers them), a manifest with the schema version, the image ids
#   and the sha256 of every file. DIR must be outside the repository (0700).
# - update: preflight, mandatory backup, tag the running images "previous", build, run the bootstrap and the migrations FIRST (forward-only),
#   then bring the stack up and wait until healthy. Prints the backup and the rollback command.
# - restore: into a NEW project with a NEW database volume (it refuses a project that already has one): bootstrap, pg_restore, start.
#   The current stack and its volumes are not touched. Rollback is `restore --tag previous` of a backup made before the update.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
compose_file="${root}/deployment/compose/compose.lab.yaml"
min_engine="28.0"
min_compose="2.24"
default_project="sakuraops-lab"

die() { echo "lab-install: $*" >&2; exit 1; }
note() { echo "lab-install: $*"; }

# secret file -> owner uid; the same table as scripts/lab-secrets.sh (a test compares the two).
declare -A secret_owner=(
  [postgres_password]=10001 [postgres_pgpass]=10001 [migrator_password]=10001 [app_password]=10001 [signer_password]=10001
  [issuer_password]=10001 [gateway_password]=10001 [worker_password]=10001
  [migrator_database_url]=10007 [app_database_url]=10002 [signer_database_url]=10004 [issuer_database_url]=10006
  [gateway_database_url]=10005 [worker_database_url]=10003 [signer_key]=10004 [issuer_ca_key]=10006 [issuer_ca_crt]=10006
  [gateway_tls_key]=10005 [gateway_tls_crt]=10005 [gateway_client_ca]=10005 [front_tls_crt]=10009 [front_tls_key]=10009)

version_ge() { # have want
  [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]
}

project=""
tag="${SAKURAOPS_LAB_TAG:-local}"
compose() {
  local -a base=(docker compose -f "${compose_file}")
  if [[ -n "${project}" ]]; then base+=(-p "${project}"); fi
  "${base[@]}" "$@"
}
proj_name() { echo "${project:-${default_project}}"; }

problems=0
problem() { echo "preflight: $*" >&2; problems=$((problems + 1)); }

cmd_preflight() {
  local v info f owner mode n listed ip origin host
  problems=0
  command -v docker >/dev/null || die "docker is not installed or not in PATH"
  v="$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)"
  if [[ -z "${v}" ]]; then problem "cannot talk to the Docker daemon (is this user allowed to use docker?)"; elif ! version_ge "${v}" "${min_engine}"; then problem "Docker Engine ${v} is older than ${min_engine} (moby#45610: loopback-published ports reachable from the L2 segment)"; else note "Docker Engine ${v}"; fi
  v="$(docker compose version --short 2>/dev/null || true)"
  if [[ -z "${v}" ]]; then problem "the Docker Compose plugin is missing"; elif ! version_ge "${v#v}" "${min_compose}"; then problem "Docker Compose ${v} is older than ${min_compose}"; else note "Docker Compose ${v}"; fi
  info="$(docker info --format '{{json .SecurityOptions}}' 2>/dev/null || true)"
  if [[ "${info}" == *rootless* ]]; then problem "rootless Docker is not supported (secret file owners would not match the container uids)"; fi
  if [[ "${info}" == *userns* ]]; then problem "userns-remap is not supported (secret file owners would not match the container uids)"; fi
  n="$(getent passwd | awk -F: '$3 >= 10001 && $3 <= 10011 {print $1}' | tr '\n' ' ')"
  if [[ -n "${n}" ]]; then problem "host users with an id in 10001-10011 exist (${n% }); they would read that service's secret files"; fi
  n="$(getent group | awk -F: '$3 >= 10001 && $3 <= 10011 {print $1}' | tr '\n' ' ')"
  if [[ -n "${n}" ]]; then problem "host groups with an id in 10001-10011 exist (${n% })"; fi

  local secdir="${SAKURAOPS_LAB_SECRETS_DIR:-}"
  if [[ -z "${secdir}" || "${secdir}" != /* || ! -d "${secdir}" ]]; then
    problem "SAKURAOPS_LAB_SECRETS_DIR must name the existing directory made by scripts/lab-secrets.sh (absolute path)"
  else
    case "$(cd "${secdir}" && pwd -P)/" in "${root}/"*) problem "the secrets directory is inside the repository" ;; *) ;; esac
    mode="$(stat -c %a "${secdir}")"
    if [[ "${mode}" != 700 ]]; then problem "${secdir} has mode ${mode}, want 700"; fi
    if [[ "$(stat -c %u "${secdir}")" != "$(id -u)" && "$(id -u)" != 0 ]]; then problem "${secdir} is not owned by the current user (the user who ran sudo scripts/lab-secrets.sh)"; fi
    for f in "${!secret_owner[@]}"; do
      if [[ ! -f "${secdir}/${f}" || -L "${secdir}/${f}" ]]; then problem "missing secret file ${f}"; continue; fi
      mode="$(stat -c %a "${secdir}/${f}")"
      owner="$(stat -c %u "${secdir}/${f}")"
      if [[ "${mode}" != 400 ]]; then problem "${f} has mode ${mode}, want 400"; fi
      if [[ "${owner}" != "${secret_owner[${f}]}" ]]; then problem "${f} is owned by uid ${owner}, want ${secret_owner[${f}]}"; fi
      if [[ ! -s "${secdir}/${f}" ]]; then problem "${f} is empty"; fi
    done
    listed="$(find "${secdir}" -mindepth 1 -maxdepth 1 ! -name public -printf '%f\n' | sort | tr '\n' ' ')"
    for f in ${listed}; do
      if [[ -z "${secret_owner[${f}]:-}" ]]; then problem "unexpected file ${f} in the secrets directory"; fi
    done
  fi

  # Addresses: loopback unless the owner opts in with ONE explicit IPv4 address; never a wildcard.
  for v in SAKURAOPS_LAB_FRONT_BIND SAKURAOPS_LAB_GATEWAY_BIND; do
    ip="${!v:-127.0.0.1}"
    if [[ ! "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || "${ip}" == 0.0.0.0 ]]; then
      problem "${v}=${ip}: must be one IPv4 address of this machine, never a wildcard"
    elif [[ "${ip}" != 127.* ]]; then
      note "LAN opt-in: ${v}=${ip} (documented in docs/dev/lab-deploy.md; no firewall is changed by this script)"
    fi
  done
  origin="${SAKURAOPS_LAB_PUBLIC_ORIGIN:-https://127.0.0.1:9443}"
  host="${SAKURAOPS_LAB_PUBLIC_HOST:-127.0.0.1:9443}"
  if [[ ! "${origin}" =~ ^https://[a-z0-9.-]+(:[0-9]+)?$ ]]; then problem "SAKURAOPS_LAB_PUBLIC_ORIGIN=${origin}: must be https://host[:port], lower case, no path"; fi
  if [[ "${origin#https://}" != "${host}" ]]; then problem "SAKURAOPS_LAB_PUBLIC_HOST (${host}) must equal the host[:port] of SAKURAOPS_LAB_PUBLIC_ORIGIN (${origin#https://})"; fi
  if [[ "${SAKURAOPS_LAB_FRONT_BIND:-127.0.0.1}" != 127.* && -z "${SAKURAOPS_LAB_PUBLIC_ORIGIN:-}" ]]; then
    problem "SAKURAOPS_LAB_FRONT_BIND is not loopback: set SAKURAOPS_LAB_PUBLIC_ORIGIN and SAKURAOPS_LAB_PUBLIC_HOST to the https name the browsers use (the certificate must cover it)"
  fi
  if [[ "${problems}" != 0 ]]; then die "preflight failed with ${problems} problem(s); nothing was changed"; fi
  note "preflight passed"
}

wait_healthy() {
  local s state bad=0
  for s in postgres hub front signer issuer gateway worker; do
    state="$(docker inspect --format '{{.State.Status}} {{.State.Health.Status}}' "$(compose ps -a -q "${s}")" 2>/dev/null || true)"
    if [[ "${state}" != "running healthy" ]]; then echo "lab-install: ${s}: '${state}'" >&2; bad=1; fi
  done
  if [[ "${bad}" != 0 ]]; then return 1; fi
  note "all long-running services are healthy"
}

cmd_install() {
  cmd_preflight
  compose build
  compose up -d --wait --wait-timeout 300
  wait_healthy || die "the stack did not become healthy; see: docker compose -f ${compose_file} ps / logs"
  note "installed. UI: ${SAKURAOPS_LAB_PUBLIC_ORIGIN:-https://127.0.0.1:9443}  Next: create the first administrator with scripts/lab-bootstrap-admin.sh"
}

# --- backup ---
sha() { sha256sum "$1" | awk '{print $1}'; }

# do_backup ROOT -> prints the new backup directory on stdout (everything else on stderr).
do_backup() {
  local broot="$1" stamp b v vu ver
  [[ -n "${broot}" && "${broot}" == /* ]] || die "--backup-dir must be an absolute path"
  [[ -d "$(dirname "${broot}")" ]] || die "the parent of ${broot} does not exist"
  case "$(cd "$(dirname "${broot}")" && pwd -P)/" in "${root}/"*) die "the backup directory must be outside the repository" ;; *) ;; esac
  if [[ ! -e "${broot}" ]]; then mkdir -m 0700 -- "${broot}"; fi
  [[ -d "${broot}" && ! -L "${broot}" && "$(stat -c %a "${broot}")" == 700 ]] || die "${broot} must be a real directory with mode 700"
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  b="${broot}/${stamp}"
  mkdir -m 0700 -- "${b}"
  (
    umask 077
    compose exec -T postgres pg_dump --format=custom --schema=sakuraops --no-password -U sakuraops_admin -d sakuraops >"${b}/db.dump"
  ) || { rm -rf -- "${b}"; die "pg_dump failed; the partial backup was removed (is the stack running?)"; }
  chmod 0600 "${b}/db.dump"
  [[ -s "${b}/db.dump" ]] || { rm -rf -- "${b}"; die "the dump is empty"; }
  compose exec -T postgres pg_restore --list <"${b}/db.dump" >/dev/null || { rm -rf -- "${b}"; die "the dump cannot be read back (pg_restore --list failed)"; }
  local -A vol_user=([signer_run]=10004:10010 [issuer_run]=10006:10011)
  for v in signer_run issuer_run; do
    vu="${vol_user[${v}]}"
    (
      umask 077
      docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges --user "${vu}" \
        -v "$(proj_name)_${v}:/v:ro" --entrypoint tar "sakuraops-lab-postgres:${tag}" -C /v -cf - . >"${b}/${v}.tar" 2>/dev/null
    ) || { rm -rf -- "${b}"; die "could not copy the volume ${v}"; }
    chmod 0600 "${b}/${v}.tar"
  done
  ver="$(compose exec -T postgres psql -X -A -t -U sakuraops_admin -d sakuraops -c 'select max(version_id) from sakuraops.goose_db_version' | tr -d '[:space:]')"
  {
    echo "created_utc=${stamp}"
    echo "project=$(proj_name)"
    echo "schema_version=${ver}"
    for v in hub migrate signer issuer gateway worker front postgres; do
      echo "image_${v}=$(docker image inspect --format '{{.Id}}' "sakuraops-lab-${v}:${tag}" 2>/dev/null || echo none)"
    done
    for f in db.dump signer_run.tar issuer_run.tar; do echo "sha256_${f}=$(sha "${b}/${f}")"; done
  } >"${b}/manifest.txt"
  chmod 0600 "${b}/manifest.txt"
  echo "${b}"
}

parse_backup_dir() {
  local d=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --backup-dir) [[ $# -ge 2 ]] || die "--backup-dir needs a value"; d="$2"; shift 2 ;;
      *) die "unknown argument $1" ;;
    esac
  done
  d="${d:-${SAKURAOPS_LAB_BACKUP_DIR:-}}"
  [[ -n "${d}" ]] || die "give --backup-dir DIR (outside the repository) or set SAKURAOPS_LAB_BACKUP_DIR"
  echo "${d}"
}

cmd_backup() {
  local d b
  d="$(parse_backup_dir "$@")"
  b="$(do_backup "${d}")"
  note "backup written to ${b} (db.dump, volume tars and manifest.txt, mode 0600). The secrets directory is NOT in it: copy it yourself, the signer and CA keys cannot be recreated."
}

cmd_update() {
  local d b svc
  d="$(parse_backup_dir "$@")"
  cmd_preflight
  wait_healthy || die "the running stack is not healthy; refusing to update it"
  b="$(do_backup "${d}")"
  note "backup before the update: ${b}"
  # Keep the running images reachable as ':previous' for a rollback (the previous generation is replaced, no data is touched).
  for svc in hub migrate signer issuer gateway worker front postgres; do
    if docker image inspect "sakuraops-lab-${svc}:local" >/dev/null 2>&1; then docker tag "sakuraops-lab-${svc}:local" "sakuraops-lab-${svc}:previous"; fi
  done
  compose build
  # Forward-only: roles first, then the migrations, as one-shots, before any service is touched. A failure stops here with the old services running.
  compose up -d --wait --wait-timeout 300 postgres
  compose run --rm --no-deps db-bootstrap || die "the role bootstrap failed; the services were not touched. Backup: ${b}"
  compose run --rm --no-deps migrate || die "the migration failed; the services were not touched. Backup: ${b}. Roll back with: $0 restore --from ${b} --project NEWNAME --tag previous"
  compose up -d --wait --wait-timeout 300
  wait_healthy || die "the updated stack is not healthy. Backup: ${b}. Roll back with: $0 restore --from ${b} --project NEWNAME --tag previous"
  note "updated and healthy. Backup: ${b}. Rollback (non-destructive, into a new project): $0 restore --from ${b} --project NEWNAME --tag previous"
}

cmd_restore() {
  local from="" name="" b
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --from) [[ $# -ge 2 ]] || die "--from needs a value"; from="$2"; shift 2 ;;
      --project) [[ $# -ge 2 ]] || die "--project needs a value"; name="$2"; shift 2 ;;
      --tag) [[ $# -ge 2 ]] || die "--tag needs a value"; tag="$2"; shift 2 ;;
      *) die "unknown argument $1" ;;
    esac
  done
  [[ -n "${from}" && -n "${name}" ]] || die "usage: restore --from BACKUP --project NAME [--tag local|previous]"
  [[ "${name}" =~ ^[a-z][a-z0-9-]{2,40}$ ]] || die "--project must be 3-41 characters: lower-case letters, digits and '-', starting with a letter"
  [[ "${tag}" == local || "${tag}" == previous ]] || die "--tag must be local or previous"
  [[ -d "${from}" && -s "${from}/db.dump" && -s "${from}/manifest.txt" ]] || die "${from} is not a backup directory (db.dump and manifest.txt)"
  [[ "$(sha "${from}/db.dump")" == "$(sed -n 's/^sha256_db.dump=//p' "${from}/manifest.txt")" ]] || die "db.dump does not match the sha256 in manifest.txt: refusing to restore"
  if docker volume inspect "${name}_pgdata" >/dev/null 2>&1; then die "the project ${name} already has a database volume (${name}_pgdata); restore never overwrites data: choose a new --project name"; fi
  cmd_preflight
  for b in hub migrate signer issuer gateway worker front postgres; do
    docker image inspect "sakuraops-lab-${b}:${tag}" >/dev/null 2>&1 || die "image sakuraops-lab-${b}:${tag} does not exist on this machine (no image is built or pulled by restore)"
  done
  project="${name}"
  export SAKURAOPS_LAB_TAG="${tag}"
  note "restoring ${from} into the NEW project ${name} with images tagged ${tag}; the current stack is not touched"
  compose up -d --no-build --wait --wait-timeout 300 postgres
  compose run --rm --no-deps db-bootstrap
  compose exec -T postgres pg_restore --clean --if-exists --exit-on-error --no-password -U sakuraops_admin -d sakuraops <"${from}/db.dump"
  compose up -d --no-build --wait --wait-timeout 300
  wait_healthy || die "the restored stack is not healthy; it was left running for inspection (docker compose -p ${name} ps/logs). Nothing was deleted."
  note "restored into project ${name}. The old stack and its volumes are untouched; stop it yourself (docker compose down, never -v) when you are satisfied."
}

sub="${1:-}"
if [[ $# -gt 0 ]]; then shift; fi
case "${sub}" in
  preflight) cmd_preflight ;;
  install) cmd_install ;;
  backup) cmd_backup "$@" ;;
  update) cmd_update "$@" ;;
  restore) cmd_restore "$@" ;;
  *) echo "usage: lab-install.sh preflight | install | backup --backup-dir DIR | update --backup-dir DIR | restore --from BACKUP --project NAME [--tag local|previous]" >&2; exit 2 ;;
esac
