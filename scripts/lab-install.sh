#!/usr/bin/env bash
# Build, install, verify, update, back up and non-destructively restore the LAB Compose deployment (deployment/compose/compose.lab.yaml,
# docs/dev/lab-deploy.md, #105). LAB ONLY. It never changes a firewall, never installs a package, never deletes a volume, an image, a
# backup, a manifest or a secret, and never exposes anything: it only runs git and docker compose on this machine.
#
# THIS SCRIPT IS THE ONLY SUPPORTED WAY to build, start, update or restore the stack: the checks of the working tree, the bind addresses, the
# ports, the public origin, the secret files and the release manifest live here, and running `docker compose up` by hand skips all of them
# (the compose file refuses to render without SAKURAOPS_LAB_TAG for that reason).
#
#   scripts/lab-install.sh preflight
#   scripts/lab-install.sh build   [--expect-sha SHA]
#   scripts/lab-install.sh install [--expect-sha SHA]
#   scripts/lab-install.sh verify  [--manifest-sha256 HASH]
#   scripts/lab-install.sh backup  --backup-dir DIR
#   scripts/lab-install.sh update  --backup-dir DIR [--expect-sha SHA]
#   scripts/lab-install.sh restore --from BACKUP --project NAME --release SHA12 [--manifest-sha256 HASH]
#   scripts/lab-install.sh restore --from BACKUP --project NAME --tag TAG        (backups made before release manifests existed)
#
# Every command takes --state-dir DIR (or SAKURAOPS_LAB_STATE_DIR): the directory OUTSIDE the repository (0700) that holds the release
# manifests lab-release.<sha12>.json (0600), the index lab-release.sha256 and the pointer file "current". SAKURAOPS_LAB_SECRETS_DIR (the
# directory made by scripts/lab-secrets.sh) is required for everything that starts or checks the stack. The variables of compose.lab.yaml
# (SAKURAOPS_LAB_PUBLIC_ORIGIN, _PUBLIC_HOST, _FRONT_BIND, _FRONT_PORT, _GATEWAY_BIND, _GATEWAY_PORT, _ENROLL_BIND, _ENROLL_PORT,
# _FRONT_HUB_PREFIX) are honoured. SAKURAOPS_LAB_TAG is set by this script from the release; do not set it yourself.
# Run it as the user who runs docker compose (no sudo).
#
# RELEASE MODEL (docs/dev/lab-deploy.md): images are built locally from the checked-out commit; the working tree must be clean (git status
# --porcelain empty). Every service image is tagged sakuraops-lab-<service>:<git-sha-12>. After the build the script writes the manifest
# lab-release.<sha12>.json (git sha, build time, Go version, base-image digests, per service the image ID sha256:... and the tag), records
# its sha256 in the index and prints it: store that value OFF this VM. The stack is started with the manifest's tags and the image ID of every
# container is compared with the manifest; on any difference the stack is STOPPED (never removed) and the script refuses. An on-VM
# manifest protects against accidental change only: root or the docker group can change the images and the manifest together. The manifest
# is NOT signed (signing with the LAB key is a pending owner decision).
#
# - preflight: Docker Engine >= 28.0, Compose >= 2.24, no rootless Docker, no userns-remap, no host user or group with an id in 10001-10011,
#   the secrets directory 0700 with exactly the expected files, each 0400 and owned by its service uid, the bind variables sane, the state
#   directory sane and (when a release is current) its manifest file intact.
# - build: refuse a dirty tree, build the images with the sha tag, write the manifest. An existing manifest for the same sha is never rewritten:
#   its images must still exist with the recorded IDs, then they are reused (a rebuild would produce different IDs).
# - install: preflight, build, start with the manifest's tag, wait until healthy, verify the running image IDs, mark the release current.
# - verify: compare the running containers with the CURRENT manifest (optionally also with a hash you stored offline).
# - backup: pg_dump (custom format, schema sakuraops) as the admin role into DIR/<timestamp>/db.dump (0600), a tar of the signer and issuer
#   runtime volumes, and manifest.txt (schema version, the release, the ids of the images the running containers use, the sha256 of every
#   file: a CORRUPTION check only, a manifest next to the files cannot detect tampering). pg_restore runs as the database superuser, so
#   protect a backup like a secret. DIR must be outside the repository (0700).
# - update: preflight, clean tree, verify the running stack, mandatory backup, build the NEW commit into a NEW manifest (the old ones are kept),
#   run the bootstrap and the migrations FIRST (forward-only; prints the schema version before and after), start the new release, verify it,
#   then mark it current. A failed migration can leave the schema partly migrated: restore is the rollback.
# - restore: into a NEW project with a NEW database volume (it refuses a project that already has one): checks the release manifest (its
#   sha256 against the index and against --manifest-sha256), that every image exists locally with exactly the recorded ID (no pull, no build),
#   bootstrap, pg_restore, start, verify. The current stack and its volumes are not touched.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
compose_file="${root}/deployment/compose/compose.lab.yaml"
min_engine="28.0"
min_compose="2.24"
default_project="sakuraops-lab"
# The images of the stack (db-bootstrap uses the postgres image) and every container that must run one of them.
img_services=(postgres migrate hub front signer issuer gateway worker enroll)
all_containers=(postgres db-bootstrap migrate hub front signer issuer gateway worker enroll)

die() { echo "lab-install: $*" >&2; exit 1; }
note() { echo "lab-install: $*"; }

# secret file -> owner uid; the same table as scripts/lab-secrets.sh (a test compares the two).
declare -A secret_owner=(
  [postgres_password]=10001 [postgres_pgpass]=10001 [migrator_password]=10001 [app_password]=10001 [signer_password]=10001
  [issuer_password]=10001 [gateway_password]=10001 [worker_password]=10001 [enroll_password]=10001
  [migrator_database_url]=10007 [app_database_url]=10002 [signer_database_url]=10004 [issuer_database_url]=10006
  [gateway_database_url]=10005 [worker_database_url]=10003 [enroll_database_url]=10008 [signer_key]=10004 [issuer_ca_key]=10006 [issuer_ca_crt]=10006
  [gateway_tls_key]=10005 [gateway_tls_crt]=10005 [gateway_client_ca]=10005 [enroll_tls_key]=10008 [enroll_tls_crt]=10008
  [front_tls_crt]=10009 [front_tls_key]=10009)

version_ge() { # have want
  [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" == "$2" ]]
}
sha() { sha256sum "$1" | awk '{print $1}'; }

project=""
state_dir="${SAKURAOPS_LAB_STATE_DIR:-}"
release=""        # the sha12 of the release the compose commands run (exported as SAKURAOPS_LAB_TAG)
legacy_tag=""     # restore --tag: a backup older than release manifests
compose() {
  local -a base=(docker compose -f "${compose_file}")
  if [[ -n "${project}" ]]; then base+=(-p "${project}"); fi
  "${base[@]}" "$@"
}
proj_name() { echo "${project:-${default_project}}"; }
use_release() { release="$1"; export SAKURAOPS_LAB_TAG="$1"; }

problems=0
problem() { echo "preflight: $*" >&2; problems=$((problems + 1)); }

# ---------------------------------------------------------------------------------------------------------------------------------------
# State directory, manifests, pointer
# ---------------------------------------------------------------------------------------------------------------------------------------
valid_sha12() { [[ "$1" =~ ^[0-9a-f]{12}$ ]]; }
manifest_file() { echo "${state_dir}/lab-release.$1.json"; }
index_file() { echo "${state_dir}/lab-release.sha256"; }

outside_repo() { # DIR (its parent must exist)
  case "$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")/" in "${root}/"*) return 1 ;; *) return 0 ;; esac
}

# ensure_state_dir: absolute, outside the repository, created 0700 when absent, a real directory owned by this user with mode 700.
ensure_state_dir() {
  [[ -n "${state_dir}" ]] || die "give --state-dir DIR or set SAKURAOPS_LAB_STATE_DIR (a directory OUTSIDE the repository for the release manifests)"
  [[ "${state_dir}" == /* ]] || die "the state directory must be an absolute path"
  [[ -d "$(dirname "${state_dir}")" ]] || die "the parent of the state directory ${state_dir} does not exist"
  outside_repo "${state_dir}" || die "the state directory must be outside the repository"
  if [[ ! -e "${state_dir}" ]]; then mkdir -m 0700 -- "${state_dir}"; fi
  [[ -d "${state_dir}" && ! -L "${state_dir}" ]] || die "${state_dir} must be a real directory (not a symlink)"
  [[ "$(stat -c %a "${state_dir}")" == 700 ]] || die "${state_dir} must have mode 700"
  [[ "$(stat -c %u "${state_dir}")" == "$(id -u)" ]] || die "${state_dir} must be owned by the current user"
}

# regular_private FILE: a regular file (not a symlink), owned by this user, mode 600.
regular_private() {
  [[ -f "$1" && ! -L "$1" && "$(stat -c %u "$1")" == "$(id -u)" && "$(stat -c %a "$1")" == 600 ]]
}

# manifest_check SHA12 [EXPECTED_SHA256]: the file is intact: private regular file, exactly one index entry, hash equal to it (and to the expected
# value when given), format and contents valid. Prints the manifest's sha256.
manifest_check() {
  local sha12="$1" want="${2:-}" f idx got rec s
  valid_sha12 "${sha12}" || die "not a release id (12 lower-case hex characters): ${sha12}"
  f="$(manifest_file "${sha12}")"
  regular_private "${f}" || die "${f} is missing or is not a regular file owned by you with mode 600"
  idx="$(index_file)"
  regular_private "${idx}" || die "${idx} is missing or not a private regular file"
  got="$(sha "${f}")"
  rec="$(awk -v n="lab-release.${sha12}.json" '$2 == n {print $1}' "${idx}")"
  [[ "$(wc -l <<<"${rec}")" == 1 && -n "${rec}" ]] || die "the index has no single entry for ${sha12}"
  [[ "${got}" == "${rec}" ]] || die "${f} does not match the sha256 recorded when it was written (${rec}): it was changed"
  if [[ -n "${want}" && "${got}" != "${want}" ]]; then die "${f} does not match the sha256 you gave (${want})"; fi
  [[ "$(sed -n 's/^  "format": \([0-9]*\),$/\1/p' "${f}")" == 1 ]] || die "${f}: unknown manifest format"
  [[ "$(sed -n 's/^  "git_sha12": "\([0-9a-f]*\)",$/\1/p' "${f}")" == "${sha12}" ]] || die "${f}: git_sha12 does not match the file name"
  for s in "${img_services[@]}"; do
    [[ -n "$(manifest_id "${f}" "${s}")" ]] || { [[ "${s}" == enroll ]] || die "${f}: no valid image entry for ${s}"; }
  done
  echo "${got}"
}

# manifest_id FILE SERVICE -> the recorded image ID (sha256:<64 hex>) or nothing.
manifest_id() { sed -n "s/^    \"$2\": {\"id\": \"\(sha256:[0-9a-f]\{64\}\)\", \"tag\": \"sakuraops-lab-$2:[0-9a-f]\{12\}\"},\{0,1\}\$/\1/p" "$1"; }
manifest_has() { [[ -n "$(manifest_id "$1" "$2")" ]]; }

has_pointer() { [[ -e "${state_dir}/current" || -L "${state_dir}/current" ]]; }

# current_release -> the sha12 in the pointer file ("current"): a private regular file, never a symlink, holding exactly one release id whose
# manifest exists. Prints nothing and returns 1 when there is no pointer.
current_release() {
  local p="${state_dir}/current" v
  [[ -e "${p}" || -L "${p}" ]] || return 1
  regular_private "${p}" || die "${p} must be a regular file owned by you with mode 600 (no symlink)"
  [[ "$(stat -c %s "${p}")" -le 13 ]] || die "${p} is too large to be a release id"
  v="$(tr -d '\n' <"${p}")"
  valid_sha12 "${v}" || die "${p} does not hold a release id"
  [[ -f "$(manifest_file "${v}")" ]] || die "${p} names ${v}, which has no manifest"
  echo "${v}"
}

set_current() { # SHA12: atomic replace of the pointer (a rename of a private file, no symlink)
  local t
  t="$(mktemp "${state_dir}/.current.XXXXXX")"
  printf '%s\n' "$1" >"${t}"
  chmod 0600 "${t}"
  mv -f -- "${t}" "${state_dir}/current"
}

# ---------------------------------------------------------------------------------------------------------------------------------------
# Image checks
# ---------------------------------------------------------------------------------------------------------------------------------------
# images_present FILE SHA12: every image of the manifest exists locally with exactly the recorded ID under the recorded tag. No pull, no build.
images_present() {
  local f="$1" sha12="$2" s id have
  for s in "${img_services[@]}"; do
    manifest_has "${f}" "${s}" || continue
    id="$(manifest_id "${f}" "${s}")"
    have="$(docker image inspect --format '{{.Id}}' "sakuraops-lab-${s}:${sha12}" 2>/dev/null || true)"
    [[ -n "${have}" ]] || die "image sakuraops-lab-${s}:${sha12} is missing on this machine (nothing is pulled or built here)"
    [[ "${have}" == "${id}" ]] || die "image sakuraops-lab-${s}:${sha12} is ${have}, the manifest says ${id}: the tag was moved"
  done
}

# running_image SERVICE: the id of the image the service's container (running or exited) was created from; empty when there is none.
running_image() { docker inspect --format '{{.Image}}' "$(compose ps -a -q "$1" | head -n1)" 2>/dev/null || true; }

# verify_running FILE: the image ID of EVERY container of the stack equals the manifest. On any difference: stop the stack (docker compose
# stop: nothing is removed), say what differs, refuse.
verify_running() {
  local f="$1" c s want have bad=0 ids
  for c in "${all_containers[@]}"; do
    s="${c}"
    if [[ "${c}" == db-bootstrap ]]; then s=postgres; fi
    if ! manifest_has "${f}" "${s}"; then continue; fi
    ids="$(compose ps -a -q "${c}" | head -n1)"
    if [[ -z "${ids}" ]]; then
      echo "lab-install: ${c}: no container" >&2
      bad=1
      continue
    fi
    want="$(manifest_id "${f}" "${s}")"
    have="$(docker inspect --format '{{.Image}}' "${ids}")"
    if [[ "${have}" != "${want}" ]]; then echo "lab-install: MISMATCH ${c}: running ${have}, manifest ${want}" >&2; bad=1; fi
  done
  if [[ "${bad}" != 0 ]]; then
    compose stop >/dev/null 2>&1 || true
    die "the running images do not match the manifest: the stack was STOPPED (nothing was removed). Investigate; start it again only after the cause is understood"
  fi
  note "every container runs exactly the image of the manifest (${release})"
}

# ---------------------------------------------------------------------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------------------------------------------------------------------
cmd_preflight() {
  local v info f owner mode n listed ip origin host o1 o2 o3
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
  command -v git >/dev/null || problem "git is not installed (the release is the checked-out commit)"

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

  # The state directory (release manifests): outside the repository, private; when a release is current its manifest file must be intact.
  if [[ -n "${state_dir}" ]]; then
    if [[ "${state_dir}" != /* ]]; then problem "the state directory must be an absolute path"
    elif [[ -d "${state_dir}" ]]; then
      if ! outside_repo "${state_dir}"; then problem "the state directory is inside the repository"; fi
      if [[ -L "${state_dir}" || "$(stat -c %a "${state_dir}")" != 700 || "$(stat -c %u "${state_dir}")" != "$(id -u)" ]]; then problem "${state_dir} must be a real directory, mode 700, owned by you"; fi
      if has_pointer; then
        if ! v="$(current_release 2>/dev/null)"; then
          problem "the pointer ${state_dir}/current is not valid (a private regular file naming a release that has a manifest)"
        elif ! (manifest_check "${v}" >/dev/null) 2>/dev/null; then
          problem "the current release manifest ${v} is not intact (changed, missing or not private); run: scripts/lab-install.sh verify"
        fi
      fi
    fi
  fi

  # Addresses: loopback unless the owner opts in with ONE explicit IPv4 address; never a wildcard.
  for v in SAKURAOPS_LAB_FRONT_BIND SAKURAOPS_LAB_GATEWAY_BIND SAKURAOPS_LAB_ENROLL_BIND; do
    ip="${!v:-127.0.0.1}"
    if [[ ! "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || "${ip}" == 0.0.0.0 ]]; then
      problem "${v}=${ip}: must be one IPv4 address of this machine, never a wildcard"
    elif [[ "${ip}" != 127.* ]]; then
      note "LAN opt-in: ${v}=${ip} (documented in docs/dev/lab-deploy.md; no firewall is changed by this script)"
    fi
  done
  for v in SAKURAOPS_LAB_FRONT_PORT SAKURAOPS_LAB_GATEWAY_PORT SAKURAOPS_LAB_ENROLL_PORT; do
    n="${!v:-}"
    if [[ -n "${n}" && ( ! "${n}" =~ ^[0-9]{4,5}$ || "${n}" -lt 1024 || "${n}" -gt 65535 ) ]]; then
      problem "${v}=${n}: must be an integer from 1024 to 65535"
    fi
  done
  # The private subnet of the front <-> hub link (the hub trusts the front's fixed address .2 in it); a second stack beside this one needs its own.
  n="${SAKURAOPS_LAB_FRONT_HUB_PREFIX:-10.250.99}"
  if [[ ! "${n}" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]]; then
    problem "SAKURAOPS_LAB_FRONT_HUB_PREFIX=${n}: must be the first three octets of a private IPv4 network, for example 10.250.99"
  else
    o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}"
    if (( o1 > 255 || o2 > 255 || o3 > 255 )) || ! { (( o1 == 10 )) || (( o1 == 172 && o2 >= 16 && o2 <= 31 )) || (( o1 == 192 && o2 == 168 )); }; then
      problem "SAKURAOPS_LAB_FRONT_HUB_PREFIX=${n}: must be a private IPv4 network (10/8, 172.16/12 or 192.168/16)"
    fi
  fi
  # The three published services need three different host ports (the defaults are 9443, 8443 and 8444).
  if [[ "${SAKURAOPS_LAB_FRONT_PORT:-9443}" == "${SAKURAOPS_LAB_GATEWAY_PORT:-8443}" || "${SAKURAOPS_LAB_FRONT_PORT:-9443}" == "${SAKURAOPS_LAB_ENROLL_PORT:-8444}" || "${SAKURAOPS_LAB_GATEWAY_PORT:-8443}" == "${SAKURAOPS_LAB_ENROLL_PORT:-8444}" ]]; then
    problem "SAKURAOPS_LAB_FRONT_PORT, SAKURAOPS_LAB_GATEWAY_PORT and SAKURAOPS_LAB_ENROLL_PORT must be three different ports"
  fi
  origin="${SAKURAOPS_LAB_PUBLIC_ORIGIN:-https://127.0.0.1:9443}"
  host="${SAKURAOPS_LAB_PUBLIC_HOST:-127.0.0.1:9443}"
  if [[ ! "${origin}" =~ ^https://[a-z0-9.-]+(:[0-9]+)?$ ]]; then problem "SAKURAOPS_LAB_PUBLIC_ORIGIN=${origin}: must be https://host[:port], lower case, no path"; fi
  if [[ "${origin#https://}" != "${host}" ]]; then problem "SAKURAOPS_LAB_PUBLIC_HOST (${host}) must equal the host[:port] of SAKURAOPS_LAB_PUBLIC_ORIGIN (${origin#https://})"; fi
  # The browser reaches the front on the host port; the origin it shows must carry that very port (443 when the origin has none).
  n="${host##*:}"
  if [[ "${host}" != *:* ]]; then n=443; fi
  if [[ "${n}" != "${SAKURAOPS_LAB_FRONT_PORT:-9443}" ]]; then
    problem "the port of SAKURAOPS_LAB_PUBLIC_HOST (${n}) must equal SAKURAOPS_LAB_FRONT_PORT (${SAKURAOPS_LAB_FRONT_PORT:-9443}): a restored or moved stack needs both (and SAKURAOPS_LAB_PUBLIC_ORIGIN) set to its own port"
  fi
  if [[ "${SAKURAOPS_LAB_FRONT_BIND:-127.0.0.1}" != 127.* && -z "${SAKURAOPS_LAB_PUBLIC_ORIGIN:-}" ]]; then
    problem "SAKURAOPS_LAB_FRONT_BIND is not loopback: set SAKURAOPS_LAB_PUBLIC_ORIGIN and SAKURAOPS_LAB_PUBLIC_HOST to the https name the browsers use (the certificate must cover it)"
  fi
  if [[ "${problems}" != 0 ]]; then die "preflight failed with ${problems} problem(s); nothing was changed"; fi
  note "preflight passed"
}

skip_enroll=0 # set by restore for a backup or release that predates the enrollment process
wait_healthy() {
  local s state bad=0
  for s in postgres hub front signer issuer gateway worker enroll; do
    if [[ "${s}" == enroll && "${skip_enroll}" == 1 ]]; then continue; fi
    state="$(docker inspect --format '{{.State.Status}} {{.State.Health.Status}}' "$(compose ps -a -q "${s}")" 2>/dev/null || true)"
    if [[ "${state}" != "running healthy" ]]; then echo "lab-install: ${s}: '${state}'" >&2; bad=1; fi
  done
  if [[ "${bad}" != 0 ]]; then return 1; fi
  note "all long-running services are healthy"
}

# ---------------------------------------------------------------------------------------------------------------------------------------
# build: clean tree, images tagged with the commit, manifest
# ---------------------------------------------------------------------------------------------------------------------------------------
# require_clean_tree [EXPECTED_SHA_PREFIX] -> prints "<sha40> <sha12>"
require_clean_tree() {
  local expect="${1:-}" dirty sha40
  command -v git >/dev/null || die "git is not installed"
  git -C "${root}" rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "${root} is not a git checkout: the release is the checked-out commit"
  dirty="$(git -C "${root}" status --porcelain)"
  if [[ -n "${dirty}" ]]; then
    echo "${dirty}" | head -n 10 >&2
    die "the working tree is not clean (git status --porcelain is not empty): refusing to build. Commit or discard the changes (the build must be exactly one commit)"
  fi
  sha40="$(git -C "${root}" rev-parse HEAD)"
  [[ "${sha40}" =~ ^[0-9a-f]{40}$ ]] || die "cannot read the checked-out commit"
  if [[ -n "${expect}" ]]; then
    [[ "${expect}" =~ ^[0-9a-f]{7,40}$ && "${sha40}" == "${expect}"* ]] || die "the checked-out commit is ${sha40}, not ${expect}: check out the commit you verified"
  fi
  echo "${sha40} ${sha40:0:12}"
}

# placeholder secrets for `docker compose build` (compose wants the variable to interpolate; no secret is needed to build)
with_build_env() { # command...
  local ph rc=0 f
  ph="$(mktemp -d)"
  for f in "${!secret_owner[@]}"; do : >"${ph}/${f}"; done
  SAKURAOPS_LAB_SECRETS_DIR="${ph}" "$@" || rc=$?
  rm -rf -- "${ph}"
  return "${rc}"
}

# base_images: every pinned FROM of the three Dockerfiles, sorted, unique
base_images() {
  grep -hE '^FROM [^ ]+@sha256:[0-9a-f]{64}' "${root}/deployment/docker/lab.Dockerfile" "${root}/deployment/docker/hub.Dockerfile" "${root}/deployment/docker/postgres.Dockerfile" \
    | awk '{print $2}' | sort -u
}

go_version() { sed -n 's/^# golang:\([0-9][0-9.]*\)-.*/\1/p' "${root}/deployment/docker/lab.Dockerfile" | head -n1; }

# cmd_build [--expect-sha SHA] -> sets release, prints the manifest sha256
do_build() {
  local expect="$1" both sha40 sha12 f idx s id tmp h first bi
  both="$(require_clean_tree "${expect}")"
  sha40="${both% *}"
  sha12="${both#* }"
  ensure_state_dir
  f="$(manifest_file "${sha12}")"
  use_release "${sha12}"
  if [[ -e "${f}" ]]; then
    h="$(manifest_check "${sha12}")"
    images_present "${f}" "${sha12}"
    note "release ${sha12} already has a manifest and its images: reused, nothing is rebuilt (a rebuild would produce different image IDs)"
    note "manifest sha256: ${h}  (store this value OFF this VM)"
    return 0
  fi
  [[ -n "$(go_version)" ]] || die "cannot read the Go version from deployment/docker/lab.Dockerfile"
  note "building the images from commit ${sha40} (tag ${sha12}); the base images are pinned by digest in the Dockerfiles"
  with_build_env compose build
  local -A ids=()
  for s in "${img_services[@]}"; do
    id="$(docker image inspect --format '{{.Id}}' "sakuraops-lab-${s}:${sha12}")"
    [[ "${id}" =~ ^sha256:[0-9a-f]{64}$ ]] || die "no image sakuraops-lab-${s}:${sha12} after the build"
    ids[${s}]="${id}"
  done
  tmp="$(mktemp "${state_dir}/.manifest.XXXXXX")"
  chmod 0600 "${tmp}"
  {
    echo "{"
    echo "  \"format\": 1,"
    echo "  \"git_sha\": \"${sha40}\","
    echo "  \"git_sha12\": \"${sha12}\","
    echo "  \"build_time_utc\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\","
    echo "  \"go_version\": \"$(go_version)\","
    echo "  \"base_images\": ["
    first=1
    for bi in $(base_images); do
      if [[ "${first}" == 0 ]]; then echo ","; fi
      printf '    "%s"' "${bi}"
      first=0
    done
    echo ""
    echo "  ],"
    echo "  \"images\": {"
    first=1
    for s in "${img_services[@]}"; do
      if [[ "${first}" == 0 ]]; then echo ","; fi
      printf '    "%s": {"id": "%s", "tag": "sakuraops-lab-%s:%s"}' "${s}" "${ids[${s}]}" "${s}" "${sha12}"
      first=0
    done
    echo ""
    echo "  }"
    echo "}"
  } >"${tmp}"
  mv -n -- "${tmp}" "${f}" || { rm -f -- "${tmp}"; die "could not write ${f}"; }
  [[ -f "${f}" && ! -L "${f}" ]] || die "manifest was not written"
  chmod 0600 "${f}"
  idx="$(index_file)"
  ( umask 077; printf '%s  lab-release.%s.json\n' "$(sha "${f}")" "${sha12}" >>"${idx}" )
  chmod 0600 "${idx}"
  h="$(manifest_check "${sha12}")"
  note "wrote ${f} (mode 0600)"
  note "manifest sha256: ${h}  (store this value OFF this VM: paper or a password manager)"
}

cmd_build() {
  local expect=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --expect-sha) [[ $# -ge 2 ]] || die "--expect-sha needs a value"; expect="$2"; shift 2 ;;
      *) die "unknown argument $1" ;;
    esac
  done
  do_build "${expect}"
}

cmd_install() {
  local expect="" cur
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --expect-sha) [[ $# -ge 2 ]] || die "--expect-sha needs a value"; expect="$2"; shift 2 ;;
      *) die "unknown argument $1" ;;
    esac
  done
  cmd_preflight
  do_build "${expect}"
  if has_pointer; then
    cur="$(current_release)" || exit 1
    [[ "${cur}" == "${release}" ]] || die "release ${cur} is already current; this checkout is ${release}: use 'update' (it takes a backup first)"
  fi
  compose up -d --no-build --wait --wait-timeout 300
  wait_healthy || die "the stack did not become healthy; see: docker compose -f ${compose_file} ps / logs (nothing was removed)"
  verify_running "$(manifest_file "${release}")"
  set_current "${release}"
  note "installed release ${release}. UI: ${SAKURAOPS_LAB_PUBLIC_ORIGIN:-https://127.0.0.1:9443}  Next: create the first administrator with scripts/lab-bootstrap-admin.sh"
}

# verify [--manifest-sha256 HASH]: the running containers against the CURRENT manifest
cmd_verify() {
  local want="" cur
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --manifest-sha256) [[ $# -ge 2 ]] || die "--manifest-sha256 needs a value"; want="$2"; shift 2 ;;
      *) die "unknown argument $1" ;;
    esac
  done
  ensure_state_dir
  cur="$(current_release)" || die "no release is current in ${state_dir}: run 'install' first"
  use_release "${cur}"
  # Any difference between the manifest, the local images and the running containers stops the stack (docker compose stop: nothing is removed).
  if ! (manifest_check "${cur}" "${want}" >/dev/null); then
    compose stop >/dev/null 2>&1 || true
    die "the release manifest is not intact: the stack was STOPPED (nothing was removed)"
  fi
  if ! (images_present "$(manifest_file "${cur}")" "${cur}"); then
    compose stop >/dev/null 2>&1 || true
    die "the local images no longer match the manifest: the stack was STOPPED (nothing was removed)"
  fi
  verify_running "$(manifest_file "${cur}")"
}

# ---------------------------------------------------------------------------------------------------------------------------------------
# Backup
# ---------------------------------------------------------------------------------------------------------------------------------------
schema_version() { compose exec -T postgres psql -X -A -t -U sakuraops_admin -d sakuraops -c 'select max(version_id) from sakuraops.goose_db_version' 2>/dev/null | tr -d '[:space:]'; }

check_backup_root() {
  local broot="$1"
  [[ -n "${broot}" && "${broot}" == /* ]] || die "--backup-dir must be an absolute path"
  [[ -d "$(dirname "${broot}")" ]] || die "the parent of ${broot} does not exist"
  case "$(cd "$(dirname "${broot}")" && pwd -P)/" in "${root}/"*) die "the backup directory must be outside the repository" ;; *) ;; esac
}

# do_backup ROOT -> prints the new backup directory on stdout (everything else on stderr).
do_backup() {
  local broot="$1" stamp b v vu ver
  check_backup_root "${broot}"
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
        -v "$(proj_name)_${v}:/v:ro" --entrypoint tar "sakuraops-lab-postgres:${release}" -C /v -cf - . >"${b}/${v}.tar" 2>/dev/null
    ) || { rm -rf -- "${b}"; die "could not copy the volume ${v}"; }
    chmod 0600 "${b}/${v}.tar"
  done
  ver="$(schema_version)"
  {
    echo "created_utc=${stamp}"
    echo "project=$(proj_name)"
    echo "release=${release}"
    echo "release_manifest_sha256=$(sha "$(manifest_file "${release}")")"
    echo "schema_version=${ver}"
    for v in "${img_services[@]}"; do
      echo "image_${v}=$(running_image "${v}")"
    done
    for f in db.dump signer_run.tar issuer_run.tar; do echo "sha256_${f}=$(sha "${b}/${f}")"; done
  } >"${b}/manifest.txt"
  chmod 0600 "${b}/manifest.txt"
  echo "manifest sha256 ($(sha "${b}/manifest.txt")): store it elsewhere if you want to detect tampering later" >&2
  echo "${b}"
}

parse_backup_dir() {
  local d=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --backup-dir) [[ $# -ge 2 ]] || die "--backup-dir needs a value"; d="$2"; shift 2 ;;
      --expect-sha) shift 2 ;;
      *) die "unknown argument $1" ;;
    esac
  done
  d="${d:-${SAKURAOPS_LAB_BACKUP_DIR:-}}"
  [[ -n "${d}" ]] || die "give --backup-dir DIR (outside the repository) or set SAKURAOPS_LAB_BACKUP_DIR"
  echo "${d}"
}

# load_current: ensure_state_dir, the current release, its manifest intact, its images present; sets release
load_current() {
  local cur
  ensure_state_dir
  cur="$(current_release)" || die "no release is current in ${state_dir}: run 'install' first"
  manifest_check "${cur}" >/dev/null
  images_present "$(manifest_file "${cur}")" "${cur}"
  use_release "${cur}"
}

cmd_backup() {
  local d b
  d="$(parse_backup_dir "$@")"
  check_backup_root "${d}"
  load_current
  b="$(do_backup "${d}")"
  note "backup written to ${b} (db.dump, volume tars and manifest.txt, mode 0600). The secrets directory is NOT in it: copy it yourself, the signer and CA keys cannot be recreated."
}

# ---------------------------------------------------------------------------------------------------------------------------------------
# Update
# ---------------------------------------------------------------------------------------------------------------------------------------
cmd_update() {
  local d b before after old new expect="" args=() newsha
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == --expect-sha ]]; then [[ $# -ge 2 ]] || die "--expect-sha needs a value"; expect="$2"; fi
    args+=("$1")
    shift
  done
  d="$(parse_backup_dir "${args[@]}")"
  check_backup_root "${d}"
  cmd_preflight
  load_current
  old="${release}"
  newsha="$(require_clean_tree "${expect}")"
  [[ "${newsha#* }" != "${old}" ]] || die "release ${old} is already the checked-out commit: check out the new commit first"
  verify_running "$(manifest_file "${old}")"
  wait_healthy || die "the running stack is not healthy; refusing to update it"
  b="$(do_backup "${d}")"
  note "backup before the update: ${b}"
  before="$(schema_version)"
  note "schema version before the update: ${before:-unknown}"
  # The NEW release: a new manifest next to the old ones (which stay).
  do_build "${expect}"
  new="${release}"
  note "updating release ${old} -> ${new}"
  # Forward-only: roles first, then the migrations, as one-shots with the NEW images, before any service is touched. A failure stops here with the
  # old services running.
  compose up -d --no-build --wait --wait-timeout 300 postgres
  compose run --rm --no-deps db-bootstrap || die "the role bootstrap failed; the services were not touched. Backup: ${b}"
  compose run --rm --no-deps migrate || {
    after="$(schema_version)"
    die "the migration failed. The schema may be PARTLY MIGRATED (version ${before:-unknown} before, ${after:-unknown} now); the services were not touched and still run release ${old}. Restore is the rollback: $0 restore --from ${b} --project NEWNAME --release ${old} (set the public origin, host and ports for the new stack first). Backup: ${b}"
  }
  after="$(schema_version)"
  note "schema version after the migrations: ${after:-unknown} (before: ${before:-unknown})"
  compose up -d --no-build --wait --wait-timeout 300
  wait_healthy || die "the updated stack is not healthy. Backup: ${b}. Roll back with: $0 restore --from ${b} --project NEWNAME --release ${old}"
  verify_running "$(manifest_file "${new}")"
  set_current "${new}"
  note "updated to release ${new} and healthy. Backup: ${b}. Rollback (non-destructive, into a new project): $0 restore --from ${b} --project NEWNAME --release ${old}"
}

# ---------------------------------------------------------------------------------------------------------------------------------------
# Restore
# ---------------------------------------------------------------------------------------------------------------------------------------
cmd_restore() {
  local from="" name="" b id cur latest mver rel="" want="" f
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --from) [[ $# -ge 2 ]] || die "--from needs a value"; from="$2"; shift 2 ;;
      --project) [[ $# -ge 2 ]] || die "--project needs a value"; name="$2"; shift 2 ;;
      --release) [[ $# -ge 2 ]] || die "--release needs a value"; rel="$2"; shift 2 ;;
      --manifest-sha256) [[ $# -ge 2 ]] || die "--manifest-sha256 needs a value"; want="$2"; shift 2 ;;
      --tag) [[ $# -ge 2 ]] || die "--tag needs a value"; legacy_tag="$2"; shift 2 ;;
      *) die "unknown argument $1" ;;
    esac
  done
  [[ -n "${from}" && -n "${name}" ]] || die "usage: restore --from BACKUP --project NAME --release SHA12 [--manifest-sha256 HASH]   (or --tag TAG for a backup that predates release manifests)"
  [[ "${name}" =~ ^[a-z][a-z0-9-]{2,40}$ ]] || die "--project must be 3-41 characters: lower-case letters, digits and '-', starting with a letter"
  [[ -z "${legacy_tag}" || ( "${legacy_tag}" =~ ^[A-Za-z0-9_.-]{1,40}$ && "${legacy_tag}" != latest ) ]] || die "--tag must be an image tag (letters, digits, _ . -), never latest"
  [[ -d "${from}" && -s "${from}/db.dump" && -s "${from}/manifest.txt" ]] || die "${from} is not a backup directory (db.dump and manifest.txt)"
  [[ -n "${rel}" || -n "${legacy_tag}" ]] || die "give --release SHA12 (the release whose exact image IDs start) or, for an old backup, --tag TAG"
  [[ -z "${rel}" || -z "${legacy_tag}" ]] || die "--release and --tag are exclusive"
  # Corruption check only: the manifest sits next to the files, so it cannot prove they were not replaced together with it.
  for b in db.dump signer_run.tar issuer_run.tar; do
    [[ -s "${from}/${b}" ]] || die "${from}/${b} is missing"
    [[ "$(sha "${from}/${b}")" == "$(sed -n "s/^sha256_${b}=//p" "${from}/manifest.txt")" ]] || die "${b} does not match the sha256 in manifest.txt (corrupted?): refusing to restore"
  done
  if docker volume inspect "${name}_pgdata" >/dev/null 2>&1; then die "the project ${name} already has a database volume (${name}_pgdata); restore never overwrites data: choose a new --project name"; fi
  if [[ -n "${rel}" ]]; then
    ensure_state_dir
    manifest_check "${rel}" "${want}" >/dev/null
    f="$(manifest_file "${rel}")"
    images_present "${f}" "${rel}"
    use_release "${rel}"
    manifest_has "${f}" enroll || skip_enroll=1
  else
    # Compatibility path (documented): a backup made before release manifests, with images tagged by hand. No manifest is checked; the images are
    # whatever carries the tag, compared with the ids the backup recorded (a warning when they differ).
    echo "lab-install: WARNING: --tag ${legacy_tag}: no release manifest is checked for this restore" >&2
    use_release "${legacy_tag}"
    if [[ -z "$(sed -n 's/^image_enroll=//p' "${from}/manifest.txt")" ]]; then skip_enroll=1; fi
    for b in "${img_services[@]}"; do
      if [[ "${b}" == enroll && "${skip_enroll}" == 1 ]]; then continue; fi
      docker image inspect "sakuraops-lab-${b}:${legacy_tag}" >/dev/null 2>&1 || die "image sakuraops-lab-${b}:${legacy_tag} does not exist on this machine (no image is built or pulled by restore)"
    done
  fi
  cmd_preflight
  if [[ "${skip_enroll}" == 1 ]]; then note "no enrollment process image in this release or backup: the restored stack starts without the enroll service"; fi
  for b in "${img_services[@]}"; do
    if [[ "${b}" == enroll && "${skip_enroll}" == 1 ]]; then continue; fi
    id="$(docker image inspect --format '{{.Id}}' "sakuraops-lab-${b}:${release}")"
    if [[ "$(sed -n "s/^image_${b}=//p" "${from}/manifest.txt")" != "${id}" ]]; then
      echo "lab-install: WARNING: the ${b} image of release ${release} is not the image that wrote this backup" >&2
    fi
  done
  project="${name}"
  note "restoring ${from} into the NEW project ${name} with release ${release}; the current stack is not touched"
  compose up -d --no-build --wait --wait-timeout 300 postgres
  compose run --rm --no-deps db-bootstrap
  compose exec -T postgres pg_restore --clean --if-exists --exit-on-error --no-password -U sakuraops_admin -d sakuraops <"${from}/db.dump"
  # The target images must not be older than the data: their migrations are forward-only and cannot read a newer schema.
  mver="$(compose run --rm --no-deps migrate -database-url-file /run/secrets/migrator_database_url version 2>/dev/null | sed -n 's/^current \([0-9]*\) latest \([0-9]*\)$/\1 \2/p')"
  cur="${mver%% *}"
  latest="${mver##* }"
  if [[ -z "${cur}" || -z "${latest}" ]]; then die "could not read the schema version of the restored database with the target migrate image; the new project ${name} was left for inspection (nothing deleted)"; fi
  if (( cur > latest )); then
    die "the backup's schema version (${cur}) is newer than the migrations of release ${release} (${latest}): refusing to start those images. Restore with the release that wrote the backup. The new project ${name} was left stopped for inspection (nothing deleted)"
  fi
  if [[ "${skip_enroll}" == 1 ]]; then
    compose up -d --no-build --wait --wait-timeout 300 postgres hub front signer issuer gateway worker
  else
    compose up -d --no-build --wait --wait-timeout 300
  fi
  wait_healthy || die "the restored stack is not healthy; it was left running for inspection (docker compose -p ${name} ps/logs). Nothing was deleted."
  if [[ -n "${rel}" ]]; then verify_running "${f}"; fi
  note "restored into project ${name}. The old stack and its volumes are untouched; stop it yourself (docker compose down, never -v) when you are satisfied."
}

# ---------------------------------------------------------------------------------------------------------------------------------------
# main: --state-dir may appear anywhere
# ---------------------------------------------------------------------------------------------------------------------------------------
sub="${1:-}"
if [[ $# -gt 0 ]]; then shift; fi
rest=()
while [[ $# -gt 0 ]]; do
  if [[ "$1" == --state-dir ]]; then
    [[ $# -ge 2 ]] || die "--state-dir needs a value"
    state_dir="$2"
    shift 2
  else
    rest+=("$1")
    shift
  fi
done
case "${sub}" in
  preflight) cmd_preflight ;;
  build) cmd_build "${rest[@]}" ;;
  install) cmd_install "${rest[@]}" ;;
  verify) cmd_verify "${rest[@]}" ;;
  backup) cmd_backup "${rest[@]}" ;;
  update) cmd_update "${rest[@]}" ;;
  restore) cmd_restore "${rest[@]}" ;;
  *) echo "usage: lab-install.sh preflight | build | install | verify | backup --backup-dir DIR | update --backup-dir DIR | restore --from BACKUP --project NAME --release SHA12   (all: [--state-dir DIR])" >&2; exit 2 ;;
esac
