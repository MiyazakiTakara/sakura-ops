#!/usr/bin/env bash
# Creates the FIRST administrator of the LAB deployment with the hub's own one-time mechanism (`sakuraops-server admin bootstrap`,
# docs/dev/auth.md): it creates a user only when the users table is empty (exit 4 otherwise, nothing changes), writes one audit event,
# and never accepts the password through argv or the environment. LAB ONLY. Prints no password.
#
#   scripts/lab-bootstrap-admin.sh --username NAME                      password typed twice on the terminal, no echo (needs a TTY)
#   sudo scripts/lab-bootstrap-admin.sh --secrets-dir DIR --state-dir DIR --username NAME --password-file FILE
#                                                                        password from a file (0600 or tighter, a regular file owned by the
#                                                                        invoking user, opened once; a symlink is refused);
#                                                                        root is needed to give the temporary copy to the hub's uid
#   --project NAME selects another Compose project (for example a restored one). The secrets directory is --secrets-dir DIR or
#   SAKURAOPS_LAB_SECRETS_DIR (sudo does not pass the environment on, so use the flag with sudo). The password file is only read; the temporary copy in a 0700 directory is deleted when the script ends.
#   Delete or shred your own password file afterwards.
#
# Exit codes: 0 created; 1 failure; 2 usage; 3 refused (unsafe password file, no TTY, policy: at least 12 characters); 4 an administrator
# already exists (refused, nothing changed).
set -euo pipefail
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
compose_file="${root}/deployment/compose/compose.lab.yaml"
hub_uid=10002

usage() {
  echo "usage: lab-bootstrap-admin.sh --username NAME [--password-file FILE] [--secrets-dir DIR] [--state-dir DIR] [--project NAME]" >&2
  exit 2
}

username=""
pwfile=""
project=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --username) [[ $# -ge 2 ]] || usage; username="$2"; shift 2 ;;
    --password-file) [[ $# -ge 2 ]] || usage; pwfile="$2"; shift 2 ;;
    --state-dir) [[ $# -ge 2 ]] || usage; SAKURAOPS_LAB_STATE_DIR="$2"; shift 2 ;;
    --secrets-dir) [[ $# -ge 2 ]] || usage; SAKURAOPS_LAB_SECRETS_DIR="$2"; shift 2 ;;
    --project) [[ $# -ge 2 ]] || usage; project="$2"; shift 2 ;;
    *) usage ;;
  esac
done
[[ -n "${username}" ]] || usage
if [[ ! "${username}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]]; then
  echo "lab-bootstrap-admin: the username must be 1-64 ASCII letters, digits, '.', '_' or '-', starting with a letter or digit" >&2
  exit 2
fi
: "${SAKURAOPS_LAB_SECRETS_DIR:?give --secrets-dir DIR or set SAKURAOPS_LAB_SECRETS_DIR}"
export SAKURAOPS_LAB_SECRETS_DIR

if [[ -e "${root}/deployment/compose/.env" || -L "${root}/deployment/compose/.env" ]]; then
  echo "lab-bootstrap-admin: deployment/compose/.env exists: compose would read it. Remove it" >&2
  exit 3
fi
unset COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR
compose=(docker compose --env-file /dev/null -f "${compose_file}")
if [[ -n "${project}" ]]; then compose+=(-p "${project}"); fi

# The images carry the release tag (the git sha, 12 hex characters). It comes from SAKURAOPS_LAB_TAG, or from the pointer file "current" of the state
# directory (--state-dir or SAKURAOPS_LAB_STATE_DIR; sudo does not pass the environment on, so use the flag with sudo). Resolved only when the one-shot
# is about to run, after every argument and password-file check.
resolve_tag() {
  local p v m want have
  if [[ -z "${SAKURAOPS_LAB_TAG:-}" ]]; then
    p="${SAKURAOPS_LAB_STATE_DIR:-}/current"
    if [[ -z "${SAKURAOPS_LAB_STATE_DIR:-}" || ! -f "${p}" || -L "${p}" ]]; then
      echo "lab-bootstrap-admin: cannot tell which release to run: give --state-dir DIR (the directory of lab-install.sh) or set SAKURAOPS_LAB_TAG" >&2
      exit 2
    fi
    v="$(tr -d '\n' <"${p}")"
    if [[ ! "${v}" =~ ^[0-9a-f]{12}$ ]]; then
      echo "lab-bootstrap-admin: ${p} does not hold a release id" >&2
      exit 2
    fi
    SAKURAOPS_LAB_TAG="${v}"
  fi
  [[ "${SAKURAOPS_LAB_TAG}" =~ ^[0-9a-f]{12}$ ]] || { echo "lab-bootstrap-admin: SAKURAOPS_LAB_TAG must be a 12-character release id" >&2; exit 2; }
  export SAKURAOPS_LAB_TAG
  # The image the one-shot runs must be the one the release manifest recorded (it runs with the hub's database role). Without a state directory
  # only the tag is known: say so.
  m="${SAKURAOPS_LAB_STATE_DIR:-}/lab-release.${SAKURAOPS_LAB_TAG}.json"
  if [[ -n "${SAKURAOPS_LAB_STATE_DIR:-}" && -f "${m}" ]]; then
    want="$(sed -n 's/^    "hub": {"id": "\(sha256:[0-9a-f]\{64\}\)".*/\1/p' "${m}")"
    have="$(docker image inspect --format '{{.Id}}' "sakuraops-lab-hub:${SAKURAOPS_LAB_TAG}" 2>/dev/null || true)"
    if [[ -z "${want}" || "${have}" != "${want}" ]]; then
      echo "lab-bootstrap-admin: the image sakuraops-lab-hub:${SAKURAOPS_LAB_TAG} is not the one the release manifest recorded: refusing" >&2
      exit 2
    fi
  else
    echo "lab-bootstrap-admin: WARNING: no release manifest found (give --state-dir): the hub image is used by tag only and was not compared" >&2
  fi
}

run_bootstrap() {
  resolve_tag # extra docker compose run flags..., then the password-file arguments
  "${compose[@]}" run --rm --no-deps "$@"
}

rc=0
if [[ -z "${pwfile}" ]]; then
  # Terminal mode: the hub container prompts twice without echo and refuses when stdin is not a terminal.
  if [[ ! -t 0 || ! -t 1 ]]; then
    echo "lab-bootstrap-admin: no terminal: use --password-file FILE (see the header of this script)" >&2
    exit 3
  fi
  run_bootstrap --entrypoint /sakuraops-server hub admin bootstrap -database-url-file /run/secrets/app_database_url -username "${username}" || rc=$?
else
  if [[ "$(id -u)" != 0 ]]; then
    echo "lab-bootstrap-admin: --password-file needs root (sudo) to hand a private copy to the hub's uid ${hub_uid}; or omit it and type the password" >&2
    exit 3
  fi
  # Open the file ONCE and judge and copy that open file, never the path again: a symlink or a swap between the check and the use cannot change
  # what is read. The path itself must not be a symlink (its own inode must be the opened one).
  if ! exec 3<"${pwfile}"; then
    echo "lab-bootstrap-admin: cannot open ${pwfile}" >&2
    exit 3
  fi
  kind="$(stat -L -c '%F' /proc/self/fd/3)"
  read -r owner mode ident <<<"$(stat -L -c '%u %a %d:%i' /proc/self/fd/3)"
  path_id="$(stat -c '%d:%i' -- "${pwfile}")"
  want_owner="${SUDO_UID:-$(id -u)}"
  if [[ "${kind}" != "regular file" && "${kind}" != "regular empty file" ]]; then
    echo "lab-bootstrap-admin: ${pwfile} must be a regular file" >&2
    exit 3
  fi
  if [[ "${ident}" != "${path_id}" ]]; then
    echo "lab-bootstrap-admin: ${pwfile} is a symlink or changed while it was opened" >&2
    exit 3
  fi
  if [[ "${owner}" != "${want_owner}" ]]; then
    echo "lab-bootstrap-admin: ${pwfile} is owned by uid ${owner}, not by the invoking user (uid ${want_owner})" >&2
    exit 3
  fi
  if (( 8#${mode} & 8#077 )); then
    echo "lab-bootstrap-admin: ${pwfile} has mode ${mode}; it must be 600 or tighter" >&2
    exit 3
  fi
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "${tmp}"' EXIT
  head -c 1025 <&3 >"${tmp}/pw"
  exec 3<&-
  chown "${hub_uid}:${hub_uid}" "${tmp}/pw"
  chmod 0600 "${tmp}/pw"
  run_bootstrap -T -v "${tmp}/pw:/pw:ro" --entrypoint /sakuraops-server hub admin bootstrap -database-url-file /run/secrets/app_database_url -username "${username}" -password-file /pw || rc=$?
fi

case "${rc}" in
  0) echo "lab-bootstrap-admin: administrator '${username}' created (one audit event auth.bootstrap was written)" ;;
  4) echo "lab-bootstrap-admin: refused: an administrator already exists; nothing was changed" >&2 ;;
  3) echo "lab-bootstrap-admin: refused by the hub (password policy, unsafe file or no terminal); nothing was changed" >&2 ;;
  *) echo "lab-bootstrap-admin: failed (exit ${rc})" >&2 ;;
esac
exit "${rc}"
