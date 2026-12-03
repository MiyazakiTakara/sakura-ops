#!/usr/bin/env bash
# Creates the FIRST administrator of the LAB deployment with the hub's own one-time mechanism (`sakuraops-server admin bootstrap`,
# docs/dev/auth.md): it creates a user only when the users table is empty (exit 4 otherwise, nothing changes), writes one audit event,
# and never accepts the password through argv or the environment. LAB ONLY. Prints no password.
#
#   scripts/lab-bootstrap-admin.sh --username NAME                      password typed twice on the terminal, no echo (needs a TTY)
#   sudo scripts/lab-bootstrap-admin.sh --secrets-dir DIR --username NAME --password-file FILE
#                                                                        password from a file (0600 or tighter, a regular file you own);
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
  echo "usage: lab-bootstrap-admin.sh --username NAME [--password-file FILE] [--secrets-dir DIR] [--project NAME]" >&2
  exit 2
}

username=""
pwfile=""
project=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --username) [[ $# -ge 2 ]] || usage; username="$2"; shift 2 ;;
    --password-file) [[ $# -ge 2 ]] || usage; pwfile="$2"; shift 2 ;;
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

compose=(docker compose -f "${compose_file}")
if [[ -n "${project}" ]]; then compose+=(-p "${project}"); fi

run_bootstrap() { # extra docker compose run flags..., then the password-file arguments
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
  if [[ ! -f "${pwfile}" || -L "${pwfile}" ]]; then
    echo "lab-bootstrap-admin: ${pwfile} must be a regular file (not a symlink)" >&2
    exit 3
  fi
  mode="$(stat -c %a "${pwfile}")"
  if (( 8#${mode} & 8#077 )); then
    echo "lab-bootstrap-admin: ${pwfile} has mode ${mode}; it must be 600 or tighter" >&2
    exit 3
  fi
  tmp="$(mktemp -d)"
  trap 'rm -rf -- "${tmp}"' EXIT
  install -m 0600 -o "${hub_uid}" -g "${hub_uid}" "${pwfile}" "${tmp}/pw"
  run_bootstrap -T -v "${tmp}/pw:/pw:ro" --entrypoint /sakuraops-server hub admin bootstrap -database-url-file /run/secrets/app_database_url -username "${username}" -password-file /pw || rc=$?
fi

case "${rc}" in
  0) echo "lab-bootstrap-admin: administrator '${username}' created (one audit event auth.bootstrap was written)" ;;
  4) echo "lab-bootstrap-admin: refused: an administrator already exists; nothing was changed" >&2 ;;
  3) echo "lab-bootstrap-admin: refused by the hub (password policy, unsafe file or no terminal); nothing was changed" >&2 ;;
  *) echo "lab-bootstrap-admin: failed (exit ${rc})" >&2 ;;
esac
exit "${rc}"
