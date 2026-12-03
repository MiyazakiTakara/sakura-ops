#!/usr/bin/env bash
# Creates the generated development secrets in .dev-secrets/ (git-ignored, 0700 dir,
# 0600 files) if they do not exist yet. Never prints a secret value.
#   postgres_password        admin (superuser) password: postgres and db-bootstrap
#   migrator_password        sakuraops_migrator password: db-bootstrap
#   app_password             sakuraops_app password: db-bootstrap
#   signer_password          sakuraops_signer password: db-bootstrap
#   issuer_password          sakuraops_issuer password: db-bootstrap
#   gateway_password         sakuraops_gateway password: db-bootstrap
#   worker_password          sakuraops_worker password: db-bootstrap
#   enroll_password          sakuraops_enroll password: db-bootstrap (the separate enrollment process; issue #99)
#   migrator_database_url    DSN of sakuraops_migrator: the migrate job only
#   app_database_url         DSN of sakuraops_app: the hub only
#   signer_database_url      DSN of sakuraops_signer: the signer only (no container uses it yet; P06)
#   issuer_database_url      DSN of sakuraops_issuer: the issuer only (no container uses it yet; NEXT-017a)
#   gateway_database_url     DSN of sakuraops_gateway: the gateway only (no container uses it yet; NEXT-017b)
#   worker_database_url      DSN of sakuraops_worker: the run worker only (no container uses it yet; NEXT-018a)
#   enroll_database_url      DSN of sakuraops_enroll: the enrollment process only (no dev container runs it: the dev stack has no issuer; the lab
#                            stack and scripts/lab.sh do)
# The DSN files are rewritten from the password files on every run, so they cannot
# drift from them. Passwords are hex: no characters that need URL quoting.
set -euo pipefail
umask 077

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="${SAKURAOPS_DEV_SECRETS_DIR:-${root}/.dev-secrets}"

mkdir -p "${dir}"
chmod 0700 "${dir}"

ensure_password() { # name
  local file="${dir}/$1"
  if [[ -s "${file}" ]]; then
    chmod 0600 "${file}"
    echo "dev-secrets: $1 already present (kept)"
    return
  fi
  head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"${file}"
  chmod 0600 "${file}"
  echo "dev-secrets: created $1 (value not shown)"
}

write_dsn() { # name role password-file
  local file="${dir}/$1" pw
  pw="$(cat "${dir}/$3")"
  printf 'postgres://%s:%s@postgres:5432/sakuraops?sslmode=disable\n' "$2" "${pw}" >"${file}"
  chmod 0600 "${file}"
}

ensure_password postgres_password
ensure_password migrator_password
ensure_password app_password
ensure_password signer_password
ensure_password issuer_password
ensure_password gateway_password
ensure_password worker_password
ensure_password enroll_password
write_dsn migrator_database_url sakuraops_migrator migrator_password
write_dsn app_database_url sakuraops_app app_password
write_dsn signer_database_url sakuraops_signer signer_password
write_dsn issuer_database_url sakuraops_issuer issuer_password
write_dsn gateway_database_url sakuraops_gateway gateway_password
write_dsn worker_database_url sakuraops_worker worker_password
write_dsn enroll_database_url sakuraops_enroll enroll_password
echo "dev-secrets: database URL files written (values not shown)"
