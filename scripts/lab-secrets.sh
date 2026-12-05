#!/usr/bin/env bash
# Generates the secrets and the LAB keys of the lab Compose deployment (deployment/compose/compose.lab.yaml, docs/dev/lab-deploy.md)
# into a NEW directory outside the repository. LAB ONLY: nothing here is a production or a release key.
#
#   sudo scripts/lab-secrets.sh --tag RELEASE --state-dir DIR [--gateway-name NAME[,NAME...]] [--enroll-name NAME[,NAME...]] [--bin-dir DIR] [--no-chown] ABSOLUTE_DIR
#
# - ABSOLUTE_DIR must not exist yet (the script never overwrites or reuses anything) and must be outside the repository.
# - It is created 0700; every secret is a file, mode 0400, owned by the uid of the ONE service that reads it (the compose file
#   bind-mounts files with their host owner and mode, so this is what keeps a service away from the files of another). Changing
#   the owner needs root: run it with sudo. The directory itself belongs to the invoking user (SUDO_UID), who can run
#   "docker compose" but cannot read the files.
# - Passwords and keys are freshly random. Nothing is copied from the development stack or from the test fixtures.
# - No secret value is ever printed, logged or put on a command line (the tools write files; passwords stay in shell variables
#   that only expand into files).
# - --tag RELEASE (the 12-hex-character git sha printed by `scripts/lab-install.sh build`) names the lab images that make the keys; it is required
#   unless --bin-dir is given. The images must exist (the script runs them with --pull never).
# - The tools that make the keys are the repository's own binaries, run either from the lab images (default: build them first with
#   "docker compose -f deployment/compose/compose.lab.yaml build", they run as a non-root uid with --pull never, no network, no capability and a read-only
#   filesystem) or from --bin-dir (a directory with sakuraops-signer, sakuraops-issuer and sakuraops-gateway; used by the tests).
# - --no-chown is for tests only: files then belong to the invoking user and the stack cannot start with them.
#
# Layout (uid = owner): postgres_password, postgres_pgpass 10001; migrator/app/signer/issuer/gateway/worker/enroll _password 10001
# (db-bootstrap, which runs as the postgres uid, sets the role passwords); <role>_database_url for migrator 10007, app 10002,
# signer 10004, issuer 10006, gateway 10005, worker 10003, enroll 10008 (the separate enrollment process); signer_key 10004; issuer_ca_key and issuer_ca_crt 10006;
# gateway_tls_key, gateway_tls_crt and gateway_client_ca 10005; enroll_tls_key and enroll_tls_crt 10008 (its own listener certificate, never the gateway's); front_tls_key and front_tls_crt 10009 (the TLS front). public/ (0755, owned by the invoking user) holds public material
# only: issuer-ca.crt, gateway-server-ca.crt and enroll-server-ca.crt (to pin in agents), signer-key-id.txt and signer-public-key.txt (key_id= and
# public_key_hex=: the command-signing key a host pins with --trust-key ID=HEX; public). scripts/lab-install.sh also writes public/enrollment-info.json (the wizard's host command).
set -euo pipefail
set +x
umask 077
set -o noclobber

readonly UID_POSTGRES=10001 UID_APP=10002 UID_WORKER=10003 UID_SIGNER=10004 UID_GATEWAY=10005 UID_ISSUER=10006 UID_MIGRATOR=10007 UID_ENROLL=10008 UID_FRONT=10009
readonly GID_SIGNER=10010 GID_ISSUER=10011
readonly DB_NAME=sakuraops

usage() {
  echo "usage: lab-secrets.sh --tag RELEASE --state-dir DIR [--gateway-name NAMES] [--enroll-name NAMES] [--front-name NAMES] [--front-cert FILE --front-key FILE] [--bin-dir DIR] [--no-chown] ABSOLUTE_DIR" >&2
  exit 2
}

gateway_names="gateway.lab.invalid,127.0.0.1"
enroll_names="enroll.lab.invalid,127.0.0.1"
front_names="localhost,127.0.0.1"
front_cert=""
front_key=""
bin_dir=""
image_tag=""
state_dir=""
chown_files=1
dir=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --gateway-name) [[ $# -ge 2 ]] || usage; gateway_names="$2"; shift 2 ;;
    --enroll-name) [[ $# -ge 2 ]] || usage; enroll_names="$2"; shift 2 ;;
    --front-name) [[ $# -ge 2 ]] || usage; front_names="$2"; shift 2 ;;
    --front-cert) [[ $# -ge 2 ]] || usage; front_cert="$2"; shift 2 ;;
    --front-key) [[ $# -ge 2 ]] || usage; front_key="$2"; shift 2 ;;
    --tag) [[ $# -ge 2 ]] || usage; image_tag="$2"; shift 2 ;;
    --state-dir) [[ $# -ge 2 ]] || usage; state_dir="$2"; shift 2 ;;
    --bin-dir) [[ $# -ge 2 ]] || usage; bin_dir="$2"; shift 2 ;;
    --no-chown) chown_files=0; shift ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [[ -z "${dir}" ]] || usage; dir="$1"; shift ;;
  esac
done
[[ -n "${dir}" ]] || usage
[[ "${dir}" == /* ]] || { echo "lab-secrets: the directory must be an absolute path" >&2; exit 2; }
if [[ ! "${gateway_names}" =~ ^[A-Za-z0-9.:_,-]+$ ]]; then
  echo "lab-secrets: --gateway-name takes DNS names or IP addresses separated by commas" >&2
  exit 2
fi
if [[ ! "${enroll_names}" =~ ^[A-Za-z0-9.:_,-]+$ ]]; then
  echo "lab-secrets: --enroll-name takes DNS names or IP addresses separated by commas" >&2
  exit 2
fi
if [[ ! "${front_names}" =~ ^[A-Za-z0-9.:_,-]+$ ]]; then
  echo "lab-secrets: --front-name takes DNS names or IP addresses separated by commas" >&2
  exit 2
fi
if [[ -n "${front_cert}" || -n "${front_key}" ]]; then
  if [[ -z "${front_cert}" || -z "${front_key}" || ! -f "${front_cert}" || ! -f "${front_key}" ]]; then
    echo "lab-secrets: --front-cert and --front-key must be given together and be existing files" >&2
    exit 2
  fi
fi
if [[ "${chown_files}" == 1 && "$(id -u)" != 0 ]]; then
  echo "lab-secrets: run as root (sudo) so each file can be owned by its service uid, or use --no-chown for a test run" >&2
  exit 2
fi
if [[ -n "${bin_dir}" ]]; then
  [[ "${bin_dir}" == /* && -d "${bin_dir}" ]] || { echo "lab-secrets: --bin-dir must be an existing absolute directory" >&2; exit 2; }
else
  if [[ ! "${image_tag}" =~ ^[0-9a-f]{12}$ ]]; then
    echo "lab-secrets: --tag RELEASE (12 hex characters, from 'scripts/lab-install.sh build') is required to run the key tools from the lab images" >&2
    exit 2
  fi
  # The key tools run with the keys' own images: they must be the images the release manifest recorded (the signer, issuer and gateway images).
  if [[ -z "${state_dir}" || ! -f "${state_dir}/lab-release.${image_tag}.json" ]]; then
    echo "lab-secrets: --state-dir DIR must hold lab-release.${image_tag}.json (the manifest of the release whose images make the keys)" >&2
    exit 2
  fi
  for img in signer issuer gateway; do
    want="$(sed -n "s/^    \"${img}\": {\"id\": \"\(sha256:[0-9a-f]\{64\}\)\".*/\1/p" "${state_dir}/lab-release.${image_tag}.json")"
    have="$(docker image inspect --format '{{.Id}}' "sakuraops-lab-${img}:${image_tag}" 2>/dev/null || true)"
    if [[ -z "${want}" || "${have}" != "${want}" ]]; then
      echo "lab-secrets: the image sakuraops-lab-${img}:${image_tag} is not the one the release manifest recorded: refusing to make keys with it" >&2
      exit 2
    fi
  done
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
parent="$(dirname "${dir}")"
[[ -d "${parent}" ]] || { echo "lab-secrets: the parent directory ${parent} does not exist" >&2; exit 2; }
real_parent="$(cd "${parent}" && pwd -P)"
case "${real_parent}/" in
  "${root}/"*) echo "lab-secrets: refusing to write secrets inside the repository" >&2; exit 2 ;;
  *) ;;
esac
dir="${real_parent}/$(basename "${dir}")"
if [[ -e "${dir}" || -L "${dir}" ]]; then
  echo "lab-secrets: ${dir} already exists; refusing to overwrite or reuse it (choose a new directory)" >&2
  exit 1
fi

# From here on we own ${dir}: remove it again if anything fails before the end.
created=0
done_ok=0
cleanup() {
  if [[ "${created}" == 1 && "${done_ok}" != 1 ]]; then
    rm -rf -- "${dir}"
    echo "lab-secrets: failed, the partial directory was removed" >&2
  fi
}
trap cleanup EXIT
mkdir -m 0700 -- "${dir}"
created=1
stage="${dir}/.stage"
mkdir -m 0700 -- "${stage}" "${dir}/public"
chmod 0755 "${dir}/public"
# The key tools never run as root, not even under sudo: in docker mode they run as this uid, which owns only the staging directory.
tool_uid="$(id -u)"
tool_gid="$(id -g)"
if [[ "$(id -u)" == 0 ]]; then
  tool_uid="${UID_MIGRATOR}"
  tool_gid="${UID_MIGRATOR}"
  chown "${tool_uid}:${tool_gid}" "${stage}"
fi

# tool NAME ARGS...: runs sakuraops-NAME. Paths in ARGS are the same inside and outside the container.
tool() {
  local name="$1"
  shift
  if [[ -n "${bin_dir}" ]]; then
    "${bin_dir}/sakuraops-${name}" "$@"
  else
    docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --user "${tool_uid}:${tool_gid}" -v "${stage}:${stage}" "sakuraops-lab-${name}:${image_tag}" "$@"
  fi
}

# place SRC NAME UID [GID]: install SRC as ${dir}/NAME, mode 0400, owned by UID (GID defaults to UID).
place() {
  local src="$1" name="$2" uid="$3" gid="${4:-$3}"
  [[ ! -e "${dir}/${name}" ]] || { echo "lab-secrets: internal error: ${name} exists" >&2; exit 1; }
  cat -- "${src}" >"${dir}/${name}"
  chmod 0400 "${dir}/${name}"
  if [[ "${chown_files}" == 1 ]]; then
    chown "${uid}:${gid}" "${dir}/${name}"
  fi
}

# put_text NAME UID: stdin becomes the file NAME (same rules as place).
put_text() {
  local name="$1" uid="$2"
  [[ ! -e "${dir}/${name}" ]] || { echo "lab-secrets: internal error: ${name} exists" >&2; exit 1; }
  cat >"${dir}/${name}"
  chmod 0400 "${dir}/${name}"
  if [[ "${chown_files}" == 1 ]]; then
    chown "${uid}:${uid}" "${dir}/${name}"
  fi
}

random_hex() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

declare -A pw
for role in migrator app signer issuer gateway worker enroll; do
  pw[${role}]="$(random_hex)"
  printf '%s' "${pw[${role}]}" | put_text "${role}_password" "${UID_POSTGRES}"
done
admin_pw="$(random_hex)"
printf '%s' "${admin_pw}" | put_text postgres_password "${UID_POSTGRES}"
printf 'postgres:5432:%s:sakuraops_admin:%s\n' "${DB_NAME}" "${admin_pw}" | put_text postgres_pgpass "${UID_POSTGRES}"
unset admin_pw

dsn() { # role -> the DSN of sakuraops_<role> (hex password: nothing to URL-quote)
  printf 'postgres://sakuraops_%s:%s@postgres:5432/%s?sslmode=disable\n' "$1" "${pw[$1]}" "${DB_NAME}"
}
dsn migrator | put_text migrator_database_url "${UID_MIGRATOR}"
dsn app | put_text app_database_url "${UID_APP}"
dsn signer | put_text signer_database_url "${UID_SIGNER}"
dsn issuer | put_text issuer_database_url "${UID_ISSUER}"
dsn gateway | put_text gateway_database_url "${UID_GATEWAY}"
dsn worker | put_text worker_database_url "${UID_WORKER}"
dsn enroll | put_text enroll_database_url "${UID_ENROLL}"
unset pw

# Lab keys. Each tool writes into ${stage} (private, removed at the end); the output of the tools is public information only.
tool signer keygen -out "${stage}/signer.key" >"${stage}/signer.out"
place "${stage}/signer.key" signer_key "${UID_SIGNER}" "${GID_SIGNER}"
sed -n 's/^key_id=//p' "${stage}/signer.out" >"${dir}/public/signer-key-id.txt"
grep -E '^(key_id|public_key_hex)=' "${stage}/signer.out" >"${dir}/public/signer-public-key.txt"

tool issuer init-ca -out-dir "${stage}/issuer-ca" -valid-days 365 >/dev/null
place "${stage}/issuer-ca/ca.key" issuer_ca_key "${UID_ISSUER}" "${GID_ISSUER}"
place "${stage}/issuer-ca/ca.crt" issuer_ca_crt "${UID_ISSUER}" "${GID_ISSUER}"
place "${stage}/issuer-ca/ca.crt" gateway_client_ca "${UID_GATEWAY}"

tool gateway init-tls -out-dir "${stage}/gateway-tls" -name "${gateway_names}" -valid-days 90 >/dev/null
place "${stage}/gateway-tls/server.key" gateway_tls_key "${UID_GATEWAY}"
place "${stage}/gateway-tls/server.crt" gateway_tls_crt "${UID_GATEWAY}"

# The enrollment listener's own certificate (a lab CA whose key is discarded, like the gateway's): the agent pins enroll-server-ca.crt.
tool gateway init-tls -out-dir "${stage}/enroll-tls" -name "${enroll_names}" -valid-days 90 >/dev/null
place "${stage}/enroll-tls/server.key" enroll_tls_key "${UID_ENROLL}"
place "${stage}/enroll-tls/server.crt" enroll_tls_crt "${UID_ENROLL}"

# The UI certificate: owner-provided files are copied as they are (the front refuses to start with an invalid pair); otherwise a lab
# self-signed pair (its CA key is discarded) that browsers must be told to trust by hand (public/front-ca.crt).
if [[ -n "${front_cert}" ]]; then
  place "${front_cert}" front_tls_crt "${UID_FRONT}"
  place "${front_key}" front_tls_key "${UID_FRONT}"
  front_source="owner-provided"
else
  tool gateway init-tls -out-dir "${stage}/front-tls" -name "${front_names}" -valid-days 90 >/dev/null
  place "${stage}/front-tls/server.crt" front_tls_crt "${UID_FRONT}"
  place "${stage}/front-tls/server.key" front_tls_key "${UID_FRONT}"
  cat -- "${stage}/front-tls/server-ca.crt" >"${dir}/public/front-ca.crt"
  front_source="lab self-signed"
fi

cat -- "${stage}/gateway-tls/server.crt" >"${dir}/public/gateway-server.crt"
cat -- "${stage}/issuer-ca/ca.crt" >"${dir}/public/issuer-ca.crt"
cat -- "${stage}/gateway-tls/server-ca.crt" >"${dir}/public/gateway-server-ca.crt"
cat -- "${stage}/enroll-tls/server-ca.crt" >"${dir}/public/enroll-server-ca.crt"
cat >"${dir}/public/LAB-ONLY.txt" <<'EOF'
LAB ONLY. Generated by scripts/lab-secrets.sh for the SakuraOps lab deployment (docs/dev/lab-deploy.md).
Every key and certificate here is a lab key: random, local to this deployment, short-lived (gateway certificate 90 days,
issuer CA 365 days), never a production or release key. Do not copy them to another system and never commit them.
issuer-ca.crt, gateway-server-ca.crt and enroll-server-ca.crt are public: pin the second in agent.json (gateway.server_ca) and give the third to
`sakuraops-agent enroll` as the CA of the enrollment listener.
front-ca.crt (only when the UI certificate was generated here) is the lab CA of the UI certificate: import it into the browser by hand.
gateway-server.crt is the gateway's public leaf certificate.
EOF
chmod 0644 "${dir}/public/"*

# Staging area: the CA and TLS private keys exist there as copies until this point.
rm -rf -- "${stage}"

if [[ "${chown_files}" == 1 ]]; then
  # The directory belongs to whoever started sudo, so that user can run docker compose (which only stats the files).
  if [[ -n "${SUDO_UID:-}" && -n "${SUDO_GID:-}" ]]; then
    chown "${SUDO_UID}:${SUDO_GID}" "${dir}"
    chown -R "${SUDO_UID}:${SUDO_GID}" "${dir}/public"
  fi
fi

done_ok=1
echo "lab-secrets: UI certificate: ${front_source}"
echo "lab-secrets: wrote $(find "${dir}" -maxdepth 1 -type f | wc -l | tr -d ' ') secret files and the public/ directory in ${dir} (values not shown)"
if [[ "${chown_files}" != 1 ]]; then
  echo "lab-secrets: --no-chown: the files belong to the current user, the Compose stack cannot start with them (test run only)" >&2
fi
