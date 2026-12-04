#!/usr/bin/env bash
# Writes the PUBLIC enrollment information file of the lab hub (the hub's -enrollment-info-file, docs/dev/add-server-wizard.md, internal/enrollinfo):
# what the "Dodaj serwer" wizard needs to build the host command. Called by scripts/lab-install.sh (install, update, start, restore); it can be run alone.
#
#   scripts/lab-enroll-info.sh --secrets-dir DIR [--out FILE]
#
# Reads only PUBLIC material of DIR/public: gateway-server.crt (its names), gateway-server-ca.crt and enroll-server-ca.crt (sha256 of the files, as `sha256sum`
# prints them on the host), signer-public-key.txt (key_id= and public_key_hex=). It reads no secret file, makes no key and changes nothing else. The output
# holds no secret (no token, key, password or private path) and is written atomically, mode 0644 (the hub's uid reads it through a bind mount).
#
# What is derived, and from where (a value that cannot be derived is LEFT OUT and the wizard says it is missing; this script never fails an install):
#   controller_url        https://HOST:PORT   HOST = SAKURAOPS_LAB_AGENT_HOST, else SAKURAOPS_LAB_ENROLL_BIND, else 127.0.0.1; PORT = SAKURAOPS_LAB_ENROLL_PORT or 8444
#   gateway_address       HOST:PORT           HOST = SAKURAOPS_LAB_AGENT_HOST, else SAKURAOPS_LAB_GATEWAY_BIND, else 127.0.0.1; PORT = SAKURAOPS_LAB_GATEWAY_PORT or 8443
#   gateway_server_name   first DNS name (else IP) in the gateway certificate's subjectAltName (needs openssl)
#   controller_ca_sha256, gateway_ca_sha256   sha256 of public/enroll-server-ca.crt and public/gateway-server-ca.crt
#   trust_keys            the one signer key of public/signer-public-key.txt
#   min_version           SAKURAOPS_LAB_MIN_VERSION, else the previous file's, else 0.2.0-alpha.1 (the first release; a floor against downgrade, not a policy)
#   release_key_id        SAKURAOPS_LAB_RELEASE_KEY_ID, else the previous file's, else left out
#   verifier_sha256       SAKURAOPS_LAB_VERIFIER_SHA256, else the previous file's, else left out
# The names must be in the certificates (docs/dev/lab-deploy.md "LAN opt-in"): the script cannot know which name a host will use, so it uses the address the
# listeners are published on, or SAKURAOPS_LAB_AGENT_HOST when the owner gives a name that both certificates carry.
set -euo pipefail
set +x
umask 022
export LC_ALL=C # regex classes and sort order do not depend on the owner's locale

usage() { echo "usage: $0 --secrets-dir ABSOLUTE_DIR [--out ABSOLUTE_FILE]" >&2; exit 2; }
note() { echo "lab-enroll-info: $*" >&2; }

secdir="" out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --secrets-dir) [[ $# -ge 2 ]] || usage; secdir="$2"; shift 2 ;;
    --out) [[ $# -ge 2 ]] || usage; out="$2"; shift 2 ;;
    *) usage ;;
  esac
done
[[ "${secdir}" == /* && -d "${secdir}/public" ]] || { echo "lab-enroll-info: --secrets-dir must be the absolute directory made by scripts/lab-secrets.sh (public/ is missing)" >&2; exit 2; }
pub="${secdir}/public"
[[ -n "${out}" ]] || out="${pub}/enrollment-info.json"
[[ "${out}" == /* ]] || usage

hostre='^([A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$'
portre='^[0-9]{1,5}$'
hex64='^[0-9a-f]{64}$'
verre='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'

# The previous file (written by this script, one member per line) keeps the three values an owner gives once.
prev() { [[ -f "${out}" && ! -L "${out}" ]] && sed -n "s/^  \"$1\": \"\\([^\"]*\\)\",\\{0,1\\}\$/\\1/p" "${out}" | head -n1 || true; }

# SAKURAOPS_LAB_AGENT_HOST is kept like the other owner values: a one-line public sidecar file remembers it, so an update in a shell that does not
# export it does not silently move the commands back to the bind address. A changed value is announced.
agent_file="$(dirname -- "${out}")/enrollment-agent-host.txt"
agent_host="${SAKURAOPS_LAB_AGENT_HOST:-}"
old_agent=""
if [[ -f "${agent_file}" && ! -L "${agent_file}" ]]; then old_agent="$(head -n1 "${agent_file}")"; fi
if [[ -z "${agent_host}" && -n "${old_agent}" ]]; then agent_host="${old_agent}"; fi
if [[ -n "${agent_host}" && ! "${agent_host}" =~ ${hostre} ]]; then
  note "WARNING: SAKURAOPS_LAB_AGENT_HOST (or the kept value) is not an acceptable host name; ignored"
  agent_host=""
fi
if [[ -n "${agent_host}" && "${agent_host}" != "${old_agent}" ]]; then
  [[ -z "${old_agent}" ]] || note "WARNING: the host name agents use changed from ${old_agent} to ${agent_host}; hosts that were given the old commands still point at ${old_agent}"
  printf '%s\n' "${agent_host}" >"${agent_file}.tmp" && chmod 0644 "${agent_file}.tmp" && mv -f -- "${agent_file}.tmp" "${agent_file}"
fi

lanhost() { # NAME_OF_BIND_VARIABLE -> the host agents use
  local v="${agent_host}" b="${!1:-}"
  if [[ -n "${v}" ]]; then echo "${v}"; elif [[ -n "${b}" && "${b}" != 127.* ]]; then echo "${b}"; else echo 127.0.0.1; fi
}
port() { # VALUE DEFAULT
  # base 10 on purpose: 08080 is not octal; the length is bounded by portre so nothing can wrap around
  if [[ "$1" =~ ${portre} ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); then echo "$((10#$1))"; else echo "$2"; fi
}

members=()
ehost="$(lanhost SAKURAOPS_LAB_ENROLL_BIND)"
ghost="$(lanhost SAKURAOPS_LAB_GATEWAY_BIND)"
eport="$(port "${SAKURAOPS_LAB_ENROLL_PORT:-}" 8444)"
gport="$(port "${SAKURAOPS_LAB_GATEWAY_PORT:-}" 8443)"
if [[ "${ehost}" =~ ${hostre} ]]; then members+=("  \"controller_url\": \"https://${ehost}:${eport}\""); else note "controller_url left out: the host name is not acceptable"; fi
if [[ "${ghost}" =~ ${hostre} ]]; then members+=("  \"gateway_address\": \"${ghost}:${gport}\""); else note "gateway_address left out: the host name is not acceptable"; fi

# The TLS name of the gateway: from the public leaf certificate.
sname=""
if [[ -s "${pub}/gateway-server.crt" ]] && command -v openssl >/dev/null 2>&1; then
  san="$(openssl x509 -in "${pub}/gateway-server.crt" -noout -ext subjectAltName 2>/dev/null | tail -n +2 | tr ',' '\n' | sed 's/^ *//' || true)"
  sname="$(sed -n 's/^DNS://p' <<<"${san}" | head -n1)"
  [[ -n "${sname}" ]] || sname="$(sed -n 's/^IP Address://p' <<<"${san}" | head -n1)"
fi
if [[ "${sname}" =~ ^[A-Za-z0-9.:-]{1,253}$ ]]; then members+=("  \"gateway_server_name\": \"${sname}\""); else note "gateway_server_name left out: it could not be read from public/gateway-server.crt (openssl needed)"; fi

for pair in "controller_ca_sha256:enroll-server-ca.crt" "gateway_ca_sha256:gateway-server-ca.crt"; do
  f="${pub}/${pair#*:}"
  if [[ -s "${f}" ]]; then
    h="$(sha256sum "${f}" | cut -d' ' -f1)"
    if [[ "${h}" =~ ${hex64} ]]; then members+=("  \"${pair%%:*}\": \"${h}\""); fi
  fi
done

kid="" kpub=""
if [[ -s "${pub}/signer-public-key.txt" ]]; then
  kid="$(sed -n 's/^key_id=//p' "${pub}/signer-public-key.txt" | head -n1)"
  kpub="$(sed -n 's/^public_key_hex=//p' "${pub}/signer-public-key.txt" | head -n1)"
fi
if [[ "${kid}" =~ ^ed25519:[0-9a-f]{32}$ && "${kpub}" =~ ${hex64} ]]; then
  members+=("  \"trust_keys\": [{\"key_id\": \"${kid}\", \"public_key\": \"${kpub}\"}]")
else
  note "trust_keys left out: public/signer-public-key.txt is missing or malformed"
fi

minv="${SAKURAOPS_LAB_MIN_VERSION:-$(prev min_version)}"; minv="${minv:-0.2.0-alpha.1}"
if [[ "${minv}" =~ ${verre} ]]; then members+=("  \"min_version\": \"${minv}\""); else note "min_version left out: not a version"; fi
rk="${SAKURAOPS_LAB_RELEASE_KEY_ID:-$(prev release_key_id)}"
if [[ "${rk}" =~ ^rel-ed25519:[0-9a-f]{32}$ ]]; then members+=("  \"release_key_id\": \"${rk}\""); elif [[ -n "${rk}" ]]; then note "release_key_id left out: wrong shape"; fi
vs="${SAKURAOPS_LAB_VERIFIER_SHA256:-$(prev verifier_sha256)}"
if [[ "${vs}" =~ ${hex64} ]]; then members+=("  \"verifier_sha256\": \"${vs}\""); elif [[ -n "${vs}" ]]; then note "verifier_sha256 left out: wrong shape"; fi

tmp="$(mktemp "${out}.XXXXXX")"
trap 'rm -f -- "${tmp}"' EXIT
{
  echo "{"
  n=${#members[@]}
  for ((i = 0; i < n; i++)); do
    if ((i < n - 1)); then echo "${members[i]},"; else echo "${members[i]}"; fi
  done
  echo "}"
} >"${tmp}"
chmod 0644 "${tmp}"
mv -f -- "${tmp}" "${out}"
trap - EXIT
note "wrote ${out} ($(( ${#members[@]} )) values; no secret in it)"
