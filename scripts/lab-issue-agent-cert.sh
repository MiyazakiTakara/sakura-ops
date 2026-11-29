#!/usr/bin/env bash
# Lab helper (NEXT-017a): certify an agent's key WITHOUT enrollment, through the issuer's Unix socket, on a disposable lab host.
# It is not an issuance path of its own: it runs `sakuraops-agent keygen-csr` and `sakuraops-issuer request`, so every check of the
# issuer (peer uid, active identity, eligible host, lab environment, profile, key reuse) applies. Real hosts are certified by enrollment (P08).
#
#   scripts/lab-issue-agent-cert.sh AGENT_CONFIG ISSUER_SOCKET AGENT_ID OUT_CERT
#
# AGENT_CONFIG is an agent.json with host_id and agent_id set (the identity created with POST /api/v1/hosts/{id}/agent-identity).
# The agent's private key is written to its state directory by `keygen-csr` and never printed; the CSR goes to a temporary file that is removed.
# Needs sakuraops-agent and sakuraops-issuer in PATH (or AGENT_BIN / ISSUER_BIN), run as the agent user, who must be in the issuer's -allowed-uid list.
set -euo pipefail
umask 077
[ "$#" -eq 4 ] || { echo "usage: $0 AGENT_CONFIG ISSUER_SOCKET AGENT_ID OUT_CERT" >&2; exit 2; }
cfg=$1 sock=$2 agent_id=$3 out=$4
agent_bin=${AGENT_BIN:-sakuraops-agent}
issuer_bin=${ISSUER_BIN:-sakuraops-issuer}
[ -f "${cfg}" ] || { echo "no such configuration: ${cfg}" >&2; exit 2; }
[ -S "${sock}" ] || { echo "no such socket: ${sock}" >&2; exit 2; }
[ ! -e "${out}" ] || { echo "refusing to overwrite ${out}" >&2; exit 3; }
csr=$(mktemp)
trap 'rm -f "${csr}"' EXIT
"${agent_bin}" keygen-csr -config "${cfg}" > "${csr}"
"${issuer_bin}" request -socket "${sock}" -agent-id "${agent_id}" -csr "${csr}" -out "${out}"
echo "certificate written to ${out}; add cert_file and ca_bundle to ${cfg}, then: ${agent_bin} check -config ${cfg}"
