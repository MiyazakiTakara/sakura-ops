# shellcheck shell=bash disable=SC2034,SC2154
# Shared by scripts/lab-secrets.sh (new install) and scripts/lab-install.sh rekey-server-tls (new names in the server certificates).
# Sourced, never run. LAB ONLY. Makes the per-listener lab server certificates (`sakuraops-gateway init-tls`: a lab CA, a leaf and the leaf key; the
# CA key is discarded). It prints no key. The caller defines tool NAME ARGS... (runs sakuraops-NAME as a non-root uid from the lab images or --bin-dir).

lab_tls_valid_days=90
lab_gateway_default_names="gateway.lab.invalid,127.0.0.1"
lab_enroll_default_names="enroll.lab.invalid,127.0.0.1"
lab_front_default_names="localhost,127.0.0.1"

# lab_tls_names_ok NAMES: DNS names or IP addresses separated by commas (the same rule for every listener).
lab_tls_names_ok() { [[ "$1" =~ ^[A-Za-z0-9.:_,-]+$ ]]; }

# lab_tls_merge DEFAULTS GIVEN: the defaults first, then the given names, without duplicates.
lab_tls_merge() {
  printf '%s,%s' "$1" "$2" | tr ',' '\n' | awk 'NF && !seen[$0]++' | paste -sd, -
}

# lab_tls_generate OUT_DIR NAMES: OUT_DIR/server.key, server.crt and server-ca.crt for NAMES.
lab_tls_generate() {
  tool gateway init-tls -out-dir "$1" -name "$2" -valid-days "${lab_tls_valid_days}" >/dev/null
}

# Needs: bin_dir, image_tag, stage, tool_uid, tool_gid (set by the caller).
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
