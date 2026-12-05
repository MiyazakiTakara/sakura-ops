#!/usr/bin/env bash
# Upgrade drill of the LAB Compose deployment (issue #105, docs/dev/lab-deploy.md "Upgrading from 99142e7"). LAB ONLY, for a disposable CI runner.
#
# It does what the owner does, with the same scripts and the same directories, between two DIFFERENT releases:
#   1. clones this repository into its own directory, checks out the BASELINE (deployment/compose/upgrade-baseline.txt: the release the owner installed)
#      and runs THAT commit's own scripts: build, lab-secrets, install, bootstrap of the first administrator, verify  ("First install (exact steps)");
#   2. seeds state through the real API: the administrator, a host with a published task and an issued invite, and a REAL agent built from the
#      baseline that enrolls through the enrollment process (invite, claim, approval, certificate from the issuer) and runs against the gateway;
#   3. records what must survive: the rows of the database, the identity the application itself reports (signer public key, issuer CA, the TLS
#      certificates of the three listeners) and the hashes, modes and owners of every secret file;
#   4. checks out the commit under test in the same directory and runs the documented update, verbatim:
#        scripts/lab-install.sh update --backup-dir DIR --expect-sha SHA ; scripts/lab-install.sh verify --manifest-sha256 HASH
#      with the same state and secrets directories (no new secret may be needed: if one is, it fails and says which);
#   5. asserts the result (schema advanced to the latest migration, rows preserved, administrator password still valid, the old agent reconnects to the
#      new gateway, keys and certificates and secrets unchanged, renewal path enabled, old manifest and images retained, the regular checks pass);
#   6. rolls back as documented: from a checkout of the old commit, restores the update's backup with the OLD release into a NEW project and checks that
#      it starts with the old schema and without anything created after the backup.
#
# Environment (all required): LAB_WORK (an existing empty directory), SAKURAOPS_LAB_SECRETS_DIR and SAKURAOPS_LAB_STATE_DIR (neither may exist).
# Needs docker >= 28, sudo (passwordless), jq, curl, openssl and go. Prints no secret, no token and no password. Nothing here touches anything but the
# projects sakuraops-lab and sakuraops-labrb on this runner, and it pushes and pulls nothing (images are built from the clone).
# SC2024: the redirects of the sudo commands are deliberately done by this (unprivileged) shell, so the logs belong to the runner user.
# SC2016: the single-quoted programs are deliberate (they are run by bash -c, not by this shell).
# shellcheck disable=SC2016,SC2024
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
work="${LAB_WORK:?set LAB_WORK to an existing empty directory}"
sec="${SAKURAOPS_LAB_SECRETS_DIR:?set SAKURAOPS_LAB_SECRETS_DIR (it must not exist yet)}"
state="${SAKURAOPS_LAB_STATE_DIR:?set SAKURAOPS_LAB_STATE_DIR (it must not exist yet)}"
export SAKURAOPS_LAB_SECRETS_DIR="${sec}" SAKURAOPS_LAB_STATE_DIR="${state}"
unset SAKURAOPS_LAB_TAG SAKURAOPS_LAB_FRONT_BIND SAKURAOPS_LAB_FRONT_PORT SAKURAOPS_LAB_GATEWAY_BIND SAKURAOPS_LAB_GATEWAY_PORT SAKURAOPS_LAB_ENROLL_BIND \
  SAKURAOPS_LAB_ENROLL_PORT SAKURAOPS_LAB_PUBLIC_ORIGIN SAKURAOPS_LAB_PUBLIC_HOST SAKURAOPS_LAB_FRONT_HUB_PREFIX
proj=sakuraops-lab
rproj=sakuraops-labrb
front_port=9443
gw_port=8443
enroll_port=8444
origin="https://127.0.0.1:9443"
src="${work}/src"
bin="${work}/bin"
pw="${work}/admin_pw"
backups="${work}/backups"
fail=0
agent_pid=""

die() { echo "lab-upgrade-drill: $*" >&2; exit 1; }
step() { echo; echo "=== $*"; }
ok() { echo "ok   - $1"; }
bad() { echo "FAIL - $1" >&2; fail=1; }
check() { # description, command...
  local d="$1"
  shift
  if "$@" >/dev/null 2>&1; then ok "${d}"; else bad "${d}"; fi
}
check_not() { # description, command... (the command must FAIL)
  local d="$1"
  shift
  if "$@" >/dev/null 2>&1; then bad "${d}"; else ok "${d}"; fi
}
expect() { # description, got, want
  if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi
}
cleanup() {
  if [[ -n "${agent_pid}" ]]; then kill "${agent_pid}" 2>/dev/null || true; fi
}
trap cleanup EXIT

[[ -d "${work}" && -z "$(ls -A "${work}")" ]] || die "LAB_WORK must be an existing EMPTY directory"
[[ ! -e "${sec}" && ! -e "${state}" ]] || die "the secrets and state directories must not exist yet (this is a first install)"
for tool in jq openssl curl go; do command -v "${tool}" >/dev/null || die "${tool} is required"; done
if [[ -n "$(docker ps -a -q --filter "label=com.docker.compose.project=${proj}")" ]] || docker volume inspect "${proj}_pgdata" >/dev/null 2>&1; then
  die "the project ${proj} already exists on this machine: the drill needs a disposable runner"
fi

# ---------------------------------------------------------------------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------------------------------------------------------------------
api() { # TOOL COMMAND flags...: the API probe, logged in as the administrator with the password the first install was made with
  local tool="$1" cmd="$2"
  shift 2
  "${bin}/${tool}" "${cmd}" -addr "127.0.0.1:${front_port}" -origin "${origin}" -ca "${sec}/public/front-ca.crt" -user lab-admin -password-file "${pw}" "$@"
}
svc_container() { docker ps -q --filter "label=com.docker.compose.project=$1" --filter "label=com.docker.compose.service=$2" | head -n1; }
psql_in() { # PROJECT SQL: as the database administrator inside the postgres container (the same way lab-install.sh reads the schema version)
  docker exec -i "$(svc_container "$1" postgres)" psql -X -A -t -q -v ON_ERROR_STOP=1 -U sakuraops_admin -d sakuraops -c "$2"
}
schema_of() { psql_in "$1" 'select max(version_id) from sakuraops.goose_db_version' | tr -d '[:space:]'; }
pointer_of() { # PROJECT -> the release the pointer file names
  if [[ "$1" == "${proj}" ]]; then tr -d '\n' <"${state}/current"; else tr -d '\n' <"${state}/current.$1"; fi
}
latest_migration() { # CHECKOUT -> the highest migration number
  find "$1/db/migrations" -maxdepth 1 -name '[0-9]*_*.sql' -printf '%f\n' | sed -n 's/^0*\([0-9][0-9]*\)_.*/\1/p' | sort -n | tail -n1
}
manifest_image() { # MANIFEST SERVICE -> image id
  sed -n 's/^    "'"$2"'": {"id": "\(sha256:[0-9a-f]*\)".*/\1/p' "$1"
}
# labinfo PROJECT signer|issuer: what the running application reports about its own public identity (a one-shot container with the uid and group
# the service admits; no network, read-only, no capability).
labinfo() {
  local p="$1" which="$2" tag c img user sock
  tag="$(pointer_of "${p}")"
  case "${which}" in
    signer) img=worker user=10003:10010 sock=/run/sakuraops/signer/signer.sock ;;
    issuer) img=enroll user=10008:10011 sock=/run/sakuraops/issuer/issuer.sock ;;
    *) die "labinfo: signer or issuer" ;;
  esac
  c="$(svc_container "${p}" "${which}")"
  [[ -n "${c}" ]] || die "no ${which} container in ${p}"
  docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user "${user}" \
    -v "${p}_${which}_run:$(dirname "${sock}"):ro" -v "${bin}/labinfo:/labinfo:ro" --entrypoint /labinfo "sakuraops-lab-${img}:${tag}" "${which}" "${sock}"
}
tls_fp() { # PORT NAME -> the SHA-256 fingerprint of the leaf certificate the listener presents
  local out
  out="$(timeout 20 openssl s_client -connect "127.0.0.1:$1" -servername "$2" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null || true)"
  [[ -n "${out}" ]] || die "no certificate from 127.0.0.1:$1"
  echo "${out}"
}
# The two PUBLIC files the update itself writes (NEXT-029b: the wizard's host command values and the signer's public key) are not part of "the secrets did
# not change": they are filtered out of both snapshots and asserted separately after the update (no key, certificate or secret file is among them).
new_public='public/(enrollment-info\.json|signer-public-key\.txt|enrollment-agent-host\.txt)'
secrets_stat() { sudo find "${sec}" -mindepth 1 -printf '%P %y %m %U %G\n' | grep -Ev "^${new_public} " | LC_ALL=C sort; }
secrets_sha() { sudo sh -c 'cd "$1" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum' _ "${sec}" | grep -Ev "  \./${new_public}\$"; }

snap_sql="select 'goose '||version_id from sakuraops.goose_db_version where is_applied
 union all select 'users '||id||' '||username from sakuraops.users
 union all select 'hosts '||id||' '||alias||' '||env||' '||state from sakuraops.hosts
 union all select 'invites '||id||' '||host_id from sakuraops.enrollment_invites
 union all select 'identities '||id||' '||host_id||' '||state from sakuraops.agent_identities
 union all select 'certs '||issuer_key_id||' '||serial||' '||agent_id from sakuraops.agent_certificates
 union all select 'tasks '||slug from sakuraops.tasks
 union all select 'audit '||seq from sakuraops.audit_events"
snapshot() { # NAME: rows, the identity the application reports, secret files
  local d="${work}/snap-$1"
  mkdir -p "${d}"
  psql_in "${proj}" "${snap_sql}" | LC_ALL=C sort >"${d}/db.txt"
  {
    labinfo "${proj}" signer
    labinfo "${proj}" issuer
    echo "gateway_leaf $(tls_fp "${gw_port}" gateway.lab.invalid)"
    echo "enroll_leaf $(tls_fp "${enroll_port}" enroll.lab.invalid)"
    echo "front_leaf $(tls_fp "${front_port}" localhost)"
  } >"${d}/app.txt"
  secrets_stat >"${d}/secrets.stat"
  secrets_sha >"${d}/secrets.sha"
}
rows_missing() { # BEFORE AFTER: the lines of BEFORE that AFTER no longer has
  LC_ALL=C comm -23 "$1" "$2"
}

# ---------------------------------------------------------------------------------------------------------------------------------------
# 0. Source: one clone, like the owner's /srv/sakuraops-lab/src (the baseline now, the commit under test later, in the SAME directory)
# ---------------------------------------------------------------------------------------------------------------------------------------
step "0. the baseline and the commit under test"
baseline="$(grep -E '^[0-9a-f]{40}$' "${root}/deployment/compose/upgrade-baseline.txt" || true)"
[[ "$(wc -l <<<"${baseline}")" == 1 && -n "${baseline}" ]] || die "deployment/compose/upgrade-baseline.txt must hold exactly one full 40-character commit"
new_sha="$(git -C "${root}" rev-parse HEAD)"
base12="${baseline:0:12}"
new12="${new_sha:0:12}"
[[ "${base12}" != "${new12}" ]] || die "the commit under test IS the baseline: there is nothing to upgrade to"
git -C "${root}" diff --quiet HEAD -- || die "the checkout under test has uncommitted changes"
git -C "${root}" cat-file -e "${baseline}^{commit}" 2>/dev/null || die "the baseline ${baseline} is not in this clone: the CI checkout needs fetch-depth: 0"
if ! git -C "${root}" merge-base --is-ancestor "${baseline}" "${new_sha}"; then echo "note: the baseline is not an ancestor of the commit under test"; fi
echo "baseline (what the owner installed): ${baseline}"
echo "under test (what the owner updates to): ${new_sha}"
git init -q "${src}"
git -C "${src}" remote add origin "${root}"
git -C "${src}" fetch -q origin "+HEAD:refs/remotes/origin/under-test"   # stands in for the owner's `git fetch origin`
[[ "$(git -C "${src}" rev-parse refs/remotes/origin/under-test)" == "${new_sha}" ]] || die "the fetched commit is not ${new_sha}"
git -C "${src}" checkout -q --detach "${baseline}"
[[ "$(git -C "${src}" rev-parse HEAD)" == "${baseline}" ]]
base_latest="$(latest_migration "${src}")"
new_latest="$(latest_migration "${root}")"
echo "latest migration: baseline ${base_latest}, under test ${new_latest}"
mkdir -m 0755 "${bin}"
build_tool() { (cd "$1" && CGO_ENABLED=0 go build -trimpath -o "${bin}/$2" "$3"); }
build_tool "${src}" agent-baseline ./cmd/sakuraops-agent    # the agent of the baseline: what an enrolled lab host runs
build_tool "${src}" labapi-base ./test/labdeploy/labapi     # the baseline's own API probe
build_tool "${root}" labapi ./test/labdeploy/labapi
build_tool "${root}" labinfo ./test/labdeploy/labinfo
(umask 077; openssl rand -hex 24 >"${pw}")

# ---------------------------------------------------------------------------------------------------------------------------------------
# 1. First install of the BASELINE with the baseline's own scripts ("First install (exact steps)")
# ---------------------------------------------------------------------------------------------------------------------------------------
step "1. first install of ${base12} with its own scripts"
cd "${src}"
scripts/lab-install.sh build --expect-sha "${baseline}" 2>&1 | tee "${work}/base-build.out"
base_hash="$(sed -n 's/^lab-install: manifest sha256: \([0-9a-f]\{64\}\).*/\1/p' "${work}/base-build.out" | tail -n1)"
[[ -n "${base_hash}" ]] || die "the baseline build printed no manifest sha256"
sudo scripts/lab-secrets.sh --tag "${base12}" --state-dir "${state}" "${sec}"
scripts/lab-install.sh install --expect-sha "${baseline}"
if ! sudo scripts/lab-bootstrap-admin.sh --secrets-dir "${sec}" --state-dir "${state}" --username lab-admin --password-file "${pw}" >"${work}/bootstrap.out" 2>&1; then
  echo "the (password-free) output of the bootstrap:" >&2
  cat "${work}/bootstrap.out" >&2
  die "the first administrator could not be created"
fi
scripts/lab-install.sh verify --manifest-sha256 "${base_hash}"
expect "the baseline schema is the baseline's latest migration" "$(schema_of "${proj}")" "${base_latest}"
expect "the baseline gateway has no extra group (renewal is not enabled)" "$(docker inspect --format '{{json .HostConfig.GroupAdd}}' "$(svc_container "${proj}" gateway)")" "null"
cp -p "${state}/lab-release.${base12}.json" "${work}/base-manifest.json"

# ---------------------------------------------------------------------------------------------------------------------------------------
# 2. Seed state through the real API and a real agent
# ---------------------------------------------------------------------------------------------------------------------------------------
step "2. seed: administrator, host, task, invites, a real enrolled agent"
api labapi seed -state "${work}/host_seed"
api labapi invite -state "${work}/host_seed" -invite "${work}/inv_seed" -token-file "${work}/tok_seed"
api labapi addhost -alias upgrade-agent -env lab -state "${work}/host_agent"
api labapi invite -state "${work}/host_agent" -invite "${work}/inv_agent" -token-file "${work}/tok_agent"
mkdir -m 0700 "${work}/agent" "${work}/agent/state"
signer_info="$(labinfo "${proj}" signer)"
jq -n --arg s "${work}/agent/state" --arg h "$(tr -d '\n' <"${work}/host_agent")" --arg k "$(sed -n 's/^key_id=//p' <<<"${signer_info}")" \
  --arg p "$(sed -n 's/^public_key_hex=//p' <<<"${signer_info}")" '{state_dir: $s, host_id: $h, trust_keys: [{key_id: $k, public_key: $p}]}' >"${work}/agent/agent.json"
chmod 0600 "${work}/agent/agent.json"
env -i PATH=/usr/bin:/bin "${bin}/agent-baseline" enroll -config "${work}/agent/agent.json" -controller "https://127.0.0.1:${enroll_port}" \
  -controller-ca "${sec}/public/enroll-server-ca.crt" -invite-id "$(tr -d '\n' <"${work}/inv_agent")" -token-file "${work}/tok_agent" \
  -gateway-address "127.0.0.1:${gw_port}" -gateway-server-name gateway.lab.invalid -gateway-ca "${sec}/public/gateway-server-ca.crt" >"${work}/enroll.out" 2>&1 &
enroll_pid=$!
fp=""
for _ in $(seq 1 60); do
  fp="$(grep -Eo 'SHA256:([0-9a-f]{4} ){15}[0-9a-f]{4}' "${work}/enroll.out" | head -n1 || true)"
  if [[ -n "${fp}" ]] || ! kill -0 "${enroll_pid}" 2>/dev/null; then break; fi
  sleep 1
done
[[ -n "${fp}" ]] || { sed 's/enr_[A-Za-z0-9_-]*/enr_REDACTED/g' "${work}/enroll.out" >&2; die "the agent printed no fingerprint"; }
api labapi approve -state "${work}/host_agent" -invite "${work}/inv_agent" -fingerprint "${fp}"
for _ in $(seq 1 90); do
  if ! kill -0 "${enroll_pid}" 2>/dev/null; then break; fi
  sleep 1
done
rc=0
wait "${enroll_pid}" || rc=$?
[[ "${rc}" == 0 ]] || { sed 's/enr_[A-Za-z0-9_-]*/enr_REDACTED/g' "${work}/enroll.out" >&2; die "the agent's enrollment ended with exit ${rc}"; }
check_not "the token is not in the agent's output" grep -qFf "${work}/tok_agent" "${work}/enroll.out"
env -i PATH=/usr/bin:/bin "${bin}/agent-baseline" run -config "${work}/agent/agent.json" >"${work}/agent-run.log" 2>&1 &
agent_pid=$!
online_out=""
for _ in $(seq 1 60); do
  if online_out="$(api labapi online -state "${work}/host_agent" 2>/dev/null)"; then break; fi
  sleep 2
done
[[ "${online_out}" == status=online* ]] || { tail -n 20 "${work}/agent-run.log" >&2; die "the enrolled agent did not come online through the baseline gateway (${online_out:-no answer})"; }
epoch_before="$(sed -n 's/.*epoch=\([0-9]*\).*/\1/p' <<<"${online_out}")"
ok "a real agent enrolled through the baseline enrollment process and is online (${online_out})"
api labapi invites -state "${work}/host_agent" -invite "${work}/inv_agent" -want active >/dev/null
api labapi invites -state "${work}/host_seed" -invite "${work}/inv_seed" -want issued >/dev/null
api labapi verify -state "${work}/host_seed" >/dev/null
api labapi-base verify -state "${work}/host_seed" >/dev/null
ok "seeded: administrator, two users, a host with a published task, an issued invite, an active invite and agent identity"

# ---------------------------------------------------------------------------------------------------------------------------------------
# 3. What must survive
# ---------------------------------------------------------------------------------------------------------------------------------------
step "3. record what must survive the update"
snapshot before
check "the database holds a certificate issued by the baseline's issuer" grep -q '^certs ' "${work}/snap-before/db.txt"
check "the database holds the agent identity" grep -q '^identities ' "${work}/snap-before/db.txt"
check "the application reports a signer public key and an issuer CA" bash -c 'grep -q "^public_key_hex=" "$1" && grep -q "^ca_cert_sha256=" "$1"' _ "${work}/snap-before/app.txt"
echo "recorded: $(wc -l <"${work}/snap-before/db.txt") rows, $(wc -l <"${work}/snap-before/secrets.sha") secret and public files"

# ---------------------------------------------------------------------------------------------------------------------------------------
# 4. The update, exactly as documented
# ---------------------------------------------------------------------------------------------------------------------------------------
step "4. update ${base12} -> ${new12}"
cd "${src}"
git fetch -q origin "+HEAD:refs/remotes/origin/under-test"
git checkout -q --detach "${new_sha}"
[[ "$(git rev-parse HEAD)" == "${new_sha}" ]] || die "git rev-parse HEAD does not print the new commit"
[[ -z "$(git status --porcelain)" ]] || die "git status --porcelain is not empty"
# Does the new commit need a new secret, a new required variable or another manual step? Say it plainly instead of letting the update fail obscurely.
if ! scripts/lab-install.sh preflight >"${work}/preflight-new.out" 2>&1; then
  cat "${work}/preflight-new.out" >&2
  die "UPGRADE NEEDS A MANUAL STEP: the preflight of ${new12} refuses the secrets, state or variables of the installed ${base12} stack (see above). Document the exact step in docs/dev/lab-deploy.md \"Upgrading from 99142e7\" and fix the cause, or make the update not need it"
fi
cfg="$(SAKURAOPS_LAB_TAG="${base12}" docker compose --env-file /dev/null -f "${src}/deployment/compose/compose.lab.yaml" -p "${proj}" config --format json)" \
  || die "UPGRADE NEEDS A MANUAL STEP: the compose file of ${new12} does not render with the variables of the installed stack (a new required variable?)"
needs=0
while IFS= read -r f; do
  [[ -f "${f}" ]] || { echo "the compose file of ${new12} needs a secret file that the installed stack does not have: ${f##*/}" >&2; needs=1; }
done < <(jq -r '.secrets[].file' <<<"${cfg}")
[[ "${needs}" == 0 ]] || die "UPGRADE NEEDS A NEW SECRET: list it in docs/dev/lab-deploy.md \"Upgrading from 99142e7\" with the exact commands"
ok "the update needs no new secret file and no new variable"
scripts/lab-install.sh update --backup-dir "${backups}" --expect-sha "${new_sha}" 2>&1 | tee "${work}/update.out"
new_hash="$(sed -n 's/^lab-install: manifest sha256: \([0-9a-f]\{64\}\).*/\1/p' "${work}/update.out" | tail -n1)"
[[ -n "${new_hash}" ]] || die "the update printed no manifest sha256 of the new release"
backup="$(sed -n 's/^lab-install: backup before the update: //p' "${work}/update.out" | tail -n1)"
[[ -n "${backup}" && -s "${backup}/db.dump" ]] || die "the update printed no backup directory"
scripts/lab-install.sh verify --manifest-sha256 "${new_hash}"

# ---------------------------------------------------------------------------------------------------------------------------------------
# 5. After the update
# ---------------------------------------------------------------------------------------------------------------------------------------
step "5. assertions after the update"
expect "the pointer names the new release" "$(pointer_of "${proj}")" "${new12}"
expect "the schema advanced to the latest migration of the new commit" "$(schema_of "${proj}")" "${new_latest}"
check "update printed the schema version before (${base_latest}) and after (${new_latest})" bash -c 'grep -q "schema version before the update: $1\$" "$3" && grep -q "schema version after the migrations: $2 (before: $1)" "$3"' _ "${base_latest}" "${new_latest}" "${work}/update.out"
for s in postgres hub front signer issuer gateway worker enroll; do
  expect "${s} is running and healthy" "$(docker inspect --format '{{.State.Status}} {{.State.Health.Status}}' "$(svc_container "${proj}" "${s}")")" "running healthy"
done
expect "the new gateway joined the issuer's socket group (renewal enabled)" "$(docker inspect --format '{{json .HostConfig.GroupAdd}}' "$(svc_container "${proj}" gateway)")" '["10011"]'
check "the new issuer runs with -renew-uid" bash -c 'docker inspect --format "{{json .Args}}" "$1" | grep -q "\"-renew-uid\""' _ "$(svc_container "${proj}" issuer)"
# The data.
check "the administrator logs in with the password the first install was made with, the seeded host is there (new probe)" api labapi verify -state "${work}/host_seed"
check "the baseline's own probe still logs in and finds the seeded host" api labapi-base verify -state "${work}/host_seed"
check "the issued invite is still listed, still issued" api labapi invites -state "${work}/host_seed" -invite "${work}/inv_seed" -want issued
check "the enrolled agent's invite is still active" api labapi invites -state "${work}/host_agent" -invite "${work}/inv_agent" -want active
snapshot after
missing="$(rows_missing "${work}/snap-before/db.txt" "${work}/snap-after/db.txt")"
if [[ -z "${missing}" ]]; then ok "every database row recorded before the update is still there (users, hosts, invites, identities, certificates, tasks, audit)"; else bad "rows lost by the update:"; echo "${missing}" >&2; fi
check "the new migrations are recorded" bash -c 'grep -qx "goose $1" "$2"' _ "${new_latest}" "${work}/snap-after/db.txt"
if diff -q "${work}/snap-before/app.txt" "${work}/snap-after/app.txt" >/dev/null; then
  ok "the signer public key, the issuer CA and the three TLS leaf certificates are exactly what they were"
else
  bad "the identity the application reports changed:"
  diff "${work}/snap-before/app.txt" "${work}/snap-after/app.txt" >&2 || true
fi
expect "the secret files, their modes and owners are unchanged (same list)" "$(cat "${work}/snap-after/secrets.stat")" "$(cat "${work}/snap-before/secrets.stat")"
if cmp -s "${work}/snap-before/secrets.sha" "${work}/snap-after/secrets.sha"; then
  ok "every secret and public file has the same sha256"
else
  bad "a secret or public file changed:"
  LC_ALL=C comm -3 "${work}/snap-before/secrets.sha" "${work}/snap-after/secrets.sha" | awk '{print $2}' | sort -u >&2
fi
# NEXT-029b: the owner's first enrollment needs no manual step. The update wrote the public wizard values from what the old install already had and read
# the signer's public half from the EXISTING key (the identity check above proves the key itself did not change); the hub serves a complete command.
check "the update wrote public/enrollment-info.json and public/signer-public-key.txt (public files, readable by the hub's uid)" bash -c 'test -s "$1/public/enrollment-info.json" && test -s "$1/public/signer-public-key.txt" && [ "$(stat -c %a "$1/public/enrollment-info.json")" = 644 ]' _ "${sec}"
expect "public/signer-public-key.txt is the key the running signer reports (key_id and public_key_hex)" "$(cat "${sec}/public/signer-public-key.txt")" "$(grep -E '^(key_id|public_key_hex)=' "${work}/snap-after/app.txt")"
check "the wizard's configuration endpoint returns a COMPLETE host command after the update (command_ready, nothing missing, the signer's key pinned)" \
  api labapi enrollconfig -state "${work}/host_seed" -want "$(sed -n 's/^key_id=//p' "${sec}/public/signer-public-key.txt")"
check "the hub container mounts the public file read-only" bash -c 'docker inspect --format "{{range .Mounts}}{{.Destination}}|{{.RW}}{{println}}{{end}}" "$1" | grep -qx "/etc/sakuraops-enrollment-info.json|false"' _ "$(svc_container "${proj}" hub)"
# The old agent (built from the baseline, certificate from the baseline's issuer) is served by the NEW gateway.
epoch_after=""
online_out=""
for _ in $(seq 1 60); do
  if online_out="$(api labapi online -state "${work}/host_agent" 2>/dev/null)"; then
    epoch_after="$(sed -n 's/.*epoch=\([0-9]*\).*/\1/p' <<<"${online_out}")"
    if [[ -n "${epoch_after}" && "${epoch_after}" -gt "${epoch_before}" ]]; then break; fi
  fi
  sleep 2
done
check "the baseline agent process is still running" kill -0 "${agent_pid}"
if [[ -n "${epoch_after}" && "${epoch_after}" -gt "${epoch_before}" ]]; then
  ok "the baseline agent reconnected to the new gateway with its old certificate (epoch ${epoch_before} -> ${epoch_after})"
else
  bad "the baseline agent did not reconnect to the new gateway (before ${epoch_before}, after '${epoch_after}', ${online_out:-no answer})"
  tail -n 20 "${work}/agent-run.log" >&2 || true
fi
check "a host can be created after the update" api labapi addhost -alias upgrade-post-update -state "${work}/host_post"
# Retained: the old manifest (unchanged), its index entry, its images.
check "the old manifest is unchanged" cmp "${state}/lab-release.${base12}.json" "${work}/base-manifest.json"
expect "the index lists both manifests" "$(wc -l <"${state}/lab-release.sha256" | tr -d ' ')" 2
check "the new manifest exists" test -f "${state}/lab-release.${new12}.json"
for s in postgres migrate hub front signer issuer gateway worker enroll; do
  expect "the old ${s} image is retained with exactly the recorded ID" "$(docker image inspect --format '{{.Id}}' "sakuraops-lab-${s}:${base12}" 2>/dev/null || true)" "$(manifest_image "${work}/base-manifest.json" "${s}")"
done
expect "the backup records the old release" "$(sed -n 's/^release=//p' "${backup}/manifest.txt")" "${base12}"
expect "the backup records the old schema version" "$(sed -n 's/^schema_version=//p' "${backup}/manifest.txt")" "${base_latest}"
# The regular checks of the lab job, against the UPDATED stack (the checks of the commit under test, run from the owner's checkout).
mkdir -m 0755 "${work}/check"
for s in health ports hardening secrets networks gateway-tls enroll; do
  if LAB_WORK="${work}/check" "${src}/scripts/lab-compose-check.sh" "${s}" >"${work}/check-${s}.out" 2>&1; then
    ok "lab-compose-check.sh ${s} passes on the updated stack"
  else
    bad "lab-compose-check.sh ${s} fails on the updated stack:"
    grep -E '^FAIL' "${work}/check-${s}.out" >&2 || tail -n 15 "${work}/check-${s}.out" >&2
  fi
done
check "the renewal path assertions ran and passed (the gateway renews, may not issue, the enrollment process may not renew)" grep -q 'the renewal path is enabled' "${work}/check-enroll.out"

# ---------------------------------------------------------------------------------------------------------------------------------------
# 6. Rollback drill: restore the update's backup with the OLD release into a NEW project
# ---------------------------------------------------------------------------------------------------------------------------------------
step "6. rollback drill: restore ${base12} into ${rproj}"
export SAKURAOPS_LAB_FRONT_PORT=19443 SAKURAOPS_LAB_GATEWAY_PORT=19444 SAKURAOPS_LAB_ENROLL_PORT=19447 SAKURAOPS_LAB_PUBLIC_ORIGIN=https://127.0.0.1:19443 \
  SAKURAOPS_LAB_PUBLIC_HOST=127.0.0.1:19443 SAKURAOPS_LAB_FRONT_HUB_PREFIX=10.250.98
if ! git -C "${root}" diff --quiet "${baseline}" "${new_sha}" -- deployment/compose/compose.lab.yaml db/bootstrap/roles.sql; then
  # The compose file differs: starting the old images with the NEW file must be refused, before anything is created.
  rc=0
  scripts/lab-install.sh restore --from "${backup}" --project "${rproj}" --release "${base12}" --manifest-sha256 "${base_hash}" >"${work}/restore-wrong.out" 2>&1 || rc=$?
  if [[ "${rc}" != 0 ]] && grep -q 'Check out that commit first' "${work}/restore-wrong.out"; then
    ok "restore from the NEW checkout with the OLD release is refused with the instruction to check out the old commit"
  else
    bad "restore of the old release from the new checkout was not refused (exit ${rc})"
    tail -n 10 "${work}/restore-wrong.out" >&2
  fi
  check_not "the refused restore created nothing" docker volume inspect "${rproj}_pgdata"
else
  echo "skip - compose.lab.yaml and roles.sql are identical in the baseline and the commit under test: the wrong-checkout refusal is covered by the docker-free tests only"
fi
git checkout -q --detach "${baseline}"
[[ "$(git rev-parse HEAD)" == "${baseline}" && -z "$(git status --porcelain)" ]] || die "the old checkout is not clean"
rc=0
scripts/lab-install.sh restore --from "${backup}" --project "${rproj}" --release "${base12}" --manifest-sha256 "${base_hash}" >"${work}/restore.out" 2>&1 || rc=$?
if [[ "${rc}" == 0 ]]; then ok "restore --release ${base12} (run from the old commit's checkout) into a new project succeeded"; else bad "the restore failed (exit ${rc})"; tail -n 25 "${work}/restore.out" >&2; fi
if [[ "${rc}" == 0 ]]; then
  front_port=19443
  gw_port=19444
  enroll_port=19447
  origin="https://127.0.0.1:19443"
  check "the restored project verifies against its own pointer" scripts/lab-install.sh verify --project "${rproj}"
  expect "the restored database has the OLD schema version" "$(schema_of "${rproj}")" "${base_latest}"
  expect "the restored project runs the old hub image" "$(docker inspect --format '{{.Image}}' "$(svc_container "${rproj}" hub)")" "$(manifest_image "${work}/base-manifest.json" hub)"
  psql_in "${rproj}" "${snap_sql}" | LC_ALL=C sort >"${work}/snap-restored-db.txt"
  missing="$(rows_missing "${work}/snap-before/db.txt" "${work}/snap-restored-db.txt")"
  if [[ -z "${missing}" ]]; then ok "the restored database has every row recorded before the update"; else bad "rows missing after the restore:"; echo "${missing}" >&2; fi
  check_not "the host created after the update is NOT in the restored database (point in time)" grep -q ' upgrade-post-update ' "${work}/snap-restored-db.txt"
  check "the administrator logs in on the restored stack with the same password" api labapi verify -state "${work}/host_seed"
  check "the restored stack answers readiness through its own front" curl -sS -f --max-time 10 --cacert "${sec}/public/front-ca.crt" --connect-to "127.0.0.1:19443:127.0.0.1:19443" "${origin}/readyz"
  expect "the restore did not move the default pointer (still the new release)" "$(pointer_of "${proj}")" "${new12}"
fi
git checkout -q --detach "${new_sha}"

step "summary"
echo "baseline ${baseline} -> ${new_sha}; schema ${base_latest} -> ${new_latest}"
if [[ "${fail}" != 0 ]]; then
  echo "lab-upgrade-drill: FAILED" >&2
  exit 1
fi
echo "lab-upgrade-drill: all checks passed"
