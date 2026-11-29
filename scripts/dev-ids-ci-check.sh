#!/usr/bin/env bash
# CI check: invalid uid/gid is refused by `make dev-up` and by postgres.Dockerfile for the
# right reason (the validation message), never for an unrelated one (network, daemon, secret).
# A positive control proves the image build itself works in this environment.
# Needs docker; run from the repository root. Prints only validation output, no secrets.
set -euo pipefail

df=deployment/docker/postgres.Dockerfile
make_msg='SAKURAOPS_DEV_UID/GID must be decimal integers'
# Anchored on the BuildKit plain-progress prefix ("#7 0.3 ") so the RUN command echo
# and the xtrace line cannot satisfy it; only real stderr output of the check does.
df_re='^#[0-9]+ [0-9.]+ POSTGRES_UID/POSTGRES_GID must be decimal integers'

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "positive control: docker build with valid explicit uid/gid"
docker build --pull=false --progress=plain -f "$df" \
  --build-arg POSTGRES_UID=1234 --build-arg POSTGRES_GID=1234 . >/dev/null \
  || fail "valid uid/gid 1234 build failed; negative cases would be meaningless"

check_make() { # name var value
  local out rc=0
  out=$(make dev-up "$2=$3" 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "make accepted $1 '$3'"
  grep -qF "$make_msg" <<<"$out" || fail "make refused $1 '$3' without the validation message"
  if grep -qE 'Building|Creating|Started|docker compose' <<<"$out"; then
    fail "make reached compose for $1 '$3'"
  fi
}

check_docker() { # name arg value
  local out rc=0
  out=$(docker build --pull=false --progress=plain -f "$df" --build-arg "$2=$3" . 2>&1) || rc=$?
  [ "$rc" -ne 0 ] || fail "Dockerfile accepted $1 '$3'"
  grep -qE "$df_re" <<<"$out" || fail "Dockerfile refused $1 '$3' without the validation message"
}

for v in 0 00 000 01 abc ""; do
  check_make uid SAKURAOPS_DEV_UID "$v"
  check_make gid SAKURAOPS_DEV_GID "$v"
  [ -n "$v" ] || continue
  check_docker uid POSTGRES_UID "$v"
  check_docker gid POSTGRES_GID "$v"
done
echo "OK: invalid ids refused with the validation message"
