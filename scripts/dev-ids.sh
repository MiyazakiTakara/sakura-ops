#!/bin/sh
# Validates SAKURAOPS_DEV_UID/GID before anything is built or started: decimal integers
# 1..2147483646 without leading zeros (so 0, 00 and 000 are refused). Same rule as
# deployment/docker/postgres.Dockerfile. Usage: dev-ids.sh <uid> <gid>; exit 1 on invalid.
validid() { case "$1" in ""|*[!0-9]*|0*) return 1 ;; esac; [ "${#1}" -le 10 ] && [ "$1" -le 2147483646 ]; }
if validid "${1-}" && validid "${2-}"; then exit 0; fi
echo "SAKURAOPS_DEV_UID/GID must be decimal integers 1..2147483646 without leading zeros (the dev stack never runs as root)" >&2
exit 1
