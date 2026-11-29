#!/usr/bin/env bash
# Read-only guard run by make dev-up after the postgres image is built. If a database volume
# of this Compose project already exists and is owned by another uid than SAKURAOPS_DEV_UID
# (for example one created by the former root/uid-999 image), fail with a pointer to the
# migration steps. It never changes, chowns or deletes the volume.
set -euo pipefail
uid="${SAKURAOPS_DEV_UID:?}"; tag="${SAKURAOPS_DEV_PG_IMAGE:?}"
vol="${COMPOSE_PROJECT_NAME:-sakuraops-dev}_pgdata"
docker volume inspect "${vol}" >/dev/null 2>&1 || exit 0   # fresh start: nothing to check
owner="$(docker run --rm --pull never --user "${uid}:${SAKURAOPS_DEV_GID:?}" --cap-drop ALL --security-opt no-new-privileges \
  --network none -v "${vol}:/v:ro" --entrypoint stat "${tag}" -c %u /v)" || { echo "dev-check-volume: could not inspect volume ${vol}; not starting" >&2; exit 1; }
if [[ "${owner}" != "${uid}" ]]; then
  echo "Volume ${vol} is owned by uid ${owner}, but the stack runs as uid ${uid}." >&2
  echo "Nothing was changed or deleted. Back up and restore into a new volume, or use another" >&2
  echo "COMPOSE_PROJECT_NAME: see docs/dev/compose.md, 'Existing database volumes'." >&2
  exit 1
fi
