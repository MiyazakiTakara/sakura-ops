# SakuraOps development PostgreSQL image: the official image without a runnable gosu, non-root.
# DEVELOPMENT ONLY; not published or distributed. The final RUN deletes gosu in a derived
# layer: it is absent from the merged runtime filesystem (and from the scanners' view of the
# final image), but the pinned base layers of the OCI image still contain the file under a
# whiteout. Residual Debian findings of the base image remain and are reported by the scan.
# Build context is the repository root. The base is pinned by digest; the tag is a comment.
#
# Why derived: the official entrypoint starts as root only to chown PGDATA and then
# drops privileges with gosu (a Go binary whose bundled standard library carries known
# vulnerabilities). SakuraOps never starts PostgreSQL as root, so the entrypoint never
# takes that branch and gosu is dead weight. It is removed from the image instead of
# being ignored in the scan (see the note above about layers).
#
# Why POSTGRES_UID/POSTGRES_GID: Compose (outside Swarm) bind-mounts secret files with
# the host owner and mode (0600, developer uid). The container must therefore run as
# that uid to read POSTGRES_PASSWORD_FILE, and a fresh named volume takes ownership from
# the image directory. The build re-numbers the image's postgres user to the uid:gid
# passed by Compose (SAKURAOPS_DEV_UID/GID), so initdb finds a passwd entry for the
# running uid and /var/lib/postgresql is owned by it, all without root at runtime.
# Only the ownership of two directories depends on the build args; package content
# does not, so the default (1000:1000) is what the image scan builds.
# Each value must be a plain decimal integer in 1..2147483646 without leading zeros
# (so 0, 00 and 000 are all refused; tested in internal/imagescan/plan_test.go).

# postgres:18-trixie (PostgreSQL 18, current supported major)
FROM postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328

ARG POSTGRES_UID=1000
ARG POSTGRES_GID=1000

RUN set -eux; \
    validid() { case "$1" in ""|*[!0-9]*|0*) return 1 ;; esac; [ "${#1}" -le 10 ] && [ "$1" -le 2147483646 ]; }; \
    validid "${POSTGRES_UID}" && validid "${POSTGRES_GID}" || { echo "POSTGRES_UID/POSTGRES_GID must be decimal integers 1..2147483646 without leading zeros" >&2; exit 1; }; \
    rm -f /usr/local/bin/gosu; \
    if [ "$(id -g postgres)" != "${POSTGRES_GID}" ]; then groupmod --non-unique --gid "${POSTGRES_GID}" postgres; fi; \
    if [ "$(id -u postgres)" != "${POSTGRES_UID}" ]; then usermod --non-unique --uid "${POSTGRES_UID}" --gid "${POSTGRES_GID}" postgres; fi; \
    mkdir -p /var/lib/postgresql /var/run/postgresql; \
    chown -R postgres:postgres /var/lib/postgresql /var/run/postgresql; \
    test ! -e /usr/local/bin/gosu; \
    test "$(id -u postgres)" = "${POSTGRES_UID}"; \
    test "$(id -u postgres)" != 0; \
    test "$(id -g postgres)" != 0

# Security update ahead of the upstream rebuild (added 2026-12-05): Debian security published OpenSSL 3.5.10-1~deb13u1 (HIGH, fixable:
# CVE-2026-107493, -107494, -107496, -121482, -124709, -84786, -88823, ...) while the pinned base digest (built 2026-11-26) still has 3.5.9.
# Exact versions only, verified after install; nothing else is upgraded. Remove this step once the pinned base digest contains them.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends --only-upgrade \
        openssl=3.5.10-1~deb13u1 libssl3t64=3.5.10-1~deb13u1 openssl-provider-legacy=3.5.10-1~deb13u1; \
    rm -rf /var/lib/apt/lists/*; \
    for p in openssl libssl3t64 openssl-provider-legacy; do test "$(dpkg-query -W -f='${Version}' "$p")" = 3.5.10-1~deb13u1; done

USER postgres
