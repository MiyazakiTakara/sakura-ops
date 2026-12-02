#!/bin/sh
# Verifies the manifest signature with the OpenSSL that the DISPOSABLE container image provides (NEXT-024, docs/dev/release.md).
# Runs as root inside a throwaway container started by scripts/package-ci.sh (this one has network access, only to install the
# openssl package; it holds no secret: the mounts are the public key and the signed release directory, read-only).
#
#   package-openssl-check.sh deb|rpm DIST_DIR PUBLIC_KEY
#
# deb (ubuntu:24.04, OpenSSL 3.0.x): `openssl pkeyutl -verify -rawin` MUST verify the signature and MUST refuse a tampered manifest.
# rpm (oraclelinux:8, OpenSSL 1.1.1): `-rawin` is expected to be unsupported, so the same command MUST fail on the valid
# signature; that asserts the documented limit (the Go verifier is the path there). If a newer image ever supports it, this fails
# on purpose so that the documentation is corrected instead of staying wrong.
set -eu

fmt=$1 dist=$2 pub=$3
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || { echo "FAIL: refusing to run outside a container" >&2; exit 1; }

case "$fmt" in
deb)
	apt-get update -qq >/dev/null
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends openssl >/dev/null
	;;
rpm) command -v openssl >/dev/null 2>&1 || dnf -y -q install openssl >/dev/null ;;
*) echo "FAIL: format must be deb or rpm" >&2; exit 1 ;;
esac
ver=$(openssl version)
echo "INFO: $ver"

verify() { openssl pkeyutl -verify -rawin -pubin -inkey "$pub" -in "$1" -sigfile "$dist/manifest.json.sig" >/tmp/ossl.out 2>&1; }

case "$fmt:$ver" in
deb:"OpenSSL 3."*)
	verify "$dist/manifest.json" || { cat /tmp/ossl.out; echo "FAIL: $ver does not verify the Ed25519 signature" >&2; exit 1; }
	sed 's/"version":"/"version":"9/' "$dist/manifest.json" >/tmp/tampered.json
	if verify /tmp/tampered.json; then echo "FAIL: $ver verified a tampered manifest" >&2; exit 1; fi
	echo "PASS: $ver verifies the signature and refuses a tampered manifest"
	;;
rpm:"OpenSSL 1.1."*)
	if verify "$dist/manifest.json"; then echo "FAIL: $ver verified with -rawin; the documented OpenSSL 1.1.1 limit is out of date" >&2; exit 1; fi
	echo "PASS: $ver cannot verify Ed25519 with -rawin (as documented); the static Go verifier is the path on this image"
	;;
*) echo "FAIL: unexpected $fmt image with $ver" >&2; exit 1 ;;
esac
