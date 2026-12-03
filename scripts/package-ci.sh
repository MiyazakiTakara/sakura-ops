#!/usr/bin/env bash
# Builds, signs and verifies the agent packages inside the runner (or a developer machine) and, with docker, installs them in
# DISPOSABLE containers (NEXT-024, docs/dev/release.md). It never publishes, uploads, tags or releases anything.
#
# The release key here is EPHEMERAL: generated into a private temporary directory, used, and deleted on exit. It is not a release
# key and nothing it signs is ever distributed. No production key exists in the repository, in CI secrets or in the docs.
#
#   scripts/package-ci.sh [--no-containers]
#
# Containers (docker, images pinned by digest; the install checks run with --network none): ubuntu:24.04 for the deb and oraclelinux:8 for the rpm. A container
# is not a VM: no systemd runs and SELinux is not enforcing there, so those checks are NOT RUN (docs/dev/release.md).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${root}"
containers=1
[[ "${1:-}" == "--no-containers" ]] && containers=0

# Pinned multi-arch index digests (looked up 2026-12-02 from the Docker Hub registry; refresh deliberately, never by tag).
ubuntu_image='ubuntu@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2'
oracle_image='oraclelinux@sha256:732d62107de9413a8a5f26912a9692d8a8dfe29e3774d7c907d4a19c4179d392'
ver_a=0.0.0-ci.1
ver_b=0.0.0-ci.2

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT # the ephemeral key goes with it
chmod 0700 "${work}"
mkdir -p "${work}/keys" "${work}/pin" "${work}/bin"
step() { printf '\n== %s\n' "$*"; }
ok() { printf 'PASS: %s\n' "$*"; }
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# The rpm is built by the native rpmbuild (apt-get install rpm on the runner). Without it only the deb is built and checked and the rpm part
# is reported NOT RUN; CI sets SAKURAOPS_REQUIRE_UNIT_CHECKS=1, where that is a failure.
formats="deb,rpm"
if ! command -v rpmbuild >/dev/null || ! command -v rpm >/dev/null; then
	[[ "${SAKURAOPS_REQUIRE_UNIT_CHECKS:-}" != 1 ]] || die "rpmbuild and rpm are required (apt-get install rpm)"
	formats="deb"
	echo "NOT RUN: rpm build and checks (rpmbuild is not installed)"
	[[ "${containers}" == 0 ]] || die "the container checks install the rpm too: install rpm or use --no-containers"
fi

step "release tool (static)"
CGO_ENABLED=0 go build -trimpath -o "${work}/bin/sakuraops-release" ./cmd/sakuraops-release
rel="${work}/bin/sakuraops-release"

step "ephemeral Ed25519 key (thrown away on exit)"
command -v openssl >/dev/null || die "openssl is required"
openssl version
( umask 077 && openssl genpkey -algorithm ed25519 -out "${work}/keys/release.key" 2>/dev/null )
( umask 077 && openssl genpkey -algorithm ed25519 -out "${work}/keys/other.key" 2>/dev/null )
openssl pkey -in "${work}/keys/release.key" -pubout -out "${work}/pin/release.pub"
openssl pkey -in "${work}/keys/other.key" -pubout -out "${work}/pin/other.pub"
# A throwaway CA certificate for the installer-script container check (the key is discarded at once: nothing is ever issued from it).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null -out "${work}/pin/ca.crt" -subj "/CN=ci-ephemeral-ca" -days 1 2>/dev/null
stat -c '  %a %n' "${work}"/keys/*.key | sed "s#${work}/##"

sde="$(git log -1 --format=%ct)"
commit="$(git rev-parse --short=12 HEAD)"
step "build version A and B (SOURCE_DATE_EPOCH=${sde}, commit ${commit}); arm64 is build-only and untested"
for v in a b; do
	ver="ver_${v}"
	bash scripts/release-build.sh -o "${work}/dist-${v}" -v "${!ver}" -c "${commit}" -k "${work}/pin/release.pub" -e "${sde}" -a amd64,arm64 -f "${formats}"
	"${rel}" sign -dir "${work}/dist-${v}" -key "${work}/keys/release.key"
done

step "verify with the Go verifier"
"${rel}" verify -dir "${work}/dist-a" -public-key "${work}/pin/release.pub" -min-version 0.0.0-0 -arch amd64
"${rel}" verify -dir "${work}/dist-b" -public-key "${work}/pin/release.pub" -min-version "${ver_b}" -arch arm64
ok "Go verifier accepts both releases"

step "verify with openssl (base tool; needs OpenSSL 3 for -rawin)"
ossl_major="$(openssl version | sed -n 's/^OpenSSL \([0-9]*\)\..*/\1/p')"
[[ "${ossl_major}" -ge 3 ]] || die "this runner has OpenSSL ${ossl_major}; Ed25519 -rawin needs 3.0 (use the Go verifier on older hosts)"
for v in a b; do
	openssl pkeyutl -verify -rawin -pubin -inkey "${work}/pin/release.pub" -in "${work}/dist-${v}/manifest.json" -sigfile "${work}/dist-${v}/manifest.json.sig"
	d="${work}/dist-${v}"
	# The same check by hand against the file the manifest lists: digest of every artefact.
	python3 -I - "${d}" <<'PY'
import hashlib, json, sys
d = sys.argv[1]
m = json.load(open(d + "/manifest.json"))
for a in m["artefacts"]:
    h = hashlib.sha256(open(d + "/" + a["file"], "rb").read()).hexdigest()
    assert h == a["sha256"], a["file"]
print("sha256 of", len(m["artefacts"]), "artefacts match the signed manifest")
PY
done
ok "openssl verifies the signature and the digests match"

step "negative checks on the real artefacts"
expect_fail() { # expect_fail DESCRIPTION CMD...
	local what="$1"
	shift
	if "$@" >/dev/null 2>&1; then die "${what}: was accepted"; else ok "${what}: refused"; fi
}
cp -r "${work}/dist-a" "${work}/t1"
deb_a="sakuraops-agent_${ver_a}_amd64.deb"
printf '\x00' | dd of="${work}/t1/${deb_a}" bs=1 seek=100 conv=notrunc status=none
expect_fail "a changed byte in a package" "${rel}" verify -dir "${work}/t1" -public-key "${work}/pin/release.pub" -min-version 0.0.0-0
cp -r "${work}/dist-a" "${work}/t2"
printf '\x00' | dd of="${work}/t2/manifest.json" bs=1 seek=40 conv=notrunc status=none
expect_fail "a changed byte in the manifest" "${rel}" verify -dir "${work}/t2" -public-key "${work}/pin/release.pub" -min-version 0.0.0-0
expect_fail "another public key" "${rel}" verify -dir "${work}/dist-a" -public-key "${work}/pin/other.pub" -min-version 0.0.0-0
expect_fail "downgrade (A against minimum B)" "${rel}" verify -dir "${work}/dist-a" -public-key "${work}/pin/release.pub" -min-version "${ver_b}"
cp -r "${work}/dist-a" "${work}/t3"
head -c 63 "${work}/dist-a/manifest.json.sig" >"${work}/t3/manifest.json.sig"
expect_fail "a truncated signature" "${rel}" verify -dir "${work}/t3" -public-key "${work}/pin/release.pub" -min-version 0.0.0-0
cp -r "${work}/dist-a" "${work}/t4"
cp "${work}/dist-b/manifest.json.sig" "${work}/t4/manifest.json.sig"
expect_fail "the signature of another manifest" "${rel}" verify -dir "${work}/t4" -public-key "${work}/pin/release.pub" -min-version 0.0.0-0
cp -r "${work}/dist-a" "${work}/t5"
cp "${work}/dist-a/sakuraops-agent_${ver_a}_amd64.deb" "${work}/t5/sakuraops-agent_${ver_a}_arm64.deb"
if [[ "${formats}" == *rpm* ]]; then
	cp -r "${work}/dist-a" "${work}/t6"
	printf '\x00' | dd of="${work}/t6/sakuraops-agent-${ver_a}.x86_64.rpm" bs=1 seek=300 conv=notrunc status=none
	expect_fail "a changed byte in the rpm" "${rel}" verify -dir "${work}/t6" -public-key "${work}/pin/release.pub" -min-version 0.0.0-0
fi
expect_fail "an amd64 package swapped in for arm64" "${rel}" verify -dir "${work}/t5" -public-key "${work}/pin/release.pub" -min-version 0.0.0-0 -arch arm64
expect_fail "a signing key that is not a regular file (pipe)" "${rel}" sign -dir "${work}/dist-a" -key <(cat "${work}/keys/release.key")
chmod 0644 "${work}/keys/other.key"
rm -f "${work}/t4/manifest.json.sig"
expect_fail "a signing key with mode 0644" "${rel}" sign -dir "${work}/t4" -key "${work}/keys/other.key"
chmod 0600 "${work}/keys/other.key"

step "reproducibility: the same inputs give identical manifests (and so identical digests)"
bash scripts/release-build.sh -o "${work}/dist-a2" -v "${ver_a}" -c "${commit}" -k "${work}/pin/release.pub" -e "${sde}" -a amd64,arm64 -f "${formats}" >/dev/null
cmp "${work}/dist-a/manifest.json" "${work}/dist-a2/manifest.json" || die "builds differ"
for f in "${work}"/dist-a/*.deb "${work}"/dist-a/*.rpm; do
	[[ -e "${f}" ]] || continue
	cmp "${f}" "${work}/dist-a2/$(basename "${f}")" || die "$(basename "${f}") differs between builds"
	printf '  sha256 build 1 = build 2: %s\n' "$(sha256sum "${f}" | sed "s#  ${work}/dist-a/# #")"
done
ok "second build is byte-identical (manifest and every package)"

step "package metadata and contents: list the packages and compare with the expected manifest"
command -v dpkg-deb >/dev/null || die "dpkg-deb is required on the runner"
deb="${work}/dist-a/${deb_a}"
dpkg-deb -I "${deb}" | sed 's/^/  /'
dpkg-deb -c "${deb}" | sed 's/^/  /'
expected=deployment/package/agent/expected-contents.txt
bash scripts/package-contents-check.sh deb "${deb}" "${expected}" "${ver_a}" amd64
bash scripts/package-contents-check.sh deb "${work}/dist-a/sakuraops-agent_${ver_a}_arm64.deb" "${expected}" "${ver_a}" arm64
if [[ "${formats}" == *rpm* ]]; then
	rpm -qpiv --scripts "${work}/dist-a/sakuraops-agent-${ver_a}.x86_64.rpm" | sed 's/^/  /'
	rpmpkg="${work}/dist-a/sakuraops-agent-${ver_a}.x86_64.rpm"
	bash scripts/package-contents-check.sh rpm "${rpmpkg}" "${expected}" "${ver_a}" x86_64
	bash scripts/package-contents-check.sh rpm "${work}/dist-a/sakuraops-agent-${ver_a}.aarch64.rpm" "${expected}" "${ver_a}" aarch64
fi
ok "the contents of every package match the expected manifest"
# Negative: an expected manifest that disagrees (another owner, another mode, an extra path) must fail the same checks.
sed 's/^d 0700 sakuraops-agent sakuraops-agent/d 0700 root sakuraops-agent/' "${expected}" >"${work}/bad-owner.txt"
sed 's/^c 0640 root/c 0644 root/' "${expected}" >"${work}/bad-mode.txt"
{ cat "${expected}"; echo 'f 0644 root root /usr/lib/sakuraops/extra'; } >"${work}/bad-extra.txt"
for bad in bad-owner bad-mode bad-extra; do
	expect_fail "deb against a manifest with ${bad}" bash scripts/package-contents-check.sh deb "${deb}" "${work}/${bad}.txt" "${ver_a}" amd64
	if [[ "${formats}" == *rpm* ]]; then
		expect_fail "rpm against a manifest with ${bad}" bash scripts/package-contents-check.sh rpm "${rpmpkg}" "${work}/${bad}.txt" "${ver_a}" x86_64
	fi
done
if [[ "${formats}" == *rpm* ]]; then
	# Negative: rpms that differ from the good one in exactly one allowlisted property (built from the generated spec with one line
	# changed and a dummy binary). The unmodified variant must pass, so a refusal can only come from the changed line.
	variant_rpm() { # variant_rpm NAME SED_EXPRESSION -> path of the rpm
		local v="${work}/variant-$1"
		mkdir -p "${v}/stage" "${v}/top/BUILD" "${v}/top/RPMS" "${v}/top/SOURCES" "${v}/top/SPECS" "${v}/top/SRPMS" "${v}/top/home"
		cp -R deployment/package/agent/. "${v}/stage/"
		printf 'stand-in binary' >"${v}/stage/sakuraops-agent.bin"
		"${rel}" rpmspec -stage "${v}/stage" -version "${ver_a}" -arch amd64 -source-date-epoch "${sde}" | sed -e "$2" >"${v}/top/SPECS/v.spec"
		env -i PATH="${PATH}" HOME="${v}/top/home" LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH="${sde}" \
			rpmbuild -bb --quiet --target x86_64-linux --define "_topdir ${v}/top" --define "stagedir ${v}/stage" --define "_rpmfilename v.rpm" "${v}/top/SPECS/v.spec" >/dev/null
		printf '%s' "${v}/top/RPMS/v.rpm"
	}
	base="$(variant_rpm base 's/^$//')"
	bash scripts/package-contents-check.sh rpm "${base}" "${expected}" "${ver_a}" x86_64 >/dev/null || die "the unmodified variant rpm is refused: the negative runs below would prove nothing"
	ok "variant rpm (unmodified spec, stand-in binary) passes the contents check"
	declare -A mut=(
		[provides]='/^AutoReqProv/a Provides: passwd'
		[conflicts]='/^AutoReqProv/a Conflicts: sudo'
		[obsoletes]='/^AutoReqProv/a Obsoletes: passwd'
		[requires]='/^AutoReqProv/a Requires: sudo'
		[trigger]=$'$a %triggerin -- bash\n$a true'
		[verifyscript]=$'$a %verifyscript\n$a true'
		[interpreter]='s#^%post -p /bin/sh#%post -p /bin/bash#'
		[filecaps]='s#^\(%attr(0755,root,root) /usr/lib/sakuraops/agent/sakuraops-agent\)#%caps(cap_net_raw=ep) \1#'
		[postun]=$'$a %postun\n$a true'
		[buildhost]='s#^%global _buildhost .*#%global _buildhost other-host#'
	)
	for name in "${!mut[@]}"; do
		v="$(variant_rpm "${name}" "${mut[${name}]}")" || die "could not build the ${name} variant rpm"
		expect_fail "rpm with ${name} changed" bash scripts/package-contents-check.sh rpm "${v}" "${expected}" "${ver_a}" x86_64
	done
fi
if dpkg-deb -c "${deb}" | awk '{ print $1 }' | grep -Eq '^.{3}[sS]|^.{6}[sS]|t$|^.{8}w'; then die "setuid, setgid, sticky or world-writable entry in the deb"; fi
if dpkg-deb -c "${deb}" | grep -Eq 'sudoers|/bin/|/sbin/'; then die "the deb ships a sudoers file or a PATH binary"; fi
ok "deb: no setuid/setgid/sticky/world-writable entry, no sudoers, no PATH binary"

step "ShellCheck (POSIX sh for package scripts, bash for the rest)"
command -v shellcheck >/dev/null || die "shellcheck is required"
shellcheck -s sh deployment/package/agent/scripts/*.sh scripts/package-scripts_test.sh scripts/package-container-check.sh scripts/package-openssl-check.sh
shellcheck -s bash scripts/package-ci.sh scripts/release-build.sh scripts/package-contents-check.sh
ok "ShellCheck clean"
sh scripts/package-scripts_test.sh | tail -1

step "unit: systemd-analyze verify and security (offline)"
if command -v systemd-analyze >/dev/null; then
	printf '#!/bin/sh\n' >"${work}/bin/sakuraops-agent" && chmod 0755 "${work}/bin/sakuraops-agent"
	sed -e "s#/usr/lib/sakuraops/agent/sakuraops-agent#${work}/bin/sakuraops-agent#" -e '/^ConditionPathExists=/d' deployment/package/agent/sakuraops-agent.service >"${work}/sakuraops-agent.service"
	systemd-analyze --version | head -1
	out="$(systemd-analyze verify --man=no "${work}/sakuraops-agent.service" 2>&1 || true)"
	if grep -q 'sakuraops-agent.service' <<<"${out}"; then printf '%s\n' "${out}"; die "systemd-analyze verify reports on the unit"; fi
	ok "systemd-analyze verify: no finding on the unit"
	systemd-analyze security --offline=true --no-pager --threshold=30 "${work}/sakuraops-agent.service" | tail -3
	ok "systemd-analyze security: overall exposure at or below 3.0 (--threshold=30 is in tenths; the score is printed above)"
else
	echo "NOT RUN: systemd-analyze is not installed"
fi

if [[ "${containers}" == 1 ]]; then
	command -v docker >/dev/null || die "docker is required for the container checks (use --no-containers to skip them: NOT RUN)"
	for spec in "deb ${ubuntu_image}" "rpm ${oracle_image}"; do
		fmt="${spec%% *}"
		image="${spec#* }"
		step "disposable container ${image%%@*} (${fmt}): install, check, upgrade, remove"
		docker pull -q "${image}" >/dev/null
		if [[ "${fmt}" == deb ]]; then
			pa="sakuraops-agent_${ver_a}_amd64.deb"
			pb="sakuraops-agent_${ver_b}_amd64.deb"
		else
			pa="sakuraops-agent-${ver_a}.x86_64.rpm"
			pb="sakuraops-agent-${ver_b}.x86_64.rpm"
		fi
		# The only step with network access: install openssl in the image and verify with it. No secret is mounted (public key, signed directory).
		docker run --rm -v "${work}/dist-a:/dist-a:ro" -v "${work}/pin:/pin:ro" -v "${root}/scripts:/ci:ro" "${image}" sh /ci/package-openssl-check.sh "${fmt}" /dist-a /pin/release.pub
		docker run --rm --network none \
			-v "${work}/dist-a:/dist-a:ro" -v "${work}/dist-b:/dist-b:ro" -v "${work}/pin:/pin:ro" -v "${work}/bin:/tools:ro" -v "${root}/scripts:/ci:ro" \
			"${image}" sh /ci/package-container-check.sh "${fmt}" /dist-a "/dist-a/${pa}" /dist-b "/dist-b/${pb}" /pin/release.pub /tools/sakuraops-release "${ver_a}" "${ver_b}"
		# NEXT-025: the real installer script against the same signed release (no network; systemd and SELinux are NOT RUN in a container).
		step "disposable container ${image%%@*} (${fmt}): sakuraops-enroll.sh (verify, install, configure, enroll up to the network, uninstall, purge)"
		docker run --rm --network none \
			-v "${work}/dist-a:/dist-a:ro" -v "${work}/pin:/pin:ro" -v "${work}/bin:/tools:ro" -v "${root}/scripts:/ci:ro" -v "${root}/deployment/enroll:/enroll:ro" \
			"${image}" sh /ci/enroll-script-container-check.sh "${fmt}" /dist-a /pin /tools/sakuraops-release "${ver_a}"
	done
else
	echo "NOT RUN: container install checks (--no-containers)"
fi
echo
echo "package-ci: done (ephemeral key discarded; nothing was published)"
