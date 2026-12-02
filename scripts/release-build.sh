#!/usr/bin/env bash
# Builds the unsigned release packages and their manifest (NEXT-024, docs/dev/release.md). Deterministic: -trimpath, no VCS stamping,
# empty build id, every packaged file stamped with SOURCE_DATE_EPOCH. The deb is written by `sakuraops-release deb` (a small
# reviewed writer; dpkg-deb cannot record the non-root owner names), the rpm by the native rpmbuild from a generated spec
# (`sakuraops-release rpmspec`). Both read the one layout in internal/release/layout.go.
# It signs nothing, publishes nothing and installs nothing; signing is `sakuraops-release sign` with a key file you name.
#
#   scripts/release-build.sh -o OUT_DIR -v VERSION -c COMMIT -k PUBLIC_KEY_PEM [-e SOURCE_DATE_EPOCH] [-a amd64,arm64] [-f deb,rpm]
#
# OUT_DIR must not exist or be empty. amd64 packages are for the lab matrix; arm64 is compiled only and marked untested.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="" version="" commit="" pubkey="" sde="${SOURCE_DATE_EPOCH:-}" arches="amd64,arm64" formats="deb,rpm"
usage() { echo "usage: $0 -o OUT_DIR -v VERSION -c COMMIT -k PUBLIC_KEY_PEM [-e SOURCE_DATE_EPOCH] [-a amd64,arm64] [-f deb,rpm]" >&2; exit 2; }
while getopts "o:v:c:k:e:a:f:" opt; do
	case "${opt}" in
	o) out="${OPTARG}" ;;
	v) version="${OPTARG}" ;;
	c) commit="${OPTARG}" ;;
	k) pubkey="${OPTARG}" ;;
	e) sde="${OPTARG}" ;;
	a) arches="${OPTARG}" ;;
	f) formats="${OPTARG}" ;;
	*) usage ;;
	esac
done
[[ -n "${out}" && -n "${version}" && -n "${commit}" && -n "${pubkey}" && -n "${sde}" ]] || usage

# Values reach -ldflags and file names: only these characters get through (the Go side validates again, strictly).
[[ ${#version} -le 64 && "${version}" =~ ^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$ ]] || { echo "release-build: version is not MAJOR.MINOR.PATCH[-prerelease]" >&2; exit 2; }
[[ "${commit}" =~ ^[0-9a-f]{7,40}$ ]] || { echo "release-build: commit must be 7..40 lower-case hex digits" >&2; exit 2; }
[[ "${sde}" =~ ^[0-9]{1,11}$ ]] || { echo "release-build: SOURCE_DATE_EPOCH must be an integer" >&2; exit 2; }
IFS=, read -r -a arch_list <<<"${arches}"
for a in "${arch_list[@]}"; do [[ "${a}" == amd64 || "${a}" == arm64 ]] || { echo "release-build: architecture ${a} is not amd64 or arm64" >&2; exit 2; }; done
IFS=, read -r -a format_list <<<"${formats}"
want_rpm=0
for f in "${format_list[@]}"; do
	[[ "${f}" == deb || "${f}" == rpm ]] || { echo "release-build: format ${f} is not deb or rpm" >&2; exit 2; }
	[[ "${f}" == rpm ]] && want_rpm=1
done
if [[ "${want_rpm}" == 1 ]]; then command -v rpmbuild >/dev/null || { echo "release-build: rpmbuild is required for the rpm format (CI installs the rpm package); use -f deb to build the deb only" >&2; exit 2; }; fi
[[ -f "${pubkey}" ]] || { echo "release-build: public key file not found" >&2; exit 2; }
if [[ -e "${out}" ]]; then
	[[ -d "${out}" && -z "$(ls -A "${out}")" ]] || { echo "release-build: ${out} exists and is not an empty directory" >&2; exit 2; }
fi
mkdir -p "${out}"
out="$(cd "${out}" && pwd)"
pubkey="$(cd "$(dirname "${pubkey}")" && pwd)/$(basename "${pubkey}")"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
cd "${root}"

# Anything in the caller's environment that changes what the compiler produces is dropped; the fixed values follow.
clean=(env -u GOFLAGS -u GOOS -u GOARCH -u CGO_ENABLED -u GOAMD64 -u GOARM64 -u GOEXPERIMENT -u GOWORK -u GOFIPS140 -u SOURCE_DATE_EPOCH GOTOOLCHAIN=local)

"${clean[@]}" CGO_ENABLED=0 go build -trimpath -mod=readonly -o "${work}/sakuraops-release" ./cmd/sakuraops-release

buildinfo=github.com/MiyazakiTakara/sakura-ops/internal/buildinfo
ldflags="-s -w -buildid= -X ${buildinfo}.Version=${version} -X ${buildinfo}.Commit=${commit}"
first_binary=""
for arch in "${arch_list[@]}"; do
	stage="${work}/stage-${arch}"
	mkdir -p "${stage}"
	cp -R deployment/package/agent/. "${stage}/"
	"${clean[@]}" CGO_ENABLED=0 GOOS=linux GOARCH="${arch}" GOAMD64=v1 GOARM64=v8.0 \
		go build -trimpath -buildvcs=false -mod=readonly -ldflags "${ldflags}" -o "${stage}/sakuraops-agent.bin" ./cmd/sakuraops-agent
	[[ -n "${first_binary}" ]] || first_binary="${stage}/sakuraops-agent.bin"
	find "${stage}" -exec touch -h -d "@${sde}" {} +
	rpm_arch="x86_64"
	[[ "${arch}" == arm64 ]] && rpm_arch="aarch64"
	for f in "${format_list[@]}"; do
		if [[ "${f}" == deb ]]; then
			"${work}/sakuraops-release" deb -stage "${stage}" -version "${version}" -arch "${arch}" -source-date-epoch "${sde}" \
				-out "${out}/sakuraops-agent_${version}_${arch}.deb"
		else
			rpmtop="${work}/rpm-${arch}"
			mkdir -p "${rpmtop}/BUILD" "${rpmtop}/RPMS" "${rpmtop}/SOURCES" "${rpmtop}/SPECS" "${rpmtop}/SRPMS" "${rpmtop}/home"
			"${work}/sakuraops-release" rpmspec -stage "${stage}" -version "${version}" -arch "${arch}" -source-date-epoch "${sde}" >"${rpmtop}/SPECS/sakuraops-agent.spec"
			# HOME points at an empty directory so no ~/.rpmmacros of the builder reaches the package; the macros that matter are in the spec.
			env -i PATH="${PATH}" HOME="${rpmtop}/home" LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH="${sde}" \
				rpmbuild -bb --quiet --target "${rpm_arch}-linux" --define "_topdir ${rpmtop}" --define "stagedir ${stage}" --define "_rpmfilename sakuraops-agent.rpm" \
				"${rpmtop}/SPECS/sakuraops-agent.spec" >/dev/null
			cp "${rpmtop}/RPMS/sakuraops-agent.rpm" "${out}/sakuraops-agent-${version}.${rpm_arch}.rpm"
		fi
	done
done

"${work}/sakuraops-release" manifest -dir "${out}" -version "${version}" -commit "${commit}" -public-key "${pubkey}" \
	-source-date-epoch "${sde}" -agent-binary "${first_binary}"
