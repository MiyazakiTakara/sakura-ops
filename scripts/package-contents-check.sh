#!/usr/bin/env bash
# Lists what a built agent package really contains and compares it with the expected manifest (NEXT-024, docs/dev/release.md).
# Checks the file list, types, modes, owners and groups, the conffile flag, the scriptlets (byte-identical to the repository scripts),
# the package metadata (name, version, architecture, licence, dependency) and that nothing is setuid, setgid, sticky or world-writable.
# Reads the package only: nothing is installed or executed from it. Needs dpkg-deb (deb) or rpm (rpm).
#
#   scripts/package-contents-check.sh deb|rpm PACKAGE EXPECTED_CONTENTS VERSION ARCH [SCRIPT_DIR]
#
# VERSION is the SemVer of the release. ARCH is the deb name (amd64, arm64) for a deb and the rpm name (x86_64, aarch64) for an rpm.
# SCRIPT_DIR defaults to the repository's deployment/package/agent/scripts.
set -euo pipefail

[[ $# -ge 5 ]] || { echo "usage: $0 deb|rpm PACKAGE EXPECTED_CONTENTS VERSION ARCH [SCRIPT_DIR]" >&2; exit 2; }
fmt=$1 pkg=$2 expected=$3 version=$4 arch=$5
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
scripts="${6:-${root}/deployment/package/agent/scripts}"
die() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
[[ -f "${pkg}" && -f "${expected}" ]] || die "package or expected manifest not found"

tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
want="${tmp}/want"
got="${tmp}/got"
grep -Ev '^[[:space:]]*(#|$)' "${expected}" | LC_ALL=C sort -k5 >"${want}"
pkgver="${version/-/\~}"

# Both branches write the normalised listing "TYPE MODE OWNER GROUP PATH" to ${got}. A mode with an S in front carries a setuid, setgid
# or sticky bit; BAD is a type other than directory or regular file (a symlink, device, ...).
case "${fmt}" in
deb)
	command -v dpkg-deb >/dev/null || die "dpkg-deb is required"
	# dpkg-deb -c prints "drwxr-xr-x owner/group size date time ./path". The mode string is converted to octal.
	dpkg-deb -c "${pkg}" | awk '
		function oct(s,   i, v, c, out) {
			out = ""
			for (i = 0; i < 3; i++) {
				v = 0
				if (substr(s, 2 + 3 * i, 1) == "r") v += 4
				if (substr(s, 3 + 3 * i, 1) == "w") v += 2
				c = substr(s, 4 + 3 * i, 1)
				if (c == "x" || c == "s" || c == "t") v += 1
				out = out v
			}
			if (s ~ /^.{3}[sS]|^.{6}[sS]|[tT]$/) out = "S" out; else out = "0" out
			return out
		}
		{
			t = substr($1, 1, 1)
			split($2, og, "/")
			p = $6
			sub(/^\./, "", p); sub(/\/$/, "", p)
			if (p == "") next
			if (t != "d" && t != "-") { print "BAD", $1, og[1], og[2], p; next }
			print (t == "d" ? "d" : "f"), oct($1), og[1], og[2], p
		}' | LC_ALL=C sort -k5 >"${tmp}/deb-all"
	# The deb also carries the implicit parents (/usr, /etc, ...) as root:root 0755 directories. Accept exactly those, and only for
	# paths that are a proper ancestor of an expected path; anything else that is not expected is reported.
	awk -v wantfile="${want}" '
		BEGIN { while ((getline l < wantfile) > 0) { split(l, a, " "); w[a[5]] = 1; ord[++n] = a[5] } }
		{
			if ($5 in w) { print; next }
			if ($1 == "d" && $2 == "0755" && $3 == "root" && $4 == "root") {
				for (i = 1; i <= n; i++) if (index(ord[i], $5 "/") == 1) next
			}
			print "UNEXPECTED", $0
		}' "${tmp}/deb-all" >"${got}"
	dpkg-deb -e "${pkg}" "${tmp}/ctl"
	# The conffile flag: the control member lists exactly the config paths; in the listing those entries are plain files.
	awk '$1 == "c" { print $5 }' "${want}" | LC_ALL=C sort >"${tmp}/conf-want"
	[[ -f "${tmp}/ctl/conffiles" ]] || die "no conffiles member"
	LC_ALL=C sort "${tmp}/ctl/conffiles" >"${tmp}/conf-got"
	diff -u "${tmp}/conf-want" "${tmp}/conf-got" || die "conffiles differ from the expected config entries"
	awk 'NR == FNR { if ($1 == "c") c[$5] = 1; next } { if (($5 in c) && $1 == "f") $1 = "c"; print }' "${want}" "${got}" >"${got}.2"
	mv "${got}.2" "${got}"
	# Scriptlets: byte-identical to the repository scripts; no postrm (removal never deletes state or the account).
	for pair in preinst:preinstall.sh postinst:postinstall.sh prerm:preremove.sh; do
		cmp -s "${tmp}/ctl/${pair%%:*}" "${scripts}/${pair##*:}" || die "${pair%%:*} differs from ${pair##*:}"
	done
	# An allowlist, not a denylist: the control archive holds exactly these members (no debconf config/templates, postrm, triggers, shlibs, ...).
	members="$(find "${tmp}/ctl" -mindepth 1 -printf '%P\n' | LC_ALL=C sort | tr '\n' ' ')"
	[[ "${members}" == "conffiles control md5sums postinst preinst prerm " ]] || die "the control archive holds: ${members}"
	# The complete control file is compared exactly (every field, so no Essential, Provides, Conflicts, Pre-Depends, ...); only the
	# Installed-Size number is free, and it must be a single plain number.
	if [[ "$(grep -c '^Installed-Size: [0-9][0-9]*$' "${tmp}/ctl/control")" != 1 || "$(grep -c '^Installed-Size:' "${tmp}/ctl/control")" != 1 ]]; then die "Installed-Size is missing, repeated or not a number"; fi
	sed -e "s/@VERSION@/${pkgver}-1/" -e "s/@ARCH@/${arch}/" "${root}/deployment/package/agent/expected-control.deb.txt" >"${tmp}/control.want"
	grep -v '^Installed-Size: [0-9][0-9]*$' "${tmp}/ctl/control" >"${tmp}/control.got"
	diff -u "${tmp}/control.want" "${tmp}/control.got" || die "the deb control file differs from expected-control.deb.txt"
	;;
rpm)
	command -v rpm >/dev/null || die "rpm is required"
	# FILEMODES is the decimal st_mode: file type in the high bits, permissions in the low twelve.
	rpm -qp --qf '[%{FILEMODES} %{FILEUSERNAME} %{FILEGROUPNAME} %{FILENAMES} %{FILEFLAGS:fflags}\n]' "${pkg}" | awk '
		{
			m = $1 + 0
			type = int(m / 4096) * 4096
			perm = m - type
			spec = int(perm / 512)
			t = (type == 16384) ? "d" : (type == 32768 ? "f" : "BAD")
			if (t == "f" && $5 ~ /c/ && $5 ~ /n/) t = "c"
			printf "%s %s%03o %s %s %s\n", t, (spec ? "S" : "0"), perm % 512, $2, $3, $4
		}' | LC_ALL=C sort -k5 >"${got}"
	for pair in PREIN:preinstall.sh POSTIN:postinstall.sh PREUN:preremove.sh; do
		[[ "$(rpm -qp --qf "%{${pair%%:*}}" "${pkg}")" == "$(cat "${scripts}/${pair##*:}")" ]] || die "${pair%%:*} scriptlet differs from ${pair##*:}"
	done
	for tag in POSTUN PRETRANS POSTTRANS; do
		[[ "$(rpm -qp --qf "%{${tag}}" "${pkg}")" == "(none)" ]] || die "unexpected ${tag} scriptlet (removal must never delete state or the account)"
	done
	# Allowlist of everything else the header can carry: provides/requires exactly, nothing conflicting, obsoleting, triggering, capable,
	# verifying or weakly depending; every scriptlet runs under /bin/sh; the build host is the fixed reproducible one.
	case "${arch}" in x86_64) cap=x86-64 ;; aarch64) cap=aarch-64 ;; *) die "unknown rpm arch ${arch}" ;; esac
	[[ "$(rpm -qp --provides "${pkg}" | LC_ALL=C sort)" == "$(printf 'sakuraops-agent = %s-1\nsakuraops-agent(%s) = %s-1' "${pkgver}" "${cap}" "${pkgver}" | LC_ALL=C sort)" ]] || die "unexpected provides"
	# rpm itself adds rpmlib(...) capabilities and /bin/sh for the scriptlet interpreter; nothing else may be required.
	reqs="$(rpm -qp --requires "${pkg}" | grep -v '^rpmlib(' | LC_ALL=C sort -u)"
	[[ "${reqs}" == "$(printf '/bin/sh\nshadow-utils')" ]] || { printf '%s\n' "${reqs}" >&2; die "unexpected requires (want exactly shadow-utils and /bin/sh besides rpmlib)"; }
	for what in --conflicts --obsoletes --recommends --suggests --supplements --enhances; do
		[[ -z "$(rpm -qp "${what}" "${pkg}" | grep -v '^(none)$' || true)" ]] || die "unexpected ${what}"
	done
	for tag in CONFLICTNAME OBSOLETENAME TRIGGERNAME TRIGGERSCRIPTS; do
		[[ -z "$(rpm -qp --qf "[%{${tag}}\n]" "${pkg}")" ]] || die "unexpected ${tag} (triggers and conflicts are not allowed)"
	done
	[[ -z "$(rpm -qp --qf '[%{FILECAPS}\n]' "${pkg}" | tr -d '[:space:]')" ]] || die "a file carries capabilities"
	[[ "$(rpm -qp --qf '%{VERIFYSCRIPT}' "${pkg}")" == "(none)" ]] || die "a %verifyscript is present"
	for tag in PREINPROG POSTINPROG PREUNPROG; do
		[[ "$(rpm -qp --qf "[%{${tag}}]" "${pkg}")" == "/bin/sh" ]] || die "${tag} is not /bin/sh"
	done
	for tag in POSTUNPROG PRETRANSPROG POSTTRANSPROG VERIFYSCRIPTPROG; do
		[[ -z "$(rpm -qp --qf "[%{${tag}}]" "${pkg}" | grep -v '^(none)$' || true)" ]] || die "${tag} is set"
	done
	[[ "$(rpm -qp --qf '%{BUILDHOST}' "${pkg}")" == "sakuraops-reproducible" ]] || die "BUILDHOST is not the fixed reproducible host"
	meta="$(rpm -qp --qf '%{NAME} %{VERSION} %{RELEASE} %{ARCH} %{LICENSE}\n' "${pkg}")"
	exp_meta="sakuraops-agent ${pkgver} 1 ${arch} MIT"
	[[ "${meta}" == "${exp_meta}" ]] || { printf '%s\n--- want\n%s\n' "${meta}" "${exp_meta}" >&2; die "rpm metadata differs"; }
	;;
*) die "format must be deb or rpm" ;;
esac

if grep -Eq '^(BAD|UNEXPECTED)|^. S' "${got}"; then
	cat "${got}" >&2
	die "unexpected entry type, setuid/setgid/sticky bit or path"
fi
if ! diff -u "${want}" "${got}"; then die "the package contents differ from ${expected}"; fi
printf 'PASS: %s contents match %s (%s entries, scriptlets byte-identical, metadata as expected)\n' "${fmt}" "$(basename "${expected}")" "$(wc -l <"${want}")"
