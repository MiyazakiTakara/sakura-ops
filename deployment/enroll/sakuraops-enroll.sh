#!/bin/sh
# sakuraops-enroll.sh: installs the signed SakuraOps agent package from a LOCAL release directory and enrolls this host (NEXT-025).
# Operator procedure and the design: docs/dev/enroll-script.md. Contract: docs/05-enrollment.md. Distribution: ADR-0004.
#
#   sakuraops-enroll.sh --check     [options]    read-only preflight, changes nothing
#   sakuraops-enroll.sh             [options]    verify, install, provision, enroll, enable (asks to confirm the plan)
#   sakuraops-enroll.sh --uninstall [--purge --confirm-purge PHRASE]
#
# It is run by root on a lab host. It fetches nothing from the network (the only network use is the agent's own pinned-TLS enrollment
# and, in --check, one pinned-CA probe of the enrollment endpoint). It never disables or relaxes SELinux, TLS or any other control, never
# takes the enrollment token from argv or the environment, never uses eval, never touches a service other than sakuraops-agent.service.
#
# Exit codes: 0 done (or nothing to do), 1 failed and rolled back / left recoverable, 2 usage, 3 a requirement is missing, 4 TLS or API
# failure of the enrollment, 5 conflict with an existing state, 6 invite rejected or closed, 7 rollback incomplete, 8 release verification failed.
set -eu
umask 077

# Test seams. The test harness rewrites exactly these three lines in a COPY of this file; nothing is ever read from the environment.
ROOT=''
SAFE_PATH='/usr/sbin:/usr/bin:/sbin:/bin'
ROOT_UID=0

PATH=$SAFE_PATH
export PATH
LC_ALL=C
export LC_ALL
unset IFS ENV BASH_ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT 2>/dev/null || true

SCRIPT_VERSION=1
USER_NAME=sakuraops-agent
AGENT_REL=/usr/lib/sakuraops/agent/sakuraops-agent
UNIT_NAME=sakuraops-agent.service
UNIT_REL=/usr/lib/systemd/system/sakuraops-agent.service
ETC_REL=/etc/sakuraops
STATE_REL=/var/lib/sakuraops-agent
NIL_UUID=00000000-0000-0000-0000-000000000000
MIN_FREE_KB=65536
AGENT=$ROOT$AGENT_REL
ETC=$ROOT$ETC_REL
STATE=$ROOT$STATE_REL
CFG=$ETC/agent.json
UNIT=$ROOT$UNIT_REL
CONTROLLER_CA_DST=$ETC/controller-ca.crt
GATEWAY_CA_DST=$ETC/gateway-ca.crt
CONTROLLER_CA_CFG=$ETC_REL/controller-ca.crt
GATEWAY_CA_CFG=$ETC_REL/gateway-ca.crt

# ---------------------------------------------------------------------------------------------------------------- output and exit

log() { printf 'sakuraops-enroll: %s\n' "$*"; }
err() { printf 'sakuraops-enroll: %s\n' "$*" >&2; }
fail() {
	fail_code=$1
	shift
	err "$*"
	exit "$fail_code"
}
usage() {
	cat <<'EOF'
usage: sakuraops-enroll.sh [--check | --uninstall [--purge --confirm-purge PHRASE]] [options]

Release (a local directory; nothing is downloaded):
  --release-dir DIR          directory with manifest.json, manifest.json.sig and the packages
  --public-key FILE          the PINNED release public key (PEM), obtained by an independent channel
  --min-version VERSION      lowest acceptable release version (anti-downgrade)
  --verifier FILE            the sakuraops-release verifier binary; --verifier-sha256 HEX pins it
  --release-key-id ID        the release key id (rel-ed25519:...) from the independent channel; the verified release must carry exactly it
Host configuration:
  --host-id UUID             the host id of the invite (lower-case UUID)
  --trust-key ID=HEX         a pinned command-signing public key (repeat 1..8 times)
Enrollment:
  --controller URL           https://host[:port] of the enrollment listener
  --controller-ca FILE       CA certificate the enrollment endpoint must chain to
  --invite-id ID             the invite id shown by the administrator
  --gateway-address HOST:PORT --gateway-server-name NAME --gateway-ca FILE
  --token-file FILE          one-time token, root-owned, mode 0600 (without it the token is asked on the terminal by this script, never an argument)
Modes:
  --check                    read-only preflight; changes nothing
  --install-only             install and write the configuration; do not enroll
  --resume                   continue a saved enrollment attempt (the token is not used again)
  --yes                      do not ask to confirm the plan (needs --token-file or --resume)
  --uninstall                stop and remove the package and unit, KEEP configuration, state, keys and account
  --purge --confirm-purge purge-HOSTID   with --uninstall: also delete configuration, state, keys and the account
  --version, --help
EOF
}

# ---------------------------------------------------------------------------------------------------------------- cleanup, rollback

WORK=''
TOKEN_COPY=''
STAGE_CFG=''
ROLLBACK_PKG=0 # 1 while a package this run installed has no enrollment state yet: a failure then removes it again
PKG_FORMAT=''
ECHO_OFF=0

on_exit() {
	exit_rc=$?
	set +e
	trap - EXIT INT TERM HUP QUIT PIPE
	if [ "$ECHO_OFF" = 1 ]; then stty echo 2>/dev/null; fi
	# the account owns these paths: root never removes them by name (a planted symbolic link must not be followed by root)
	if [ -n "$TOKEN_COPY" ] || [ -n "$STAGE_CFG" ]; then as_agent rm -f -- "$TOKEN_COPY" "$STAGE_CFG" >/dev/null 2>&1; fi
	if [ "$exit_rc" -ne 0 ] && [ "$ROLLBACK_PKG" = 1 ]; then
		err "rolling back: removing the package this run installed (configuration and state are kept)"
		if remove_pkg remove >/dev/null 2>&1; then
			err "rollback done"
		else
			err "ROLLBACK INCOMPLETE: remove the package by hand ($PKG_FORMAT remove sakuraops-agent)"
			exit_rc=7
		fi
	fi
	[ -z "$WORK" ] || rm -rf -- "$WORK"
	exit "$exit_rc"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'exit 131' QUIT
trap 'exit 141' PIPE

# ---------------------------------------------------------------------------------------------------------------- argument parsing

MODE=run
OPT_RELEASE_KEYID='' OPT_RELEASE_DIR='' OPT_PUBKEY='' OPT_MINVER='' OPT_VERIFIER='' OPT_VERIFIER_SHA=''
OPT_HOST_ID='' OPT_TRUST='' OPT_CONTROLLER='' OPT_CONTROLLER_CA='' OPT_INVITE=''
OPT_GW_ADDR='' OPT_GW_NAME='' OPT_GW_CA='' OPT_TOKEN_FILE=''
OPT_INSTALL_ONLY=0 OPT_RESUME=0 OPT_YES=0 OPT_PURGE=0 OPT_CONFIRM_PURGE=''
N_TRUST=0

val() { # val OPTION COUNT_LEFT: an option needs a value
	[ "$2" -ge 2 ] || fail 2 "option $1 needs a value (see --help)"
}
is_abs() { case "$1" in /*) return 0 ;; *) return 1 ;; esac }
req_abs() { is_abs "$2" || fail 2 "$1 must be an absolute path"; }

while [ $# -gt 0 ]; do
	case "$1" in
	--check) MODE=check ;;
	--uninstall) MODE=uninstall ;;
	--install-only) OPT_INSTALL_ONLY=1 ;;
	--resume) OPT_RESUME=1 ;;
	--yes) OPT_YES=1 ;;
	--purge) OPT_PURGE=1 ;;
	--version)
		echo "sakuraops-enroll.sh $SCRIPT_VERSION"
		exit 0
		;;
	--help | -h)
		usage
		exit 0
		;;
	--release-dir) val "$1" $#; OPT_RELEASE_DIR=$2; req_abs "$1" "$2"; shift ;;
	--public-key) val "$1" $#; OPT_PUBKEY=$2; req_abs "$1" "$2"; shift ;;
	--min-version) val "$1" $#; OPT_MINVER=$2; shift ;;
	--verifier) val "$1" $#; OPT_VERIFIER=$2; req_abs "$1" "$2"; shift ;;
	--verifier-sha256) val "$1" $#; OPT_VERIFIER_SHA=$2; shift ;;
	--release-key-id) val "$1" $#; OPT_RELEASE_KEYID=$2; shift ;;
	--host-id) val "$1" $#; OPT_HOST_ID=$2; shift ;;
	--trust-key)
		val "$1" $#
		N_TRUST=$((N_TRUST + 1))
		OPT_TRUST="$OPT_TRUST$2
"
		shift
		;;
	--controller) val "$1" $#; OPT_CONTROLLER=$2; shift ;;
	--controller-ca) val "$1" $#; OPT_CONTROLLER_CA=$2; req_abs "$1" "$2"; shift ;;
	--invite-id) val "$1" $#; OPT_INVITE=$2; shift ;;
	--gateway-address) val "$1" $#; OPT_GW_ADDR=$2; shift ;;
	--gateway-server-name) val "$1" $#; OPT_GW_NAME=$2; shift ;;
	--gateway-ca) val "$1" $#; OPT_GW_CA=$2; req_abs "$1" "$2"; shift ;;
	--token-file) val "$1" $#; OPT_TOKEN_FILE=$2; req_abs "$1" "$2"; shift ;;
	--confirm-purge) val "$1" $#; OPT_CONFIRM_PURGE=$2; shift ;;
	# A token must never be an argument: refuse the obvious spellings loudly instead of ignoring them.
	--token | --token=* | --password | --password=*) fail 2 "a secret is never accepted as an argument; use --token-file or the terminal prompt" ;;
	*) fail 2 "unknown argument (the value is not echoed; see --help)" ;;
	esac
	shift
done

# Syntax of every value (the values end up in a configuration file and in argv of the agent: only safe characters pass).
match() { printf '%s\n' "$2" | grep -Eq -- "$1"; }
check_values() {
	if [ -n "$OPT_MINVER" ]; then match '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' "$OPT_MINVER" || fail 2 "--min-version is not a SemVer version"; fi
	if [ -n "$OPT_VERIFIER_SHA" ]; then match '^[0-9a-f]{64}$' "$OPT_VERIFIER_SHA" || fail 2 "--verifier-sha256 must be 64 lower-case hex digits"; fi
	if [ -n "$OPT_RELEASE_KEYID" ]; then match '^rel-ed25519:[0-9a-f]{32}$' "$OPT_RELEASE_KEYID" || fail 2 "--release-key-id must be rel-ed25519: followed by 32 hex digits"; fi
	if [ -n "$OPT_HOST_ID" ]; then match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' "$OPT_HOST_ID" || fail 2 "--host-id must be a lower-case UUID"; fi
	[ "$OPT_HOST_ID" != "$NIL_UUID" ] || fail 2 "--host-id is the all-zero placeholder"
	if [ -n "$OPT_CONTROLLER" ]; then match '^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$' "$OPT_CONTROLLER" || fail 2 "--controller must be a plain https://host[:port] URL"; fi
	if [ -n "$OPT_INVITE" ]; then match '^[A-Za-z0-9_-]{1,64}$' "$OPT_INVITE" || fail 2 "--invite-id has characters that an invite id never has"; fi
	if [ -n "$OPT_GW_ADDR" ]; then match '^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}$' "$OPT_GW_ADDR" || fail 2 "--gateway-address must be host:port"; fi
	if [ -n "$OPT_GW_NAME" ]; then match '^[A-Za-z0-9.:-]{1,253}$' "$OPT_GW_NAME" || fail 2 "--gateway-server-name must be a DNS name or an IP address"; fi
	if [ -n "$OPT_CONFIRM_PURGE" ]; then match '^purge-[0-9a-f-]{36}$' "$OPT_CONFIRM_PURGE" || fail 2 "--confirm-purge must be purge-HOSTID"; fi
	[ "$N_TRUST" -le 8 ] || fail 2 "at most 8 --trust-key values"
	if [ "$N_TRUST" -gt 0 ]; then
		printf '%s' "$OPT_TRUST" | while IFS= read -r tk_line; do
			printf '%s\n' "$tk_line" | grep -Eq '^[A-Za-z0-9:._-]{1,64}=[0-9a-f]{64}$' || exit 1
		done || fail 2 "--trust-key must be ID=HEX (64 lower-case hex digits)"
	fi
}
check_values
[ "$OPT_PURGE" = 0 ] || [ "$MODE" = uninstall ] || fail 2 "--purge is only valid with --uninstall"
[ "$OPT_INSTALL_ONLY" = 0 ] || [ "$MODE" = run ] || fail 2 "--install-only is only valid for an install run"

# ---------------------------------------------------------------------------------------------------------------- small helpers

have() { command -v "$1" >/dev/null 2>&1; }
yesno() { # yesno CMD...: prints yes when the command succeeds
	if "$@"; then echo yes; else echo no; fi
}

# meta PATH: sets M_UID, M_MODE, M_TYPE of the path itself (a symbolic link is reported as one, never followed).
meta() {
	IFS=' ' read -r M_UID M_MODE M_TYPE <<EOF
$(stat -c '%u %a %F' -- "$1" 2>/dev/null || echo '- - missing')
EOF
}
# chain_ok PATH LABEL: every directory from the one holding PATH up to / (resolved physically) is owned by root, a real directory, and not
# writable by group or others (a sticky directory such as /tmp is accepted: others cannot replace entries they do not own). Like ssh StrictModes:
# a user who can write a directory of the chain could swap the file between the checks and the copy.
chain_ok() {
	co_d=$(cd -P -- "$(dirname -- "$1")" 2>/dev/null && pwd -P) || fail 3 "$2: cannot resolve the directory of $1"
	while :; do
		IFS=' ' read -r C_UID C_MODE C_TYPE <<EOF
$(stat -c '%u %a %F' -- "$co_d" 2>/dev/null || echo '- - missing')
EOF
		[ "$C_TYPE" = directory ] || fail 3 "$2: $co_d (on the path of $1) is not a directory"
		case "$C_UID" in 0 | "$ROOT_UID") ;; *) fail 3 "$2: directory $co_d (on the path of $1) is not owned by root" ;; esac
		if [ $((0$C_MODE & 022)) -ne 0 ] && [ $((0$C_MODE & 01000)) -eq 0 ]; then fail 3 "$2: directory $co_d (on the path of $1) is writable by group or others"; fi
		[ "$co_d" != / ] || break
		co_d=$(dirname -- "$co_d")
	done
}
# root_file PATH LABEL MAXBYTES MODEMASK: a regular file owned by root with no bit of MODEMASK (octal) set, in a root-owned directory chain.
root_file() {
	chain_ok "$1" "$2"
	meta "$1"
	[ "$M_TYPE" = 'regular file' ] || fail 3 "$2: $1 is not a regular file ($M_TYPE; a symbolic link is refused)"
	[ "$M_UID" = "$ROOT_UID" ] || fail 3 "$2: $1 must be owned by root"
	[ $((0$M_MODE & 0$4)) -eq 0 ] || fail 3 "$2: $1 has mode $M_MODE; it must not allow the access of mode mask $4"
	sz=$(wc -c <"$1")
	[ "$sz" -le "$3" ] || fail 3 "$2: $1 is larger than $3 bytes"
}
free_kb() { df -Pk -- "$1" 2>/dev/null | awk 'NR==2{print $4}'; }

# os-release is DATA: two keys are read with sed and validated; it is never sourced.
os_value() { sed -n "s/^$1=//p" "$ROOT/etc/os-release" 2>/dev/null | head -n 1 | tr -d '"' | grep -E '^[a-z0-9._-]{1,32}$' || true; }

DISTRO_ID='' DISTRO_VER='' DISTRO_OK=0 DISTRO_NOTE=''
detect_distro() {
	DISTRO_ID=$(os_value ID)
	DISTRO_VER=$(os_value VERSION_ID)
	DISTRO_OK=0
	PKG_FORMAT=''
	case "$DISTRO_ID:$DISTRO_VER" in
	ubuntu:24.04) DISTRO_OK=1 PKG_FORMAT=deb ;;
	ol:8 | ol:8.*) DISTRO_OK=1 PKG_FORMAT=rpm ;;
	:*) DISTRO_NOTE="/etc/os-release is missing or unreadable" ;;
	*) DISTRO_NOTE="only Ubuntu 24.04 (deb) and Oracle Linux 8 (rpm) have a lab install check (docs/16-linux-compatibility.md); '$DISTRO_ID $DISTRO_VER' is refused" ;;
	esac
}
ARCH='' ARCH_OK=0
detect_arch() {
	case "$(uname -m)" in
	x86_64) ARCH=amd64 ARCH_OK=1 ;;
	aarch64) ARCH=arm64 ARCH_OK=0 ;; # built, never run: refused until it has a lab result
	*) ARCH=$(uname -m) ARCH_OK=0 ;;
	esac
}

SEL_MODE='absent'
detect_selinux() {
	SEL_MODE=absent
	if have getenforce; then
		SEL_MODE=$(getenforce 2>/dev/null || echo unknown)
		case "$SEL_MODE" in Enforcing | Permissive | Disabled) ;; *) SEL_MODE=unknown ;; esac
	elif [ -e "$ROOT/sys/fs/selinux/enforce" ]; then
		# no getenforce, but the kernel says SELinux is loaded: read its switch (fail closed on anything else)
		case "$(cat "$ROOT/sys/fs/selinux/enforce" 2>/dev/null || echo ?)" in 1) SEL_MODE=Enforcing ;; 0) SEL_MODE=Permissive ;; *) SEL_MODE=unknown ;; esac
	fi
}

pkg_installed_version() { # prints the installed package version; empty when not installed
	case "$PKG_FORMAT" in
	deb) dpkg-query -W -f='${db:Status-Status} ${Version}\n' sakuraops-agent 2>/dev/null | sed -n 's/^installed //p' ;;
	rpm) rpm -q --qf '%{VERSION}-%{RELEASE}\n' sakuraops-agent 2>/dev/null | grep -v 'not installed' || true ;;
	esac
}
account_status() { # prints: absent | ok | unsafe
	acct=$(getent passwd "$USER_NAME" 2>/dev/null) || {
		echo absent
		return 0
	}
	IFS=: read -r _ _ a_uid a_gid _ _ a_shell <<EOF
$acct
EOF
	case "$a_uid" in '' | *[!0-9]*) echo unsafe; return 0 ;; esac
	if [ "$a_uid" -ge 1 ] && [ "$a_uid" -le 999 ] && [ "$a_gid" != 0 ]; then
		case "$a_shell" in /usr/sbin/nologin | /sbin/nologin | /bin/false | /usr/bin/false) echo ok; return 0 ;; esac
	fi
	echo unsafe
}
# sq: shell-quote one word with single quotes (every word passed here is also validated, this is the second line of defence).
sq() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
# as_agent CMD ARG...: runs CMD as the service account (never root) with a clean environment. runuser -s /bin/sh -c works on util-linux 2.32
# (Oracle Linux 8) and later; the account's shell is nologin, so the shell is named explicitly. as_agent gives it /dev/null as stdin (it never
# inherits root's terminal: TIOCSTI); as_agent_in leaves stdin to the caller's redirection (a file or a pipe, never the terminal).
as_agent_in() {
	aa_cmd="exec env -i PATH=$(sq "$SAFE_PATH") LC_ALL=C"
	for aa_arg in "$@"; do aa_cmd="$aa_cmd $(sq "$aa_arg")"; done
	runuser -s /bin/sh -c "$aa_cmd" "$USER_NAME" 9>&- # not the run lock: a leftover child of the account must not keep the lock held
}
as_agent() { as_agent_in "$@" </dev/null; }
# run_unpriv CMD ARG...: runs a command as nobody with no stdin and a clean environment (the verifier of --check).
run_unpriv() {
	ru_cmd="exec env -i PATH=$(sq "$SAFE_PATH") LC_ALL=C"
	for ru_arg in "$@"; do ru_cmd="$ru_cmd $(sq "$ru_arg")"; done
	runuser -s /bin/sh -c "$ru_cmd" nobody </dev/null
}

unit_enabled() { have systemctl && [ -d "$ROOT/run/systemd/system" ] && systemctl is-enabled "$UNIT_NAME" >/dev/null 2>&1; }
unit_active() { have systemctl && [ -d "$ROOT/run/systemd/system" ] && systemctl is-active "$UNIT_NAME" >/dev/null 2>&1; }

# Configuration state: missing | skeleton | invalid | provisioned | enrolled. CFG_HOST and CFG_TRUSTIDS are filled when it parses.
CFG_STATE='' CFG_HOST='' CFG_TRUSTIDS=''
config_state() {
	CFG_HOST='' CFG_TRUSTIDS=''
	if [ ! -f "$CFG" ] || [ -L "$CFG" ]; then
		CFG_STATE=missing
		return 0
	fi
	if grep -q "\"host_id\": \"$NIL_UUID\"" "$CFG"; then
		CFG_STATE=skeleton
		return 0
	fi
	if [ ! -x "$AGENT" ]; then
		CFG_STATE=invalid
		return 0
	fi
	if [ "$(id -u)" != "$ROOT_UID" ]; then
		# Not root: the configuration is group-readable by the service account only; a read-only report cannot tell more.
		CFG_STATE=unreadable-without-root
		return 0
	fi
	if ! chk=$(as_agent "$AGENT" check -config "$CFG" 2>/dev/null); then
		CFG_STATE=invalid
		return 0
	fi
	CFG_HOST=$(printf '%s\n' "$chk" | sed -n 's/^host_id: //p' | head -n 1)
	CFG_TRUSTIDS=$(printf '%s\n' "$chk" | sed -n 's/^trusted_key: //p')
	if printf '%s\n' "$chk" | grep -qx 'enrolled: true'; then CFG_STATE=enrolled; else CFG_STATE=provisioned; fi
}

# ---------------------------------------------------------------------------------------------------------------- preflight (shared by --check and a run)

PROBLEMS=0
problem() {
	PROBLEMS=$((PROBLEMS + 1))
	err "requirement: $*"
}
row() { printf '  %-26s %s\n' "$1" "$2"; }

preflight() { # preflight NEED_SYSTEMD(0/1); prints the report rows, counts PROBLEMS
	detect_distro
	detect_arch
	detect_selinux
	if [ "$DISTRO_OK" = 1 ]; then row "distribution" "$DISTRO_ID $DISTRO_VER (package format $PKG_FORMAT)"; else
		row "distribution" "${DISTRO_ID:-unknown} ${DISTRO_VER:-}: NOT SUPPORTED"
		problem "$DISTRO_NOTE"
	fi
	if [ "$ARCH_OK" = 1 ]; then row "architecture" "$ARCH"; else
		row "architecture" "$ARCH: NOT SUPPORTED"
		problem "architecture $ARCH has no lab result; only amd64 is installed (arm64 is build-only-untested)"
	fi
	sd=no
	if have systemctl && [ -d "$ROOT/run/systemd/system" ]; then sd=yes; fi
	row "systemd running" "$sd"
	if [ "$1" = 1 ] && [ "$sd" = no ]; then problem "systemd is not running; the unit cannot be enabled (--install-only needs none)"; fi
	row "SELinux" "$SEL_MODE"
	if [ "$SEL_MODE" = unknown ]; then problem "the SELinux mode cannot be determined (getenforce or /sys/fs/selinux/enforce gave an unexpected answer); failing closed"; fi
	if [ "$SEL_MODE" = Enforcing ] && ! have restorecon; then problem "SELinux is Enforcing and restorecon is missing; file contexts cannot be set (SELinux is never disabled or relaxed)"; fi
	for t in runuser flock stat df awk sed grep sha256sum mktemp cp mv rm chmod chown wc head tr uname getent; do
		have "$t" || problem "required command '$t' not found in $SAFE_PATH"
	done
	case "$PKG_FORMAT" in
	deb) if ! { have apt-get && have dpkg-query && have dpkg; }; then problem "apt-get, dpkg and dpkg-query are required"; fi ;;
	rpm) if ! { have dnf && have rpm; }; then problem "dnf and rpm are required"; fi ;;
	esac
	for p in "$ROOT/usr" "$ROOT/var" "$ROOT/var/tmp"; do
		[ -d "$p" ] || continue
		fk=$(free_kb "$p")
		case "$fk" in '' | *[!0-9]*) problem "cannot read the free space of $p" ;; *)
			if [ "$fk" -lt "$MIN_FREE_KB" ]; then problem "less than $((MIN_FREE_KB / 1024)) MiB free on $p ($((fk / 1024)) MiB)"; fi
			;;
		esac
	done
	row "free space /usr /var" "$(free_kb "$ROOT/usr") KiB / $(free_kb "$ROOT/var") KiB (need $MIN_FREE_KB each)"
	acct=$(account_status)
	row "service account" "$USER_NAME: $acct"
	[ "$acct" != unsafe ] || problem "an account named $USER_NAME exists and is not a plain system service account (the package refuses to adopt it)"
	if [ -e "$AGENT" ] || [ -L "$AGENT" ]; then
		row "installed agent" "$(as_agent "$AGENT" version 2>/dev/null || echo 'present, version unreadable')"
	else row "installed agent" "none"; fi
	PKG_INSTALLED=''
	if [ -n "$PKG_FORMAT" ]; then PKG_INSTALLED=$(pkg_installed_version); fi
	row "package" "${PKG_INSTALLED:-not installed}"
	config_state
	row "configuration" "$CFG_STATE"
	if [ -e "$STATE/enroll-attempt.json" ]; then row "saved enroll attempt" "yes (use --resume)"; else row "saved enroll attempt" "no"; fi
	if [ -e "$STATE/agent.key" ]; then row "agent key" "present"; else row "agent key" "absent"; fi
	row "unit enabled / active" "$(yesno unit_enabled) / $(yesno unit_active)"
}

probe_endpoint() {
	if [ -z "$OPT_CONTROLLER" ] || [ -z "$OPT_CONTROLLER_CA" ]; then
		row "enroll endpoint" "not probed (give --controller and --controller-ca)"
		return 0
	fi
	if ! have curl; then
		row "enroll endpoint" "not probed (curl is not installed; the agent still pins TLS itself)"
		return 0
	fi
	if [ ! -f "$OPT_CONTROLLER_CA" ] || [ -L "$OPT_CONTROLLER_CA" ]; then
		row "enroll endpoint" "NOT PROBED: --controller-ca is not a regular file"
		problem "controller CA file $OPT_CONTROLLER_CA is not a regular file"
		return 0
	fi
	# One request, TLS 1.2+, trust only the given CA, no proxy, no redirect, no body sent; any HTTP answer shows that the TLS pin holds.
	if code=$(curl --silent --show-error --proto '=https' --tlsv1.2 --noproxy '*' --max-redirs 0 --max-time 10 \
		--cacert "$OPT_CONTROLLER_CA" --output /dev/null --write-out '%{http_code}' -- "$OPT_CONTROLLER/" 2>/dev/null); then
		row "enroll endpoint" "TLS to $OPT_CONTROLLER verified against the given CA (HTTP $code)"
	else
		row "enroll endpoint" "UNREACHABLE or TLS not trusted with the given CA"
		problem "the enrollment endpoint is unreachable or its certificate does not chain to the given CA"
	fi
}

# ---------------------------------------------------------------------------------------------------------------- release verification

REL_VERSION='' REL_KEYID='' REL_PKG=''
verify_release() {
	{ [ -n "$OPT_RELEASE_DIR" ] && [ -n "$OPT_PUBKEY" ] && [ -n "$OPT_MINVER" ] && [ -n "$OPT_VERIFIER" ]; } ||
		fail 2 "installing needs --release-dir, --public-key, --min-version and --verifier (see --help)"
	{ [ -d "$OPT_RELEASE_DIR" ] && [ ! -L "$OPT_RELEASE_DIR" ]; } || fail 3 "--release-dir is not a directory (a symbolic link is refused)"
	chain_ok "$OPT_RELEASE_DIR/x" "release directory"
	root_file "$OPT_VERIFIER" "verifier" 134217728 022
	root_file "$OPT_PUBKEY" "public key" 4096 022
	WORK=$(mktemp -d "$ROOT/var/tmp/sakuraops-enroll.XXXXXXXX") || fail 3 "cannot create a private working directory under /var/tmp"
	chmod 0700 "$WORK"
	chown "$ROOT_UID:$ROOT_UID" "$WORK" 2>/dev/null || true
	# Copy first, verify the COPY, install the same copy: nothing another user can write is ever verified or used (docs/dev/release.md).
	cp -- "$OPT_VERIFIER" "$WORK/verifier"
	chmod 0700 "$WORK/verifier"
	vsum=$(sha256sum "$WORK/verifier" | cut -d' ' -f1)
	log "verifier sha256 $vsum"
	if [ -n "$OPT_VERIFIER_SHA" ] && [ "$vsum" != "$OPT_VERIFIER_SHA" ]; then fail 8 "the verifier does not match --verifier-sha256"; fi
	[ -n "$OPT_VERIFIER_SHA" ] || log "note: the verifier is trusted as given; pin it with --verifier-sha256 taken from an independent channel"
	cp -- "$OPT_PUBKEY" "$WORK/release.pub"
	mkdir "$WORK/release"
	n=0
	for f in "$OPT_RELEASE_DIR"/*; do
		[ -e "$f" ] || [ -L "$f" ] || fail 8 "the release directory is empty"
		{ [ -f "$f" ] && [ ! -L "$f" ]; } || fail 8 "the release directory holds an entry that is not a regular file: $(basename -- "$f")"
		cp -- "$f" "$WORK/release/"
		n=$((n + 1))
		[ "$n" -le 40 ] || fail 8 "the release directory holds more than 40 files"
	done
	if ! out=$("$WORK/verifier" verify -dir "$WORK/release" -public-key "$WORK/release.pub" -min-version "$OPT_MINVER" -arch "$ARCH" 2>&1); then
		printf '%s\n' "$out" | head -n 5 >&2
		fail 8 "release verification FAILED (signature, pinned key, minimum version, artefact digest or architecture); nothing was installed"
	fi
	REL_VERSION=$(printf '%s\n' "$out" | sed -n 's/^verified sakuraops-agent \([^ ]*\) signed by .*/\1/p' | head -n 1)
	REL_KEYID=$(printf '%s\n' "$out" | sed -n 's/^verified sakuraops-agent [^ ]* signed by \(.*\)$/\1/p' | head -n 1)
	REL_PKG=$(printf '%s\n' "$out" | sed -n "s/^  ok  $ARCH  $PKG_FORMAT  [^ ]*  \(.*\)\$/\1/p" | head -n 1)
	match '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' "$REL_VERSION" || fail 8 "the verifier did not report a release version"
	match '^rel-ed25519:[0-9a-f]{32}$' "$REL_KEYID" || fail 8 "the verifier did not report a release key id"
	match '^[A-Za-z0-9._~+-]{1,128}$' "$REL_PKG" || fail 8 "the manifest lists no $PKG_FORMAT package for $ARCH"
	{ [ -f "$WORK/release/$REL_PKG" ] && [ ! -L "$WORK/release/$REL_PKG" ]; } || fail 8 "the listed package is not in the verified copy"
	if [ -n "$OPT_RELEASE_KEYID" ] && [ "$REL_KEYID" != "$OPT_RELEASE_KEYID" ]; then fail 8 "the release is signed by $REL_KEYID, not by the --release-key-id you gave; nothing was installed"; fi
	[ -n "$OPT_RELEASE_KEYID" ] || log "note: pass --release-key-id from the independent channel so that the key id is checked, not only shown"
	log "release $REL_VERSION verified; signed by pinned key $REL_KEYID"
	log "COMPARE this key id with the one published by the release owner (independent channel) before you continue"
	log "package $REL_PKG sha256 $(sha256sum "$WORK/release/$REL_PKG" | cut -d' ' -f1)"
}

# ---------------------------------------------------------------------------------------------------------------- package and configuration

install_pkg() { # the verified COPY, a local file; dependencies come only from what the host already has
	f=$WORK/release/$REL_PKG
	case "$PKG_FORMAT" in
	deb) env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -o Dpkg::Options::=--force-confold -o APT::Sandbox::User=root "$f" ;;
	rpm) dnf install -y --disablerepo='*' --setopt=install_weak_deps=False "$f" ;;
	esac
}
remove_pkg() { # remove_pkg remove|purge ; purge (deb only) additionally drops the packaged configuration; state and account are kept by the package scripts
	case "$PKG_FORMAT" in
	deb) env DEBIAN_FRONTEND=noninteractive apt-get "$1" -y sakuraops-agent ;;
	rpm) dnf remove -y --disablerepo='*' sakuraops-agent ;;
	esac
}
pkg_files_intact() { # the binary and the unit must be what the package installed
	case "$PKG_FORMAT" in
	deb) bad=$(dpkg --verify sakuraops-agent 2>/dev/null | grep -E "($AGENT_REL|$UNIT_REL)\$" || true) ;;
	rpm) bad=$(rpm -V sakuraops-agent 2>/dev/null | grep -E "($AGENT_REL|$UNIT_REL)\$" || true) ;;
	esac
	[ -z "$bad" ]
}

selinux_restore() {
	[ "$SEL_MODE" = Enforcing ] || [ "$SEL_MODE" = Permissive ] || return 0
	have restorecon || return 0
	# Default file contexts only (restorecon): no semanage, no policy module, no setenforce. Unreadable contexts stop the run.
	restorecon -R "$ROOT_USR_SAKURA" "$ETC" "$STATE" "$UNIT" || fail 1 "restorecon failed; the contexts were not set"
}
ROOT_USR_SAKURA=$ROOT/usr/lib/sakuraops

write_config() { # write_config TARGET: the provisioned, not yet enrolled configuration (host id, trust keys, the three D0 actions, simulator off)
	{
		printf '{\n  "state_dir": "%s",\n  "host_id": "%s",\n  "agent_id": "",\n  "trust_keys": [\n' "$STATE_REL" "$OPT_HOST_ID"
		tk_n=0
		printf '%s' "$OPT_TRUST" | while IFS= read -r tk_line; do
			tk_n=$((tk_n + 1))
			tk_id=${tk_line%%=*}
			tk_hex=${tk_line#*=}
			[ "$tk_n" -eq 1 ] || printf ',\n'
			printf '    { "key_id": "%s", "public_key": "%s" }' "$tk_id" "$tk_hex"
		done
		printf '\n  ],\n  "allow": [\n    { "action_id": "agent.ping", "version": 1 },\n    { "action_id": "agent.version", "version": 1 },\n    { "action_id": "linux.facts", "version": 1 },\n    { "action_id": "linux.resources", "version": 2 },\n    { "action_id": "linux.status", "version": 1 },\n    { "action_id": "linux.updates.status", "version": 1 }\n  ],\n'
		printf '  "simulator": false,\n  "max_concurrent": 1,\n  "max_skew_seconds": 30\n}\n'
	} >"$1"
}
put_config() { # put_config SOURCE: install a configuration file atomically, root:sakuraops-agent 0640
	cp -- "$1" "$ETC/.agent.json.new"
	chown "root:$USER_NAME" "$ETC/.agent.json.new"
	chmod 0640 "$ETC/.agent.json.new"
	mv -f -- "$ETC/.agent.json.new" "$CFG"
}
put_ca() { # put_ca SRC DST: a public CA file, root:root 0644, replaced atomically
	root_file "$1" "CA file" 262144 022
	cp -- "$1" "$2.new"
	chown root:root "$2.new"
	chmod 0644 "$2.new"
	mv -f -- "$2.new" "$2"
}

trust_matches() { # the requested trust keys equal the configured ones (ids and public keys)
	want_n=0
	while IFS= read -r tk_line; do
		[ -n "$tk_line" ] || continue
		want_n=$((want_n + 1))
		# the id and the key as ONE entry (as write_config lays it out), never matched separately
		grep -qF "{ \"key_id\": \"${tk_line%%=*}\", \"public_key\": \"${tk_line#*=}\" }" "$CFG" || return 1
	done <<EOF
$OPT_TRUST
EOF
	have_n=$(printf '%s\n' "$CFG_TRUSTIDS" | grep -c . || true)
	[ "$have_n" = "$want_n" ]
}

# ---------------------------------------------------------------------------------------------------------------- enrollment

check_token_file() { # root-owned 0600 regular file (not a symbolic link), one line of the exact token shape; the content is never printed
	root_file "$OPT_TOKEN_FILE" "token file" 256 077
	if ! { [ "$(wc -l <"$OPT_TOKEN_FILE")" -le 1 ] && grep -Eq '^enr_[A-Za-z0-9_-]{43}$' "$OPT_TOKEN_FILE"; }; then fail 3 "token file: not a single enrollment token line"; fi
}
# stage_as_agent SRC DST: DST lies in the account's state directory, so it is created BY THE ACCOUNT (exclusively, 0600) from root's SRC. Root never
# opens, removes, copies to or chowns a path in that directory by name: a symbolic link planted there by a compromised account is never followed by root.
stage_as_agent() {
	as_agent rm -f -- "$2" || return 1
	# shellcheck disable=SC2016 # the single-quoted text is the account's own shell script; $1 is ITS argument
	as_agent_in /bin/sh -c 'set -C; umask 077; cat >"$1"' sh "$2" <"$1"
}
stage_token_file() { # a private copy the service account owns (the agent requires its own file); removed by on_exit
	TOKEN_COPY=$STATE/.enroll-token
	stage_as_agent "$OPT_TOKEN_FILE" "$TOKEN_COPY" || fail 1 "could not stage the token file for the agent"
}
# prompt_token: this script (not the agent) asks, so the agent never gets root's terminal. The token lives in one shell variable and goes
# to the account's 0600 file through a pipe (printf is a builtin: it is on no command line).
prompt_token() {
	have stty || fail 3 "stty is required for the token prompt (or use --token-file)"
	printf 'Enrollment token (not shown): ' >&2
	stty -echo || fail 3 "cannot turn the terminal echo off"
	ECHO_OFF=1
	read -r pt_tok || pt_tok=''
	stty echo
	ECHO_OFF=0
	printf '\n' >&2
	if ! printf '%s\n' "$pt_tok" | grep -Eq '^enr_[A-Za-z0-9_-]{43}$'; then
		pt_tok=''
		fail 3 "that is not an enrollment token (expected enr_ followed by 43 characters)"
	fi
	TOKEN_COPY=$STATE/.enroll-token
	as_agent rm -f -- "$TOKEN_COPY" || fail 1 "could not prepare the token file"
	# shellcheck disable=SC2016 # see stage_as_agent
	if ! printf '%s\n' "$pt_tok" | as_agent_in /bin/sh -c 'set -C; umask 077; cat >"$1"' sh "$TOKEN_COPY"; then
		pt_tok=''
		fail 1 "could not stage the token for the agent"
	fi
	pt_tok=''
}

run_enroll() { # returns the stable exit code on failure; the saved attempt and the key stay for --resume
	STAGE_CFG=$STATE/.enroll-config.json
	# errexit is off in here (the caller tests the status), so every step is checked by hand
	stage_as_agent "$CFG" "$STAGE_CFG" || return 1
	# The agent (never root) rewrites the configuration it is given; it has no write access to /etc, so it works on a private copy
	# in its own state directory and this script installs the result after checking it (install_enrolled_config).
	if [ -n "$TOKEN_COPY" ]; then
		as_agent "$AGENT" enroll -config "$STAGE_CFG" -controller "$OPT_CONTROLLER" -controller-ca "$CONTROLLER_CA_CFG" -invite-id "$OPT_INVITE" \
			-token-file "$TOKEN_COPY" -gateway-address "$OPT_GW_ADDR" -gateway-server-name "$OPT_GW_NAME" -gateway-ca "$GATEWAY_CA_CFG" && return 0
	else
		as_agent "$AGENT" enroll -config "$STAGE_CFG" -controller "$OPT_CONTROLLER" -controller-ca "$CONTROLLER_CA_CFG" -invite-id "$OPT_INVITE" \
			-gateway-address "$OPT_GW_ADDR" -gateway-server-name "$OPT_GW_NAME" -gateway-ca "$GATEWAY_CA_CFG" && return 0
	fi
	return $?
}

# staged_config_ok FILE: the configuration the agent wrote may differ from the provisioned one ($CFG) ONLY in agent_id, cert_file, ca_bundle and
# gateway, and the gateway must be the one given on the command line. Both files are compared whitespace-free, member by member in the agent's order.
# Anything else (allow, trust_keys, simulator, state_dir, host_id, limits) is refused: a compromised account must not be able to widen its own policy.
staged_config_ok() {
	sc_new=$(tr -d ' \t\r\n' <"$1")
	sc_old=$(tr -d ' \t\r\n' <"$CFG")
	case "$sc_old" in *'"agent_id":"",'*) ;; *) return 1 ;; esac
	sc_a=${sc_old%%'"agent_id":"",'*}
	sc_b=${sc_old#*'"agent_id":"",'}
	sc_b=${sc_b%\}}
	sc_id=$(printf '%s' "$sc_new" | sed -n 's/.*"agent_id":"\([0-9a-f-]\{36\}\)".*/\1/p')
	match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' "$sc_id" || return 1
	sc_exp="${sc_a}\"agent_id\":\"${sc_id}\",${sc_b},\"cert_file\":\"${STATE_REL}/agent.crt\",\"ca_bundle\":\"${STATE_REL}/agent-ca.crt\",\"gateway\":{\"address\":\"${OPT_GW_ADDR}\",\"server_name\":\"${OPT_GW_NAME}\",\"server_ca\":\"${GATEWAY_CA_CFG}\"}}"
	[ "$sc_new" = "$sc_exp" ]
}
# install_enrolled_config: read the agent's result AS the account into a root-owned file, compare it, let the agent check it, then rename it into place.
install_enrolled_config() {
	ie_new=$ETC/.agent.json.new
	rm -f -- "$ie_new"
	as_agent cat -- "$STAGE_CFG" >"$ie_new" || fail 1 "could not read the enrolled configuration"
	if ! staged_config_ok "$ie_new"; then
		rm -f -- "$ie_new"
		fail 1 "the configuration the agent wrote differs from the provisioned one in more than agent_id, certificate paths and the gateway; refusing to install it (the old configuration is kept)"
	fi
	chown "root:$USER_NAME" "$ie_new"
	chmod 0640 "$ie_new"
	if ! as_agent "$AGENT" check -config "$ie_new" | grep -qx 'enrolled: true'; then
		rm -f -- "$ie_new"
		fail 1 "the enrolled configuration did not pass the check; not installed"
	fi
	mv -f -- "$ie_new" "$CFG"
}

confirm() { # confirm TEXT: reads the answer from the terminal, never from a pipe
	[ "$OPT_YES" = 0 ] || return 0
	[ -t 0 ] || fail 2 "no terminal to confirm on; review with --check and pass --yes with --token-file"
	printf '%s [y/N] ' "$1"
	read -r ans || ans=n
	[ "$ans" = y ] || [ "$ans" = Y ] || fail 2 "not confirmed; nothing was changed"
}

start_unit() {
	{ have systemctl && [ -d "$ROOT/run/systemd/system" ]; } || fail 3 "systemd is not running; the agent was not started"
	as_agent "$AGENT" check -config "$CFG" >/dev/null || fail 1 "the installed configuration does not pass 'sakuraops-agent check'; the unit was not enabled"
	systemctl enable --now "$UNIT_NAME" || {
		systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1 || true
		fail 1 "could not enable and start $UNIT_NAME; it was disabled again"
	}
	n=0
	while [ "$n" -lt 10 ]; do
		unit_active && break
		n=$((n + 1))
		sleep 1
	done
	if ! unit_active; then
		systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1 || true
		if [ "$SEL_MODE" = Enforcing ] && have ausearch && ausearch -m avc -ts recent 2>/dev/null | grep -q sakuraops; then
			err "SELinux denied the agent (AVC records mention sakuraops). A custom policy would be needed; none was created and SELinux was not relaxed. Report it; this is a decision for the owner."
		fi
		fail 1 "$UNIT_NAME did not become active; it was disabled again. Enrollment is kept: fix the cause and run this script again"
	fi
	log "$UNIT_NAME is enabled and active"
	if [ "$SEL_MODE" = Enforcing ] && have ps; then
		pid=$(systemctl show -p MainPID --value "$UNIT_NAME" 2>/dev/null || true)
		case "$pid" in '' | 0 | *[!0-9]*) ;; *) log "SELinux label of the agent process: $(ps -o label= -p "$pid" 2>/dev/null || echo unknown) (ADR-0004 expects unconfined_service_t; not asserted)" ;; esac
	fi
}

# ---------------------------------------------------------------------------------------------------------------- modes

take_lock() {
	have flock || fail 3 "flock is required"
	exec 9>"$ROOT/run/sakuraops-enroll.lock"
	flock -n 9 || fail 5 "another sakuraops-enroll.sh is running"
}
need_root() {
	[ "$(id -u)" = "$ROOT_UID" ] || fail 3 "run as root (sudo); --check works without root"
}

mode_check() {
	log "check: reads only; no file, package, service or account is changed"
	preflight 0
	probe_endpoint
	if [ -n "$OPT_RELEASE_DIR" ] && [ -n "$OPT_PUBKEY" ] && [ -n "$OPT_MINVER" ] && [ -n "$OPT_VERIFIER" ] && [ "$ARCH_OK" = 1 ]; then
		if [ -d "$OPT_RELEASE_DIR" ] && [ -x "$OPT_VERIFIER" ] && [ -f "$OPT_PUBKEY" ]; then
			# The verifier is code: the same owner, mode, directory-chain and pin rules as an install, and when we are root it runs as nobody.
			chain_ok "$OPT_RELEASE_DIR/x" "release directory"
			root_file "$OPT_VERIFIER" "verifier" 134217728 022
			root_file "$OPT_PUBKEY" "public key" 4096 022
			if [ -n "$OPT_VERIFIER_SHA" ]; then
				[ "$(sha256sum "$OPT_VERIFIER" | cut -d' ' -f1)" = "$OPT_VERIFIER_SHA" ] || fail 8 "the verifier does not match --verifier-sha256 (it was not run)"
			else row "verifier pin" "none (--verifier-sha256 not given: the verifier is trusted as given)"; fi
			chk_ok=0
			if [ "$(id -u)" = "$ROOT_UID" ]; then
				if getent passwd nobody >/dev/null 2>&1; then
					out=$(run_unpriv "$OPT_VERIFIER" verify -dir "$OPT_RELEASE_DIR" -public-key "$OPT_PUBKEY" -min-version "$OPT_MINVER" -arch "$ARCH" 2>&1) && chk_ok=1
				else
					out="no 'nobody' account to run the verifier unprivileged"
				fi
			else
				out=$("$OPT_VERIFIER" verify -dir "$OPT_RELEASE_DIR" -public-key "$OPT_PUBKEY" -min-version "$OPT_MINVER" -arch "$ARCH" 2>&1) && chk_ok=1
			fi
			if [ "$chk_ok" = 1 ]; then
				row "release" "$(printf '%s\n' "$out" | head -n 1) (verified in place, as an unprivileged user; an install copies first)"
				if [ -n "$OPT_RELEASE_KEYID" ] && ! printf '%s\n' "$out" | head -n 1 | grep -qF "signed by $OPT_RELEASE_KEYID"; then problem "the release is not signed by the --release-key-id you gave"; fi
			else
				row "release" "VERIFICATION FAILED"
				problem "the release does not verify against the pinned key and minimum version (or the verifier could not read the inputs as nobody)"
			fi
		else
			row "release" "NOT CHECKED: verifier, key or directory missing"
			problem "release inputs are not usable"
		fi
	else row "release" "not checked (give --release-dir --public-key --min-version --verifier)"; fi
	if [ "$PROBLEMS" -gt 0 ]; then
		err "check: $PROBLEMS requirement(s) not met; nothing was changed"
		exit 3
	fi
	log "check: all requirements met; nothing was changed"
}

mode_run() {
	need_root
	[ "$OPT_YES" = 0 ] || [ -n "$OPT_TOKEN_FILE" ] || [ "$OPT_RESUME" = 1 ] || [ "$OPT_INSTALL_ONLY" = 1 ] || fail 2 "--yes needs --token-file (or --resume): there is no terminal to ask the token on"
	if [ "$OPT_YES" = 0 ] && [ -z "$OPT_TOKEN_FILE" ] && [ "$OPT_RESUME" = 0 ] && [ "$OPT_INSTALL_ONLY" = 0 ]; then
		[ -t 0 ] || fail 2 "no terminal for the token prompt and no --token-file; nothing was changed"
	fi
	if [ "$OPT_YES" = 0 ] && [ -z "$OPT_TOKEN_FILE" ] && [ "$OPT_RESUME" = 0 ] && [ "$OPT_INSTALL_ONLY" = 0 ]; then have stty || fail 3 "stty is required for the token prompt (or use --token-file)"; fi
	take_lock
	preflight $((1 - OPT_INSTALL_ONLY))
	[ "$PROBLEMS" -eq 0 ] || fail 3 "$PROBLEMS requirement(s) not met (see above); nothing was changed"

	installed=0
	if [ -e "$AGENT" ] || [ -L "$AGENT" ] || [ -n "${PKG_INSTALLED:-}" ]; then installed=1; fi
	if [ "$installed" = 1 ]; then
		[ -z "${PKG_INSTALLED:-}" ] && fail 5 "$AGENT exists but the package manager does not own it; refusing to touch an independent installation"
		pkg_files_intact || fail 5 "the installed agent binary or unit differs from the package (modified); refusing. Reinstall deliberately or uninstall first"
		[ -f "$UNIT" ] || fail 5 "the package is installed but its unit file is missing"
		# a run that was killed may have left its staged token or configuration: remove them as the account (never by name as root)
		if [ -d "$STATE" ] && [ "$(account_status)" = ok ]; then as_agent rm -f -- "$STATE/.enroll-token" "$STATE/.enroll-config.json" || true; fi
	fi

	# Idempotence first: an enrolled host needs no release input at all.
	if [ "$installed" = 1 ]; then
		case "$CFG_STATE" in
		enrolled)
			[ -z "$OPT_HOST_ID" ] || [ "$OPT_HOST_ID" = "$CFG_HOST" ] || fail 5 "this host is enrolled as $CFG_HOST; --host-id differs. De-enroll explicitly (--uninstall --purge) before another enrollment"
			if unit_enabled && unit_active; then
				log "already enrolled (host $CFG_HOST), unit enabled and active: nothing to do, nothing changed"
				exit 0
			fi
			[ "$OPT_INSTALL_ONLY" = 0 ] || fail 5 "this host is enrolled; --install-only does not apply"
			log "enrolled, but the unit is not enabled and active: recovering (no new enrollment)"
			confirm "Enable and start $UNIT_NAME?"
			selinux_restore
			start_unit
			exit 0
			;;
		invalid) fail 5 "$CFG exists but 'sakuraops-agent check' refuses it; fix or remove it deliberately (--uninstall --purge starts over)" ;;
		esac
	fi

	# Release verification is needed only to install.
	if [ "$installed" = 0 ]; then
		verify_release
		[ -n "$PKG_FORMAT" ] || fail 3 "internal: no package format"
	fi

	# What will be done.
	need_provision=0
	attempt=0
	[ -e "$STATE/enroll-attempt.json" ] && attempt=1
	keyfile=0
	[ -e "$STATE/agent.key" ] && keyfile=1
	if [ "$installed" = 1 ] && [ "$CFG_STATE" = provisioned ]; then
		if [ -n "$OPT_HOST_ID" ] && [ "$OPT_HOST_ID" != "$CFG_HOST" ]; then fail 5 "$CFG is provisioned for host $CFG_HOST; --host-id differs. Refusing to overwrite (--uninstall --purge starts over)"; fi
		if [ "$N_TRUST" -gt 0 ] && ! trust_matches; then fail 5 "$CFG is provisioned with other trust keys; refusing to overwrite (--uninstall --purge starts over)"; fi
	else
		need_provision=1
	fi
	if [ "$attempt" = 1 ] && [ "$OPT_RESUME" = 0 ]; then
		fail 5 "a saved enrollment attempt exists ($STATE/enroll-attempt.json): run again with --resume (the token is not used again), or --uninstall --purge to start over"
	fi
	if [ "$OPT_RESUME" = 1 ] && [ "$attempt" = 0 ]; then fail 5 "--resume: there is no saved enrollment attempt"; fi
	if [ "$attempt" = 0 ] && [ "$keyfile" = 1 ]; then fail 5 "$STATE/agent.key exists without a saved attempt; the agent never overwrites a key. Remove it deliberately (--uninstall --purge) to start over"; fi

	if [ "$need_provision" = 1 ]; then
		{ [ -n "$OPT_HOST_ID" ] && [ "$N_TRUST" -gt 0 ]; } || fail 2 "writing the configuration needs --host-id and at least one --trust-key"
	fi
	if [ "$OPT_INSTALL_ONLY" = 0 ]; then
		{ [ -n "$OPT_CONTROLLER" ] && [ -n "$OPT_CONTROLLER_CA" ] && [ -n "$OPT_INVITE" ] && [ -n "$OPT_GW_ADDR" ] && [ -n "$OPT_GW_NAME" ] && [ -n "$OPT_GW_CA" ]; } ||
			fail 2 "enrolling needs --controller, --controller-ca, --invite-id, --gateway-address, --gateway-server-name and --gateway-ca (or --install-only)"
		root_file "$OPT_CONTROLLER_CA" "controller CA" 262144 022
		root_file "$OPT_GW_CA" "gateway CA" 262144 022
		if [ "$OPT_RESUME" = 0 ]; then
			if [ -n "$OPT_TOKEN_FILE" ]; then check_token_file; else [ -t 0 ] || fail 2 "no terminal for the token prompt and no --token-file; nothing was changed"; fi
		fi
	fi

	log "plan:"
	if [ "$installed" = 1 ]; then log "  - package: already installed (${PKG_INSTALLED:-?}); not touched"; else log "  - install $REL_PKG ($REL_VERSION) from the verified local copy with the package manager"; fi
	if [ "$need_provision" = 1 ]; then log "  - write $CFG: host $OPT_HOST_ID, $N_TRUST trust key(s), exactly agent.ping, agent.version, linux.facts, linux.resources, linux.status, linux.updates.status (all D0 read-only), simulator off"; fi
	if [ "$OPT_INSTALL_ONLY" = 0 ]; then
		log "  - copy the CA files to $ETC (root-owned)"
		log "  - run 'sakuraops-agent enroll' as $USER_NAME against $OPT_CONTROLLER (pinned CA); the key fingerprint appears on this console"
		log "  - on success install the enrolled configuration, set file contexts (restorecon: $SEL_MODE), then enable and start $UNIT_NAME"
	else log "  - stop here (--install-only): nothing is enrolled, enabled or started"; fi
	confirm "Apply this plan?"

	if [ "$installed" = 0 ]; then
		ROLLBACK_PKG=1
		install_pkg || fail 1 "the package manager failed; the package was not installed"
		{ [ -x "$AGENT" ] && [ -f "$UNIT" ]; } || fail 1 "the package did not install the expected files"
		log "package installed (not enabled, not started)"
		PKG_INSTALLED=$(pkg_installed_version)
		config_state
		case "$CFG_STATE" in
		skeleton | missing) need_provision=1 ;;
		provisioned)
			# e.g. the configuration of an earlier removal was kept: reuse only if it is the same host and keys
			if { [ -z "$OPT_HOST_ID" ] || [ "$OPT_HOST_ID" = "$CFG_HOST" ]; } && { [ "$N_TRUST" -eq 0 ] || trust_matches; }; then need_provision=0; else fail 5 "a kept configuration for another host or keys exists; refusing to overwrite (--uninstall --purge starts over)"; fi
			;;
		enrolled) fail 5 "a kept configuration is already enrolled; run again to recover it" ;;
		*) fail 5 "the installed configuration is not usable; remove it deliberately" ;;
		esac
		[ "$need_provision" = 0 ] || [ -n "$OPT_HOST_ID" ] || fail 2 "writing the configuration needs --host-id and --trust-key"
	fi

	if [ "$need_provision" = 1 ]; then
		write_config "$ETC/.agent.json.stage"
		put_config "$ETC/.agent.json.stage"
		rm -f -- "$ETC/.agent.json.stage"
		log "configuration written"
	fi
	if [ "$OPT_INSTALL_ONLY" = 1 ]; then
		selinux_restore
		as_agent "$AGENT" check -config "$CFG" >/dev/null || fail 1 "the written configuration does not pass 'sakuraops-agent check'"
		ROLLBACK_PKG=0
		log "installed and configured; not enrolled, not enabled. Run again without --install-only to enroll"
		exit 0
	fi

	put_ca "$OPT_CONTROLLER_CA" "$CONTROLLER_CA_DST"
	put_ca "$OPT_GW_CA" "$GATEWAY_CA_DST"
	selinux_restore
	as_agent "$AGENT" check -config "$CFG" >/dev/null || fail 1 "the configuration does not pass 'sakuraops-agent check' before enrollment"
	if [ "$OPT_RESUME" = 0 ]; then
		if [ -n "$OPT_TOKEN_FILE" ]; then stage_token_file; else prompt_token; fi
	fi

	ROLLBACK_PKG=0 # from here on the agent may have claimed the invite: the package, key and attempt stay so that --resume can finish
	log "enrolling: the key fingerprint below is what the administrator must compare on this console (never from a message or the panel)"
	rc=0
	run_enroll || rc=$?
	[ -z "$TOKEN_COPY" ] || { as_agent rm -f -- "$TOKEN_COPY" || true; TOKEN_COPY=''; }
	if [ "$rc" -ne 0 ]; then
		case "$rc" in
		4) code=4 ;;
		6) code=6 ;;
		*) code=1 ;;
		esac
		[ -e "$STATE/enroll-attempt.json" ] && err "the attempt is saved: after fixing the cause run again with --resume (the token is not used again)"
		fail "$code" "enrollment did not complete (agent exit $rc); the unit was not enabled and nothing was rolled back that a resume needs"
	fi
	install_enrolled_config
	as_agent rm -f -- "$STAGE_CFG" || true
	STAGE_CFG=''
	selinux_restore
	log "enrolled; configuration installed"
	start_unit
	log "done. The invite is consumed; the host becomes active after its first accepted connection."
}

mode_uninstall() {
	need_root
	take_lock
	detect_distro
	[ "$DISTRO_OK" = 1 ] || fail 3 "unsupported distribution; nothing was changed"
	PKG_INSTALLED=$(pkg_installed_version)
	acct=$(account_status)
	cfg_host=''
	for cf in "$CFG" "$CFG.rpmsave"; do
		if [ -z "$cfg_host" ] && [ -f "$cf" ] && [ ! -L "$cf" ]; then cfg_host=$(sed -n 's/^  "host_id": "\([0-9a-f-]\{36\}\)".*/\1/p' "$cf" | head -n 1); fi
	done
	if [ "$OPT_PURGE" = 1 ]; then
		{ [ -n "$cfg_host" ] && [ "$cfg_host" != "$NIL_UUID" ]; } || fail 5 "cannot read this host's id from $CFG (or $CFG.rpmsave); refusing to purge without it. Remove the files by hand if you are sure"
		want="purge-$cfg_host"
		if [ -n "$OPT_CONFIRM_PURGE" ]; then
			[ "$OPT_CONFIRM_PURGE" = "$want" ] || fail 5 "--confirm-purge does not match this host (expected purge-HOSTID of $CFG)"
		else
			[ -t 0 ] || fail 2 "--purge needs --confirm-purge $want (no terminal to ask on)"
			printf 'This DELETES the configuration, state directory, agent key and certificate and the %s account. Type %s to continue: ' "$USER_NAME" "$want"
			read -r typed || typed=''
			[ "$typed" = "$want" ] || fail 2 "not confirmed; nothing was changed"
		fi
		[ "$acct" != unsafe ] || fail 5 "the $USER_NAME account is not a plain service account; refusing to delete it"
	else
		confirm "Remove the package and the unit (configuration, state, key and account are kept)?"
	fi
	if have systemctl && [ -d "$ROOT/run/systemd/system" ]; then
		systemctl disable --now "$UNIT_NAME" >/dev/null 2>&1 || true
	fi
	if [ -n "$PKG_INSTALLED" ]; then
		if [ "$OPT_PURGE" = 1 ]; then remove_pkg purge || fail 7 "the package could not be removed; the purge stopped before deleting state"; else
			case "$PKG_FORMAT" in
			deb) env DEBIAN_FRONTEND=noninteractive apt-get remove -y sakuraops-agent || fail 7 "the package could not be removed" ;;
			rpm) dnf remove -y --disablerepo='*' sakuraops-agent || fail 7 "the package could not be removed" ;;
			esac
		fi
		log "package and unit removed"
	else log "package is not installed"; fi
	# rpm saves an edited configuration as agent.json.rpmsave and removes agent.json: put it back so that "kept" is true
	if [ "$OPT_PURGE" = 0 ] && [ ! -e "$CFG" ] && [ -f "$CFG.rpmsave" ] && [ ! -L "$CFG.rpmsave" ]; then
		mv -- "$CFG.rpmsave" "$CFG" && log "restored $CFG from the rpm backup"
	fi
	if [ "$OPT_PURGE" = 1 ]; then
		for d in "$STATE" "$ETC"; do
			if [ -L "$d" ]; then fail 7 "$d is a symbolic link; not deleting through it"; fi
			[ ! -e "$d" ] || rm -rf -- "$d"
		done
		if [ "$acct" = ok ]; then
			have userdel || fail 7 "userdel not found; the account stays"
			userdel "$USER_NAME" 2>/dev/null || true
			if getent group "$USER_NAME" >/dev/null 2>&1 && have groupdel; then groupdel "$USER_NAME" 2>/dev/null || true; fi
		fi
		log "purged: configuration, state, key and account of $USER_NAME deleted"
	else
		log "kept: $CFG, the CA copies, $STATE (identity and key) and the $USER_NAME account"
	fi
	log "this is LOCAL only. The host is still enrolled centrally: revoke or retire it in the panel (the certificate stays valid until then)"
}

case "$MODE" in
check) mode_check ;;
uninstall) mode_uninstall ;;
*) mode_run ;;
esac
