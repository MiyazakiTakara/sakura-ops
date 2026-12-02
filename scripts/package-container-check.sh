#!/bin/sh
# Installs the signed agent package into a DISPOSABLE container and checks what a package manager can show there (NEXT-024).
# Runs as root inside `docker run --rm --network none` (scripts/package-ci.sh starts it); never run it on a real host.
#
#   package-container-check.sh deb|rpm DIST_A_DIR PKG_A_FILE DIST_B_DIR PKG_B_FILE PINNED_PUBLIC_KEY RELEASE_TOOL VERSION_A VERSION_B
#
# A is the version under test, B a later version used for the upgrade. The checks that need a booted systemd (enable and start under the
# unit's sandbox), SELinux in enforcing mode and a real machine are NOT RUN here: a container has no systemd and no SELinux policy
# (docs/dev/release.md, "What a container cannot show").
set -eu

fmt=$1 dist_a=$2 pkg_a=$3 dist_b=$4 pkg_b=$5 pub=$6 tool=$7 ver_a=$8 ver_b=$9
user=sakuraops-agent
agent=/usr/lib/sakuraops/agent/sakuraops-agent
state=/var/lib/sakuraops-agent
cfg=/etc/sakuraops/agent.json
# Public test vector of internal/release (never a release key): a trust key so that the skeleton configuration becomes valid.
tk_id=ed25519:ced398201f61a25070b7f6343fe3f298
tk_pub=c457c7e2acef84ef9683388dea2bdf3b3f953623987c0759d945844078edab39

pass() { echo "PASS: $1"; }
info() { echo "INFO: $1"; }
die() { echo "FAIL: $1" >&2; exit 1; }
ver() { command -v "$1" >/dev/null 2>&1; }

case "$fmt" in deb | rpm) ;; *) die "format must be deb or rpm" ;; esac
[ "$(id -u)" = 0 ] || die "must run as root inside the disposable container"
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || die "refusing to run outside a container"

PRETTY_NAME=$(sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release)
info "image: $PRETTY_NAME; systemd running: $([ -d /run/systemd/system ] && echo yes || echo no)"
info "SELinux enforcing, systemd start under hardening, a real VM: NOT RUN (a container is not a VM)"

# 1. Verify before installing: the Go verifier (static binary from the runner) and, where the image has one, openssl.
"$tool" verify -dir "$dist_a" -public-key "$pub" -min-version 0.0.0-0 -arch amd64 >/dev/null || die "Go verifier refuses the release directory"
pass "Go verifier accepts the signed release directory"
if "$tool" verify -dir "$dist_b" -public-key "$pub" -min-version "$ver_b" -arch amd64 >/dev/null; then pass "the later release verifies against its own minimum"; else die "later release refused"; fi
if "$tool" verify -dir "$dist_a" -public-key "$pub" -min-version "$ver_b" >/dev/null 2>&1; then die "downgrade was accepted"; else pass "the earlier release is refused as a downgrade"; fi
if ver openssl; then
	if openssl pkeyutl -verify -rawin -pubin -inkey "$pub" -in "$dist_a/manifest.json" -sigfile "$dist_a/manifest.json.sig" >/dev/null 2>&1; then
		info "$(openssl version): pkeyutl -verify -rawin verifies the Ed25519 signature"
	else
		info "$(openssl version): cannot verify Ed25519 with -rawin (expected before OpenSSL 3.0); the Go verifier is the path on this image"
	fi
else
	info "no openssl in this image; the openssl check runs on the runner"
fi

# 2. Preconditions.
getent passwd "$user" >/dev/null 2>&1 && die "account exists before install"
[ ! -e /usr/lib/sakuraops ] && [ ! -e /etc/sakuraops ] && [ ! -e "$state" ] || die "layout exists before install"

install_pkg() { # install_pkg FILE
	case "$fmt" in
	deb) DEBIAN_FRONTEND=noninteractive dpkg --force-confold -i "$1" ;;
	rpm) rpm -U --replacepkgs "$1" ;; # -U installs when absent and upgrades when present
	esac
}
as_agent() { runuser -s /bin/sh -c "$1" "$user"; }

# 2b. A hostile pre-existing account must make the install fail without changes (the account is not adopted).
refuse_install() { # refuse_install DESCRIPTION
	if install_pkg "$pkg_a" >/tmp/hostile.log 2>&1; then die "install adopted a hostile account: $1"; fi
	[ ! -e "$agent" ] && [ ! -e /etc/sakuraops ] || die "files were installed despite the refusal: $1"
	grep -q 'refusing to install' /tmp/hostile.log || { cat /tmp/hostile.log; die "refused for another reason: $1"; }
	pass "hostile account refused, nothing installed: $1"
}
useradd --system --shell /bin/bash "$user"
refuse_install "login shell"
userdel "$user"
getent group "$user" >/dev/null 2>&1 && groupdel "$user" 2>/dev/null || true
groupadd --system docker
useradd --system --shell /usr/sbin/nologin --groups docker "$user"
refuse_install "supplementary group docker"
userdel "$user"
getent group "$user" >/dev/null 2>&1 && groupdel "$user" 2>/dev/null || true
groupdel docker
useradd --system --shell /usr/sbin/nologin --gid 0 "$user"
refuse_install "primary group 0"
userdel "$user"
getent passwd "$user" >/dev/null 2>&1 && die "test account was not removed"

# 3. Install.
install_pkg "$pkg_a" >/tmp/install.log 2>&1 || { cat /tmp/install.log; die "install failed"; }
pass "package installs"

entry=$(getent passwd "$user") || die "account was not created"
uid=$(echo "$entry" | cut -d: -f3)
shell=$(echo "$entry" | cut -d: -f7)
home=$(echo "$entry" | cut -d: -f6)
[ "$uid" != 0 ] && [ "$uid" -lt 1000 ] || die "uid $uid is not a system account"
[ "$shell" = /usr/sbin/nologin ] || die "shell is $shell"
[ "$home" = "$state" ] || die "home is $home"
getent group "$user" >/dev/null || die "no group"
pw=$(grep "^$user:" /etc/shadow | cut -d: -f2 | cut -c1)
[ "$pw" = '!' ] || [ "$pw" = '*' ] || die "account password is not locked (shadow field starts with '$pw')"
for g in sudo wheel root adm docker; do id -nG "$user" | tr ' ' '\n' | grep -qx "$g" && die "account is in group $g"; done
if grep -rqs "$user" /etc/sudoers /etc/sudoers.d 2>/dev/null; then die "sudoers mentions the account"; fi
pass "account: system uid $uid, nologin, locked password, no sudo, no privileged group"

check_mode() { # PATH MODE OWNER:GROUP
	got=$(stat -c '%a %U:%G' "$1") || die "missing $1"
	[ "$got" = "$2 $3" ] || die "$1 is '$got', want '$2 $3'"
}
check_mode "$agent" 755 root:root
check_mode /usr/lib/systemd/system/sakuraops-agent.service 644 root:root
check_mode /usr/lib/sysusers.d/sakuraops-agent.conf 644 root:root
check_mode /etc/sakuraops 750 root:$user
check_mode "$cfg" 640 root:$user
check_mode "$state" 700 $user:$user
pass "modes and owners of the layout"

case "$fmt" in
deb) files=$(dpkg -L sakuraops-agent) ;;
rpm) files=$(rpm -ql sakuraops-agent) ;;
esac
bad=""
for f in $files; do
	[ -e "$f" ] && [ ! -L "$f" ] || continue
	m=$(stat -c '%a' "$f")
	case "$m" in
	[0-7][0-7][0-7][0-7] | *[2367]) bad="$bad $f($m)" ;; # four digits: a setuid, setgid or sticky bit; last digit: world-writable
	esac
done
[ -z "$bad" ] || die "setuid, setgid, sticky or world-writable entries:$bad"
if [ "$fmt" = rpm ]; then rpm -V sakuraops-agent >/tmp/rpmv.log 2>&1 || { cat /tmp/rpmv.log; die "rpm -V reports differences right after install"; }; fi
pass "no setuid, setgid, sticky or world-writable entry; file list of the package manager checked"

# Not enabled, not started. The container has no systemd, so the second half can only be shown negative here.
[ ! -e /etc/systemd/system/multi-user.target.wants/sakuraops-agent.service ] || die "the package enabled the unit"
for exe in /proc/[0-9]*/exe; do [ "$(readlink "$exe" 2>/dev/null || true)" = "$agent" ] && die "the agent is running after install"; done
pass "the unit is not enabled and no agent process runs (start under systemd: NOT RUN)"

# The binary, as the service user and as root.
as_agent "$agent version" | grep -qF "sakuraops-agent $ver_a commit=" || die "agent version as the service user"
if "$agent" check -config "$cfg" >/tmp/root.out 2>&1; then die "the agent ran as root"; fi
grep -q 'refusing to run as root' /tmp/root.out || die "root refusal message missing"
pass "agent runs as $user and refuses root"
if as_agent "$agent check -config $cfg" >/tmp/skel.out 2>&1; then die "the skeleton configuration was accepted"; fi
grep -q 'host_id' /tmp/skel.out || die "skeleton configuration refused for another reason: $(cat /tmp/skel.out)"
pass "the shipped skeleton configuration is refused until the installer provisions host_id and trust keys"
sed -e "s#\"trust_keys\": \[\]#\"trust_keys\": [{\"key_id\": \"$tk_id\", \"public_key\": \"$tk_pub\"}]#" -e 's#00000000-0000-0000-0000-000000000000#bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb#' "$cfg" >/tmp/valid.json
chmod 0644 /tmp/valid.json
as_agent "$agent check -config /tmp/valid.json" >/tmp/valid.out 2>&1 || { cat /tmp/valid.out; die "agent check with a trust key failed"; }
for a in agent.ping@1 agent.version@1 linux.facts@1; do grep -qx "allow: $a" /tmp/valid.out || die "allow-list lacks $a"; done
[ "$(grep -c '^allow:' /tmp/valid.out)" = 3 ] || die "allow-list is not exactly the three D0 actions"
grep -q 'owner and mode 0700 verified' /tmp/valid.out || die "state dir check did not run"
pass "provisioned with host_id and a trust key the agent accepts the config: exactly agent.ping, agent.version, linux.facts; state dir 0700 owned by the service user"

# 4. Re-install and upgrade keep state and local configuration, and start nothing.
as_agent "echo identity-stand-in >$state/marker"
printf '\n' >>"$cfg"
cfg_sum=$(sha256sum "$cfg" | cut -d' ' -f1)
install_pkg "$pkg_a" >/tmp/reinstall.log 2>&1 || { cat /tmp/reinstall.log; die "reinstall failed"; }
[ "$(getent passwd "$user" | cut -d: -f3)" = "$uid" ] || die "uid changed on reinstall"
[ "$(cat "$state/marker")" = identity-stand-in ] || die "state was lost on reinstall"
[ "$(sha256sum "$cfg" | cut -d' ' -f1)" = "$cfg_sum" ] || die "local configuration was replaced on reinstall"
pass "reinstall: same uid, state and edited configuration kept"
install_pkg "$pkg_b" >/tmp/upgrade.log 2>&1 || { cat /tmp/upgrade.log; die "upgrade failed"; }
as_agent "$agent version" | grep -qF "sakuraops-agent $ver_b commit=" || die "binary was not upgraded"
[ "$(cat "$state/marker")" = identity-stand-in ] || die "state was lost on upgrade"
[ "$(sha256sum "$cfg" | cut -d' ' -f1)" = "$cfg_sum" ] || die "local configuration was replaced on upgrade"
check_mode "$state" 700 $user:$user
check_mode "$cfg" 640 root:$user
for exe in /proc/[0-9]*/exe; do [ "$(readlink "$exe" 2>/dev/null || true)" = "$agent" ] && die "the agent runs after upgrade"; done
pass "upgrade: new binary, state and edited configuration kept, modes intact, nothing started"

# 5. Remove: files go, identity and account stay (de-enroll is an explicit step, NEXT-025).
case "$fmt" in
deb) dpkg -r sakuraops-agent >/tmp/remove.log 2>&1 || { cat /tmp/remove.log; die "remove failed"; } ;;
rpm) rpm -e sakuraops-agent >/tmp/remove.log 2>&1 || { cat /tmp/remove.log; die "remove failed"; } ;;
esac
[ ! -e "$agent" ] && [ ! -e /usr/lib/systemd/system/sakuraops-agent.service ] && [ ! -e /usr/lib/sysusers.d/sakuraops-agent.conf ] || die "package files remain after removal"
[ ! -e /usr/lib/sakuraops ] || die "/usr/lib/sakuraops remains after removal"
[ "$(cat "$state/marker")" = identity-stand-in ] || die "removal deleted the state directory content"
getent passwd "$user" >/dev/null || die "removal deleted the account"
pass "removal: binary, unit and sysusers entry gone; account and state kept on purpose"
if [ "$fmt" = deb ]; then
	dpkg -P sakuraops-agent >/tmp/purge.log 2>&1 || { cat /tmp/purge.log; die "purge failed"; }
	[ ! -e "$cfg" ] || die "purge left the configuration"
	[ "$(cat "$state/marker")" = identity-stand-in ] || die "purge deleted the state"
	getent passwd "$user" >/dev/null || die "purge deleted the account"
	pass "purge: configuration gone, identity state and account kept"
else
	[ ! -e "$cfg" ] || [ -e "$cfg.rpmsave" ] || die "edited configuration neither removed nor saved as .rpmsave"
	pass "erase: edited configuration saved or removed by rpm rules"
fi
echo "ALL CHECKS PASSED ($fmt on $PRETTY_NAME)"
