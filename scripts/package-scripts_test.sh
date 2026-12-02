#!/bin/sh
# Tests the package maintainer scripts (deployment/package/agent/scripts) with stub getent, useradd and systemctl on a private PATH.
# Nothing is installed, no account is created, no service is touched; the stubs only record how they were called.
# Run from the repo root: make package-scripts-test
set -eu

here=$(cd "$(dirname "$0")" && pwd)
src=$here/../deployment/package/agent/scripts
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
fails=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fails=$((fails + 1)); }

# Stubs. getent reads $FAKE_PASSWD / $FAKE_GROUP (one passwd line / one group name per file); useradd and systemctl append to $CALLS.
stubs=$tmp/bin
mkdir -p "$stubs"
cat >"$stubs/getent" <<'EOS'
#!/bin/sh
case "$1" in
passwd) [ -s "$FAKE_PASSWD" ] && { /bin/cat "$FAKE_PASSWD"; exit 0; }; exit 2 ;;
group) [ -s "$FAKE_GROUP" ] && { /bin/cat "$FAKE_GROUP"; exit 0; }; exit 2 ;;
esac
exit 2
EOS
cat >"$stubs/id" <<'EOS'
#!/bin/sh
# id -G USER: the gids of the account, from $FAKE_IDG
[ -s "$FAKE_IDG" ] && { /bin/cat "$FAKE_IDG"; exit 0; }
exit 1
EOS
cat >"$stubs/useradd" <<'EOS'
#!/bin/sh
echo "useradd $*" >>"$CALLS"
EOS
cat >"$stubs/systemctl" <<'EOS'
#!/bin/sh
echo "systemctl $*" >>"$CALLS"
EOS
chmod 0755 "$stubs"/*

# run NAME SCRIPT ARG...: runs the script with only the stubs on PATH; sets rc and leaves the calls in $tmp/calls.
run() {
	: >"$tmp/calls"
	set +e
	PATH=$stubs CALLS=$tmp/calls FAKE_PASSWD=$tmp/passwd FAKE_GROUP=$tmp/group FAKE_IDG=$tmp/idg /bin/sh "$src/$1" "${2:-}" >"$tmp/out" 2>&1
	rc=$?
	set -e
}
calls() { /bin/cat "$tmp/calls"; }
reset() { : >"$tmp/passwd"; : >"$tmp/group"; : >"$tmp/idg"; }

reset
run preinstall.sh install
if [ "$rc" = 0 ] && [ "$(calls)" = "useradd --system --user-group --no-create-home --home-dir /var/lib/sakuraops-agent --shell /usr/sbin/nologin --comment SakuraOps agent sakuraops-agent" ]; then
	ok "fresh install creates a system account with a nologin shell"
else bad "fresh install: rc=$rc calls=$(calls)"; fi

reset
echo 'sakuraops-agent:x:991:' >"$tmp/group"
run preinstall.sh 1
if [ "$rc" = 0 ] && calls | grep -q -- '--gid sakuraops-agent' && ! calls | grep -q -- '--user-group'; then
	ok "an existing group of that name is reused"
else bad "existing group: rc=$rc calls=$(calls)"; fi

reset
echo 'sakuraops-agent:x:991:991:SakuraOps agent:/var/lib/sakuraops-agent:/usr/sbin/nologin' >"$tmp/passwd"
echo 991 >"$tmp/idg"
run preinstall.sh upgrade
if [ "$rc" = 0 ] && [ -z "$(calls)" ]; then ok "an existing correct account is kept and nothing is created (idempotent)"; else bad "idempotent rerun: rc=$rc calls=$(calls)"; fi

for shell in /bin/false /sbin/nologin /usr/bin/false; do
	echo "sakuraops-agent:x:991:991::/x:$shell" >"$tmp/passwd"
	echo 991 >"$tmp/idg"
	run preinstall.sh install
	if [ "$rc" = 0 ] && [ -z "$(calls)" ]; then ok "existing account with shell $shell is accepted"; else bad "shell $shell: rc=$rc"; fi
done

for shell in /bin/bash /bin/sh /usr/bin/zsh ""; do
	echo "sakuraops-agent:x:991:991::/x:$shell" >"$tmp/passwd"
	run preinstall.sh install
	if [ "$rc" != 0 ] && [ -z "$(calls)" ] && grep -q 'login shell' "$tmp/out"; then ok "existing account with login shell '$shell' is refused untouched"; else bad "login shell '$shell': rc=$rc"; fi
done

echo 'sakuraops-agent:x:0:0::/root:/usr/sbin/nologin' >"$tmp/passwd"
run preinstall.sh install
if [ "$rc" != 0 ] && [ -z "$(calls)" ] && grep -q 'uid 0' "$tmp/out"; then ok "an existing uid 0 account of that name is refused"; else bad "uid 0: rc=$rc"; fi

reset
rm -f "$stubs/useradd"
run preinstall.sh install
if [ "$rc" != 0 ] && grep -q 'useradd not found' "$tmp/out"; then ok "no useradd: the install is refused, not half done"; else bad "no useradd: rc=$rc"; fi
cp "$stubs/systemctl" "$stubs/useradd"
sed -i 's/^echo "systemctl/echo "useradd/' "$stubs/useradd"

# A hostile pre-existing account must be refused untouched (no useradd, no change): every way it could be root-equivalent.
hostile() { # hostile DESCRIPTION PASSWD_LINE GROUP_LINE IDG EXPECTED_MESSAGE
	reset
	[ -z "$2" ] || echo "$2" >"$tmp/passwd"
	[ -z "$3" ] || echo "$3" >"$tmp/group"
	[ -z "$4" ] || echo "$4" >"$tmp/idg"
	run preinstall.sh install
	if [ "$rc" != 0 ] && [ -z "$(calls)" ] && grep -q "$5" "$tmp/out"; then ok "refused: $1"; else bad "$1: rc=$rc out=$(/bin/cat "$tmp/out")"; fi
}
nl=/usr/sbin/nologin
hostile "primary gid 0" "sakuraops-agent:x:991:0::/x:$nl" "" "0" "primary group"
hostile "supplementary group docker" "sakuraops-agent:x:991:991::/x:$nl" "" "991 998" "supplementary"
hostile "supplementary group sudo (gid 27)" "sakuraops-agent:x:991:991::/x:$nl" "" "991 27" "supplementary"
hostile "supplementary group root (gid 0)" "sakuraops-agent:x:991:991::/x:$nl" "" "991 0" "supplementary"
hostile "uid 1000 is not a system account" "sakuraops-agent:x:1000:991::/x:$nl" "" "991" "system"
hostile "uid 65534" "sakuraops-agent:x:65534:991::/x:$nl" "" "991" "system"
hostile "group sakuraops-agent has gid 0 (no account yet)" "" "sakuraops-agent:x:0:" "" "gid 0"
hostile "group sakuraops-agent has gid 0 (account exists)" "sakuraops-agent:x:991:0::/x:$nl" "sakuraops-agent:x:0:" "0" "gid 0\|primary group"
reset
echo "sakuraops-agent:x:991:991::/x:$nl" >"$tmp/passwd"
run preinstall.sh install
if [ "$rc" != 0 ] && grep -q 'cannot list' "$tmp/out"; then ok "refused: the supplementary groups cannot be listed"; else bad "unlistable groups: rc=$rc"; fi

run postinstall.sh configure
if [ "$rc" = 0 ] && [ -z "$(calls)" ] && grep -q 'not enabled and not started' "$tmp/out"; then ok "post-install changes nothing and says so"; else bad "postinstall: rc=$rc calls=$(calls)"; fi

# Pre-remove: on removal (deb "remove", rpm 0) it stops and disables when systemd is running; on upgrade, never.
for arg in remove 0; do
	run preremove.sh "$arg"
	if [ -d /run/systemd/system ]; then
		if [ "$rc" = 0 ] && [ "$(calls)" = "systemctl disable --now sakuraops-agent.service" ]; then ok "pre-remove '$arg' stops and disables the unit"; else bad "preremove $arg: rc=$rc calls=$(calls)"; fi
	else
		if [ "$rc" = 0 ] && [ -z "$(calls)" ]; then ok "pre-remove '$arg' without a running systemd does nothing (this host has none: the disable call is NOT RUN here)"; else bad "preremove $arg (no systemd): rc=$rc calls=$(calls)"; fi
	fi
done
for arg in upgrade deconfigure failed-upgrade 1 2 ""; do
	run preremove.sh "$arg"
	if [ "$rc" = 0 ] && [ -z "$(calls)" ]; then ok "pre-remove '$arg' leaves the service alone"; else bad "preremove '$arg': rc=$rc calls=$(calls)"; fi
done

# Never enable, start or restart, in any script, with any argument.
for s in preinstall.sh postinstall.sh preremove.sh; do
	if grep -Eq 'systemctl[[:space:]]+(enable|start|restart|reload|daemon-reload|mask)' "$src/$s"; then bad "$s mentions enable/start/restart"; else ok "$s never enables or starts anything"; fi
done

[ "$fails" = 0 ] || { echo "$fails failure(s)"; exit 1; }
echo "all package script tests passed"
