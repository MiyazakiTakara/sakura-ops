#!/bin/sh
# Runs the REAL deployment/enroll/sakuraops-enroll.sh inside a DISPOSABLE container against the CI-built, ephemeral-key-signed release
# (NEXT-025, docs/dev/enroll-script.md). Started by scripts/package-ci.sh with `docker run --rm --network none`; never run it on a real host.
#
#   enroll-script-container-check.sh deb|rpm DIST_DIR PIN_DIR VERIFIER VERSION
#
# What is real here: apt-get/dnf install of the local package, the package maintainer scripts, the Go verifier (negative runs included),
# runuser, the real sakuraops-agent binary (check, and enroll up to the network step), the account, file modes and ownership.
# What is NOT real (a container is not a VM): systemd is not running (a stub `systemctl` records its calls and reports the unit as
# neither enabled nor active), SELinux is absent (getenforce is not installed), and there is no enrollment endpoint, so the claim fails
# with a connection error. A successful enrollment through the script, the unit starting under its sandbox and SELinux enforcing are NOT RUN.
set -eu

fmt=$1 dist=$2 pin=$3 vtool=$4 ver=$5
user=sakuraops-agent
state=/var/lib/sakuraops-agent
etc=/etc/sakuraops
agent=/usr/lib/sakuraops/agent/sakuraops-agent
script=/enroll/sakuraops-enroll.sh
host=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb
other_host=cccccccc-cccc-4ccc-8ccc-cccccccccccc
tk_id=ed25519:ced398201f61a25070b7f6343fe3f298 # public test vector of internal/release, not a release key
tk_pub=c457c7e2acef84ef9683388dea2bdf3b3f953623987c0759d945844078edab39
token=enr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA # shape only: nothing accepts it

pass() { echo "PASS: $1"; }
info() { echo "INFO: $1"; }
die() { echo "FAIL: $1" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "must run as root inside the disposable container"
[ -f /.dockerenv ] || [ -f /run/.containerenv ] || die "refusing to run outside a container"
case "$fmt" in deb | rpm) ;; *) die "format must be deb or rpm" ;; esac
info "image: $(sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release); NOT RUN here: systemd, SELinux enforcing, a successful enrollment, a real VM"

# Everything the script reads that must be root-owned is copied inside (the runner's mounts are owned by another uid).
# /opt/sakuraops-in is root-owned 0755 (readable and traversable by nobody: --check runs the verifier as nobody) and so is every parent.
in=/opt/sakuraops-in
mkdir -p "$in/rel"
chmod 0755 /opt "$in" "$in/rel"
cp "$dist"/* "$in/rel/"
chmod 0644 "$in"/rel/*
cp "$pin/release.pub" "$in/release.pub"
cp "$pin/other.pub" "$in/other.pub"
cp "$pin/ca.crt" "$in/ca.crt"
cp "$vtool" "$in/verifier"
chmod 0755 "$in/verifier"
chmod 0644 "$in/release.pub" "$in/other.pub" "$in/ca.crt"
printf '%s\n' "$token" >"$in/token"
chmod 0600 "$in/token"
vsha=$(sha256sum "$in/verifier" | cut -d' ' -f1)
# the key id the release is signed with, as the release owner would publish it (here: read from the verifier's own output)
kid=$("$in/verifier" verify -dir "$in/rel" -public-key "$in/release.pub" -min-version "$ver" -arch amd64 | sed -n 's/^verified sakuraops-agent [^ ]* signed by //p')
case "$kid" in rel-ed25519:*) ;; *) die "cannot read the release key id" ;; esac

# systemd stand-in: only the calls and the unit's state; nothing runs.
mkdir -p /run/systemd/system
if [ -e /usr/bin/systemctl ]; then mv /usr/bin/systemctl /usr/bin/systemctl.real; fi
cat >/usr/bin/systemctl <<'EOS'
#!/bin/sh
echo "systemctl $*" >>/tmp/systemctl.log
case "$1" in is-enabled | is-active) exit 1 ;; esac
exit 0
EOS
chmod 0755 /usr/bin/systemctl
: >/tmp/systemctl.log

installed() {
	case "$fmt" in
	deb) dpkg-query -W -f='${db:Status-Status}\n' sakuraops-agent 2>/dev/null | grep -qx installed ;;
	rpm) rpm -q sakuraops-agent >/dev/null 2>&1 ;;
	esac
}
nothing_installed() { ! installed && [ ! -e "$agent" ] && [ ! -e "$etc" ] && ! getent passwd "$user" >/dev/null 2>&1; }
as_agent() { runuser -s /bin/sh -c "$1" "$user"; }
rel_args() { echo "--release-dir $in/rel --public-key $in/release.pub --min-version $ver --verifier $in/verifier --verifier-sha256 $vsha --release-key-id $kid"; }
# run_script ARGS...: stdout and stderr to /tmp/out, status in rc
run_script() {
	set +e
	sh "$script" "$@" </dev/null >/tmp/out 2>&1
	rc=$?
	set -e
}
expect_rc() { # expect_rc WANT DESCRIPTION
	[ "$rc" = "$1" ] || { cat /tmp/out; die "$2: exit $rc, wanted $1"; }
	pass "$2"
}
no_token_in_output() { if grep -q "$token" /tmp/out; then die "the token appears in the output"; fi; }

# ------------------------------------------------------------------------------------------------------------------ check (read-only)
nothing_installed || die "something is installed before the test"
# shellcheck disable=SC2046 # rel_args is a fixed list of words and paths without spaces
run_script --check $(rel_args) --controller https://127.0.0.1:9 --controller-ca "$in/ca.crt"
# 127.0.0.1:9 is closed: the endpoint probe is expected to report unreachable (curl may be absent: then it is not probed)
if grep -q 'enroll endpoint' /tmp/out; then pass "--check reports the endpoint row"; else cat /tmp/out; die "--check has no endpoint row"; fi
nothing_installed || die "--check changed the system"
pass "--check changed nothing (no package, file or account)"
# shellcheck disable=SC2046
run_script --check $(rel_args)
expect_rc 0 "--check with the CI-built release (real verifier, pinned ephemeral key)"
has_row() { grep -q "$1" /tmp/out || { cat /tmp/out; die "--check lacks '$1'"; }; }
has_row "distribution"
has_row "SELinux"
has_row "service account"
has_row "free space"
pass "--check prints distro, SELinux, account, existing install and free space"

# ------------------------------------------------------------------------------------------------------------------ real verifier, negative runs
neg() { # neg DESCRIPTION ARGS...
	d=$1
	shift
	run_script --yes --install-only --host-id "$host" --trust-key "$tk_id=$tk_pub" "$@"
	expect_rc 8 "$d: refused with 8"
	nothing_installed || die "$d: something was installed"
}
neg "wrong pinned key" --release-dir "$in/rel" --public-key "$in/other.pub" --min-version "$ver" --verifier "$in/verifier"
neg "downgrade (minimum above the release)" --release-dir "$in/rel" --public-key "$in/release.pub" --min-version 99.0.0 --verifier "$in/verifier"
neg "verifier not matching the pinned sha256" --release-dir "$in/rel" --public-key "$in/release.pub" --min-version "$ver" --verifier "$in/verifier" --verifier-sha256 0000000000000000000000000000000000000000000000000000000000000000
bad=$in/bad
for what in sig manifest package; do
	rm -rf "$bad"
	cp -r "$in/rel" "$bad"
	case "$what" in
	sig) f=$bad/manifest.json.sig ;;
	manifest) f=$bad/manifest.json ;;
	package)
		for f in "$bad"/*."$fmt"; do break; done
		;;
	esac
	# change one byte in the middle of the file
	printf '\377' | dd of="$f" bs=1 seek=20 conv=notrunc status=none
	neg "tampered $what" --release-dir "$bad" --public-key "$in/release.pub" --min-version "$ver" --verifier "$in/verifier"
done
rm -rf "$bad"
neg "a different --release-key-id" --release-dir "$in/rel" --public-key "$in/release.pub" --min-version "$ver" --verifier "$in/verifier" --release-key-id rel-ed25519:ffffffffffffffffffffffffffffffff
# F3/F4 of the review: the verifier is code. A writable verifier, or one in a writable directory, is refused, and --check applies the same rules.
cp "$in/verifier" "$in/verifier-loose"
chmod 0777 "$in/verifier-loose"
run_script --check --release-dir "$in/rel" --public-key "$in/release.pub" --min-version "$ver" --verifier "$in/verifier-loose"
expect_rc 3 "--check refuses a world-writable verifier"
run_script --check --release-dir "$in/rel" --public-key "$in/release.pub" --min-version "$ver" --verifier "$in/verifier" --verifier-sha256 0000000000000000000000000000000000000000000000000000000000000000
expect_rc 8 "--check applies the verifier pin"
mkdir "$in/loose-dir"
chmod 0777 "$in/loose-dir"
cp "$in/verifier" "$in/loose-dir/verifier"
run_script --yes --install-only --host-id "$host" --trust-key "$tk_id=$tk_pub" --release-dir "$in/rel" --public-key "$in/release.pub" --min-version "$ver" --verifier "$in/loose-dir/verifier"
expect_rc 3 "a verifier in a world-writable directory is refused"
nothing_installed || die "that refusal changed the system"
rm -rf "$in/loose-dir" "$in/verifier-loose"
printf '%s\n' "$token" >"$in/token-loose"
chmod 0644 "$in/token-loose"
# shellcheck disable=SC2046
run_script --yes $(rel_args) --host-id "$host" --trust-key "$tk_id=$tk_pub" --controller https://127.0.0.1:9 --controller-ca "$in/ca.crt" --invite-id inv_1 \
	--gateway-address 127.0.0.1:9 --gateway-server-name gw.example --gateway-ca "$in/ca.crt" --token-file "$in/token-loose"
expect_rc 3 "a token file with mode 0644 is refused"
nothing_installed || die "a token file refusal changed the system"
no_token_in_output
# no token file and no terminal: refused before anything is changed
# shellcheck disable=SC2046
run_script $(rel_args) --host-id "$host" --trust-key "$tk_id=$tk_pub" --controller https://127.0.0.1:9 --controller-ca "$in/ca.crt" --invite-id inv_1 \
	--gateway-address 127.0.0.1:9 --gateway-server-name gw.example --gateway-ca "$in/ca.crt"
expect_rc 2 "no terminal and no token file is refused"
nothing_installed || die "the missing-terminal refusal changed the system"

# A hostile account of our name is refused by --check and by a run, with nothing installed.
useradd --system --shell /bin/bash "$user"
run_script --check
expect_rc 3 "--check refuses a pre-existing account with a login shell"
userdel "$user"
if getent group "$user" >/dev/null 2>&1; then groupdel "$user" 2>/dev/null || true; fi

# ------------------------------------------------------------------------------------------------------------------ install only (real package manager)
# shellcheck disable=SC2046
run_script --yes --install-only $(rel_args) --host-id "$host" --trust-key "$tk_id=$tk_pub"
expect_rc 0 "--install-only installs the verified local package and writes the configuration"
installed || die "the package is not installed"
case "$fmt" in
deb) grep -q 'apt-get\|Setting up' /tmp/out || true ;;
esac
[ "$(stat -c '%a %U:%G' "$etc/agent.json")" = "640 root:$user" ] || die "agent.json is $(stat -c '%a %U:%G' "$etc/agent.json")"
[ "$(stat -c '%a %U:%G' "$state")" = "700 $user:$user" ] || die "state dir is $(stat -c '%a %U:%G' "$state")"
pass "agent.json is root:$user 0640, the state directory $user 0700"
as_agent "$agent check -config $etc/agent.json" >/tmp/check.out 2>&1 || { cat /tmp/check.out; die "the agent refuses the written configuration"; }
grep -qx "host_id: $host" /tmp/check.out || die "host id not in the configuration"
grep -qx "trusted_key: $tk_id" /tmp/check.out || die "trust key not in the configuration"
grep -qx 'simulator: false' /tmp/check.out || die "simulator is not off"
[ "$(grep -c '^allow:' /tmp/check.out)" = 6 ] || die "the allow-list is not exactly six actions"
for a in agent.ping@1 agent.version@1 linux.facts@1 linux.resources@2 linux.status@1 linux.updates.status@1; do grep -qx "allow: $a" /tmp/check.out || die "allow-list lacks $a"; done
grep -qx 'enrolled: false' /tmp/check.out || die "unexpected enrolled state"
pass "the REAL agent accepts the written configuration: host id, trust key, simulator off, exactly agent.ping, agent.version, linux.facts, linux.resources, linux.status, linux.updates.status"
if grep -Eq 'systemctl (enable|disable|start|stop|restart)' /tmp/systemctl.log; then cat /tmp/systemctl.log; die "install-only changed systemd"; fi
pass "install-only enabled and started nothing (only read-only queries and, on rpm, systemd's own daemon-reload file trigger)"
sum1=$(sha256sum "$etc/agent.json" | cut -d' ' -f1)
# shellcheck disable=SC2046
run_script --yes --install-only $(rel_args) --host-id "$host" --trust-key "$tk_id=$tk_pub"
expect_rc 0 "--install-only is idempotent (rerun with the same inputs)"
[ "$(sha256sum "$etc/agent.json" | cut -d' ' -f1)" = "$sum1" ] || die "the rerun changed the configuration"
# shellcheck disable=SC2046
run_script --yes --install-only $(rel_args) --host-id "$other_host" --trust-key "$tk_id=$tk_pub"
expect_rc 5 "a provisioned host with another host id is a conflict"
[ "$(sha256sum "$etc/agent.json" | cut -d' ' -f1)" = "$sum1" ] || die "the conflict changed the configuration"
pass "the conflict left the configuration untouched"
# A modified binary is refused.
cp -p "$agent" /root/agent.orig
printf x >>"$agent"
# shellcheck disable=SC2046
run_script --yes --install-only $(rel_args) --host-id "$host" --trust-key "$tk_id=$tk_pub"
expect_rc 5 "a modified installed binary is refused (package manager verification)"
cp -p /root/agent.orig "$agent"
chmod 0755 "$agent"

# ------------------------------------------------------------------------------------------------------------------ the real agent's enroll through the script, up to the network
rm -f /tmp/systemctl.log
: >/tmp/systemctl.log
# F1 of the review, with the REAL account and the REAL runuser: the account plants symbolic links where root used to write by name.
echo precious >"$in/victim-token"
echo precious >"$in/victim-config"
chmod 0644 "$in/victim-token" "$in/victim-config"
runuser -s /bin/sh -c "ln -s $in/victim-token $state/.enroll-token; ln -s $in/victim-config $state/.enroll-config.json" "$user"
[ -L "$state/.enroll-token" ] || die "could not plant the test links"
# shellcheck disable=SC2046
run_script --yes --host-id "$host" --trust-key "$tk_id=$tk_pub" --controller https://127.0.0.1:9 --controller-ca "$in/ca.crt" --invite-id inv_1 \
	--gateway-address 127.0.0.1:9 --gateway-server-name gw.example --gateway-ca "$in/ca.crt" --token-file "$in/token"
expect_rc 4 "enrollment against a closed endpoint maps to exit 4 (the real agent read the staged 0600 token file and tried TLS)"
no_token_in_output
{ [ "$(cat "$in/victim-token")" = precious ] && [ "$(cat "$in/victim-config")" = precious ]; } || die "a file behind a planted link was modified"
[ "$(stat -c %a "$in/victim-token") $(stat -c %U "$in/victim-token")" = "644 root" ] || die "a file behind a planted link was chmod/chown-ed"
pass "symbolic links planted in the state directory by the account were not followed by root (files, contents, modes and owners unchanged)"
if grep -q 'systemctl enable' /tmp/systemctl.log; then die "the unit was enabled although enrollment failed"; fi
pass "the unit was not enabled after the failed enrollment"
[ ! -e "$state/.enroll-token" ] || die "the staged token copy remains"
[ ! -e "$state/.enroll-config.json" ] || die "the staged configuration remains"
pass "the staged token copy and configuration are removed"
if grep -q '"agent_id": "[^"]' "$etc/agent.json"; then die "agent_id was written without an enrollment"; fi
{ [ -e "$etc/controller-ca.crt" ] && [ "$(stat -c '%a %U' "$etc/controller-ca.crt")" = "644 root" ]; } || die "controller CA copy missing or wrong mode"
installed || die "the package was removed after a failed enrollment"
pass "the failed enrollment left the package, the provisioned configuration and the pinned CA copies"
if [ -e "$state/agent.key" ] && [ ! -e "$state/enroll-attempt.json" ]; then die "a key without a saved attempt remains"; fi
pass "no orphaned key remains (the agent removes the key of a failed claim)"
# (The token on a command line is proven by the stub test's argv record; scanning /proc here would match this very grep.)

# ------------------------------------------------------------------------------------------------------------------ uninstall and purge
mkdir -p "$state"
echo marker >"$state/marker"
chown "$user:$user" "$state/marker"
run_script --uninstall --yes
expect_rc 0 "--uninstall"
if installed || [ -e "$agent" ]; then die "the package remains after --uninstall"; fi
[ "$(cat "$state/marker")" = marker ] || die "--uninstall deleted the state"
getent passwd "$user" >/dev/null || die "--uninstall deleted the account"
pass "--uninstall removed the package and kept state and account"
[ -f "$etc/agent.json" ] || die "the configuration is gone after --uninstall (rpm moves an edited one to .rpmsave: the script must restore it)"
[ ! -e "$etc/agent.json.rpmsave" ] || die "an .rpmsave remains"
grep -q "$host" "$etc/agent.json" || die "the kept configuration lost the host id"
pass "the configuration still exists after --uninstall (rpm: restored from .rpmsave)"
grep -q 'revoke or retire it in the panel' /tmp/out || die "no reminder about the central revoke"
if grep -v 'sakuraops-agent.service' /tmp/systemctl.log | grep -v 'systemctl daemon-reload' | grep -q .; then die "systemctl was used on another unit"; fi
pass "systemctl was used only on sakuraops-agent.service"
run_script --uninstall --yes
expect_rc 0 "--uninstall again (nothing installed)"
run_script --uninstall --yes --purge
expect_rc 2 "--purge without the confirmation phrase is refused"
[ -e "$state/marker" ] || die "a refused purge deleted state"
run_script --uninstall --yes --purge --confirm-purge "purge-$other_host"
expect_rc 5 "--purge with another host's phrase is refused"
[ -e "$state/marker" ] || die "a refused purge deleted state"
# reinstall after uninstall (state and account kept)
# shellcheck disable=SC2046
run_script --yes --install-only $(rel_args) --host-id "$host" --trust-key "$tk_id=$tk_pub"
expect_rc 0 "reinstall after --uninstall (kept account and state)"
[ "$(cat "$state/marker")" = marker ] || die "reinstall lost the state"
run_script --uninstall --yes --purge --confirm-purge "purge-$host"
expect_rc 0 "--purge with the exact phrase"
if [ -e "$state" ] || [ -e "$etc" ] || getent passwd "$user" >/dev/null 2>&1; then die "--purge left state, configuration or the account"; fi
pass "--purge removed state, configuration and the account"
echo "ALL ENROLL-SCRIPT CHECKS PASSED ($fmt)"
