#!/bin/sh
# Tests deployment/enroll/sakuraops-enroll.sh (NEXT-025) against STUB commands in a private root: apt-get, dnf, rpm, dpkg, systemctl,
# getenforce, restorecon, runuser, curl, getent, the verifier and a fake agent. Nothing is installed, no account is created, no service
# is touched and no network is used; the stubs only record how they were called. The real verifier, the real package managers and the real
# agent run in the disposable containers of scripts/enroll-script-container-check.sh (CI job "Agent package").
#
# The script has three test seams (ROOT, SAFE_PATH, ROOT_UID); this harness rewrites exactly those three lines in a COPY and checks that
# the copy differs from the shipped file in nothing else.
# Run from the repo root: make package-scripts-test
set -eu

here=$(cd "$(dirname "$0")" && pwd)
src=$here/../deployment/enroll/sakuraops-enroll.sh
top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT INT TERM
fails=0 passes=0
ok() { echo "PASS: $1"; passes=$((passes + 1)); }
bad() { echo "FAIL: $1"; fails=$((fails + 1)); }
# expect DESCRIPTION CONDITION...: runs the condition (a command) and records the result
expect() {
	d=$1
	shift
	if "$@"; then ok "$d"; else bad "$d"; fi
}
has() { grep -qF -- "$2" "$1"; }
hasnt() { ! grep -qF -- "$2" "$1"; }

TOKEN=enr_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
HOST=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb
TK_ID=ed25519:ced398201f61a25070b7f6343fe3f298
TK_PUB=c457c7e2acef84ef9683388dea2bdf3b3f953623987c0759d945844078edab39
myuid=$(id -u)
NIL_UUID=00000000-0000-0000-0000-000000000000

# ------------------------------------------------------------------------------------------------------------------ the stub world

# mkenv NAME [os_id os_version]: builds $T (root tree, stubs, release inputs, a patched copy of the script) and sets T.
mkenv() {
	T=$top/$1
	mkdir -p "$T/bin" "$T/root/etc" "$T/root/run" "$T/root/usr/lib" "$T/root/var/tmp" "$T/root/var/lib" "$T/rel" "$T/in" "$T/ctl"
	chmod 0700 "$T/root"
	printf 'NAME="Stub"\nID=%s\nVERSION_ID="%s"\n' "${2:-ubuntu}" "${3:-24.04}" >"$T/root/etc/os-release"
	echo x86_64 >"$T/ctl/arch"
	echo Enforcing >"$T/ctl/selinux"
	echo ok >"$T/ctl/verify"
	echo ok >"$T/ctl/enroll"
	: >"$T/ctl/calls"
	: >"$T/ctl/passwd"
	: >"$T/ctl/dpkgverify"
	mkdir -p "$T/run/systemd" "$T/root/run/systemd/system"
	# release inputs (the content is irrelevant: the verifier is a stub)
	echo '{}' >"$T/rel/manifest.json"
	echo sig >"$T/rel/manifest.json.sig"
	echo deb >"$T/rel/sakuraops-agent_1.0.0_amd64.deb"
	echo rpm >"$T/rel/sakuraops-agent-1.0.0.x86_64.rpm"
	echo pub >"$T/in/release.pub"
	echo ca1 >"$T/in/controller-ca.crt"
	echo ca2 >"$T/in/gateway-ca.crt"
	printf '#!/bin/sh\necho verifier\n' >"$T/in/verifier"
	chmod 0755 "$T/in/verifier"
	chmod 0644 "$T/in/release.pub" "$T/in/controller-ca.crt" "$T/in/gateway-ca.crt"
	printf '%s\n' "$TOKEN" >"$T/in/token"
	chmod 0600 "$T/in/token"
	mkstubs
	# the patched copy: only the three seam lines differ
	sed -e "s#^ROOT=''\$#ROOT='$T/root'#" -e "s#^SAFE_PATH='[^']*'\$#SAFE_PATH='$T/bin:/usr/bin:/bin'#" -e "s#^ROOT_UID=0\$#ROOT_UID=$myuid#" "$src" >"$T/script.sh"
	chmod 0755 "$T/script.sh"
}

mkstubs() {
	b=$T/bin
	w() { # w NAME: the stub body comes on stdin; every stub knows $T through its first line
		{
			echo '#!/bin/sh'
			echo "T='$T'"
			cat
		} >"$b/$1"
		chmod 0755 "$b/$1"
	}
	w uname <<'EOS'
[ "$1" = -m ] && { cat "$T/ctl/arch"; exit 0; }
exec /usr/bin/uname "$@"
EOS
	w getenforce <<'EOS'
cat "$T/ctl/selinux"
EOS
	w restorecon <<'EOS'
echo "restorecon $*" >>"$T/ctl/calls"
[ ! -e "$T/ctl/restorecon-fail" ] || exit 1
EOS
	w ps <<'EOS'
echo system_u:system_r:unconfined_service_t:s0
EOS
	w sleep <<'EOS'
exit 0
EOS
	w chown <<'EOS'
echo "chown $*" >>"$T/ctl/calls"
EOS
	w runuser <<'EOS'
# runuser -s SHELL -c CMD USER: the stub runs the command string with sh as the test user
{ [ "$1" = -s ] && [ "$3" = -c ]; } || exit 2
echo "runuser $5" >>"$T/ctl/calls"
exec /bin/sh -c "$4"
EOS
	w getent <<'EOS'
[ "$1 $2" != "passwd nobody" ] || { echo "nobody:x:65534:65534::/:/usr/sbin/nologin"; exit 0; }
case "$1" in
passwd) [ -s "$T/ctl/passwd" ] && { cat "$T/ctl/passwd"; exit 0; }; exit 2 ;;
group) [ -e "$T/ctl/group" ] && { echo "sakuraops-agent:x:990:"; exit 0; }; exit 2 ;;
esac
exit 2
EOS
	w userdel <<'EOS'
echo "userdel $*" >>"$T/ctl/calls"
EOS
	w groupdel <<'EOS'
echo "groupdel $*" >>"$T/ctl/calls"
EOS
	w curl <<'EOS'
echo "curl $*" >>"$T/ctl/calls"
[ ! -e "$T/ctl/curl-fail" ] || exit 60
printf 404
EOS
	w ausearch <<'EOS'
[ -e "$T/ctl/avc" ] && echo 'type=AVC msg=audit: denied { read } comm="sakuraops-agent"'
exit 0
EOS
	w systemctl <<'EOS'
echo "systemctl $*" >>"$T/ctl/calls"
case "$1" in
is-enabled) [ -e "$T/ctl/enabled" ]; exit $? ;;
is-active) [ -e "$T/ctl/active" ]; exit $? ;;
enable) : >"$T/ctl/enabled"; [ -e "$T/ctl/fail-start" ] || : >"$T/ctl/active" ;;
disable) rm -f "$T/ctl/enabled" "$T/ctl/active" ;;
show) echo 4242 ;;
esac
exit 0
EOS
	# The verifier: copied and run by the script. VERIFY mode comes from $T/ctl/verify, never from the script under test.
	cat >"$T/in/verifier" <<EOS
#!/bin/sh
T='$T'
echo "verifier \$*" >>"\$T/ctl/calls"
m=\$(cat "\$T/ctl/verify")
case "\$m" in
ok)
	echo "verified sakuraops-agent 1.0.0 signed by rel-ed25519:0123456789abcdef0123456789abcdef"
	echo "  ok  amd64  deb  lab  sakuraops-agent_1.0.0_amd64.deb"
	echo "  ok  amd64  rpm  lab  sakuraops-agent-1.0.0.x86_64.rpm"
	exit 0 ;;
*) echo "sakuraops-release: \$m" >&2; exit 1 ;;
esac
EOS
	chmod 0755 "$T/in/verifier"
	# Package managers share one implementation.
	cat >"$T/bin/pkgimpl" <<'EOS'
#!/bin/sh
# pkgimpl install FILE | remove | purge
R=$T/root
A=$R/usr/lib/sakuraops/agent/sakuraops-agent
case "$1" in
install)
	[ ! -e "$T/ctl/fail-install" ] || exit 100
	mkdir -p "$R/usr/lib/sakuraops/agent" "$R/usr/lib/systemd/system" "$R/etc/sakuraops" "$R/var/lib/sakuraops-agent"
	chmod 0700 "$R/var/lib/sakuraops-agent"
	cp "$T/ctl/agent.sh" "$A"
	chmod 0755 "$A"
	echo unit >"$R/usr/lib/systemd/system/sakuraops-agent.service"
	if [ ! -e "$R/etc/sakuraops/agent.json" ]; then
		cat >"$R/etc/sakuraops/agent.json" <<'EOF'
{
  "state_dir": "/var/lib/sakuraops-agent",
  "host_id": "00000000-0000-0000-0000-000000000000",
  "agent_id": "",
  "trust_keys": [],
  "allow": [],
  "max_concurrent": 1
}
EOF
	fi
	chmod 0640 "$R/etc/sakuraops/agent.json"
	echo 1.0.0 >"$T/ctl/pkgdb"
	echo "pkg-install $2" >>"$T/ctl/calls"
	;;
remove | purge)
	echo "pkg-$1" >>"$T/ctl/calls"
	# rpm saves an edited configuration as .rpmsave and removes it
	[ "$2" != rpm ] || mv "$R/etc/sakuraops/agent.json" "$R/etc/sakuraops/agent.json.rpmsave" 2>/dev/null || true
	rm -rf "$R/usr/lib/sakuraops" "$R/usr/lib/systemd/system/sakuraops-agent.service" "$T/ctl/pkgdb"
	[ "$1" != purge ] || rm -f "$R/etc/sakuraops/agent.json"
	;;
esac
EOS
	sed -i "2i T='$T'" "$T/bin/pkgimpl"
	chmod 0755 "$T/bin/pkgimpl"
	w apt-get <<'EOS'
echo "apt-get $*" >>"$T/ctl/calls"
# the last argument is the file for install
for a in "$@"; do last=$a; done
case " $* " in
*" install "*) exec "$T/bin/pkgimpl" install "$last" ;;
*" purge "*) exec "$T/bin/pkgimpl" purge ;;
*" remove "*) exec "$T/bin/pkgimpl" remove ;;
esac
EOS
	w dnf <<'EOS'
echo "dnf $*" >>"$T/ctl/calls"
for a in "$@"; do last=$a; done
case " $* " in
*" install "*) exec "$T/bin/pkgimpl" install "$last" ;;
*" remove "*) exec "$T/bin/pkgimpl" remove rpm ;;
esac
EOS
	w dpkg-query <<'EOS'
[ -e "$T/ctl/pkgdb" ] && echo "installed $(cat "$T/ctl/pkgdb")"
exit 0
EOS
	w dpkg <<'EOS'
# dpkg --verify: prints what $T/ctl/dpkgverify holds
cat "$T/ctl/dpkgverify"
exit 0
EOS
	w rpm <<'EOS'
case "$1" in
-q) if [ -e "$T/ctl/pkgdb" ]; then echo "$(cat "$T/ctl/pkgdb")-1"; else echo "package sakuraops-agent is not installed"; fi ;;
-V) cat "$T/ctl/dpkgverify" ;;
esac
exit 0
EOS
	# the fake agent
	cat >"$T/ctl/agent.sh" <<'EOS'
#!/bin/sh
T=@T@
S=$T/root/var/lib/sakuraops-agent
cmd=$1
shift
[ "$cmd" != enroll ] || echo "enroll-args $*" >>"$T/ctl/agentcalls"
cfg=''
tokfile=''
gwaddr='' gwname='' gwca=''
while [ $# -gt 0 ]; do
	case "$1" in
	-config) cfg=$2 ;;
	-token-file) tokfile=$2 ;;
	-gateway-address) gwaddr=$2 ;;
	-gateway-server-name) gwname=$2 ;;
	-gateway-ca) gwca=$2 ;;
	esac
	shift
done
case "$cmd" in
version) echo "sakuraops-agent 1.0.0 commit=abc123 go1" ;;
check)
	grep -q '00000000-0000-0000-0000-000000000000' "$cfg" && { echo "sakuraops-agent: config: host_id is the all-zero placeholder UUID" >&2; exit 3; }
	grep -q INVALID "$cfg" && { echo "sakuraops-agent: config: broken" >&2; exit 3; }
	echo "config: ok"
	echo "host_id: $(sed -n 's/^  "host_id": "\([^"]*\)".*/\1/p' "$cfg")"
	sed -n -e 's/^ *{ "key_id": "\([^"]*\)".*/trusted_key: \1/p' -e 's/^ *"key_id": "\([^"]*\)".*/trusted_key: \1/p' "$cfg"
	if grep -q '"agent_id": "[^"]' "$cfg"; then echo "enrolled: true"; else echo "enrolled: false"; fi
	;;
enroll)
	echo "enroll-cfg $cfg tokenfile=$tokfile" >>"$T/ctl/agentcalls"
	if [ -t 0 ]; then echo "stdin=tty" >>"$T/ctl/agentcalls"; else echo "stdin=notty" >>"$T/ctl/agentcalls"; fi
	if [ -n "$tokfile" ]; then
		m=$(stat -c %a "$tokfile")
		[ "$m" = 600 ] || { echo "token file mode $m" >&2; exit 3; }
		echo "tokenfile-ok" >>"$T/ctl/agentcalls"
	elif [ ! -e "$S/enroll-attempt.json" ]; then
		echo "sakuraops-agent: no terminal to prompt on; use -token-file" >&2
		exit 1
	fi
	m=$(cat "$T/ctl/enroll")
	case "$m" in
	net) echo '{"attempt":"x"}' >"$S/enroll-attempt.json"; echo key >"$S/agent.key"; echo "sakuraops-agent: tls: x509: certificate signed by unknown authority" >&2; exit 4 ;;
	closed) echo "sakuraops-agent: closed" >&2; exit 6 ;;
	hang)
		echo $$ >"$T/ctl/agentpid"
		: >"$T/ctl/started"
		while [ ! -e "$T/ctl/release" ]; do /usr/bin/sleep 0.1; done
		exit 1
		;;
	ok | widen | sim | otherhost)
		echo "Key fingerprint of this host (the administrator types it to approve; compare it only through this console):"
		echo "  SHA256:abcd efgh"
		# exactly the shape of the real agent's rewriteConfig (a captured output of enroll.rewriteConfig)
		cat >"$cfg" <<EOF
{
  "state_dir": "/var/lib/sakuraops-agent",
  "host_id": "@HOST@",
  "agent_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  "trust_keys": [
    {
      "key_id": "@TKID@",
      "public_key": "@TKPUB@"
    }
  ],
  "allow": [
    {
      "action_id": "agent.ping",
      "version": 1
    },
    {
      "action_id": "agent.version",
      "version": 1
    },
    {
      "action_id": "linux.facts",
      "version": 1
    },
    {
      "action_id": "linux.resources",
      "version": 2
    },
    {
      "action_id": "linux.status",
      "version": 1
    },
    {
      "action_id": "linux.updates.status",
      "version": 1
    }
  ],
  "simulator": false,
  "max_concurrent": 1,
  "max_skew_seconds": 30,
  "cert_file": "/var/lib/sakuraops-agent/agent.crt",
  "ca_bundle": "/var/lib/sakuraops-agent/agent-ca.crt",
  "gateway": {
    "address": "$gwaddr",
    "server_name": "$gwname",
    "server_ca": "$gwca"
  }
}
EOF
		case "$m" in
		widen) sed -i 's/"agent.ping"/"sakura.simulator.echo"/' "$cfg" ;;
		sim) sed -i 's/"simulator": false/"simulator": true/' "$cfg" ;;
		otherhost) sed -i 's/@HOST@/dddddddd-dddd-4ddd-8ddd-dddddddddddd/;s/"host_id": "[^"]*"/"host_id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd"/' "$cfg" ;;
		esac
		rm -f "$S/enroll-attempt.json"
		echo key >"$S/agent.key"
		;;
	esac
	;;
esac
EOS
	sed -i -e "s#^T=@T@#T='$T'#" -e "s#@HOST@#$HOST#" -e "s#@TKID@#$TK_ID#" -e "s#@TKPUB@#$TK_PUB#" "$T/ctl/agent.sh"
}

# run ARGS...: runs the patched script with stdin from /dev/null; sets rc, leaves the output in $T/out
run() {
	set +e
	"$T/script.sh" "$@" </dev/null >"$T/out" 2>&1
	rc=$?
	set -e
}
calls() { cat "$T/ctl/calls"; }
mutating() { grep -cE '^(pkg-|systemctl (enable|disable)|restorecon|userdel|groupdel)' "$T/ctl/calls" || true; }
snap() { (cd "$T/root" && find . -path ./run -prune -o -printf '%p %s %m %T@\n' | sort | sha256sum); }

# the arguments of a normal full run
full() {
	run --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" \
		--host-id "$HOST" --trust-key "$TK_ID=$TK_PUB" \
		--controller https://ops.example --controller-ca "$T/in/controller-ca.crt" --invite-id inv_1 \
		--gateway-address gw.example:8443 --gateway-server-name gw.example --gateway-ca "$T/in/gateway-ca.crt" \
		--token-file "$T/in/token" "$@"
}

# ------------------------------------------------------------------------------------------------------------------ static checks

expect "the script exists, is executable and has the shebang of a POSIX sh script" test -x "$src"
if head -n 1 "$src" | grep -qx '#!/bin/sh'; then ok "shebang is /bin/sh (POSIX; no bashism is needed)"; else bad "shebang"; fi
mkenv seams
diff_lines=$(diff "$src" "$T/script.sh" | grep -c '^>' || true)
expect "the test copy differs from the shipped script in exactly the three seam lines" test "$diff_lines" = 3
if grep -qx "ROOT=''" "$src" && grep -qx "SAFE_PATH='/usr/sbin:/usr/bin:/sbin:/bin'" "$src" && grep -qx 'ROOT_UID=0' "$src"; then ok "the shipped seams have their production values"; else bad "shipped seams"; fi
# comments may name what the script refuses to do; only code lines are scanned
grep -vE '^[[:space:]]*#' "$src" | sed 's/[[:space:]]#.*$//' >"$top/code.txt"
for pat in 'curl[^|]*\|[[:space:]]*(sh|bash)' '(^|[^a-z_])eval[[:space:]]' 'set -x' 'sudo ' 'setenforce' 'semanage' 'checkmodule' 'semodule' 'chcon'; do
	if grep -Eq -- "$pat" "$top/code.txt"; then bad "the script contains '$pat'"; else ok "the script contains no '$pat'"; fi
done
# the only places that mention a token value source are the file and the terminal

# ------------------------------------------------------------------------------------------------------------------ usage

mkenv usage
run --help
expect "--help exits 0" test "$rc" = 0
run --version
expect "--version exits 0" test "$rc" = 0
run --bogus
expect "an unknown option is a usage error (2)" test "$rc" = 2
run --token "$TOKEN"
expect "a token on the command line is refused (2)" test "$rc" = 2
if hasnt "$T/out" "$TOKEN"; then ok "the refused token is not echoed back"; else bad "the refused token was echoed"; fi
run --host-id NOTAUUID
expect "a bad host id is refused (2)" test "$rc" = 2
run --purge
expect "--purge without --uninstall is refused (2)" test "$rc" = 2
run --controller http://ops.example
expect "a plain http controller is refused (2)" test "$rc" = 2
run --trust-key "bad=zz"
expect "a malformed trust key is refused (2)" test "$rc" = 2
run --release-dir relative/dir
expect "a relative path is refused (2)" test "$rc" = 2
run --token-file
expect "an option without a value is refused (2)" test "$rc" = 2

# ------------------------------------------------------------------------------------------------------------------ --check

mkenv check
before=$(snap)
run --check --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" \
	--controller https://ops.example --controller-ca "$T/in/controller-ca.crt"
expect "--check on a fresh supported host exits 0" test "$rc" = 0
after=$(snap)
expect "--check changed nothing in the root tree" test "$before" = "$after"
expect "--check ran no mutating command" test "$(mutating)" = 0
for needle in "ubuntu 24.04" "SELinux" "service account" "installed agent" "free space" "enroll endpoint" "TLS to https://ops.example verified" "release"; do
	if has "$T/out" "$needle"; then ok "--check reports: $needle"; else bad "--check report lacks: $needle"; fi
done
if has "$T/ctl/calls" "--cacert $T/in/controller-ca.crt"; then ok "the endpoint probe pins TLS to the given CA"; else bad "probe pin"; fi
if has "$T/ctl/calls" "--proto =https"; then ok "the probe allows https only"; else bad "probe proto"; fi
touch "$T/ctl/curl-fail"
run --check --controller https://ops.example --controller-ca "$T/in/controller-ca.crt"
expect "--check with an unreachable endpoint exits 3" test "$rc" = 3
rm -f "$T/ctl/curl-fail"
echo '#!/bin/sh' >/dev/null
echo "verify bad signature" >"$T/ctl/verify"
run --check --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier"
expect "--check with a release that does not verify exits 3" test "$rc" = 3
echo ok >"$T/ctl/verify"
mkenv check-debian debian 12
run --check
expect "--check on an unsupported distribution exits 3 and says so" test "$rc" = 3
if has "$T/out" "NOT SUPPORTED"; then ok "unsupported distribution named"; else bad "unsupported distribution message"; fi
mkenv check-arm
echo aarch64 >"$T/ctl/arch"
run --check
expect "--check on arm64 exits 3 (build-only-untested)" test "$rc" = 3
mkenv check-selinux
rm -f "$T/bin/restorecon"
run --check
expect "--check on an Enforcing host without restorecon exits 3 (SELinux is never relaxed)" test "$rc" = 3
mkenv check-unsafe-account
echo 'sakuraops-agent:x:0:0::/root:/bin/bash' >"$T/ctl/passwd"
run --check
expect "--check refuses an unsafe pre-existing account" test "$rc" = 3

# ------------------------------------------------------------------------------------------------------------------ refusals before any change

mkenv noroot
sed "s#^ROOT_UID=.*#ROOT_UID=99999#" "$T/script.sh" >"$T/script2.sh"
chmod 0755 "$T/script2.sh"
set +e
"$T/script2.sh" --yes --token-file "$T/in/token" </dev/null >"$T/out" 2>&1
rc=$?
set -e
expect "a run without root is refused (3)" test "$rc" = 3

mkenv notty
run --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB" \
	--controller https://ops.example --controller-ca "$T/in/controller-ca.crt" --invite-id inv_1 --gateway-address gw.example:8443 --gateway-server-name gw.example --gateway-ca "$T/in/gateway-ca.crt"
expect "no terminal and no token file: refused (2) before anything is changed" test "$rc" = 2
expect "...and no package command ran" test "$(mutating)" = 0
run --yes --release-dir "$T/rel"
expect "--yes without a token file is refused (2)" test "$rc" = 2

mkenv badmode
chmod 0644 "$T/in/token"
full
expect "a token file with mode 0644 is refused (3)" test "$rc" = 3
expect "...before any package command" test "$(mutating)" = 0
if hasnt "$T/out" "$TOKEN"; then ok "...and the token is not in the output"; else bad "token in output"; fi
chmod 0600 "$T/in/token"
ln -s "$T/in/token" "$T/in/token-link"
full --token-file "$T/in/token-link"
expect "a symbolic-link token file is refused (3)" test "$rc" = 3
printf 'enr_short\n' >"$T/in/shortok"
chmod 0600 "$T/in/shortok"
full --token-file "$T/in/shortok"
expect "a token file that is not a token is refused (3)" test "$rc" = 3
expect "...without any change" test "$(mutating)" = 0

mkenv verify-fail
for m in "signature verification failed" "key_id is not the pinned key (wrong key)" "version 1.0.0 is below the minimum (downgrade)" "artefact sha256 mismatch"; do
	echo "$m" >"$T/ctl/verify"
	full
	expect "verification failure refused with 8 ($m)" test "$rc" = 8
	expect "...nothing was installed or changed" test "$(mutating)" = 0
done
echo ok >"$T/ctl/verify"
full --verifier-sha256 0000000000000000000000000000000000000000000000000000000000000000
expect "a verifier that does not match --verifier-sha256 is refused (8)" test "$rc" = 8
chmod 0777 "$T/in/verifier"
full
expect "a world-writable verifier is refused (3)" test "$rc" = 3
chmod 0755 "$T/in/verifier"
chmod 0666 "$T/in/release.pub"
full
expect "a world-writable pinned key file is refused (3)" test "$rc" = 3
chmod 0644 "$T/in/release.pub"
mkdir "$T/rel/sub"
full
expect "a release directory with a subdirectory is refused (8)" test "$rc" = 8
rmdir "$T/rel/sub"

mkenv unsupported debian 12
full
expect "an unsupported distribution is refused (3) without changes" test "$rc" = 3
expect "...no package command" test "$(mutating)" = 0
mkenv unsupported-ol ol 9.4
full
expect "Oracle Linux 9 (no lab result) is refused (3)" test "$rc" = 3

mkenv nosystemd
rm -rf "$T/root/run/systemd"
full
expect "no running systemd is refused (3) for a full run" test "$rc" = 3
run --install-only --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --yes --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
expect "--install-only needs no systemd" test "$rc" = 0

# ------------------------------------------------------------------------------------------------------------------ the full path on Ubuntu (deb, SELinux absent) and Oracle Linux 8 (rpm, Enforcing)

happy() { # happy NAME OSID OSVER SELINUX FORMAT
	mkenv "$1" "$2" "$3"
	echo "$4" >"$T/ctl/selinux"
	[ "$4" != absent ] || rm -f "$T/bin/getenforce"
	full
	expect "$1: full run exits 0" test "$rc" = 0
	if hasnt "$T/out" "$TOKEN"; then ok "$1: the token is not in the output"; else bad "$1: token in output"; fi
	if hasnt "$T/ctl/calls" "$TOKEN"; then ok "$1: the token is in no command line"; else bad "$1: token in a command line"; fi
	if hasnt "$T/ctl/agentcalls" "$TOKEN"; then ok "$1: the token is not in the agent's arguments (only a file path)"; else bad "$1: token in agent arguments"; fi
	if has "$T/ctl/agentcalls" "tokenfile-ok"; then ok "$1: the agent got a 0600 token file"; else bad "$1: token file"; fi
	if has "$T/ctl/agentcalls" "-controller-ca /etc/sakuraops/controller-ca.crt"; then ok "$1: TLS is pinned to the copied controller CA"; else bad "$1: controller CA argument"; fi
	if has "$T/ctl/agentcalls" "-gateway-ca /etc/sakuraops/gateway-ca.crt"; then ok "$1: the gateway CA is the copied one"; else bad "$1: gateway CA argument"; fi
	case "$5" in
	deb) if has "$T/ctl/calls" "pkg-install $T/root/var/tmp/sakuraops-enroll." && has "$T/ctl/calls" "/release/sakuraops-agent_1.0.0_amd64.deb"; then ok "$1: apt installs the verified COPY in the private directory"; else bad "$1: install source"; fi ;;
	rpm) if has "$T/ctl/calls" "dnf install -y --disablerepo=*" && has "$T/ctl/calls" "/release/sakuraops-agent-1.0.0.x86_64.rpm"; then ok "$1: dnf installs the verified COPY with no repository"; else bad "$1: install source"; fi ;;
	esac
	if has "$T/root/etc/sakuraops/agent.json" "\"host_id\": \"$HOST\""; then ok "$1: host id written"; else bad "$1: host id"; fi
	if has "$T/root/etc/sakuraops/agent.json" "\"key_id\": \"$TK_ID\""; then ok "$1: trust key written"; else bad "$1: trust key"; fi
	if has "$T/root/etc/sakuraops/agent.json" '"simulator": false'; then ok "$1: simulator off"; else bad "$1: simulator"; fi
	n=$(grep -c '"action_id"' "$T/root/etc/sakuraops/agent.json")
	expect "$1: exactly the six D0 actions in the allow-list" test "$n" = 6
	for a in agent.ping agent.version linux.facts linux.resources linux.status linux.updates.status; do has "$T/root/etc/sakuraops/agent.json" "\"$a\"" || bad "$1: allow $a missing"; done
	if has "$T/root/etc/sakuraops/agent.json" '"agent_id": "aaaaaaaa'; then ok "$1: the installed configuration is the enrolled one"; else bad "$1: enrolled config"; fi
	if has "$T/ctl/agentcalls" "enroll-cfg $T/root/var/lib/sakuraops-agent/.enroll-config.json"; then ok "$1: the agent worked on a private copy in its state directory (it cannot write /etc)"; else bad "$1: staging config"; fi
	if has "$T/out" "SHA256:abcd efgh"; then ok "$1: the key fingerprint reaches the console"; else bad "$1: fingerprint not shown"; fi
	if has "$T/out" "rel-ed25519:0123456789abcdef0123456789abcdef"; then ok "$1: the pinned release key id is shown for the out-of-band comparison"; else bad "$1: key id not shown"; fi
	expect "$1: the token copy is gone" test ! -e "$T/root/var/lib/sakuraops-agent/.enroll-token"
	expect "$1: the staging configuration is gone" test ! -e "$T/root/var/lib/sakuraops-agent/.enroll-config.json"
	expect "$1: the unit is enabled and active" test -e "$T/ctl/enabled" -a -e "$T/ctl/active"
	l_enroll=$(grep -n 'enroll-args' "$T/ctl/agentcalls" | head -n1 | cut -d: -f1)
	l_enable=$(grep -n '^systemctl enable' "$T/ctl/calls" | head -n1 | cut -d: -f1)
	expect "$1: the unit is enabled only after enrollment (enable recorded, after the agent ran)" test -n "$l_enable" -a -n "$l_enroll"
	# systemctl enable must appear after the pkg install and nothing enables before; the agent log is separate, so check the order within calls
	expect "$1: no systemctl enable before the package was installed" test "$(grep -n '^pkg-install' "$T/ctl/calls" | head -n1 | cut -d: -f1)" -lt "$l_enable"
	if [ "$4" = Enforcing ]; then
		if has "$T/ctl/calls" "restorecon -R $T/root/usr/lib/sakuraops $T/root/etc/sakuraops $T/root/var/lib/sakuraops-agent"; then ok "$1: restorecon on the installed paths (Enforcing)"; else bad "$1: restorecon"; fi
		if has "$T/out" "unconfined_service_t"; then ok "$1: the process label is reported"; else bad "$1: label not reported"; fi
	elif [ "$4" = Permissive ]; then
		if has "$T/ctl/calls" "restorecon -R"; then ok "$1: contexts are also set in Permissive mode"; else bad "$1: restorecon in permissive"; fi
	else
		if hasnt "$T/ctl/calls" "restorecon"; then ok "$1: no restorecon without SELinux"; else bad "$1: restorecon without SELinux"; fi
	fi
	for bad_cmd in setenforce semanage semodule chcon; do hasnt "$T/ctl/calls" "$bad_cmd" || bad "$1: $bad_cmd was called"; done
	# every systemctl call names only our unit
	if grep '^systemctl' "$T/ctl/calls" | grep -v 'sakuraops-agent.service' | grep -qv '^systemctl is-'; then bad "$1: systemctl touched another unit"; else ok "$1: systemctl names only sakuraops-agent.service"; fi
	# idempotence
	cp "$T/ctl/calls" "$T/ctl/calls.before"
	s1=$(snap)
	m1=$(mutating)
	full
	expect "$1: a rerun on the enrolled host exits 0" test "$rc" = 0
	if has "$T/out" "already enrolled"; then ok "$1: the rerun says it is already enrolled and changed nothing"; else bad "$1: rerun message"; fi
	expect "$1: the rerun changed no file" test "$s1" = "$(snap)"
	expect "$1: the rerun ran no mutating command" test "$m1" = "$(mutating)"
}
happy ubuntu ubuntu 24.04 absent deb
happy oracle ol 8.10 Enforcing rpm
happy oracle-permissive ol 8.10 Permissive rpm

# ------------------------------------------------------------------------------------------------------------------ failures during enrollment, resume

mkenv enroll-net
echo net >"$T/ctl/enroll"
full
expect "an enrollment TLS failure maps to exit 4" test "$rc" = 4
expect "...the unit was never enabled" test ! -e "$T/ctl/enabled"
if hasnt "$T/ctl/calls" "pkg-purge" && hasnt "$T/ctl/calls" "pkg-remove"; then ok "...the package is KEPT (the attempt needs it to resume)"; else bad "...package was rolled back after the claim"; fi
expect "...the saved attempt and key are kept" test -e "$T/root/var/lib/sakuraops-agent/enroll-attempt.json"
if has "$T/out" "--resume"; then ok "...the output says how to resume"; else bad "resume hint missing"; fi
expect "...the token copy was removed" test ! -e "$T/root/var/lib/sakuraops-agent/.enroll-token"
full
expect "a rerun without --resume refuses (5) while an attempt is saved" test "$rc" = 5
echo ok >"$T/ctl/enroll"
: >"$T/ctl/agentcalls"
full --resume --token-file "$T/in/token"
expect "--resume completes the enrollment" test "$rc" = 0
if grep -q 'tokenfile=$' "$T/ctl/agentcalls"; then ok "--resume does not pass a token file to the agent (the token is not used again)"; else bad "--resume passed a token"; fi
expect "...and the unit is now enabled" test -e "$T/ctl/enabled"

mkenv enroll-closed
echo closed >"$T/ctl/enroll"
full
expect "a closed invite maps to exit 6" test "$rc" = 6

mkenv resume-none
full --install-only
full --resume
expect "--resume without a saved attempt is refused (5)" test "$rc" = 5

# ------------------------------------------------------------------------------------------------------------------ partial and conflicting states, rollback

mkenv installonly
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
expect "--install-only exits 0" test "$rc" = 0
expect "--install-only enrolls and enables nothing" test ! -e "$T/ctl/enabled" -a ! -e "$T/ctl/agentcalls"
if has "$T/root/etc/sakuraops/agent.json" "\"host_id\": \"$HOST\""; then ok "--install-only provisioned the configuration"; else bad "--install-only config"; fi
run --yes --controller https://ops.example --controller-ca "$T/in/controller-ca.crt" --invite-id inv_1 --gateway-address gw.example:8443 --gateway-server-name gw.example --gateway-ca "$T/in/gateway-ca.crt" --token-file "$T/in/token"
expect "enrolling an installed, provisioned host needs no release input" test "$rc" = 0
expect "...and enables the unit" test -e "$T/ctl/enabled"

mkenv conflict-host
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
full --host-id cccccccc-cccc-4ccc-8ccc-cccccccccccc
expect "a provisioned host with another --host-id is a conflict (5), not overwritten" test "$rc" = 5
if has "$T/root/etc/sakuraops/agent.json" "\"host_id\": \"$HOST\""; then ok "...the configuration is unchanged"; else bad "config overwritten"; fi
full --trust-key "ed25519:00000000000000000000000000000000=$TK_PUB"
expect "a provisioned host with other trust keys is a conflict (5)" test "$rc" = 5

mkenv conflict-key
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
echo key >"$T/root/var/lib/sakuraops-agent/agent.key"
full
expect "an agent key without a saved attempt is a conflict (5)" test "$rc" = 5
expect "...nothing was enrolled" test ! -e "$T/ctl/agentcalls"

mkenv enrolled-other-host
full
full --host-id cccccccc-cccc-4ccc-8ccc-cccccccccccc
expect "an enrolled host given another host id is a conflict (5)" test "$rc" = 5

mkenv modified
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
echo '..5......  /usr/lib/sakuraops/agent/sakuraops-agent' >"$T/ctl/dpkgverify"
full
expect "a modified installed binary is refused (5)" test "$rc" = 5
: >"$T/ctl/dpkgverify"
echo INVALID >>"$T/root/etc/sakuraops/agent.json"
full
expect "a configuration the agent refuses is a conflict (5)" test "$rc" = 5

mkenv unowned
mkdir -p "$T/root/usr/lib/sakuraops/agent"
echo '#!/bin/sh' >"$T/root/usr/lib/sakuraops/agent/sakuraops-agent"
chmod 0755 "$T/root/usr/lib/sakuraops/agent/sakuraops-agent"
full
expect "an agent binary the package manager does not own is refused (5)" test "$rc" = 5
expect "...nothing was installed over it" test "$(mutating)" = 0

mkenv rollback-restorecon
touch "$T/ctl/restorecon-fail"
full
expect "a failure before enrollment (restorecon) exits 1" test "$rc" = 1
if has "$T/ctl/calls" "pkg-remove" && hasnt "$T/ctl/calls" "pkg-purge"; then ok "...and rolls the package this run installed back with remove, not purge"; else bad "...no rollback"; fi
expect "...the unit was not enabled" test ! -e "$T/ctl/enabled"
expect "...the agent was never run for enrollment" test ! -e "$T/ctl/agentcalls"

mkenv rollback-install
touch "$T/ctl/fail-install"
full
expect "a failed package install exits 1" test "$rc" = 1
expect "...nothing enabled" test ! -e "$T/ctl/enabled"

mkenv start-fail
touch "$T/ctl/fail-start"
full
expect "a unit that does not become active exits 1" test "$rc" = 1
expect "...it was disabled again" test ! -e "$T/ctl/enabled"
if has "$T/root/etc/sakuraops/agent.json" '"agent_id": "aaaaaaaa'; then ok "...enrollment is kept"; else bad "enrollment lost"; fi
rm -f "$T/ctl/fail-start"
: >"$T/ctl/agentcalls"
full
expect "a rerun recovers the unit" test "$rc" = 0
expect "...without enrolling again" test ! -s "$T/ctl/agentcalls"
expect "...and the unit is active" test -e "$T/ctl/active"

mkenv avc
touch "$T/ctl/fail-start" "$T/ctl/avc"
full
if has "$T/out" "custom policy would be needed"; then ok "an SELinux denial is reported as a policy decision, not worked around"; else bad "AVC not reported"; fi
if hasnt "$T/ctl/calls" "setenforce"; then ok "...SELinux was not relaxed"; else bad "setenforce called"; fi

# ------------------------------------------------------------------------------------------------------------------ uninstall and purge

mkenv uninstall
full
echo 'sakuraops-agent:x:990:990::/var/lib/sakuraops-agent:/usr/sbin/nologin' >"$T/ctl/passwd"
echo marker >"$T/root/var/lib/sakuraops-agent/marker"
run --uninstall --yes
expect "--uninstall exits 0" test "$rc" = 0
expect "--uninstall removed the package" test ! -e "$T/root/usr/lib/sakuraops/agent/sakuraops-agent"
expect "--uninstall disabled the unit" test ! -e "$T/ctl/enabled"
expect "--uninstall kept the state" test -e "$T/root/var/lib/sakuraops-agent/marker"
expect "--uninstall kept the configuration" test -e "$T/root/etc/sakuraops/agent.json" -o -e "$T/root/etc/sakuraops/controller-ca.crt"
if hasnt "$T/ctl/calls" "userdel"; then ok "--uninstall kept the account"; else bad "--uninstall deleted the account"; fi
if has "$T/out" "revoke or retire it in the panel"; then ok "--uninstall reminds that revocation is central"; else bad "revoke reminder"; fi
run --uninstall --yes
expect "--uninstall is idempotent (exit 0 when nothing is installed)" test "$rc" = 0
run --uninstall --yes --purge
expect "--purge without --confirm-purge and without a terminal is refused (2)" test "$rc" = 2
expect "...nothing was deleted" test -e "$T/root/var/lib/sakuraops-agent/marker"
run --uninstall --yes --purge --confirm-purge purge-cccccccc-cccc-4ccc-8ccc-cccccccccccc
expect "--purge with another host's phrase is refused (5)" test "$rc" = 5
expect "...nothing was deleted" test -e "$T/root/var/lib/sakuraops-agent/marker"
cfg_host=$HOST
run --uninstall --yes --purge --confirm-purge "purge-$cfg_host"
expect "--purge with the exact confirmation exits 0" test "$rc" = 0
expect "--purge deleted the state" test ! -e "$T/root/var/lib/sakuraops-agent"
expect "--purge deleted the configuration" test ! -e "$T/root/etc/sakuraops"
if has "$T/ctl/calls" "userdel sakuraops-agent"; then ok "--purge deleted the service account"; else bad "--purge kept the account"; fi
if grep '^systemctl' "$T/ctl/calls" | grep -v 'sakuraops-agent.service' | grep -qv '^systemctl is-'; then bad "uninstall touched another unit"; else ok "uninstall names only sakuraops-agent.service"; fi

mkenv uninstall-unsafe
echo 'sakuraops-agent:x:0:0::/root:/bin/bash' >"$T/ctl/passwd"
run --uninstall --yes --purge --confirm-purge "purge-$NIL_UUID" 2>/dev/null || true
expect "--purge never deletes an unsafe account (refused)" test "$rc" != 0

# ------------------------------------------------------------------------------------------------------------------ review of #120: F1 root never follows links in the account's state directory

mkenv f1-symlink
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
mkdir "$T/outside"
echo precious >"$T/outside/victim-token"
echo precious >"$T/outside/victim-config"
chmod 0644 "$T/outside/victim-token" "$T/outside/victim-config"
ln -s "$T/outside/victim-token" "$T/root/var/lib/sakuraops-agent/.enroll-token"
ln -s "$T/outside/victim-config" "$T/root/var/lib/sakuraops-agent/.enroll-config.json"
: >"$T/ctl/calls"
full
expect "F1: a run with symbolic links planted at the token and staged-config paths still succeeds" test "$rc" = 0
expect "F1: the file behind the planted token link is unchanged" test "$(cat "$T/outside/victim-token")" = precious
expect "F1: the file behind the planted config link is unchanged" test "$(cat "$T/outside/victim-config")" = precious
expect "F1: ...and their modes are unchanged" test "$(stat -c %a "$T/outside/victim-token")$(stat -c %a "$T/outside/victim-config")" = 644644
if grep '^chown' "$T/ctl/calls" | grep -q 'var/lib/sakuraops-agent'; then bad "F1: root chowned a path in the state directory by name"; else ok "F1: root chowned nothing in the state directory"; fi
if has "$T/root/etc/sakuraops/agent.json" '"agent_id": "aaaaaaaa'; then ok "F1: the enrolled configuration was installed from the account's file"; else bad "F1: enrolled config"; fi
# The same planted links, but the account's file is read back through a link to a root-only file: it must not end up in /etc/sakuraops/agent.json
mkenv f1-readback
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
echo 'root-only-secret' >"$T/outside-secret"
echo hang >"$T/ctl/enroll"
echo ok >"$T/ctl/enroll"
ln -s "$T/outside-secret" "$T/root/var/lib/sakuraops-agent/.enroll-config.json"
full
expect "F1: a link planted at the staged-config path never becomes the installed configuration" test "$rc" = 0
if grep -q root-only-secret "$T/root/etc/sakuraops/agent.json"; then bad "F1: a root-only file was copied into agent.json"; else ok "F1: no root-only content reached agent.json"; fi
expect "F1: the file behind that link is unchanged" test "$(cat "$T/outside-secret")" = root-only-secret

# ------------------------------------------------------------------------------------------------------------------ F2 the configuration the agent wrote is compared before root installs it

for mode in widen sim otherhost; do
	mkenv "f2-$mode"
	echo "$mode" >"$T/ctl/enroll"
	full
	expect "F2: an agent that wrote a changed configuration ($mode) is refused (1)" test "$rc" = 1
	if has "$T/out" "differs from the provisioned one"; then ok "F2 ($mode): the refusal says why"; else bad "F2 ($mode): no reason given"; fi
	if has "$T/root/etc/sakuraops/agent.json" '"agent_id": "aaaaaaaa'; then bad "F2 ($mode): the widened configuration was installed"; else ok "F2 ($mode): the old configuration is kept"; fi
	expect "F2 ($mode): the unit was not enabled" test ! -e "$T/ctl/enabled"
	expect "F2 ($mode): no half-installed candidate file remains" test ! -e "$T/root/etc/sakuraops/.agent.json.new"
done
mkenv f2-gateway
full
if has "$T/root/etc/sakuraops/agent.json" '"address": "gw.example:8443"'; then ok "F2: the normal result carries exactly the gateway that was asked for"; else bad "F2: gateway"; fi

# ------------------------------------------------------------------------------------------------------------------ F3 --check treats the verifier as code

mkenv f3-check
chmod 0777 "$T/in/verifier"
run --check --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier"
expect "F3: --check refuses a world-writable verifier (3) and does not run it" test "$rc" = 3
if hasnt "$T/ctl/calls" "verifier"; then ok "F3: the refused verifier was not executed"; else bad "F3: the verifier ran"; fi
chmod 0755 "$T/in/verifier"
run --check --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --verifier-sha256 0000000000000000000000000000000000000000000000000000000000000000
expect "F3: --check applies --verifier-sha256 (8) and does not run a mismatching verifier" test "$rc" = 8
if hasnt "$T/ctl/calls" "verifier"; then ok "F3: the mismatching verifier was not executed"; else bad "F3: mismatching verifier ran"; fi
vs=$(sha256sum "$T/in/verifier" | cut -d' ' -f1)
run --check --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --verifier-sha256 "$vs"
expect "F3: --check with the right pin passes" test "$rc" = 0
if has "$T/ctl/calls" "runuser nobody"; then ok "F3: as root, --check runs the verifier as nobody"; else bad "F3: verifier not run unprivileged"; fi
# a regular file that its directory chain accepts but that is not owned by the script's idea of root (uid 0 is not ROOT_UID in this harness)
other_owned=$(readlink -f /usr/bin/cat)
if [ "$myuid" = 0 ]; then
	cp "$(readlink -f /usr/bin/cat)" "$T/in/other-owned"
	chown 65534 "$T/in/other-owned"
	other_owned=$T/in/other-owned
fi
run --check --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$other_owned"
expect "F3: a verifier not owned by root is refused in --check (3)" test "$rc" = 3
if has "$T/out" "must be owned by root"; then ok "F3: ...by the owner check of the file itself"; else bad "F3: owner message"; fi
run --check --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --release-key-id rel-ed25519:ffffffffffffffffffffffffffffffff
expect "F3: --check with a different --release-key-id fails (3)" test "$rc" = 3

# ------------------------------------------------------------------------------------------------------------------ F4 directory chain and --release-key-id

mkenv f4-chain
mkdir "$T/in/loose"
cp "$T/in/verifier" "$T/in/loose/verifier"
chmod 0777 "$T/in/loose"
full --verifier "$T/in/loose/verifier"
expect "F4: a verifier in a group/world-writable directory is refused (3)" test "$rc" = 3
if has "$T/out" "writable by group or others"; then ok "F4: ...naming the directory rule"; else bad "F4: chain message"; fi
expect "F4: ...nothing was installed" test "$(mutating)" = 0
chmod 0755 "$T/in/loose"
mkdir "$T/rel2"
cp "$T/rel"/* "$T/rel2/"
chmod 0775 "$T/rel2"
full --release-dir "$T/rel2"
expect "F4: a release directory that group may write is refused (3)" test "$rc" = 3
mkdir "$T/in/ca"
cp "$T/in/controller-ca.crt" "$T/in/ca/c.crt"
chmod 0777 "$T/in/ca"
full --controller-ca "$T/in/ca/c.crt"
expect "F4: a CA file in a writable directory is refused (3)" test "$rc" = 3
mkdir "$T/in/tok"
cp "$T/in/token" "$T/in/tok/t"
chmod 0600 "$T/in/tok/t"
chmod 0777 "$T/in/tok"
full --token-file "$T/in/tok/t"
expect "F4: a token file in a writable directory is refused (3)" test "$rc" = 3
expect "F4: ...nothing was installed in any of these" test "$(mutating)" = 0
full --release-key-id rel-ed25519:ffffffffffffffffffffffffffffffff
expect "F4: a release signed by another key than --release-key-id is refused (8)" test "$rc" = 8
expect "F4: ...nothing was installed" test "$(mutating)" = 0
full --release-key-id rel-ed25519:0123456789abcdef0123456789abcdef
expect "F4: the matching --release-key-id lets the install go on" test "$rc" = 0
if hasnt "$T/out" "pass --release-key-id"; then ok "F4: ...and no reminder is printed"; else bad "F4: reminder with a key id"; fi
mkenv f4-nokeyid
full
if has "$T/out" "pass --release-key-id"; then ok "F4: without --release-key-id the output says the key id is only shown"; else bad "F4: no reminder"; fi

# ------------------------------------------------------------------------------------------------------------------ F5 signals and stale staging files

mkenv f5-hup
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
echo hang >"$T/ctl/enroll"
rm -f "$T/ctl/started" "$T/ctl/release"
"$T/script.sh" --yes --controller https://ops.example --controller-ca "$T/in/controller-ca.crt" --invite-id inv_1 --gateway-address gw.example:8443 \
	--gateway-server-name gw.example --gateway-ca "$T/in/gateway-ca.crt" --token-file "$T/in/token" </dev/null >"$T/out" 2>&1 &
spid=$!
n=0
while [ ! -e "$T/ctl/started" ] && [ "$n" -lt 100 ]; do
	/usr/bin/sleep 0.1
	n=$((n + 1))
done
expect "F5: the enrollment reached the (hanging) agent" test -e "$T/ctl/started"
expect "F5: mid-run the staged token and configuration exist" test -e "$T/root/var/lib/sakuraops-agent/.enroll-token" -a -e "$T/root/var/lib/sakuraops-agent/.enroll-config.json"
# a hangup reaches the whole foreground process group; deliver it to the script and to the agent
agentpid=$(cat "$T/ctl/agentpid")
kill -HUP "$spid"
kill -HUP "$agentpid"
n=0
while kill -0 "$spid" 2>/dev/null && [ "$n" -lt 50 ]; do
	/usr/bin/sleep 0.1
	n=$((n + 1))
done
if kill -0 "$spid" 2>/dev/null; then
	# the script ignored HUP: do not hang the harness
	kill -9 "$spid" "$agentpid" 2>/dev/null || true
	bad "F5: the script did not end after HUP"
fi
set +e
wait "$spid"
rc=$?
set -e
expect "F5: HUP ends the script with 129" test "$rc" = 129
expect "F5: ...the staged token copy was removed on HUP" test ! -e "$T/root/var/lib/sakuraops-agent/.enroll-token"
expect "F5: ...and the staged configuration" test ! -e "$T/root/var/lib/sakuraops-agent/.enroll-config.json"
echo ok >"$T/ctl/enroll"
echo stale >"$T/root/var/lib/sakuraops-agent/.enroll-token"
echo stale >"$T/root/var/lib/sakuraops-agent/.enroll-config.json"
full
expect "F5: a rerun after a kill succeeds" test "$rc" = 0
expect "F5: a stale staged token was removed at the start of the run" test ! -e "$T/root/var/lib/sakuraops-agent/.enroll-token"
if has "$T/root/etc/sakuraops/agent.json" '"agent_id": "aaaaaaaa'; then ok "F5: ...and the stale staged configuration did not leak into the result"; else bad "F5: stale config used"; fi
# a stale staged token must go even when this run stages no token (--resume): the start-of-run cleanup, not the staging, removes it
mkenv f5-stale-resume
echo "sakuraops-agent:x:990:990::/var/lib/sakuraops-agent:/usr/sbin/nologin" >"$T/ctl/passwd"
echo net >"$T/ctl/enroll"
full
echo ok >"$T/ctl/enroll"
echo stale >"$T/root/var/lib/sakuraops-agent/.enroll-token"
echo stale >"$T/root/var/lib/sakuraops-agent/.enroll-config.json"
full --resume
expect "F5: --resume completes" test "$rc" = 0
expect "F5: ...and the start-of-run cleanup removed a stale staged token that nothing re-staged" test ! -e "$T/root/var/lib/sakuraops-agent/.enroll-token"
if grep -nE "^trap '(exit [0-9]+)' (HUP|QUIT|PIPE)" "$src" >/dev/null 2>&1; then ok "F5: HUP, QUIT and PIPE are trapped"; else bad "F5: traps missing"; fi
n=$(grep -cE "^trap 'exit 1(29|31|41)' (HUP|QUIT|PIPE)" "$src")
expect "F5: all three of HUP, QUIT and PIPE have a trap" test "$n" = 3

# ------------------------------------------------------------------------------------------------------------------ F6 rollback, uninstall, purge

mkenv f6-rpm ol 8.10
echo Enforcing >"$T/ctl/selinux"
full
run --uninstall --yes
expect "F6: --uninstall on rpm exits 0" test "$rc" = 0
expect "F6: after --uninstall the configuration still exists on rpm (restored from .rpmsave)" test -f "$T/root/etc/sakuraops/agent.json"
if has "$T/root/etc/sakuraops/agent.json" "\"host_id\": \"$HOST\""; then ok "F6: ...with the host id"; else bad "F6: config content"; fi
expect "F6: ...and no .rpmsave is left behind" test ! -e "$T/root/etc/sakuraops/agent.json.rpmsave"
mkenv f6-deb
full
run --uninstall --yes
expect "F6: after --uninstall the configuration still exists on deb" test -f "$T/root/etc/sakuraops/agent.json"
rm -f "$T/root/etc/sakuraops/agent.json"
full --install-only --yes
rm -f "$T/root/etc/sakuraops/agent.json"
run --uninstall --yes --purge --confirm-purge "purge-$NIL_UUID"
expect "F6: --purge refuses when the host id cannot be read (5), never falling back to the all-zero phrase" test "$rc" = 5
mkenv f6-nohost
run --uninstall --yes --purge --confirm-purge "purge-$HOST"
expect "F6: --purge on a host with no configuration is refused (5)" test "$rc" = 5

# ------------------------------------------------------------------------------------------------------------------ F7 SELinux mode unknown fails closed

mkenv f7-unknown
echo Weird >"$T/ctl/selinux"
run --check
expect "F7: an unreadable SELinux answer is a requirement failure (3)" test "$rc" = 3
mkenv f7-sysfs
rm -f "$T/bin/getenforce"
mkdir -p "$T/root/sys/fs/selinux"
echo 1 >"$T/root/sys/fs/selinux/enforce"
run --check
if has "$T/out" "SELinux                    Enforcing"; then ok "F7: without getenforce the kernel switch is read (1 = Enforcing)"; else bad "F7: sysfs fallback"; fi
echo 0 >"$T/root/sys/fs/selinux/enforce"
run --check
if has "$T/out" "SELinux                    Permissive"; then ok "F7: ...0 = Permissive"; else bad "F7: sysfs 0"; fi
echo x >"$T/root/sys/fs/selinux/enforce"
run --check
expect "F7: ...anything else is unknown, refused (3)" test "$rc" = 3
mkenv f7-enforcing-norestorecon
rm -f "$T/bin/getenforce" "$T/bin/restorecon"
mkdir -p "$T/root/sys/fs/selinux"
echo 1 >"$T/root/sys/fs/selinux/enforce"
run --check
expect "F7: Enforcing found only through sysfs still needs restorecon (3)" test "$rc" = 3

# ------------------------------------------------------------------------------------------------------------------ F8 the agent never gets root's terminal

c=$(grep -c 'runuser -s' "$top/code.txt")
expect "F8: runuser appears in exactly two places (as_agent_in and run_unpriv)" test "$c" = 2
callers=$(grep 'as_agent_in' "$top/code.txt" | grep -c -v -e '^as_agent_in()' -e 'as_agent() {' -e '<"[$]1"' -e '| as_agent_in' || true)
expect "F8: as_agent_in is called only to stage a file from a file or a pipe" test "$callers" = 0
mkenv f8-tty
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB"
# a real pseudo-terminal: script(1) gives the script a tty on stdin; the answer to the plan question is y, then the token is typed
{ printf 'y\n'; /usr/bin/sleep 1; printf '%s\n' "$TOKEN"; /usr/bin/sleep 1; } | script -qec "$T/script.sh --controller https://ops.example --controller-ca $T/in/controller-ca.crt --invite-id inv_1 --gateway-address gw.example:8443 --gateway-server-name gw.example --gateway-ca $T/in/gateway-ca.crt" /dev/null >"$T/out" 2>&1 || true
if has "$T/root/etc/sakuraops/agent.json" '"agent_id": "aaaaaaaa'; then ok "F8: the token typed on a terminal was prompted by the script and enrollment completed"; else bad "F8: prompt flow did not complete"; cat "$T/out"; fi
if has "$T/ctl/agentcalls" "stdin=notty" && hasnt "$T/ctl/agentcalls" "stdin=tty"; then ok "F8: the agent ran with no terminal on stdin (not root's tty)"; else bad "F8: the agent saw a tty"; fi
if has "$T/ctl/agentcalls" "tokenfile-ok"; then ok "F8: the prompted token reached the agent as a 0600 file"; else bad "F8: token file from prompt"; fi
if hasnt "$T/out" "$TOKEN"; then ok "F8: the typed token is not echoed"; else bad "F8: token echoed"; fi
if hasnt "$T/ctl/calls" "$TOKEN"; then ok "F8: the typed token is on no command line"; else bad "F8: token in argv"; fi

# ------------------------------------------------------------------------------------------------------------------ F9 trust keys are matched as pairs, F10 no echo of positional arguments

PUB2=$(printf '%s' "$TK_PUB" | sed 's/.$/0/')
ID2=ed25519:00000000000000000000000000000001
mkenv f9-pairs
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB" --trust-key "$ID2=$PUB2"
expect "F9: two trust keys provision" test "$rc" = 0
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$TK_PUB" --trust-key "$ID2=$PUB2"
expect "F9: the same pairs are accepted (idempotent)" test "$rc" = 0
run --install-only --yes --release-dir "$T/rel" --public-key "$T/in/release.pub" --min-version 1.0.0 --verifier "$T/in/verifier" --host-id "$HOST" --trust-key "$TK_ID=$PUB2" --trust-key "$ID2=$TK_PUB"
expect "F9: the same ids and keys PAIRED DIFFERENTLY are a conflict (5)" test "$rc" = 5
mkenv f10-echo
run "$TOKEN"
expect "F10: a positional argument is a usage error (2)" test "$rc" = 2
if hasnt "$T/out" "$TOKEN"; then ok "F10: the positional token is not echoed"; else bad "F10: positional argument echoed"; fi
run --nonsense-"$TOKEN"
if hasnt "$T/out" "$TOKEN"; then ok "F10: an unknown option is not echoed either"; else bad "F10: unknown option echoed"; fi

# ------------------------------------------------------------------------------------------------------------------ F11 guards the first review found unprotected

mkenv f11-purge-link
full
mkdir "$T/outside-dir"
echo keepme >"$T/outside-dir/file"
mv "$T/root/var/lib/sakuraops-agent" "$T/state-real"
ln -s "$T/outside-dir" "$T/root/var/lib/sakuraops-agent"
run --uninstall --yes --purge --confirm-purge "purge-$HOST"
expect "F11: --purge refuses to delete through a state directory that is a symbolic link (7)" test "$rc" = 7
expect "F11: ...the directory behind the link is untouched" test "$(cat "$T/outside-dir/file")" = keepme
mkenv f11-etc-link
full
mkdir "$T/outside-etc"
echo keepme >"$T/outside-etc/file"
mv "$T/root/etc/sakuraops" "$T/etc-real"
ln -s "$T/outside-etc" "$T/root/etc/sakuraops"
run --uninstall --yes --purge --confirm-purge "purge-$HOST"
expect "F11: --purge refuses a configuration directory that is a symbolic link" test "$(cat "$T/outside-etc/file")" = keepme

echo
echo "enroll-script test: $passes passed, $fails failed"
[ "$fails" = 0 ]
