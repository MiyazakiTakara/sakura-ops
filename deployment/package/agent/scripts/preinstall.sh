#!/bin/sh
# SakuraOps agent package: pre-install (deb preinst, rpm %pre). Creates the service account when it is missing.
# Idempotent. Never starts, enables or restarts a service, never touches an existing account's files, never uses sudo.
# deb passes "install" or "upgrade", rpm passes 1 or 2; the work is the same, so the argument is not examined.
set -eu
umask 022

user=sakuraops-agent
home=/var/lib/sakuraops-agent
shell=/usr/sbin/nologin

if entry=$(getent passwd "$user"); then
	# An account of that name already exists. Keep it, but refuse one that is root or can log in: the agent must be an
	# unprivileged service and a failure here leaves the system untouched (the package manager aborts the install).
	IFS=: read -r _ _ uid _ _ _ login <<EOF
$entry
EOF
	if [ "$uid" = 0 ]; then
		echo "sakuraops-agent: existing account $user has uid 0; refusing to install" >&2
		exit 1
	fi
	case "$login" in
	/usr/sbin/nologin | /sbin/nologin | /bin/false | /usr/bin/false) ;;
	*)
		echo "sakuraops-agent: existing account $user has a login shell ($login); refusing to install" >&2
		exit 1
		;;
	esac
	exit 0
fi

command -v useradd >/dev/null 2>&1 || {
	echo "sakuraops-agent: useradd not found; cannot create the $user account" >&2
	exit 1
}
if getent group "$user" >/dev/null 2>&1; then
	group_args="--gid $user"
else
	group_args="--user-group"
fi
# shellcheck disable=SC2086 # group_args is one of two fixed literals above
useradd --system $group_args --no-create-home --home-dir "$home" --shell "$shell" --comment "SakuraOps agent" "$user"
