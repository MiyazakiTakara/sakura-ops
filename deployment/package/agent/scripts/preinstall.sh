#!/bin/sh
# SakuraOps agent package: pre-install (deb preinst, rpm %pre). Creates the service account when it is missing.
# Idempotent. Never starts, enables or restarts a service, never touches an existing account's files, never uses sudo.
# deb passes "install" or "upgrade", rpm passes 1 or 2; the work is the same, so the argument is not examined.
set -eu
umask 022

user=sakuraops-agent
home=/var/lib/sakuraops-agent
shell=/usr/sbin/nologin

refuse() {
	echo "sakuraops-agent: $1; refusing to install" >&2
	exit 1
}

# An existing group of our name must not be a privileged one (gid 0), with or without an account.
if gentry=$(getent group "$user"); then
	IFS=: read -r _ _ ggid _ <<EOF
$gentry
EOF
	[ "$ggid" != 0 ] || refuse "existing group $user has gid 0"
fi

if entry=$(getent passwd "$user"); then
	# An account of that name already exists. Keep it only if it is plainly an unprivileged system service account. systemd applies
	# every group of the account (initgroups), so a member of docker, sudo, wheel or adm is root-equivalent: ANY supplementary group
	# is refused, as are uid 0, gid 0, a non-system uid and a login shell. A failure here leaves the system untouched.
	IFS=: read -r _ _ uid gid _ _ login <<EOF
$entry
EOF
	[ "$uid" != 0 ] || refuse "existing account $user has uid 0"
	case "$uid" in
	'' | *[!0-9]*) refuse "existing account $user has an unreadable uid" ;;
	esac
	{ [ "$uid" -ge 1 ] && [ "$uid" -le 999 ]; } || refuse "existing account $user (uid $uid) is not a system account (uid 1..999)"
	[ "$gid" != 0 ] || refuse "existing account $user has primary group 0"
	case "$login" in
	/usr/sbin/nologin | /sbin/nologin | /bin/false | /usr/bin/false) ;;
	*) refuse "existing account $user has a login shell ($login)" ;;
	esac
	gids=$(id -G "$user" 2>/dev/null) || refuse "cannot list the groups of existing account $user"
	for g in $gids; do
		[ "$g" = "$gid" ] || refuse "existing account $user has a supplementary group (gid $g)"
	done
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
