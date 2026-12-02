#!/bin/sh
# SakuraOps agent package: pre-remove (deb prerm, rpm %preun). On removal only (not on upgrade) stop and disable the unit so
# that no process keeps running from deleted files. The account, the state directory and its keys are kept: deleting an
# agent identity is the enrollment tool's explicit de-enroll step, never a side effect of a package removal.
set -eu
case "${1:-}" in
remove | 0)
	if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
		# A unit that was never enabled or loaded makes this fail; removal must not be blocked by that.
		systemctl disable --now sakuraops-agent.service >/dev/null 2>&1 || true
	fi
	;;
*) ;;
esac
