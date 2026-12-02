#!/bin/sh
# SakuraOps agent package: post-install (deb postinst, rpm %post). Deliberately does nothing to the system.
# The unit is installed but not enabled and not started, and /etc/sakuraops/agent.json is a skeleton the agent rejects
# (no trust keys) until enrollment fills it in. A package upgrade does not restart a running agent either.
set -eu
echo "sakuraops-agent: installed; not enabled and not started (enrollment completes the configuration)"
