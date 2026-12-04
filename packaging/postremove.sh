#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
# Data in /var/lib/retyc-paste and the system user are intentionally kept.
