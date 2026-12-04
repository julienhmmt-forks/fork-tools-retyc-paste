#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    # Restart on upgrade only when the service was already running.
    if systemctl is-active --quiet retyc-paste.service; then
        systemctl try-restart retyc-paste.service >/dev/null 2>&1 || true
    fi
fi
echo "retyc-paste installed. Edit /etc/retyc-paste/retyc-paste.env then: systemctl enable --now retyc-paste"
