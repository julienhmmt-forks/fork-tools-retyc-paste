#!/bin/sh
set -e
# Only stop on real removal, not on upgrade (deb: remove/purge, rpm: $1 = 0).
case "$1" in
    remove|purge|0)
        if [ -d /run/systemd/system ]; then
            systemctl disable --now retyc-paste.service >/dev/null 2>&1 || true
            systemctl disable --now retyc-paste-purge.timer >/dev/null 2>&1 || true
        fi
        ;;
esac
