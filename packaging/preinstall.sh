#!/bin/sh
set -e
if ! getent group retyc-paste >/dev/null 2>&1; then
    groupadd --system retyc-paste
fi
if ! getent passwd retyc-paste >/dev/null 2>&1; then
    useradd --system --gid retyc-paste --no-create-home \
        --home-dir /var/lib/retyc-paste --shell /usr/sbin/nologin \
        --comment "retyc-paste service" retyc-paste
fi
