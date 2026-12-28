#!/bin/sh
# The engine in /opt/autorecon stays: it holds results, and the CLI may use it.
if [ "$1" = "remove" ] && [ -d /opt/autorecon ]; then
    owner="$(stat -c %U /opt/autorecon)"
    runuser -u "$owner" -- /usr/bin/autorecon-desktop --leave-engine >/dev/null 2>&1 || true
fi
exit 0
