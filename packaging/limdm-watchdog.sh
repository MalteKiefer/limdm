#!/bin/sh
# LiMDM watchdog (limdm-watchdog.timer, or the limdm-watchdog runit service
# on Void Linux). Plain shell on purpose: it must work
# even when a freshly installed agent binary does not start.
#
# Rollback: an agent update is judged 15 minutes after it was started, once
# its package install ended. The new agent writes update-alive with its
# version after it stayed up for two minutes. Only when that is missing on
# two watchdog runs in a row (the second run gives an agent that just resumed
# from suspend time to write it) are the previous binaries from
# /var/lib/limdm/rollback restored, and the outcome is left for the agent to
# report. An agent that runs but cannot reach the server is not rolled back:
# it confirms the update with its first check in. Then the agent's own
# watchdog checks (service enabled, running and not frozen, watchdog timer) run.
set -u
state=/var/lib/limdm
marker=$state/update-pending.json
alive=$state/update-alive
suspect=$state/update-suspect
saved=$state/rollback

# the package install may still wait for the package manager lock: judge it
# once its transient unit ended, after an hour regardless
# (runit: the detached xbps-install of the agent package still runs, as
# root; a user's process named like it must not postpone the judgment)
installing() {
    systemctl list-units --no-legend --state=active,activating 'limdm-agent-update-*' 2>/dev/null | grep -q . ||
        pgrep -u 0 -f '^xbps-install .*limdm-agent' >/dev/null 2>&1
}
age=0
[ -f "$marker" ] && age=$(( $(date +%s) - $(stat -c %Y "$marker") ))
if [ -f "$marker" ] && [ "$age" -gt 900 ] && { [ "$age" -gt 3600 ] || ! installing; }; then
    from=$(sed -n 's/.*"from":"\([^"]*\)".*/\1/p' "$marker")
    to=$(sed -n 's/.*"to":"\([^"]*\)".*/\1/p' "$marker")
    running=$(timeout 10 /usr/bin/limdm-agent version 2>/dev/null || true)
    if [ "$running" = "$from" ]; then
        # the package never got installed: nothing to roll back
        printf '{"from":"%s","to":"%s","ok":false,"detail":"package installation did not complete"}\n' "$from" "$to" > "$state/update-result.json"
        rm -f "$marker" "$suspect"
    elif [ "$(cat "$alive" 2>/dev/null)" = "$to" ]; then
        # the new agent stays up: it confirms the update once it reaches the server
        rm -f "$suspect"
    elif ! { printf x > "$state/.watchdog-probe"; } 2>/dev/null; then
        # a full or read only disk: the missing update-alive says nothing
        # about the agent (it retries the write), so no judgment yet
        rm -f "$state/.watchdog-probe"
    elif [ ! -f "$suspect" ]; then
        rm -f "$state/.watchdog-probe"
        : > "$suspect" # judged again at the next run
    elif [ -x "$saved/limdm-agent" ]; then
        rm -f "$state/.watchdog-probe"
        failed=""
        for bin in limdm-agent limdm limdm-desktop; do
            [ -x "$saved/$bin" ] || continue
            if ! { install -m 0755 "$saved/$bin" "/usr/bin/$bin.rollback" && mv -f "/usr/bin/$bin.rollback" "/usr/bin/$bin"; }; then
                rm -f "/usr/bin/$bin.rollback"
                failed="$failed $bin"
            fi
        done
        if [ -z "$failed" ]; then
            printf '{"from":"%s","to":"%s","ok":false,"rolled_back":true,"detail":"agent %s did not stay running; the binaries of %s were restored, the package database still lists %s"}\n' "$from" "$to" "$to" "$from" "$to" > "$state/update-result.json"
        else
            printf '{"from":"%s","to":"%s","ok":false,"detail":"agent %s did not stay running; restoring the binaries of %s failed for:%s"}\n' "$from" "$to" "$to" "$from" "$failed" > "$state/update-result.json"
        fi
        rm -f "$marker" "$suspect"
        systemctl kill --kill-who=main --signal=SIGTERM limdm-agent.service >/dev/null 2>&1 || systemctl start limdm-agent.service >/dev/null 2>&1 ||
            sv restart limdm-agent >/dev/null 2>&1 || true
    else
        rm -f "$marker" "$suspect"
    fi
    chmod 0600 "$state/update-result.json" 2>/dev/null || true
elif [ ! -f "$marker" ]; then
    rm -f "$suspect"
fi
exec /usr/bin/limdm-agent watchdog
