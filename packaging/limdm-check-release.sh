#!/bin/sh
# pacman hook (limdm-agent-remove.hook): removing the agent of an enrolled
# device needs a release from the console (Actions, Allow uninstall), valid
# for one hour. A device that never enrolled can be removed freely.
release=/var/lib/limdm/uninstall-allowed
[ -f /etc/limdm/device.pem ] || exit 0
if [ -f "$release" ] && [ $(( $(date +%s) - $(stat -c %Y "$release") )) -le 3600 ]; then
    exit 0
fi
limdm-agent tamper-report "package removal attempted without release from the console" >/dev/null 2>&1 || true
echo "LiMDM: removal refused. Ask IT to allow the uninstall for this device in the console." >&2
exit 1
