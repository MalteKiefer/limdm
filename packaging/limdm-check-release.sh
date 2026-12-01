#!/bin/sh
# pacman hook (limdm-agent-remove.hook): removing the agent of an enrolled
# device needs a release from the console (Actions, Allow uninstall), valid
# for one hour. A device that never enrolled can be removed freely, and so
# can one IT retired (it can no longer receive the release).
release=/var/lib/limdm/uninstall-allowed
[ -f /etc/limdm/device.pem ] || exit 0
# retired by IT: the agent checks the marker against its saved state
[ -f /var/lib/limdm/retired ] && limdm-agent retired-release >/dev/null 2>&1 && exit 0
if [ -f "$release" ] && [ $(( $(date +%s) - $(stat -c %Y "$release") )) -le 3600 ]; then
    exit 0
fi
limdm-agent tamper-report "package removal attempted without release from the console" >/dev/null 2>&1 || true
echo "LiMDM: removal refused. Ask IT to allow the uninstall for this device in the console." >&2
exit 1
