#!/bin/sh
# pacman hook (limdm-agent-remove.hook): removing the agent of an enrolled
# device needs a release from the console (Actions, Allow uninstall), valid
# for one hour. A device that never enrolled can be removed freely, and so
# can one IT retired (it can no longer receive the release). The agent
# checks it: the signed console command, not a file date, and an enrolled
# device whose key was moved away still needs the release.
if ! command -v limdm-agent >/dev/null 2>&1; then
    [ -f /etc/limdm/device.pem ] || [ -f /etc/limdm/agent.json ] || exit 0
else
    check=0
    limdm-agent removal-check >/dev/null 2>&1 || check=$?
    [ "$check" -eq 0 ] || [ "$check" -eq 3 ] && exit 0
fi
limdm-agent tamper-report "package removal attempted without release from the console" >/dev/null 2>&1 || true
echo "LiMDM: removal refused. Ask IT to allow the uninstall for this device in the console." >&2
exit 1
