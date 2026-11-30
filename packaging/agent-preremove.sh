#!/bin/sh
# Removal (deb "remove"/"purge", rpm $1 = 0) needs a release from the
# console (Actions, Allow uninstall), valid for one hour. Upgrades pass.
# pacman (pre_remove) and apk (.pre-deinstall) pass the old version and run
# this hook only for a removal; upgrades use their own hooks.
set -e
case "$1" in
    remove|purge|0) ;;
    [0-9]*.*) ;;
    *) exit 0 ;;
esac
# Arch, Alpine and SUSE: the agent edited the PAM stack file directly
# (system-auth, base-auth, common-auth-pc) and kept the original as
# pam-<file>.orig; the backup goes too, a later install takes a fresh one
restore_pam() {
    for orig in /var/lib/limdm/pam-*.orig; do
        [ -f "$orig" ] || continue
        f=${orig#/var/lib/limdm/pam-}
        if cp "$orig" "/etc/pam.d/${f%.orig}"; then rm -f "$orig"; fi
    done
}
release=/var/lib/limdm/uninstall-allowed
if [ ! -f "$release" ] || [ $(( $(date +%s) - $(stat -c %Y "$release") )) -gt 3600 ]; then
    limdm-agent tamper-report "package removal attempted without release from the console" >/dev/null 2>&1 || true
    if command -v pacman >/dev/null 2>&1; then
        # pacman ignores the exit code of this hook and removes the package
        # anyway: report it, then clean up so no PAM line points to a removed binary
        echo "LiMDM: removal without release from the console was reported to IT." >&2
    else
        echo "LiMDM: removal refused. Ask IT to allow the uninstall for this device in the console." >&2
        exit 1
    fi
else
    limdm-agent tamper-report "package removed with release from the console" >/dev/null 2>&1 || true
fi
if ! [ -d /run/systemd/system ] && command -v rc-service >/dev/null 2>&1; then
    # OpenRC (Alpine)
    rc-service limdm-agent stop >/dev/null 2>&1 || true
    rc-update del limdm-agent default >/dev/null 2>&1 || true
    limdm-agent release || true
    restore_pam
    rm -f /var/lib/limdm/pam.installed
    exit 0
fi
# lift the stop protection for this removal only (runtime drop in, gone after reboot)
for unit in limdm-agent.service limdm-watchdog.service; do
    mkdir -p "/run/systemd/system/$unit.d"
    printf '[Unit]\nRefuseManualStop=no\n' > "/run/systemd/system/$unit.d/release.conf"
done
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl disable --now limdm-watchdog.timer >/dev/null 2>&1 || true
systemctl disable --now limdm-agent.service >/dev/null 2>&1 || true
systemctl --global disable limdm-desktop.service >/dev/null 2>&1 || true
# with the agent stopped: restore disabled sources, drop managed sources,
# keys, holds, the store lock and Flatpak filters (a deb purge then deletes
# the source backups in /var/lib/limdm)
limdm-agent release || true
# PAM integration must not outlive the helper binary (the profile file
# itself belongs to the package and is removed by dpkg)
if [ -f /usr/share/pam-configs/limdm ]; then
    pam-auth-update --package --remove limdm || true
fi
if [ -f /var/lib/limdm/authselect.prev ]; then
    authselect select $(cat /var/lib/limdm/authselect.prev) --force || true
fi
restore_pam
rm -f /var/lib/limdm/pam.installed
