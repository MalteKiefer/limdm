#!/bin/sh
# Removal (deb "remove"/"purge", rpm $1 = 0) needs a release from the
# console (Actions, Allow uninstall), valid for one hour. Upgrades pass.
# pacman (pre_remove) and apk (.pre-deinstall) pass the old version and run
# this hook only for a removal; upgrades use their own hooks. xbps runs it
# as REMOVE pre of a removal with "remove" (packaging/void/REMOVE).
set -e
case "$1" in
    remove|purge|0) ;;
    [0-9]*.*) ;;
    *) exit 0 ;;
esac
# Arch, Alpine and SUSE: the agent edited the PAM stack files directly
# (system-auth, base-auth, base-account, common-auth-pc, common-account-pc):
# only the hook and account check lines go, later changes of the files stay.
# Symlinks (authselect, SUSE's common-auth) are left to their owner; older
# agents' backups (pam-<file>.orig) go too.
restore_pam() {
    for f in /etc/pam.d/system-auth /etc/pam.d/base-auth /etc/pam.d/base-account /etc/pam.d/common-auth-pc /etc/pam.d/common-account-pc; do
        [ -f "$f" ] && [ ! -L "$f" ] || continue
        if grep -q 'pam_exec\.so.* pam-a' "$f"; then
            sed -i -e '/pam_exec\.so.* pam-auth/d' -e '/pam_exec\.so.* pam-account/d' "$f" || true
        fi
    done
    rm -f /var/lib/limdm/pam-*.orig
}
# what LiMDM granted for sign in must not outlive management: its sudoers
# and polkit rules, the sshd drop ins and the key files of declared accounts
# ("limdm-agent release" does the same; this covers a failed release).
# Accounts and group memberships stay: removing them could lock the owner
# out of the device.
release_access() {
    rm -f /etc/sudoers.d/70-limdm-* /etc/polkit-1/rules.d/60-limdm-*.rules \
        /etc/polkit-1/localauthority/50-local.d/60-limdm-*.pkla
    if [ -e /etc/ssh/sshd_config.d/00-limdm-keys.conf ] || [ -e /etc/ssh/sshd_config.d/00-limdm-sso.conf ] || [ -d /etc/ssh/limdm_authorized_keys ]; then
        rm -f /etc/ssh/sshd_config.d/00-limdm-keys.conf /etc/ssh/sshd_config.d/00-limdm-sso.conf
        rm -rf /etc/ssh/limdm_authorized_keys
        for sshd in /usr/sbin/sshd /usr/bin/sshd; do
            [ -x "$sshd" ] || continue
            mkdir -p /run/sshd
            if "$sshd" -t >/dev/null 2>&1; then
                if [ -d /run/systemd/system ]; then
                    for unit in ssh.service sshd.service; do
                        systemctl try-reload-or-restart "$unit" >/dev/null 2>&1 || true
                    done
                elif command -v rc-service >/dev/null 2>&1; then
                    rc-service sshd reload >/dev/null 2>&1 || true
                elif command -v sv >/dev/null 2>&1 && [ -e /var/service/sshd ]; then
                    sv reload sshd >/dev/null 2>&1 || true
                fi
            fi
            break
        done
    fi
}
# the distribution's own updates must not stay off without LiMDM
# ("limdm-agent release" does the same; this covers a failed release):
# unattended-upgrades runs daily again, snapd drops LiMDM's hold or timer
release_updates() {
    rm -f /etc/apt/apt.conf.d/99-limdm-no-auto-upgrade
    command -v snap >/dev/null 2>&1 && [ -f /var/lib/limdm/state.json ] || return 0
    if grep -q '"snap_refresh":"hold"' /var/lib/limdm/state.json; then
        snap refresh --unhold >/dev/null 2>&1 || true
    elif grep -q '"snap_refresh":"timer=' /var/lib/limdm/state.json; then
        snap unset system refresh.timer >/dev/null 2>&1 || true
    fi
}
# the store lock's package manager guards ("limdm-agent release" removes
# them; this covers a failed release): without the agent no run ever gets
# a token, so dnf, apt and pacman would refuse every transaction for good
release_pkg_guard() {
    rm -f /etc/limdm/store-lock /usr/libexec/limdm/pkg-guard \
        /etc/apt/apt.conf.d/50limdm-lock /etc/pacman.d/hooks/00-limdm-lock.hook \
        /etc/dnf/libdnf5-plugins/actions.d/limdm-lock.actions /etc/dnf/plugins/limdm_lock.conf \
        /usr/lib/python3*/site-packages/dnf-plugins/limdm_lock.py \
        /usr/lib/python3*/site-packages/dnf-plugins/__pycache__/limdm_lock.*.pyc \
        /run/limdm/pkg-run /run/limdm/pkg-run.env /run/limdm/pkg-auto
    rmdir /usr/libexec/limdm 2>/dev/null || true
}
# the agent checks the release: the signed console command, not a file date;
# an enrolled device whose key was moved away still needs it
check=1
if command -v limdm-agent >/dev/null 2>&1; then
    check=0
    limdm-agent removal-check >/dev/null 2>&1 || check=$?
elif ! [ -f /etc/limdm/device.pem ] && ! [ -f /etc/limdm/agent.json ]; then
    check=0
fi
if [ "$check" -eq 0 ]; then
    : # never enrolled, or retired by IT: no release needed, no server to tell
elif [ "$check" -ne 3 ]; then
    limdm-agent tamper-report "package removal attempted without release from the console" >/dev/null 2>&1 || true
    if command -v pacman >/dev/null 2>&1; then
        # pacman ignores the exit code of this hook; limdm-agent-remove.hook
        # refuses an enrolled device's removal before. Here: report it, then
        # clean up so no PAM line points to a removed binary
        echo "LiMDM: removal without release from the console was reported to IT." >&2
    else
        echo "LiMDM: removal refused. Ask IT to allow the uninstall for this device in the console." >&2
        exit 1
    fi
else
    limdm-agent tamper-report "package removed with release from the console" >/dev/null 2>&1 || true
fi
if ! [ -d /run/systemd/system ] && command -v sv >/dev/null 2>&1 && [ -d /etc/sv/limdm-agent ]; then
    # runit (Void Linux): the watchdog first, it would link the agent again;
    # without the links runsvdir does not start them at boot
    sv -w 10 down limdm-watchdog limdm-agent >/dev/null 2>&1 || true
    # limdm-firewall is the agent's: release removes it with its table
    rm -f /var/service/limdm-watchdog /var/service/limdm-agent /var/service/limdm-firewall
    LIMDM_PACKAGE_RELEASE=1 limdm-agent release || true
    restore_pam
    release_access
    release_updates
    release_pkg_guard
    rm -f /var/lib/limdm/pam.installed
    exit 0
fi
if ! [ -d /run/systemd/system ] && command -v rc-service >/dev/null 2>&1; then
    # OpenRC (Alpine)
    rc-service limdm-agent stop >/dev/null 2>&1 || true
    rc-update del limdm-agent default >/dev/null 2>&1 || true
    LIMDM_PACKAGE_RELEASE=1 limdm-agent release || true
    restore_pam
    release_access
    release_updates
    release_pkg_guard
    rm -f /var/lib/limdm/pam.installed
    exit 0
fi
# lift the stop protection for this removal only (runtime drop in, gone after reboot)
for unit in limdm-agent.service limdm-watchdog.service limdm-watchdog.timer; do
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
LIMDM_PACKAGE_RELEASE=1 limdm-agent release || true
# PAM integration must not outlive the helper binary (the profile file
# itself belongs to the package and is removed by dpkg)
if [ -f /usr/share/pam-configs/limdm ]; then
    pam-auth-update --package --remove limdm || true
fi
# only while LiMDM's profile is selected: a profile IT chose after SSO was
# switched off (realm join, with-faillock) stays
if [ -f /var/lib/limdm/authselect.prev ] && command -v authselect >/dev/null 2>&1; then
    case "$(authselect current --raw 2>/dev/null)" in
        custom/limdm|custom/limdm\ *)
            authselect select $(cat /var/lib/limdm/authselect.prev) --force || true ;;
    esac
    rm -f /var/lib/limdm/authselect.prev
fi
restore_pam
release_access
release_updates
release_pkg_guard
rm -f /var/lib/limdm/pam.installed
