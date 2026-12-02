#!/bin/sh
# deb: configure (install and upgrade); rpm: $1 = 1 install, 2 upgrade;
# pacman and apk run it as post install and, configured in .goreleaser.yml,
# as post upgrade hook; xbps runs it as INSTALL post (packaging/void/INSTALL).
set -e
# hint: how to enroll; scripts/install-agent.sh sets LIMDM_INSTALLER=1 and
# prints its own, so a run shows one hint
hint() { [ "${LIMDM_INSTALLER:-}" = 1 ] || echo "LiMDM: not enrolled; run: limdm-agent enroll --server URL --fingerprint FP --token-file - (or place /etc/limdm/enroll.conf and run: $1)"; }
# package managers keep the mode of a directory that existed before (mass
# deployment tooling placing enroll.conf): the token must not be readable
chmod 0700 /etc/limdm /var/lib/limdm 2>/dev/null || true
if ! [ -d /run/systemd/system ] && command -v sv >/dev/null 2>&1 && [ -d /etc/sv/limdm-agent ]; then
    # runit (Void Linux, xbps INSTALL post): a link in /var/service enables
    # a service, runsvdir starts it within 5 seconds
    gtk-update-icon-cache -q /usr/share/icons/hicolor >/dev/null 2>&1 || true
    enable_runit() {
        [ -d /var/service ] || { echo "LiMDM: no /var/service (chroot or container): link /etc/sv/limdm-agent and /etc/sv/limdm-watchdog into the runit service directory"; return 0; }
        for s in limdm-agent limdm-watchdog; do
            [ -e "/var/service/$s" ] || ln -sfn "/etc/sv/$s" "/var/service/$s" || true
        done
    }
    if [ -f /etc/limdm/device.pem ]; then
        enable_runit
        sv restart limdm-agent >/dev/null 2>&1 || true
    elif [ -f /etc/limdm/enroll.conf ] && limdm-agent enroll --config /etc/limdm/enroll.conf; then
        enable_runit
    else
        hint "limdm-agent enroll --config /etc/limdm/enroll.conf"
    fi
    exit 0
fi
if ! [ -d /run/systemd/system ] && command -v rc-update >/dev/null 2>&1; then
    # OpenRC (Alpine)
    gtk-update-icon-cache -q /usr/share/icons/hicolor >/dev/null 2>&1 || true
    if [ -f /etc/limdm/device.pem ]; then
        rc-service limdm-agent restart >/dev/null 2>&1 || true
    elif [ -f /etc/limdm/enroll.conf ] && limdm-agent enroll --config /etc/limdm/enroll.conf; then
        rc-update add limdm-agent default >/dev/null 2>&1 || true
        rc-service limdm-agent start >/dev/null 2>&1 || true
    else
        hint "rc-update add limdm-agent default && rc-service limdm-agent start"
    fi
    exit 0
fi
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable --now limdm-watchdog.timer >/dev/null 2>&1 || true
# desktop helper in every graphical session (user unit for all users)
systemctl --global enable limdm-desktop.service >/dev/null 2>&1 || true
gtk-update-icon-cache -q /usr/share/icons/hicolor >/dev/null 2>&1 || true
if [ -f /etc/limdm/device.pem ]; then
    # RefuseManualStop blocks "restart"; Restart=always brings up the new binary
    systemctl kill --kill-who=main --signal=SIGTERM limdm-agent.service >/dev/null 2>&1 || true
elif [ -f /etc/limdm/enroll.conf ]; then
    # mass deployment: the config was placed before the package was installed
    if limdm-agent enroll --config /etc/limdm/enroll.conf; then
        systemctl enable --now limdm-agent.service >/dev/null 2>&1 || true
    else
        echo "LiMDM: enrollment with /etc/limdm/enroll.conf failed; fix it and run: systemctl enable --now limdm-agent"
    fi
else
    hint "systemctl enable --now limdm-agent"
fi
