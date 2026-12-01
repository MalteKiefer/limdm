#!/bin/sh
# Builds the Void Linux package of the agent (xbps-create, so it runs on a
# Void system or container; the release and CI use pinned voidlinux images).
#
#   scripts/build-xbps.sh VERSION XBPS_ARCH BINDIR OUTDIR
#
# VERSION is the release version (0.36.0, 0.36.0-rc.1), XBPS_ARCH one of
# x86_64, x86_64-musl, aarch64, aarch64-musl, BINDIR holds limdm-agent,
# limdm and limdm-desktop of the matching Go architecture (static builds,
# the same binaries serve glibc and musl). The package lands in OUTDIR under
# its release name limdm-agent_<VERSION>_linux_<amd64|arm64>[-musl].xbps.
#
# xbps versions cannot contain a dash, so the package version is VERSION
# with dashes turned into dots (0.36.0-rc.1 is 0.36.0.rc.1, which xbps
# orders before 0.36.0); the agent's self update uses the same mapping
# (internal/agent/update.go, xbpsPkgver).
set -eu

ver=${1:?usage: build-xbps.sh VERSION XBPS_ARCH BINDIR OUTDIR}
xarch=${2:?xbps architecture}
bindir=${3:?binary directory}
out=${4:?output directory}
case "$xarch" in
    x86_64) rel=amd64 ;;
    x86_64-musl) rel=amd64-musl ;;
    aarch64) rel=arm64 ;;
    aarch64-musl) rel=arm64-musl ;;
    *) echo "unsupported xbps architecture $xarch" >&2; exit 1 ;;
esac
case "$ver" in [0-9]*) ;; *) echo "invalid version $ver" >&2; exit 1 ;; esac
pkgver="limdm-agent-$(printf '%s' "$ver" | tr -- - .)_1"
src=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
put() { # put MODE SOURCE DESTINATION
    install -D -m "$1" "$2" "$stage/$3"
}
for b in limdm-agent limdm limdm-desktop; do
    put 0755 "$bindir/$b" "usr/bin/$b"
done
put 0755 "$src/packaging/runit/limdm-agent/run" etc/sv/limdm-agent/run
put 0755 "$src/packaging/runit/limdm-agent/log/run" etc/sv/limdm-agent/log/run
put 0755 "$src/packaging/runit/limdm-agent/finish" etc/sv/limdm-agent/finish
# runsv runs control/d and control/x before "sv down" and "sv exit"
put 0755 "$src/packaging/runit/limdm-agent/control/d" etc/sv/limdm-agent/control/d
put 0755 "$src/packaging/runit/limdm-agent/control/d" etc/sv/limdm-agent/control/x
put 0755 "$src/packaging/runit/limdm-watchdog/run" etc/sv/limdm-watchdog/run
put 0755 "$src/packaging/runit/limdm-watchdog/log/run" etc/sv/limdm-watchdog/log/run
# runit keeps its state in /run, as Void's own services do (/etc may be read only)
ln -s /run/runit/supervise.limdm-agent "$stage/etc/sv/limdm-agent/supervise"
ln -s /run/runit/supervise.limdm-agent-log "$stage/etc/sv/limdm-agent/log/supervise"
ln -s /run/runit/supervise.limdm-watchdog "$stage/etc/sv/limdm-watchdog/supervise"
ln -s /run/runit/supervise.limdm-watchdog-log "$stage/etc/sv/limdm-watchdog/log/supervise"
put 0755 "$src/packaging/limdm-watchdog.sh" usr/lib/limdm/limdm-watchdog.sh
put 0755 "$src/packaging/limdm-desktop-ui" usr/lib/limdm/limdm-desktop-ui
put 0644 "$src/packaging/limdm-desktop-autostart.desktop" etc/xdg/autostart/limdm-desktop.desktop
put 0644 "$src/packaging/limdm.desktop" usr/share/applications/limdm.desktop
for po in "$src"/packaging/locale/*.po; do
    put 0644 "$po" "usr/share/limdm/locale/$(basename "$po")"
done
put 0644 "$src/packaging/artwork/limdm.svg" usr/share/icons/hicolor/scalable/apps/limdm.svg
put 0644 "$src/packaging/artwork/limdm-symbolic.svg" usr/share/icons/hicolor/symbolic/apps/limdm-symbolic.svg
# package scripts: xbps keeps them in its database, not as files; INSTALL
# creates /etc/limdm and /var/lib/limdm (no empty directories in xbps)
{ cat "$src/packaging/void/INSTALL"; sed 1d "$src/packaging/agent-postinstall.sh"; } > "$stage/INSTALL"
{ cat "$src/packaging/void/REMOVE"; sed 1d "$src/packaging/agent-preremove.sh"; } > "$stage/REMOVE"
chmod 0755 "$stage/INSTALL" "$stage/REMOVE"

# the tools the agent calls, as for the other formats (.goreleaser.yml);
# osquery is not packaged for Void, the agent uses its native inventory
deps="runit-void>=0 util-linux>=0 cryptsetup>=0 iproute2>=0 procps-ng>=0 kmod>=0 gnupg>=0 shadow>=0 bash>=0 openssl>=3.0.0_1 nftables>=0 audit>=0 nvme-cli>=0 hdparm>=0"
(
    cd "$out"
    rm -f "$pkgver.$xarch.xbps"
    xbps-create -A "$xarch" -n "$pkgver" \
        -s "LiMDM device agent, declarative device management" \
        -H https://github.com/MalteKiefer/limdm -l MIT \
        -m "Malte Kiefer <malte.kiefer@kiefer-networks.de>" \
        -D "$deps" -F /etc/xdg/autostart/limdm-desktop.desktop "$stage"
    mv "$pkgver.$xarch.xbps" "limdm-agent_${ver}_linux_${rel}.xbps"
)
echo "$out/limdm-agent_${ver}_linux_${rel}.xbps"
