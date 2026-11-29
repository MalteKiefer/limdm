#!/bin/sh
# Removal (deb "remove"/"purge", rpm $1 = 0) stops and disables the
# service; upgrades keep it running (postinstall restarts it).
case "$1" in
remove | purge | 0) ;;
*) exit 0 ;;
esac
systemctl disable --now limdm-server.service >/dev/null 2>&1 || true
