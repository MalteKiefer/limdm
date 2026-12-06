#!/bin/sh
# Before an upgrade the installed (old) server backs up, because migrations
# cannot be undone (https://docs.limdm.com/operations/backup/). Only when backups are configured; a
# failed backup stops the upgrade. LIMDM_SKIP_UPGRADE_BACKUP=1 skips it.
case "$1" in
upgrade | 2) ;;
*) exit 0 ;;
esac
[ -x /usr/bin/limdm-server ] && [ -r /etc/limdm-server/server.env ] || exit 0
[ "$LIMDM_SKIP_UPGRADE_BACKUP" = "1" ] && exit 0
# versions before the backup command have nothing to run
/usr/bin/limdm-server backup 2>&1 | grep -q -- -if-configured || exit 0
# decrypted keys and table dumps are staged on disk in the state directory
# (the server removes leftovers at start and every hour), not in a shared or RAM backed /tmp
# the state directory belongs to the unit (StateDirectory); without it
# there is no installed server to back up
[ -d /var/lib/limdm-server ] || exit 0
tmp=/var/lib/limdm-server/tmp
install -d -m 0700 -o limdm -g limdm "$tmp" || exit 1
# a scheduled or manual run holds the backup lock: the command waits for
# it, up to an hour
if ! runuser -u limdm -- env TMPDIR="$tmp" /usr/bin/limdm-server backup -env /etc/limdm-server/server.env create -reason upgrade -if-configured; then
	echo "limdm-server: the backup before the upgrade failed; fix it or set LIMDM_SKIP_UPGRADE_BACKUP=1" >&2
	exit 1
fi
