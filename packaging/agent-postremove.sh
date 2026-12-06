#!/bin/sh
# deb: on purge remove configuration, device identity and state.
# rpm erase ($1 = 0) keeps them, like other rpm packages keep modified config.
set -e
if [ "$1" = "purge" ]; then
    rm -rf /etc/limdm /var/lib/limdm /var/cache/limdm /var/lib/limdm-enrollment.json
fi
# the agent's dnf protection (written by the agent while its removal is not
# released): left behind it would refuse nothing, but name a missing package
case "$1" in
    1|upgrade) ;;
    *) rm -f /etc/dnf/protected.d/limdm.conf ;;
esac
