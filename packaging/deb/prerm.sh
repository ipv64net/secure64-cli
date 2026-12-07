#!/bin/sh
# Package secure64: on removal take away everything the program has set up (firewall rules, timers, services). The
# settings in /etc/secure64 stay until "purge". On an upgrade ("prerm upgrade") nothing is touched, the protection
# stays active.
set -e

case "$1" in
remove)
	if [ -x /usr/bin/secure64 ]; then
		/usr/bin/secure64 uninstall --keep-config --yes || true
	fi
	;;
esac
exit 0
