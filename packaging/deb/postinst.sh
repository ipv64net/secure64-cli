#!/bin/sh
# Package secure64: nothing is set up or started here. The program creates its rules, timers and services itself as
# soon as the user switches the protection on; an upgrade only replaces /usr/bin/secure64, so whatever is switched on
# keeps running.
set -e

case "$1" in
configure)
	if [ -z "$2" ]; then
		echo "Secure64 installed. Start with: sudo secure64"
	else
		echo "Secure64 updated. Settings and status: sudo secure64"
	fi
	if [ -e /usr/local/bin/secure64 ]; then
		echo "Note: /usr/local/bin/secure64 (installed by install.sh) comes first in PATH - remove that file."
	fi
	;;
esac
exit 0
