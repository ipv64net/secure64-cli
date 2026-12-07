#!/bin/sh
# Package secure64: "purge" also deletes the settings (/etc/secure64, may hold the API key) and the data
# (/var/lib/secure64). Rules, timers and services are already gone at this point (prerm).
set -e

case "$1" in
purge)
	rm -rf /etc/secure64 /var/lib/secure64
	;;
esac
exit 0
