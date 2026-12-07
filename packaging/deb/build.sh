#!/bin/sh
# Build the Debian package of Secure64 CLI with dpkg-deb only (no other tools needed).
#   sh packaging/deb/build.sh <version> <deb-arch> <binary> <outdir>
#   e.g. sh packaging/deb/build.sh 1.0.0 amd64 dist/secure64_linux_amd64 dist
# deb-arch and the binary that belongs to it:
#   amd64  secure64_linux_amd64
#   arm64  secure64_linux_arm64
#   armhf  secure64_linux_armv6   (see below)
#   i386   secure64_linux_386
# Result: <outdir>/secure64_<version>_<arch>.deb (the path is printed).
#
# armhf: Debian means ARMv7 by that name, Raspberry Pi OS (32 bit) uses the same name for ARMv6 (Pi 1, Zero). dpkg
# cannot tell the two apart, so the armhf package carries the ARMv6 build: it is statically linked and runs on both.
# There is no package for Debian "armel" (ARMv5, no FPU).
set -eu

[ $# -eq 4 ] || { echo "usage: build.sh <version> <deb-arch> <binary> <outdir>" >&2; exit 1; }
VERSION=$1
ARCH=$2
BIN=$3
OUT=$4
HERE=$(cd "$(dirname "$0")" && pwd)

case "$ARCH" in amd64 | arm64 | armhf | i386) ;; *) echo "unknown arch: $ARCH" >&2; exit 1 ;; esac
case "$VERSION" in
[0-9]*) ;;
*) echo "version must start with a digit: $VERSION" >&2; exit 1 ;;
esac
case "$VERSION" in *[!0-9A-Za-z.+~-]*) echo "invalid version: $VERSION" >&2; exit 1 ;; esac
[ -f "$BIN" ] || { echo "missing binary: $BIN" >&2; exit 1; }
# 1.2.0-rc.1 -> 1.2.0~rc.1: for dpkg a "-" starts the package revision, "~" sorts before the final version
DEBVERSION=$(printf '%s' "$VERSION" | tr - '~')

ROOT=$(mktemp -d)
trap 'rm -rf "$ROOT"' EXIT
chmod 0755 "$ROOT" # mktemp creates 0700 - that would become the root directory of the package
install -d -m 0755 "$ROOT/DEBIAN" "$ROOT/usr/bin" "$ROOT/usr/share/doc/secure64"
install -m 0755 "$BIN" "$ROOT/usr/bin/secure64"
install -m 0644 "$HERE/copyright" "$ROOT/usr/share/doc/secure64/copyright"
install -m 0755 "$HERE/postinst.sh" "$ROOT/DEBIAN/postinst"
install -m 0755 "$HERE/prerm.sh" "$ROOT/DEBIAN/prerm"
install -m 0755 "$HERE/postrm.sh" "$ROOT/DEBIAN/postrm"
(cd "$ROOT" && find usr -type f -exec md5sum {} + >DEBIAN/md5sums) # for "dpkg --verify secure64"
chmod 0644 "$ROOT/DEBIAN/md5sums"

SIZE=$(du -sk "$ROOT" | cut -f1)
cat >"$ROOT/DEBIAN/control" <<EOF
Package: secure64
Version: $DEBVERSION
Architecture: $ARCH
Maintainer: ipv64.net <info@ipv64.net>
Installed-Size: $SIZE
Depends: nftables | iptables, ca-certificates
Recommends: nftables
Suggests: ipset
Section: net
Priority: optional
Homepage: https://ipv64.net/v64_secure
Description: IP blocklists and basic firewall protection from ipv64.net
 Secure64 is a small interactive command line tool. It loads the IP
 blocklists of ipv64.net into the firewall (nftables, with iptables and
 ipset as fallback) and adds simple protection rules, for example a limit
 for new SSH connections and a port scan trap.
 .
 Installing the package changes nothing on the system: run "sudo secure64"
 and switch on what you need. The program then sets up its own rules,
 timers and services. Settings are kept in /etc/secure64.
EOF

mkdir -p "$OUT"
dpkg-deb --root-owner-group -Zxz --build "$ROOT" "$OUT/secure64_${VERSION}_${ARCH}.deb" >/dev/null
echo "$OUT/secure64_${VERSION}_${ARCH}.deb"
