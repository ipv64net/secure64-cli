#!/bin/sh
# Install Secure64 CLI (https://ipv64.net/v64_secure) on Linux - amd64, arm64, armv7, armv6 (Raspberry Pi 1/Zero), 386:
#
#   curl -fsSL https://github.com/ipv64net/secure64-cli/releases/latest/download/install.sh | sudo sh
#   wget -qO- https://github.com/ipv64net/secure64-cli/releases/latest/download/install.sh | sudo sh
#
# The script loads secure64_linux_<arch> and SHA256SUMS from the newest release, checks the checksum and puts the
# program to /usr/local/bin/secure64. Running it again updates the program. Nothing else is changed: rules, timers and
# services are set up by "secure64" itself once the protection is switched on.
# Options (after "sh -s --"): --version 1.2.3 (that release instead of the newest), --base <URL> (folder with the
# files, e.g. an own mirror).
# Debian/Ubuntu: there is also a package (secure64_<arch>.deb) on the same release page.
# Works with every POSIX shell (dash, busybox ash). Remove: sudo secure64 uninstall, then delete the file.
set -eu

REPO="https://github.com/ipv64net/secure64-cli"
DEST=/usr/local/bin/secure64

# Public release key (ed25519, PEM) for SHA256SUMS.sig. As long as it is empty the signature is not checked and only
# the checksum (loaded over HTTPS) protects the download. packaging/sign.sh prints the key when it signs a release.
RELEASE_KEY=''

TMP=""
NEW=""

say() { printf '%s\n' "secure64: $*"; }
die() { printf '%s\n' "secure64: ERROR: $*" >&2; exit 1; }
cleanup() {
	[ -z "$TMP" ] || rm -rf "$TMP"
	[ -z "$NEW" ] || rm -f "$NEW"
}

# download URL FILE: time limits (curl: connect 10 s, total 300 s; wget: 10 s without data); with HTTPS no redirect
# to plain HTTP (otherwise someone could replace program and SHA256SUMS together).
download() {
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --connect-timeout 10 --max-time 300 --proto "$PROTO" --proto-redir "$PROTO" -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		# wget cannot refuse redirects: read the headers and reject a redirect to http://
		wget -S -T 10 -t 2 -O "$2" "$1" 2>"$TMP/wget.log" || return 1
		if [ "$PROTO" = '=https' ] && grep -qi '^ *location: *http:' "$TMP/wget.log"; then
			say "redirect to plain HTTP refused"
			return 1
		fi
	else
		die "curl or wget is required"
	fi
}

# sha256of FILE: SHA-256 as hex
sha256of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | awk '{ print $1 }'
	elif command -v openssl >/dev/null 2>&1; then
		openssl dgst -sha256 "$1" | awk '{ print $NF }'
	else
		die "sha256sum or openssl is required"
	fi
}

# verify_sig: check SHA256SUMS.sig against RELEASE_KEY. 0 = valid; 1 = cannot be checked (no signature, no OpenSSL
# 3.0 or newer; reason in SIGWHY). An invalid signature stops the script.
SIGWHY=""
verify_sig() {
	if ! download "${BASE}SHA256SUMS.sig" "$TMP/SHA256SUMS.sig" >/dev/null 2>&1; then
		SIGWHY="no signature (${BASE}SHA256SUMS.sig)"
		return 1
	fi
	if ! command -v openssl >/dev/null 2>&1 || ! openssl pkeyutl -help 2>&1 | grep -q rawin; then
		SIGWHY="OpenSSL 3.0 or newer is required to check the signature"
		return 1
	fi
	printf '%s\n' "$RELEASE_KEY" >"$TMP/release.pem"
	openssl base64 -d -A -in "$TMP/SHA256SUMS.sig" -out "$TMP/SHA256SUMS.bin" 2>/dev/null || die "SHA256SUMS.sig is not readable"
	openssl pkeyutl -verify -pubin -inkey "$TMP/release.pem" -rawin -in "$TMP/SHA256SUMS" -sigfile "$TMP/SHA256SUMS.bin" >/dev/null 2>&1 ||
		die "invalid signature of SHA256SUMS - files may have been tampered with"
	return 0
}

# Everything runs inside main, called in the last line: a download of this script that broke off does nothing.
main() {
	BASE="$REPO/releases/latest/download/"
	VERSION=""
	while [ $# -gt 0 ]; do
		case "$1" in
		--version) [ $# -ge 2 ] || die "--version needs a value"; VERSION=$2; shift 2 ;;
		--version=*) VERSION=${1#--version=}; shift ;;
		--base) [ $# -ge 2 ] || die "--base needs a value"; BASE=$2; shift 2 ;;
		--base=*) BASE=${1#--base=}; shift ;;
		-h | --help)
			say "usage: sh install.sh [--version 1.2.3] [--base URL]"
			exit 0
			;;
		*) die "unknown option: $1" ;;
		esac
	done
	if [ -n "$VERSION" ]; then
		VERSION=${VERSION#v}
		case "$VERSION" in
		[0-9]*) ;;
		*) die "invalid --version: $VERSION" ;;
		esac
		case "$VERSION" in *[!0-9A-Za-z.-]*) die "invalid --version: $VERSION" ;; esac
		BASE="$REPO/releases/download/v$VERSION/"
	fi
	case "$BASE" in
	https://*) PROTO='=https' ;;
	http://*) PROTO='=http,https' ;;
	*) die "--base must start with https:// or http://" ;;
	esac
	case "$BASE" in */) ;; *) BASE="$BASE/" ;; esac

	[ "$(uname -s)" = Linux ] || die "Secure64 runs on Linux only"
	[ "$(id -u)" = 0 ] || die "please run as root (e.g. curl ... | sudo sh)"
	case "$(uname -m)" in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	armv7* | armv8l) ARCH=armv7 ;;
	armv6*) ARCH=armv6 ;;
	i386 | i486 | i586 | i686) ARCH=386 ;;
	*) die "unsupported architecture: $(uname -m)" ;;
	esac
	FILE="secure64_linux_$ARCH"

	# Debian/Ubuntu: name of the package for the hint at the end
	DEB=""
	if command -v dpkg >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
		case "$(dpkg --print-architecture 2>/dev/null || true)" in
		amd64) DEB=secure64_amd64.deb ;;
		arm64) DEB=secure64_arm64.deb ;;
		armhf) DEB=secure64_armhf.deb ;;
		i386) DEB=secure64_i386.deb ;;
		esac
	fi
	# two copies (package in /usr/bin, this one in /usr/local/bin) would only cause confusion
	[ ! -e /usr/bin/secure64 ] || die "secure64 is already installed as a package (/usr/bin/secure64) - update it with the .deb: $REPO/releases/latest"

	TMP=$(mktemp -d) || die "cannot create a temporary directory"
	trap cleanup EXIT
	trap 'exit 1' HUP INT TERM

	say "downloading $BASE$FILE"
	download "$BASE$FILE" "$TMP/secure64" || die "download failed: $BASE$FILE"
	download "${BASE}SHA256SUMS" "$TMP/SHA256SUMS" || die "download failed: ${BASE}SHA256SUMS"

	if [ -n "$RELEASE_KEY" ]; then
		if verify_sig; then
			say "signature of SHA256SUMS ok"
		else
			say "WARNING: $SIGWHY - only the transport protects the download"
		fi
	fi

	WANT=$(awk -v f="$FILE" '$2 == f || $2 == "*" f { print $1; exit }' "$TMP/SHA256SUMS")
	[ -n "$WANT" ] || die "$FILE is not listed in SHA256SUMS"
	GOT=$(sha256of "$TMP/secure64")
	[ "$GOT" = "$WANT" ] || die "checksum mismatch for $FILE (expected $WANT, got $GOT)"
	say "checksum ok"

	# Copy next to the target first and try it there (/tmp is often mounted noexec), then replace the old program in
	# one step - that also works while secure64 is running.
	mkdir -p "${DEST%/*}"
	NEW="$DEST.new.$$"
	cp "$TMP/secure64" "$NEW"
	chown 0:0 "$NEW"
	chmod 0755 "$NEW"
	VER=$("$NEW" version 2>&1) || die "the program does not run on this system ($(uname -m)): $VER"
	mv -f "$NEW" "$DEST"
	NEW=""

	say "installed $DEST ($VER)"
	if [ -n "$DEB" ]; then
		say "hint: for Debian/Ubuntu there is also a package: ${BASE}$DEB"
	fi
	if [ "$(command -v secure64 2>/dev/null || true)" = "$DEST" ]; then
		say "Start with: sudo secure64"
	else
		say "Start with: sudo $DEST"
	fi
}

main "$@"
