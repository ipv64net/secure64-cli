#!/bin/sh
# Sign release files with the release key (ed25519), same format as Node64 (node64-release sign-file):
#   <file>.sig = base64 of the signature over the content of <file>, one line.
#   sh packaging/sign.sh dist/SHA256SUMS
# The key comes from the environment variable SECURE64_SIGNING_KEY: base64 of the 32 byte seed (the format written by
# "node64-release keygen"). Needs OpenSSL 3.0 or newer. Every signature is checked right away; the public key is
# printed at the end (it belongs into RELEASE_KEY of install.sh).
set -eu

die() { printf '%s\n' "sign: ERROR: $*" >&2; exit 1; }

[ $# -ge 1 ] || die "usage: sign.sh <file> ..."
[ -n "${SECURE64_SIGNING_KEY:-}" ] || die "SECURE64_SIGNING_KEY is not set"
openssl pkeyutl -help 2>&1 | grep -q rawin || die "OpenSSL 3.0 or newer is required"

TMP=$(mktemp -d) # 0700
trap 'rm -rf "$TMP"' EXIT

printf '%s' "$SECURE64_SIGNING_KEY" | tr -d ' \r\n' >"$TMP/seed.b64"
openssl base64 -d -A -in "$TMP/seed.b64" -out "$TMP/seed" 2>/dev/null || die "SECURE64_SIGNING_KEY is not base64"
[ "$(wc -c <"$TMP/seed" | tr -d ' ')" = 32 ] || die "SECURE64_SIGNING_KEY must be the base64 of a 32 byte seed"
# PKCS#8 form of an ed25519 private key: a fixed header of 16 bytes (302e020100300506032b657004220420), then the seed
{
	printf '\060\056\002\001\000\060\005\006\003\053\145\160\004\042\004\040'
	cat "$TMP/seed"
} >"$TMP/key.der"
openssl pkey -inform DER -in "$TMP/key.der" -out "$TMP/key.pem" 2>/dev/null || die "cannot read the key"
openssl pkey -in "$TMP/key.pem" -pubout -out "$TMP/pub.pem"

for f in "$@"; do
	[ -f "$f" ] || die "missing file: $f"
	openssl pkeyutl -sign -inkey "$TMP/key.pem" -rawin -in "$f" -out "$TMP/sig"
	openssl pkeyutl -verify -pubin -inkey "$TMP/pub.pem" -rawin -in "$f" -sigfile "$TMP/sig" >/dev/null ||
		die "$f: signature check failed"
	openssl base64 -A -in "$TMP/sig" -out "$f.sig"
	echo >>"$f.sig"
	echo "signed: $f.sig"
done
echo "public key of the release key:"
cat "$TMP/pub.pem"
