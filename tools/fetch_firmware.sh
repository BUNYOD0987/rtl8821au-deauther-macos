#!/bin/sh
# Downloads the Realtek RTL8821AU firmware from FreeBSD's source tree and verifies it.
#
#   tools/fetch_firmware.sh
#
# The chip needs a firmware image that Realtek publishes under a licence that allows redistribution in binary
# form only, with the notice, and forbids reverse engineering. This repository therefore does not contain it.
# FreeBSD distributes it (sys/contrib/dev/rtwn); this script fetches the file from a pinned FreeBSD commit,
# checks it against known SHA-256 sums, decodes it, and puts it in firmware/ together with Realtek's licence text.
#
# Needs: curl, uudecode, shasum (all part of macOS).
set -eu

COMMIT=429f2fb48b92011d07798e681d96aa628fd8e387
BASE=${RTL_FW_BASE:-https://raw.githubusercontent.com/freebsd/freebsd-src/$COMMIT/sys/contrib/dev/rtwn}
UU_SHA=789dbbea6026b6cde1146809bf2200831e7a9dc004ef0ed33641459f10faa972
BIN_SHA=3655d83ca6c56ed934f86402c9e3452e4b329ec970b1b07be8c52281a4f55df3
LIC_SHA=05aaa95b79e64dd245d41147bca02bc01db43e5350fdb9b9708ca4dbd041a283

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/firmware"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
check() {   # check FILE EXPECTED LABEL
    got=$(sha "$1")
    if [ "$got" != "$2" ]; then
        echo "fetch_firmware.sh: $3 does not match the expected checksum" >&2
        echo "  expected $2" >&2
        echo "  got      $got" >&2
        exit 1
    fi
}

echo "Fetching rtwn-rtl8821aufw.fw.uu and LICENSE"
echo "  from $BASE"
curl -fsSL "$BASE/rtwn-rtl8821aufw.fw.uu" -o "$TMP/fw.uu"
curl -fsSL "$BASE/LICENSE" -o "$TMP/LICENSE"
check "$TMP/fw.uu" "$UU_SHA" "the downloaded firmware archive"
check "$TMP/LICENSE" "$LIC_SHA" "the downloaded licence text"

( cd "$TMP" && uudecode -o fw.bin fw.uu )
check "$TMP/fw.bin" "$BIN_SHA" "the decoded firmware"

mkdir -p "$OUT"
cp "$TMP/fw.bin" "$OUT/rtwn-rtl8821aufw.bin"
cp "$TMP/LICENSE" "$OUT/LICENSE.realtek"
chmod 644 "$OUT/rtwn-rtl8821aufw.bin" "$OUT/LICENSE.realtek"

echo "Installed:"
echo "  $OUT/rtwn-rtl8821aufw.bin ($(wc -c < "$OUT/rtwn-rtl8821aufw.bin" | tr -d ' ') bytes, sha256 verified)"
echo "  $OUT/LICENSE.realtek"
echo
echo "The firmware is Copyright Realtek Semiconductor Corporation. Its licence (firmware/LICENSE.realtek) permits"
echo "binary redistribution only with that notice and forbids reverse engineering. Keep both files together."
