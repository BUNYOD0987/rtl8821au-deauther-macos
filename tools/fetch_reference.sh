#!/bin/sh
# Downloads the FreeBSD rtwn headers that tools/gen_regs.py and tools/gen_tables.py read, from a pinned
# FreeBSD commit, and verifies them. Only needed to regenerate Sources/RTL8821AU/GeneratedRegisters.swift
# and Tables.swift, or to read the ported code next to its source.
#
#   tools/fetch_reference.sh            # the nine files the generators need (about 200 KB)
#
# The files are BSD-2-Clause / ISC licensed (see NOTICE) and are written to reference/freebsd-rtwn/,
# which is ignored by git.
#
# Needs: curl, shasum.
set -eu

COMMIT=429f2fb48b92011d07798e681d96aa628fd8e387
BASE=${RTL_REF_BASE:-https://raw.githubusercontent.com/freebsd/freebsd-src/$COMMIT}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
DEST="$ROOT/reference/freebsd-rtwn"

FILES="
bad278912442962426546d9a197b780eb9a1614b1733526c18a76ec71fa01181  sys/dev/rtwn/rtl8192c/r92c_reg.h
652092cf71ebf3628b0566ed98d95439d4ab2261fb70fc928c1db13bb0292747  sys/dev/rtwn/rtl8192c/usb/r92cu_reg.h
1af2d9beb2e28972561a7df05e9e1489c7128ea1b7e8e0342ccef99dd041c6c5  sys/dev/rtwn/rtl8812a/r12a_reg.h
f7717f22430a1a985ac9678a854d35835ec45e5c9071e46a1dd7a890bbc3cef5  sys/dev/rtwn/rtl8812a/usb/r12au_reg.h
07bfead9eab709561bec31494b0fdce38f710dfb70e8a6f049064f9b94141179  sys/dev/rtwn/rtl8821a/r21a_reg.h
26ce14b21a192e496805cd1edc9c9ea4fc9bba3cdda85e78e1dc6223c3cf0512  sys/dev/rtwn/rtl8821a/usb/r21au_reg.h
610c7ea662b24c938c9406804749e70ee1eb281a7feb5fa23059ab278bcbb11c  sys/dev/rtwn/rtl8188e/r88e_reg.h
4dce4f2d34b01a593d77c451f81650278e1092270f14da87b075fbb402308cc4  sys/dev/rtwn/if_rtwnreg.h
7b00f626f170d0bd27066119e67d14a2cf8821c2f04ab1fde3e5cdcf9ba559c8  sys/dev/rtwn/rtl8821a/r21a_priv.h
"

echo "$FILES" | while read -r sum path; do
    [ -n "$path" ] || continue
    mkdir -p "$DEST/$(dirname "$path")"
    curl -fsSL "$BASE/$path" -o "$DEST/$path.part"
    got=$(shasum -a 256 "$DEST/$path.part" | cut -d' ' -f1)
    if [ "$got" != "$sum" ]; then
        rm -f "$DEST/$path.part"
        echo "fetch_reference.sh: $path does not match the expected checksum" >&2
        exit 1
    fi
    mv "$DEST/$path.part" "$DEST/$path"
    echo "ok  $path"
done

echo "$COMMIT" > "$DEST/COMMIT"
echo "Done. Regenerate with:  python3 -I tools/gen_regs.py && python3 -I tools/gen_tables.py"
