#!/bin/sh
# Removes the deauthentication daemon and its files, and brings the Wi-Fi service back if it was parked.
#
#   sudo tools/uninstall_deauther.sh
set -eu

[ "$(id -u)" = 0 ] || { echo "uninstall_deauther.sh: run this with sudo" >&2; exit 1; }

LABEL=com.rtl8821au.deauth
PLIST=/Library/LaunchDaemons/$LABEL.plist
WIFID=/Library/LaunchDaemons/com.rtl8821au.wifid.plist

launchctl bootout system/$LABEL 2>/dev/null || true
rm -f "$PLIST"
rm -f "/Library/Application Support/rtl8821au-deauth/deauth.conf"
rmdir "/Library/Application Support/rtl8821au-deauth" 2>/dev/null || true
rm -f /usr/local/libexec/rtl8821au/rtlctl
rm -f /usr/local/share/rtl8821au/rtwn-rtl8821aufw.bin /usr/local/share/rtl8821au/LICENSE.realtek
rmdir /usr/local/libexec/rtl8821au /usr/local/share/rtl8821au 2>/dev/null || true

if [ -f "$WIFID.disabled" ]; then
    mv "$WIFID.disabled" "$WIFID"
    launchctl bootstrap system "$WIFID" 2>/dev/null || true
    echo "Wi-Fi service restored"
fi
echo "removed $LABEL"
