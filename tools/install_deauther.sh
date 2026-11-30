#!/bin/sh
# Installs the deauthentication flood as a root launch daemon: plugging the dongle in starts it, unplugging stops it.
#
#   sudo tools/install_deauther.sh
#
# Build first (tools/fetch_firmware.sh, swift build -c release). Undo with tools/uninstall_deauther.sh.
set -eu

[ "$(id -u)" = 0 ] || { echo "install_deauther.sh: run this with sudo" >&2; exit 1; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/.build/release/rtlctl"
FW="$ROOT/firmware/rtwn-rtl8821aufw.bin"
LABEL=com.rtl8821au.deauth
PLIST=/Library/LaunchDaemons/$LABEL.plist
LIBEXEC=/usr/local/libexec/rtl8821au
SHARE=/usr/local/share/rtl8821au

[ -x "$BIN" ] || { echo "install_deauther.sh: build first: swift build -c release" >&2; exit 1; }
[ -f "$FW" ] || { echo "install_deauther.sh: firmware missing, run tools/fetch_firmware.sh first" >&2; exit 1; }

# The Wi-Fi service from `rtlctl install` would claim the dongle and lose a fight for it. Park it while deauthing.
if [ -f /Library/LaunchDaemons/com.rtl8821au.wifid.plist ]; then
    launchctl bootout system/com.rtl8821au.wifid 2>/dev/null || true
    mv /Library/LaunchDaemons/com.rtl8821au.wifid.plist /Library/LaunchDaemons/com.rtl8821au.wifid.plist.disabled
    echo "stopped the Wi-Fi service (renamed its plist to .disabled)"
fi

install -d -m 755 -o root -g wheel "$LIBEXEC" "$SHARE"
install -m 755 -o root -g wheel "$BIN" "$LIBEXEC/rtlctl"
install -m 644 -o root -g wheel "$FW" "$SHARE/rtwn-rtl8821aufw.bin"
install -m 644 -o root -g wheel "$ROOT/firmware/LICENSE.realtek" "$SHARE/LICENSE.realtek"
install -m 644 -o root -g wheel "$ROOT/tools/$LABEL.plist" "$PLIST"
# config file: exclusions and tuning without reinstalling; create a commented template if absent
CONF_DIR="/Library/Application Support/rtl8821au-deauth"
if [ ! -f "$CONF_DIR/deauth.conf" ]; then
    install -d -m 755 -o root -g wheel "$CONF_DIR"
    cat > "$CONF_DIR/deauth.conf" <<'CONF'
# Deauther config. Edit and restart the daemon (or toggle the app) to apply.
# exclude_ssid = MyHomeNetwork
# exclude_bssid = aa:bb:cc:dd:ee, 11:22:33:44:55
# band = all          # 2 | 5 | all
# burst = 8           # deauth frames per station per cycle
# discover_every = 3  # full re-scan every N cycles
# dwell_ms = 150
# gap_ms = 2
# reason = 7
# secs = 0            # 0 = run until stopped
CONF
    chmod 644 "$CONF_DIR/deauth.conf"
fi
: > /var/log/rtl8821au-deauth.log
chmod 644 /var/log/rtl8821au-deauth.log

launchctl bootout system/$LABEL 2>/dev/null || true
# Wait for the old instance to release the USB device, otherwise the new one starts too early and fails to open it.
i=0
while pgrep -f "$LIBEXEC/rtlctl deauth" >/dev/null 2>&1 && [ "$i" -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
launchctl bootstrap system "$PLIST"
echo "installed and started: $LABEL (log: /var/log/rtl8821au-deauth.log)"
echo "stop it with: sudo launchctl bootout system/$LABEL"
