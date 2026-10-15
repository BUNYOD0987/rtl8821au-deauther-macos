#!/bin/sh
# Builds the Dongle Wi-Fi menu bar app and assembles build/DongleWiFi.app in the project.
#
#   tools/build_app.sh [--scratch-path PATH]
#
# With --scratch-path the SwiftPM build products go to PATH instead of .build, so this does not
# collide with other builds of the package. The script only writes inside the project's build/
# directory (and the scratch path if given). It does NOT install anything, does not copy into
# /Applications, and does not register a login item.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
SWIFT=${SWIFT:-swift}
VERSION=${DONGLEWIFI_VERSION:-1.0}
SCRATCH=""

while [ $# -gt 0 ]; do
    case "$1" in
        --scratch-path)
            [ $# -ge 2 ] || { echo "build_app.sh: --scratch-path needs a path" >&2; exit 2; }
            SCRATCH=$2
            shift 2
            ;;
        -h|--help)
            sed -n '2,10p' "$0"
            exit 0
            ;;
        *)
            echo "build_app.sh: unknown argument $1" >&2
            exit 2
            ;;
    esac
done

cd "$ROOT"

echo "Building DongleWiFi (release)..."
if [ -n "$SCRATCH" ]; then
    "$SWIFT" build --scratch-path "$SCRATCH" -c release --product DongleWiFi
    BIN_DIR=$("$SWIFT" build --scratch-path "$SCRATCH" -c release --product DongleWiFi --show-bin-path)
else
    "$SWIFT" build -c release --product DongleWiFi
    BIN_DIR=$("$SWIFT" build -c release --product DongleWiFi --show-bin-path)
fi
BINARY="$BIN_DIR/DongleWiFi"
[ -x "$BINARY" ] || { echo "build_app.sh: built binary not found at $BINARY" >&2; exit 1; }

APP="$ROOT/build/DongleWiFi.app"
echo "Assembling $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BINARY" "$APP/Contents/MacOS/DongleWiFi"
chmod 755 "$APP/Contents/MacOS/DongleWiFi"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>DongleWiFi</string>
    <key>CFBundleIdentifier</key>
    <string>com.rtl8821au.menu</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Dongle Wi-Fi</string>
    <key>CFBundleDisplayName</key>
    <string>Dongle Wi-Fi</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${VERSION}</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
    <key>NSHumanReadableCopyright</key>
    <string>Copyright (c) 2026. Menu bar front end for the RTL8821AU Wi-Fi service.</string>
</dict>
</plist>
EOF
plutil -lint "$APP/Contents/Info.plist" >/dev/null

echo "Signing (ad hoc)..."
codesign --force --deep -s - "$APP"
codesign --verify --deep --strict "$APP"
echo "Signature verifies."

echo "Built $APP"
echo "Run it with:  open \"$APP\"   (or $APP/Contents/MacOS/DongleWiFi --help)"
echo "Nothing was installed."
