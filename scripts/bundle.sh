#!/bin/bash
# Builds the release binaries and assembles dist/Ferry.app.
#
# The bundle is put together by hand instead of with the Tauri CLI, which this
# project does not otherwise need: a macOS app is just a folder with an
# Info.plist, the executables and an icon.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
APP="$ROOT/dist/Ferry.app"

echo "==> 编译内核"
cargo build --release -p ferry-core
echo "==> 编译界面"
cargo build --release -p ferry-gui --features custom-protocol

echo "==> 组装 $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
# The GUI looks for the core next to its own executable.
cp "$TARGET_DIR/release/ferry-gui" "$APP/Contents/MacOS/ferry-gui"
cp "$TARGET_DIR/release/ferry" "$APP/Contents/MacOS/ferry"
cp gui/src-tauri/icons/icon.icns "$APP/Contents/Resources/icon.icns"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>Ferry</string>
    <key>CFBundleDisplayName</key>
    <string>Ferry</string>
    <key>CFBundleIdentifier</key>
    <string>dev.ferry.gui</string>
    <key>CFBundleExecutable</key>
    <string>ferry-gui</string>
    <key>CFBundleIconFile</key>
    <string>icon.icns</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>$VERSION</string>
    <key>CFBundleVersion</key>
    <string>$VERSION</string>
    <key>LSMinimumSystemVersion</key>
    <string>11.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

# Ad-hoc signature: enough to run on this Mac, not for distribution.
codesign --force --sign - "$APP/Contents/MacOS/ferry"
codesign --force --sign - "$APP"

du -sh "$APP" | awk '{print "==> 完成，大小 " $1}'
echo "    $APP"
