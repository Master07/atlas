#!/usr/bin/env bash
# Build the Atlas Helper probe as a signed app bundle: macos/helper-probe/build.sh <output folder>
# Ad-hoc signed (no certificate). Check 2 asks whether macOS keeps the permission across rebuilds.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:?usage: build.sh <output folder>}"
app="$out/Atlas Helper Probe.app"
mkdir -p "$app/Contents/MacOS"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>dev.atlas.helper-probe</string>
  <key>CFBundleName</key><string>Atlas Helper Probe</string>
  <key>CFBundleExecutable</key><string>AtlasHelperProbe</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1</string>
  <key>LSUIElement</key><true/>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
</dict></plist>
PLIST
swiftc -O -o "$app/Contents/MacOS/AtlasHelperProbe" "$here/main.swift"
codesign --force --sign - --identifier dev.atlas.helper-probe "$app"
codesign -dv "$app" 2>&1 | grep -E "Identifier|CDHash|Signature"
