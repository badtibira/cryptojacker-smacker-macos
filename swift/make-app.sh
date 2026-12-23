#!/bin/bash
#
# make-app.sh — build a USB-ready Cryptojacker Smacker.
#
# Produces, in ./dist/ :
#   Cryptojacker Smacker.app   universal (arm64 + x86_64), ad-hoc signed
#   cjsmack                    the command-line tool, same universal binary
#   INSTALL.txt                Gatekeeper / how-to-open notes
# and, with --dmg, a "Cryptojacker Smacker <version>.dmg" you can drop on a USB.
#
# Requirements: macOS with the Xcode command-line tools (swift, codesign,
# hdiutil). Run it on a Mac — it cannot be built off-macOS.
#
# Usage:
#   cd swift
#   ./make-app.sh            # build the .app + CLI into dist/
#   ./make-app.sh --dmg      # also package a .dmg
#
set -euo pipefail
cd "$(dirname "$0")"              # the swift/ directory

APP_NAME="Cryptojacker Smacker"
BUNDLE_ID="com.cryptojackersmacker.app"
VERSION="$(cat ../VERSION 2>/dev/null || echo 0.0.0)"
OUT="dist"
APP="$OUT/$APP_NAME.app"
MAKE_DMG="no"
[ "${1:-}" = "--dmg" ] && MAKE_DMG="yes"

# After a newer download, Terminal can still be sitting in the old, trashed folder.
case "$PWD/" in
    */.Trash/*)
        echo "! This copy is in the Trash: $PWD"
        echo "  In Terminal, type 'cd ', drag in the new cryptojacker-smacker/swift folder, press Return, and try again."
        exit 1 ;;
esac

# The two-architecture build splits paths at spaces ("cryptojacker-smacker 2"),
# so build from a temporary copy when there is one. dist/ still lands here.
SRC="$PWD"
case "$PWD" in
    *[[:space:]]*)
        SRC="$(mktemp -d /tmp/cjsmack-build.XXXXXX)"
        trap 'rm -rf "$SRC"' EXIT
        cp -R Package.swift Sources "$SRC/"
        echo ">> Folder name has a space; building in $SRC" ;;
esac

echo ">> Building universal release (arm64 + x86_64), version $VERSION ..."
swift build --package-path "$SRC" -c release --arch arm64 --arch x86_64
BINDIR="$(swift build --package-path "$SRC" -c release --arch arm64 --arch x86_64 --show-bin-path)"

echo ">> Assembling $APP ..."
rm -rf "$OUT"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

cp "$BINDIR/CJSmackApp" "$APP/Contents/MacOS/CJSmackApp"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>                <string>$APP_NAME</string>
    <key>CFBundleDisplayName</key>         <string>$APP_NAME</string>
    <key>CFBundleIdentifier</key>          <string>$BUNDLE_ID</string>
    <key>CFBundleExecutable</key>          <string>CJSmackApp</string>
    <key>CFBundleVersion</key>             <string>$VERSION</string>
    <key>CFBundleShortVersionString</key>  <string>$VERSION</string>
    <key>CFBundlePackageType</key>         <string>APPL</string>
    <key>LSMinimumSystemVersion</key>      <string>10.15</string>
    <key>NSHighResolutionCapable</key>     <true/>
    <key>LSApplicationCategoryType</key>   <string>public.app-category.utilities</string>
</dict>
</plist>
PLIST

# The CLI: alongside the app for headless use, AND inside the bundle so the app
# can run it with admin rights for removal.
cp "$BINDIR/cjsmack" "$OUT/cjsmack"
cp "$BINDIR/cjsmack" "$APP/Contents/MacOS/cjsmack"

echo ">> Ad-hoc signing (codesign -s -) ..."
# Sign the CLI first, then the app bundle (deep, so the inner binary is covered).
codesign --force --sign - "$OUT/cjsmack"
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP" && echo "   app signature OK (ad-hoc)"

cat > "$OUT/INSTALL.txt" <<'TXT'
Cryptojacker Smacker — install notes
====================================

This build is AD-HOC signed (codesign -s -), not notarized by Apple. On a Mac
other than the one that built it, Gatekeeper will warn the first time.

To open the app:
  1. Copy "Cryptojacker Smacker.app" to /Applications (or run it from the USB).
  2. Right-click it > Open, then confirm Open in the dialog. (Double-clicking
     the first time just shows a block; right-click > Open gives the override.)

If macOS still refuses ("app is damaged / cannot be opened"), clear the
quarantine flag it got from being copied/downloaded:
  xattr -dr com.apple.quarantine "/Applications/Cryptojacker Smacker.app"

For the command-line tool:
  chmod +x ./cjsmack
  xattr -d com.apple.quarantine ./cjsmack     # if it was flagged
  ./cjsmack scan

Which macOS?
  App  (Cryptojacker Smacker.app): macOS 10.15 Catalina and later.
  CLI  (cjsmack):                  macOS 10.14.4 Mojave and later as-is.
       On 10.13 High Sierra or 10.14.0-10.14.3 the CLI needs Apple's Swift 5
       runtime first. If ./cjsmack says "Library not loaded:
       /usr/lib/swift/libswiftCore.dylib", install Apple's "Swift 5 Runtime
       Support for Command Line Tools" package, then run it again.
  Older than 10.13: not supported.

Everything is dry-run until you pass --apply (CLI) or turn on the Apply switch
(app). Privileged steps (writing /etc/hosts, removing system launch hooks) will
prompt for admin. Run from a CLEAN machine; don't type shared admin passwords
on a suspected-infected host.
TXT

if [ "$MAKE_DMG" = "yes" ]; then
    DMG="$OUT/Cryptojacker Smacker $VERSION.dmg"
    echo ">> Building $DMG ..."
    STAGE="$(mktemp -d)"
    cp -R "$APP" "$STAGE/"
    cp "$OUT/cjsmack" "$STAGE/"
    cp "$OUT/INSTALL.txt" "$STAGE/"
    ln -s /Applications "$STAGE/Applications"
    hdiutil create -volname "$APP_NAME" -srcfolder "$STAGE" -ov -format UDZO "$DMG"
    rm -rf "$STAGE"
    echo "   wrote $DMG"
fi

echo
echo ">> Done. Copy the contents of ./$OUT/ to your USB stick:"
ls -1 "$OUT"
