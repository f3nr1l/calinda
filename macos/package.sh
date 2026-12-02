#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 René Onier
#
# The disk image of Calinda for macOS: `build/Calinda-<version>-arm64.dmg`, with Calinda.app
# and a link to /Applications to drag it to, as any application distributed outside the
# App Store.
#
#   macos/package.sh            builds the application (build.sh --test), then the image
#   macos/package.sh --no-build the image of the application already in build/
#
# The signature is ad hoc: the image opens without a warning on the Mac that built it, and
# Gatekeeper refuses it on another one. Distribution needs a Developer ID certificate and the
# notarization of the image: `codesign --sign "Developer ID …"` on the
# application here, then `xcrun notarytool submit` and `xcrun stapler staple` on the image.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

if [ "${1:-}" != "--no-build" ]; then
    ./build.sh --test
fi

app=build/Calinda.app
[ -d "$app" ] || { echo "no $app: run macos/build.sh first" >&2; exit 1; }
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")
architecture=$(lipo -archs "$app/Contents/MacOS/Calinda" | tr ' ' '-')
image=build/Calinda-$version-$architecture.dmg

echo "== disk image"
codesign --verify --deep --strict "$app"
staging=build/dmg
rm -rf "$staging" "$image"
mkdir -p "$staging"
# ditto keeps the signature and the extended attributes of the bundle.
ditto "$app" "$staging/Calinda.app"
ln -s /Applications "$staging/Applications"
hdiutil create -quiet -volname "Calinda $version" -srcfolder "$staging" -fs HFS+ \
    -format UDZO -imagekey zlib-level=9 "$image"
rm -rf "$staging"
hdiutil verify -quiet "$image"

echo "== done: $here/$image"
du -h "$image" | awk '{ print "   size: " $1 }'
