#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 René Onier
#
# Builds Calinda.app on a Mac, from the bridge to the signed bundle:
#
#   macos/build.sh            release build, ad hoc signature
#   macos/build.sh --test     the same, after the format, the lints and the unit tests of the bridge
#
# Needs Xcode (swift, xcodebuild, codesign) and a Rust toolchain for the host; nothing else.
# The steps, each of which can be run by hand:
#   1. the bridge as a static library (cargo, target aarch64-apple-darwin);
#   2. its Swift bindings, generated from the library by the uniffi of the workspace;
#   3. an XCFramework of the library and its C header, which the Swift package links;
#   4. the Swift package (the application and the trial tool `calinda-essai`);
#   5. the bundle, its icon, the ad hoc signature.
# Output: macos/build/Calinda.app and macos/build/calinda-essai.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
cd "$here"

target=aarch64-apple-darwin
# MACOSX_DEPLOYMENT_TARGET is left alone on purpose: set to the 14.0 of the Swift package,
# it makes rustc 1.96 unable to load the proc-macros it has just built ("can't find crate").
# The Rust objects keep the default of the target (macOS 11), which links into a newer one;
# the C objects of the vendored OpenSSL would take the version of the SDK, hence this flag.
deployment=14.0
export CFLAGS_aarch64_apple_darwin="-mmacosx-version-min=$deployment"
bundle_id=io.github.f3nr1l.Calinda
version=$(sed -n "s/^ *version: *'\([^']*\)'.*/\1/p" ../meson.build | head -n 1)
[ -n "$version" ] || { echo "version not found in meson.build" >&2; exit 1; }

if [ "${1:-}" = "--test" ]; then
    # The lints of the Linux CI do not reach this workspace: the same checks here.
    echo "== format and lints of the bridge"
    cargo fmt --all --check
    cargo clippy --all-targets -- -D warnings
    echo "== unit tests of the bridge"
    cargo test -p calinda-bridge
fi

echo "== 1. bridge (static library, $target)"
cargo build --release -p calinda-bridge --target "$target"
library=target/$target/release/libcalinda_bridge.a

echo "== 2. Swift bindings"
generated=app/Sources/CalindaBridge/Generated
headers=build/headers
rm -rf "$generated" "$headers"
mkdir -p "$generated" "$headers"
cargo run --quiet --release -p calinda-bindgen --bin uniffi-bindgen-swift -- \
    "$library" "$generated" --swift-sources
cargo run --quiet --release -p calinda-bindgen --bin uniffi-bindgen-swift -- \
    "$library" "$headers" --headers --modulemap \
    --module-name CalindaBridgeFFI --modulemap-filename module.modulemap

echo "== 3. XCFramework"
framework=app/Frameworks/CalindaBridgeFFI.xcframework
rm -rf "$framework"
xcodebuild -create-xcframework -library "$library" -headers "$headers" \
    -output "$framework" >/dev/null

echo "== 4. Swift package"
swift build --package-path app -c release
products=$(swift build --package-path app -c release --show-bin-path)

echo "== 5. bundle"
app=build/Calinda.app
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$products/Calinda" "$app/Contents/MacOS/Calinda"
cp "$products/calinda-essai" build/calinda-essai
strip -x "$app/Contents/MacOS/Calinda"
sed -e "s/@VERSION@/$version/g" -e "s/@BUNDLE_ID@/$bundle_id/g" app/Info.plist.in \
    > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist" >/dev/null

# The icon as an .icns, from `app/Resources/Calinda-1024.png`: the icon of the Linux
# application (data/icons/…/$bundle_id.svg) rendered at 824 px by Inkscape and centred on a
# transparent canvas of 1024 px, the margin macOS expects. Quick Look, used before, drew the
# SVG at its own 128 px in a corner of the canvas.
icon_source=app/Resources/Calinda-1024.png
iconset=build/Calinda.iconset
rm -rf "$iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
    double=$((size * 2))
    sips -z "$size" "$size" "$icon_source" --out "$iconset/icon_${size}x${size}.png" >/dev/null
    sips -z "$double" "$double" "$icon_source" \
        --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Calinda.icns"
rm -rf "$iconset"

codesign --force --sign - --identifier "$bundle_id" "$app"
codesign --verify --strict "$app"

echo "== done: $here/$app"
echo "   libraries outside of the system:"
otool -L "$app/Contents/MacOS/Calinda" | tail -n +2 \
    | grep -v -e '^[[:space:]]*/usr/lib/' -e '^[[:space:]]*/System/Library/' \
    || echo "   none"
