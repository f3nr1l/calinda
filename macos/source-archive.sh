#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 René Onier
#
# The source archive of Calinda for macOS, the counterpart of a source RPM:
# `build/calinda-<version>-macos-source.tar.xz`, from which the application builds on a Mac
# with no network access.
#
#   macos/source-archive.sh
#
# It reads the tree it sits in, not git: what is on disk is what goes in. The archive holds
# one directory, `calinda-<version>/`, with
#   - the sources the macOS build reads: macos/, rust/ (with the patched crates of rust/vendor),
#     po/, data/icons, meson.build (the version), and COPYING, README.md, CHANGELOG.md, the
#     release notes and the user guides;
#   - the crates of the macOS workspace, copied into macos/vendor-cargo, and the
#     macos/.cargo/config.toml that puts that directory in place of crates.io (in the archive
#     only, never in the repository). With cargo-vendor-filterer (`cargo install
#     cargo-vendor-filterer`), only the crates of the two macOS targets are kept, those of
#     other platforms being emptied as in the archive of `meson dist`; without it, plain
#     `cargo vendor` copies the crates of every platform. Either way Cargo.lock is followed
#     as it is (--locked);
#   - BUILDING-macOS.md, made from macos/BUILDING-macOS.md.in.
# Build directories are left out. Making the archive needs cargo and the network (to fetch
# the crates); building from it needs neither the network nor git.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)

version=$(sed -n "s/^ *version: *'\([^']*\)'.*/\1/p" "$root/meson.build" | head -n 1)
[ -n "$version" ] || { echo "version not found in meson.build" >&2; exit 1; }
name=calinda-$version
archive=$here/build/$name-macos-source.tar.xz
staging=$here/build/source-archive
tree=$staging/$name

rm -rf "$staging" "$archive"
mkdir -p "$tree"
# No AppleDouble files (._*) from the tar of macOS.
COPYFILE_DISABLE=1
export COPYFILE_DISABLE

echo "== sources"
# What the build of the application never needs, wherever it is.
set -- --exclude .DS_Store --exclude ._* \
    --exclude macos/build --exclude macos/target --exclude macos/vendor-cargo \
    --exclude macos/.cargo --exclude macos/app/.build --exclude macos/app/.swiftpm \
    --exclude macos/app/Frameworks --exclude macos/app/Sources/CalindaBridge/Generated \
    --exclude rust/target --exclude rust/vendor-cargo
(
    cd "$root"
    # The release notes and the user guides that exist in this tree.
    docs=$(ls docs/notes-*.md docs/utilisation.md docs/utilisation.en.md 2>/dev/null || true)
    # shellcheck disable=SC2086
    tar -cf - "$@" macos rust po data/icons meson.build COPYING README.md CHANGELOG.md $docs
) | (cd "$tree" && tar -xf -)

mkdir -p "$tree/macos/.cargo"
(
    cd "$tree/macos"
    if cargo vendor-filterer --version >/dev/null 2>&1; then
        echo "== crates of the macOS workspace (cargo vendor-filterer, macOS targets only)"
        # cargo-vendor-filterer has no --locked: cargo metadata checks the lock first, and
        # the lock must come out unchanged. All the features, so that no optional crate of
        # the workspace is emptied.
        cargo metadata --locked --format-version 1 >/dev/null
        cp Cargo.lock "$staging/Cargo.lock.before"
        cargo vendor-filterer --all-features --versioned-dirs \
            --platform=aarch64-apple-darwin --platform=x86_64-apple-darwin \
            vendor-cargo >/dev/null
        cmp -s Cargo.lock "$staging/Cargo.lock.before" \
            || { echo "cargo vendor-filterer changed Cargo.lock" >&2; exit 1; }
        rm "$staging/Cargo.lock.before"
    else
        echo "== crates of the macOS workspace (cargo vendor, every platform:" \
            "cargo-vendor-filterer is not installed)"
        cargo vendor --locked --versioned-dirs --quiet vendor-cargo >/dev/null
    fi
)
# Relative paths in a Cargo configuration are relative to the directory that holds `.cargo`.
cat > "$tree/macos/.cargo/config.toml" <<'EOF'
# Written by macos/source-archive.sh: the crates of crates.io come from vendor-cargo, and
# nothing is fetched from the network.
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor-cargo"

[net]
offline = true
EOF

echo "== BUILDING-macOS.md"
sed "s/@VERSION@/$version/g" "$here/BUILDING-macOS.md.in" > "$tree/BUILDING-macOS.md"

echo "== archive"
# Owner and group neutral, no extended attributes: the archive says nothing of the machine
# that made it. bsdtar (macOS) and GNU tar spell this differently.
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
    neutral="--owner=0 --group=0 --numeric-owner --sort=name"
else
    neutral="--uid 0 --gid 0 --uname root --gname wheel --no-xattrs --no-acls --no-mac-metadata"
fi
# shellcheck disable=SC2086
tar -C "$staging" $neutral -cJf "$archive" "$name"
rm -rf "$staging"

echo "== done: $archive"
du -h "$archive" | awk '{ print "   size: " $1 }'
