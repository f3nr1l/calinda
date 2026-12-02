// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The Swift binding generator of uniffi, at the version the bridge is built with: it reads
//! the interface from the compiled library (`macos/build.sh`).

fn main() {
    uniffi::uniffi_bindgen_swift()
}
