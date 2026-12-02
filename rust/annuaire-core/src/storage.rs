// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Local copy of a domain (JC, `annuaire.core.stockage`): where it lives and how it is
//! erased (R4.2). The SQLite store itself comes with R4.4.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Name of the application's directory under each XDG base (cache, state, data).
#[cfg(not(target_os = "macos"))]
pub const APP_DIR: &str = "calinda";
/// Name of the application's directory under each base: `~/Library/Caches/Calinda` and
/// `~/Library/Application Support/Calinda` by default.
#[cfg(target_os = "macos")]
pub const APP_DIR: &str = "Calinda";

/// Defaults of the three bases under the home directory. macOS has no XDG tradition: the
/// cache goes to `~/Library/Caches`, state and data both to `~/Library/Application Support`
/// (their files have different names). The XDG variables still win when they are set.
#[cfg(not(target_os = "macos"))]
const DEFAULTS: [&str; 3] = [".cache", ".local/state", ".local/share"];
#[cfg(target_os = "macos")]
const DEFAULTS: [&str; 3] = [
    "Library/Caches",
    "Library/Application Support",
    "Library/Application Support",
];

/// `value`, or `home/<default>` when it is unset or empty (XDG Base Directory).
fn base(value: Option<OsString>, home: Option<OsString>, default: &str) -> PathBuf {
    value
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.map_or_else(PathBuf::new, PathBuf::from).join(default))
}

fn xdg_home(var: &str, default: &str) -> PathBuf {
    base(std::env::var_os(var), std::env::var_os("HOME"), default)
}

/// `$XDG_CACHE_HOME`, or `~/.cache` (macOS: `~/Library/Caches`). Under Flatpak, it already
/// belongs to the application.
pub fn cache_home() -> PathBuf {
    let [cache, _, _] = DEFAULTS;
    xdg_home("XDG_CACHE_HOME", cache)
}

/// `$XDG_STATE_HOME`, or `~/.local/state` (macOS: `~/Library/Application Support`).
pub fn state_home() -> PathBuf {
    let [_, state, _] = DEFAULTS;
    xdg_home("XDG_STATE_HOME", state)
}

/// `$XDG_DATA_HOME`, or `~/.local/share` (macOS: `~/Library/Application Support`).
pub fn data_home() -> PathBuf {
    let [_, _, data] = DEFAULTS;
    xdg_home("XDG_DATA_HOME", data)
}

/// `$XDG_CACHE_HOME/calinda` (`~/.cache/calinda` by default).
pub fn cache_dir() -> PathBuf {
    cache_home().join(APP_DIR)
}

/// One file per domain profile (the domain is a DNS name checked by the profile).
pub fn cache_path(domain: &str, dir: Option<&Path>) -> PathBuf {
    dir.map_or_else(cache_dir, Path::to_path_buf)
        .join(format!("{domain}.sqlite"))
}

fn files(path: &Path) -> [PathBuf; 4] {
    let with = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    [
        path.to_path_buf(),
        with("-wal"),
        with("-shm"),
        with("-journal"),
    ]
}

/// Erases the copy (base, WAL journal, shared memory); true if there was something.
pub fn erase(path: &Path) -> std::io::Result<bool> {
    let mut found = false;
    for file in files(path) {
        match std::fs::remove_file(&file) {
            Ok(()) => found = true,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bases() {
        let home = || Some(OsString::from("/home/u"));
        let [cache, state, _] = DEFAULTS;
        assert_eq!(
            base(Some("/x/cache".into()), home(), cache),
            PathBuf::from("/x/cache")
        );
        // Unset or empty: under the home directory, where the platform expects it.
        let [in_cache, in_state] = if cfg!(target_os = "macos") {
            [
                "/home/u/Library/Caches",
                "/home/u/Library/Application Support",
            ]
        } else {
            ["/home/u/.cache", "/home/u/.local/state"]
        };
        assert_eq!(base(None, home(), cache), PathBuf::from(in_cache));
        assert_eq!(
            base(Some(OsString::new()), home(), state),
            PathBuf::from(in_state)
        );
    }

    #[test]
    fn erase_a_copy() {
        let dir = std::env::temp_dir().join(format!("annuaire-storage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = cache_path("lab.test", Some(&dir));
        assert_eq!(path, dir.join("lab.test.sqlite"));
        assert!(!erase(&path).unwrap());
        std::fs::write(&path, b"x").unwrap();
        std::fs::write(dir.join("lab.test.sqlite-wal"), b"x").unwrap();
        assert!(erase(&path).unwrap());
        assert!(!path.exists() && !dir.join("lab.test.sqlite-wal").exists());
        std::fs::remove_dir(&dir).unwrap();
    }
}
