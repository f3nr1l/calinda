// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The domain profiles of the macOS application: a JSON file under the data directory of
//! the application (`~/Library/Application Support/Calinda/profiles.json`), in the serialized
//! form of the core (`Profile::to_fields`), the one GSettings holds on Linux.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use annuaire_core::profile::{Field, Profile, ProfileError};
use annuaire_core::storage;
use serde_json::{Map, Value};

const FILE: &str = "profiles.json";
/// Version of the file, for the day its form changes.
const VERSION: u64 = 1;

/// Why the profiles could not be read or written.
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    /// The file is not what this module writes.
    Format(String),
    Profile(ProfileError),
    /// Another profile already has this domain.
    Duplicate(String),
}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

/// The profiles file.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    path: PathBuf,
}

impl ProfileStore {
    /// The file of the application.
    pub fn system() -> Self {
        Self::at(storage::data_home().join(storage::APP_DIR).join(FILE))
    }

    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The profiles, sorted by domain; none if the file does not exist yet.
    pub fn load(&self) -> Result<Vec<Profile>, StoreError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let format = |what: &str| StoreError::Format(format!("{}: {what}", self.path.display()));
        let document: Value = serde_json::from_str(&text).map_err(|e| format(&e.to_string()))?;
        let list = document
            .get("profiles")
            .and_then(Value::as_array)
            .ok_or_else(|| format("no list of profiles"))?;
        let mut profiles = Vec::with_capacity(list.len());
        for item in list {
            let object = item
                .as_object()
                .ok_or_else(|| format("a profile is not an object"))?;
            let mut fields = BTreeMap::new();
            for (key, value) in object {
                let field = match value {
                    Value::String(text) => Field::Text(text.clone()),
                    Value::Bool(flag) => Field::Bool(*flag),
                    // Written by a later version: unknown, as an unknown key is.
                    _ => continue,
                };
                fields.insert(key.clone(), field);
            }
            profiles.push(Profile::from_fields(&fields).map_err(StoreError::Profile)?);
        }
        profiles.sort_by(|a, b| a.domain.cmp(&b.domain));
        Ok(profiles)
    }

    /// Writes the whole list; the file is replaced at once (a write that stops halfway
    /// leaves the previous one).
    fn store(&self, profiles: &[Profile]) -> Result<(), StoreError> {
        let list: Vec<Value> = profiles
            .iter()
            .map(|profile| {
                let fields: Map<String, Value> = profile
                    .to_fields()
                    .into_iter()
                    .map(|(key, field)| {
                        let value = match field {
                            Field::Text(text) => Value::String(text),
                            Field::Bool(flag) => Value::Bool(flag),
                        };
                        (key, value)
                    })
                    .collect();
                Value::Object(fields)
            })
            .collect();
        let mut document = Map::new();
        document.insert("version".into(), Value::from(VERSION));
        document.insert("profiles".into(), Value::Array(list));
        let mut text = serde_json::to_string_pretty(&Value::Object(document))
            .map_err(|e| StoreError::Format(e.to_string()))?;
        text.push('\n');
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut temporary = self.path.clone().into_os_string();
        temporary.push(".tmp");
        std::fs::write(&temporary, text)?;
        std::fs::rename(&temporary, &self.path)?;
        Ok(())
    }

    pub fn find(&self, domain: &str) -> Result<Option<Profile>, StoreError> {
        Ok(self.load()?.into_iter().find(|p| p.domain == domain))
    }

    /// Adds `profile`, or replaces the one of the domain `original` (which may change its
    /// domain). A domain has one profile.
    pub fn save(&self, original: Option<&str>, profile: Profile) -> Result<(), StoreError> {
        profile.validate().map_err(StoreError::Profile)?;
        let mut profiles = self.load()?;
        if original != Some(profile.domain.as_str())
            && profiles.iter().any(|p| p.domain == profile.domain)
        {
            return Err(StoreError::Duplicate(profile.domain));
        }
        profiles.retain(|p| Some(p.domain.as_str()) != original);
        profiles.push(profile);
        profiles.sort_by(|a, b| a.domain.cmp(&b.domain));
        self.store(&profiles)
    }

    /// Removes the profile of `domain`; true if there was one.
    pub fn delete(&self, domain: &str) -> Result<bool, StoreError> {
        let mut profiles = self.load()?;
        let before = profiles.len();
        profiles.retain(|p| p.domain != domain);
        if profiles.len() == before {
            return Ok(false);
        }
        self.store(&profiles)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::profile::Mode;

    use super::*;

    fn store(name: &str) -> (ProfileStore, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("calinda-bridge-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (ProfileStore::at(dir.join("Calinda").join(FILE)), dir)
    }

    #[test]
    fn round_trip() {
        let (store, dir) = store("round-trip");
        assert!(store.load().unwrap().is_empty());
        let mut win = Profile::new("win.test");
        win.preferred_dc = Some("wdc1.win.test".into());
        win.mode = Mode::Ldaps;
        win.ca = Some(PathBuf::from("/Users/x/ca.pem"));
        win.read_only = false;
        store.save(None, win.clone()).unwrap();
        store.save(None, Profile::new("lab.test")).unwrap();
        // Sorted by domain, every field back.
        assert_eq!(
            store.load().unwrap(),
            [Profile::new("lab.test"), win.clone()]
        );
        assert_eq!(store.find("win.test").unwrap(), Some(win));
        assert_eq!(store.find("other.test").unwrap(), None);
        // The file is the serialized form of the core, readable by hand.
        let text = std::fs::read_to_string(store.path()).unwrap();
        assert!(text.contains("\"domaine\": \"lab.test\""), "{text}");
        assert!(text.contains("\"lecture-seule\": true"), "{text}");
        assert!(!dir.join("Calinda").join("profiles.json.tmp").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn edit_and_delete() {
        let (store, dir) = store("edit");
        store.save(None, Profile::new("lab.test")).unwrap();
        store.save(None, Profile::new("win.test")).unwrap();
        // A second profile for a domain is refused, on creation and on rename.
        assert!(matches!(
            store.save(None, Profile::new("lab.test")),
            Err(StoreError::Duplicate(d)) if d == "lab.test"
        ));
        assert!(matches!(
            store.save(Some("win.test"), Profile::new("lab.test")),
            Err(StoreError::Duplicate(_))
        ));
        // Edited in place, then renamed.
        let mut lab = Profile::new("lab.test");
        lab.preferred_dc = Some("dc2.lab.test".into());
        store.save(Some("lab.test"), lab.clone()).unwrap();
        assert_eq!(store.find("lab.test").unwrap(), Some(lab));
        store
            .save(Some("win.test"), Profile::new("corp.test"))
            .unwrap();
        let domains: Vec<String> = store
            .load()
            .unwrap()
            .into_iter()
            .map(|p| p.domain)
            .collect();
        assert_eq!(domains, ["corp.test", "lab.test"]);
        // An invalid profile never reaches the file.
        assert!(matches!(
            store.save(None, Profile::new("Not A Name")),
            Err(StoreError::Profile(ProfileError::InvalidDomain(_)))
        ));
        assert!(store.delete("corp.test").unwrap());
        assert!(!store.delete("corp.test").unwrap());
        assert_eq!(store.load().unwrap().len(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unreadable_file() {
        let (store, dir) = store("unreadable");
        std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
        std::fs::write(store.path(), "{ not json").unwrap();
        assert!(matches!(store.load(), Err(StoreError::Format(_))));
        std::fs::write(store.path(), r#"{"profiles": [{"domaine": 3}]}"#).unwrap();
        assert!(matches!(
            store.load(),
            Err(StoreError::Profile(ProfileError::NoDomain))
        ));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
