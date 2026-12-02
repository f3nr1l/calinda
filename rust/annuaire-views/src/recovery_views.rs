// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Find BitLocker Recovery Password » without its widgets (J9.5, ADR 0025), as the tool of
//! ADUC: the first eight characters of the password ID that the recovery screen shows, looked
//! for in the whole domain, on the DC (never the local copy). Each result names its computer;
//! the password itself is shown by the interface only on demand.

use annuaire_core::bitlocker::{self, Recovery};
use annuaire_core::cache::Source;
use annuaire_core::search::SearchError;

use crate::errors;
use crate::i18n::{fill, tr, tr_n};

/// The texts of the dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Texts {
    pub title: String,
    /// What to type, above the entry.
    pub description: String,
    /// Title of the entry.
    pub entry: String,
}

pub fn texts() -> Texts {
    Texts {
        title: tr("Find BitLocker Recovery Password"),
        description: tr(
            "Type the first eight characters of the password ID shown by the BitLocker recovery screen of the computer.",
        ),
        entry: tr("Password ID (first eight characters)"),
    }
}

/// The eight characters to look for in what was typed, or why nothing is searched.
pub fn prefix(typed: &str) -> Result<String, String> {
    bitlocker::prefix(typed).ok_or_else(|| {
        tr("The password ID begins with eight hexadecimal characters (0 to 9, A to F).")
    })
}

/// What a search shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The directory could not be searched: why, in plain text.
    Error(String),
    /// Nothing found: this sentence.
    None(String),
    /// The passwords found, under this heading.
    Passwords {
        heading: String,
        passwords: Vec<Recovery>,
    },
}

/// The recovery passwords of the domain whose identifier begins with `prefix` (from
/// [`prefix`]), read on the DC. Blocking.
pub fn search(source: &dyn Source, prefix: &str) -> Found {
    let base = source.root().unwrap_or_default();
    found(
        bitlocker::search(&source.reader(&base), &base, prefix),
        &source.profile().domain,
    )
}

/// The result of a search in the domain `domain`, as shown.
pub fn found(result: Result<Vec<Recovery>, SearchError>, domain: &str) -> Found {
    match result {
        Err(error) => Found::Error(errors::search_problem(&error, domain).message),
        Ok(passwords) if passwords.is_empty() => Found::None(tr(
            "No recovery password of the domain has this ID, or your account cannot see it.",
        )),
        Ok(passwords) => Found::Passwords {
            heading: fill(
                &tr_n(
                    "{n} recovery password found",
                    "{n} recovery passwords found",
                    passwords.len() as u64,
                ),
                &[("n", &passwords.len().to_string())],
            ),
            passwords,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recovery(n: usize) -> Recovery {
        Recovery {
            dn: format!(
                "CN=2026-12-0{n}T08:00:00+01:00{{A1B2C3D4-0000-0000-0000-00000000000{n}}},CN=PC{n},DC=lab,DC=test"
            ),
            computer: format!("CN=PC{n},DC=lab,DC=test"),
            id: Some(format!("A1B2C3D4-0000-0000-0000-00000000000{n}")),
            volume: None,
            date: format!("2026-12-0{n}T08:00:00+01:00"),
            created: String::new(),
            password: None,
        }
    }

    #[test]
    fn identifier_typed() {
        assert_eq!(prefix(" {a1b2c3d4-0000 "), Ok("A1B2C3D4".to_owned()));
        assert_eq!(
            prefix("A1B2C3"),
            Err(
                "The password ID begins with eight hexadecimal characters (0 to 9, A to F).".into()
            )
        );
        assert!(prefix("A1B2C3DZ").is_err());
        assert_eq!(texts().title, "Find BitLocker Recovery Password");
    }

    #[test]
    fn results_of_a_search() {
        assert_eq!(
            found(Ok(Vec::new()), "lab.test"),
            Found::None(
                "No recovery password of the domain has this ID, or your account cannot see it."
                    .into()
            )
        );
        let Found::Passwords { heading, passwords } = found(Ok(vec![recovery(1)]), "lab.test")
        else {
            panic!("a password expected");
        };
        assert_eq!(heading, "1 recovery password found");
        assert_eq!(passwords.len(), 1);
        assert!(matches!(
            found(Ok(vec![recovery(1), recovery(2)]), "lab.test"),
            Found::Passwords { heading, .. } if heading == "2 recovery passwords found"
        ));
    }
}
