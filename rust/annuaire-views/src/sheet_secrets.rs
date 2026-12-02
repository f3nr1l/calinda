// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Secrets of a computer in its sheet (ADR 0025), without a toolkit: the « LAPS » tab (J9.4)
//! and the « BitLocker » tab (J9.5, recovery passwords under the computer). They are read on
//! the DC at the first showing of the tab (`Source::reader`, never the local copy), once per
//! reading of the sheet ([`Secrets`]), and forgotten when the sheet is read again or closed.
//!
//! A tab is a list of groups ([`SecretGroup`]) of rows; a row that carries a secret
//! ([`SecretLine::Secret`]) is shown masked ([`HIDDEN`]) until the user asks, and copied with
//! the clipboard emptied after [`CLIPBOARD_SECONDS`] if it still holds it
//! ([`clipboard_still_holds`]). The interface never puts a secret in a log, a journal or a
//! toast. « Expire now » is a changeset of the common path ([`expire_changeset`]).

use annuaire_core::bitlocker::{self, Recovery};
use annuaire_core::cache::Source;
use annuaire_core::changes::Changeset;
use annuaire_core::connection::Failure;
use annuaire_core::laps::{self, Managed, Reading, Schema, Secret, State};
use annuaire_core::search::SearchError;
use annuaire_core::source::name_from_dn;

use crate::account_views;
use crate::errors;
use crate::i18n::{fill, tr};
use crate::sheet_views as sv;

/// Seconds the clipboard keeps a secret copied.
pub const CLIPBOARD_SECONDS: u32 = 30;

/// What a row shows in place of a secret until « Show ».
pub const HIDDEN: &str = "••••••••••••";

/// What the secret tabs read. The generation is the one of the reading of the sheet: a tab
/// reads once per generation.
#[derive(Debug, Default)]
pub struct Secrets {
    /// LAPS read for this generation of the sheet (None: not read yet).
    pub laps: Option<u64>,
    pub reading: Option<Reading>,
    /// BitLocker read for this generation of the sheet.
    pub bitlocker: Option<u64>,
}

impl Secrets {
    /// Forgets the secrets read: the sheet is read again or closed.
    pub fn forget(&mut self) {
        self.laps = None;
        self.reading = None;
        self.bitlocker = None;
    }

    /// The « LAPS » tab is shown: true if it must be read ([`read_laps`]), once per
    /// generation of the sheet (`again`: after « Expire now »). What was read before is
    /// forgotten.
    pub fn laps_due(&mut self, generation: u64, again: bool) -> bool {
        if !again && self.laps == Some(generation) {
            return false;
        }
        self.reading = None;
        self.laps = Some(generation);
        true
    }

    /// The « BitLocker » tab is shown: true if it must be read ([`read_bitlocker`]).
    pub fn bitlocker_due(&mut self, generation: u64) -> bool {
        if self.bitlocker == Some(generation) {
            return false;
        }
        self.bitlocker = Some(generation);
        true
    }

    /// Keeps what LAPS answered and gives the groups to show; None when the object has
    /// nothing of LAPS to say (not a computer of the directory any more).
    pub fn laps_read(
        &mut self,
        read: Result<Option<Reading>, Failure>,
        domain: &str,
        read_only: bool,
    ) -> Option<Vec<SecretGroup>> {
        let reading = match read {
            Ok(Some(reading)) => reading,
            Ok(None) => return None,
            Err(failure) => {
                return Some(vec![SecretGroup {
                    title: Some(tr("LAPS")),
                    description: Some(errors::failure_problem(&failure, domain).message),
                    ..SecretGroup::default()
                }]);
            }
        };
        let groups = laps_groups(&reading, read_only);
        self.reading = Some(reading);
        Some(groups)
    }
}

/// A row of a group of a secret tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretLine {
    /// A value shown as is.
    Value { title: String, value: String },
    /// A secret: masked until « Show », with « Copy ».
    Secret { title: String, secret: Secret },
}

/// A group of rows of a secret tab.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SecretGroup {
    pub title: Option<String>,
    /// Plain text; an interface that reads markup escapes it.
    pub description: Option<String>,
    pub lines: Vec<SecretLine>,
    /// « Expire Now… » is offered for this schema.
    pub expire: Option<Schema>,
}

fn value(title: String, value: &str) -> SecretLine {
    SecretLine::Value {
        title,
        value: value.to_owned(),
    }
}

fn schema_title(schema: Schema) -> String {
    match schema {
        Schema::Windows => tr("Windows LAPS"),
        Schema::Legacy => tr("Microsoft LAPS (legacy)"),
    }
}

/// What the tab says of a state that is not a password read.
pub fn state_text(managed: &Managed) -> Option<String> {
    match &managed.state {
        State::Readable => None,
        State::Encrypted => Some(tr(
            "The password is kept encrypted (msLAPS-EncryptedPassword) and could not be read: your account may not be allowed to decrypt it, or the domain does not serve the key distribution service.",
        )),
        State::Refused => Some(fill(
            &tr(
                "Your account is not allowed to read this password: {attribut} is a confidential attribute, read only with the “All extended rights” (control access) permission on it.",
            ),
            &[("attribut", managed.schema.password_attribute())],
        )),
        State::Malformed(_) => Some(tr("The value of msLAPS-Password cannot be read.")),
    }
}

/// What LAPS keeps on the computer. Blocking.
pub fn read_laps(source: &dyn Source, dn: &str) -> Result<Option<Reading>, Failure> {
    laps::read(&source.reader(dn), dn)
}

/// The recovery passwords under the computer. Blocking.
pub fn read_bitlocker(source: &dyn Source, dn: &str) -> Result<Vec<Recovery>, SearchError> {
    bitlocker::under(&source.reader(dn), dn)
}

/// The group shown while LAPS is read.
pub fn reading_text() -> String {
    tr("Reading…")
}

/// The groups of the « LAPS » tab for what was read.
pub fn laps_groups(reading: &Reading, read_only: bool) -> Vec<SecretGroup> {
    let mut groups = Vec::new();
    if reading.managed.is_empty() {
        groups.push(SecretGroup {
            title: Some(tr("LAPS")),
            description: Some(tr(
                "No local administrator password of this computer is kept in the directory by LAPS, or its expiration date cannot be read with your account.",
            )),
            ..SecretGroup::default()
        });
    }
    for managed in &reading.managed {
        let mut lines = Vec::new();
        if let Some(account) = &managed.account {
            lines.push(value(tr("Managed account"), account));
        }
        if let Some(password) = &managed.password {
            lines.push(SecretLine::Secret {
                title: tr("Password"),
                secret: password.clone(),
            });
        }
        if managed.updated.is_some() {
            lines.push(value(tr("Updated"), &sv::nttime_text(managed.updated)));
        }
        lines.push(value(tr("Expires"), &sv::nttime_text(managed.expiration)));
        groups.push(SecretGroup {
            title: Some(schema_title(managed.schema)),
            description: state_text(managed),
            lines,
            expire: (!read_only && !managed.expiration_values.is_empty()).then_some(managed.schema),
        });
    }
    if reading.encrypted_extra {
        groups.push(SecretGroup {
            description: Some(tr(
                "An encrypted history or directory services restore mode password is kept too: readable in a later version.",
            )),
            ..SecretGroup::default()
        });
    }
    groups
}

/// The label and the tooltip of « Expire Now… ».
pub fn expire_button() -> (String, String) {
    (
        tr("Expire Now…"),
        tr("The computer changes its password at its next policy processing"),
    )
}

/// « Expire now »: the expiration date set to now, for the preview; the error is the text to
/// show.
pub fn expire_changeset(reading: &Reading, schema: Schema) -> Result<Changeset, String> {
    match laps::expire_now(reading, schema, laps::now()) {
        Ok(mut changeset) => {
            changeset.remarks.push(tr(
                "The computer changes its password at its next processing of the LAPS policy (every hour, or Invoke-LapsPolicyProcessing). The password is not written by Calinda.",
            ));
            Ok(changeset)
        }
        Err(e) => Err(account_views::action_error(&e)),
    }
}

/// One recovery password: its identifier, its date, the password on demand (`computer`: name
/// the computer too, for the search of the window).
pub fn recovery_group(recovery: &Recovery, computer: bool) -> SecretGroup {
    let id = recovery.id.clone().unwrap_or_else(|| "—".to_owned());
    let mut group = SecretGroup {
        title: Some(fill(&tr("Password ID {id}"), &[("id", &id)])),
        ..SecretGroup::default()
    };
    if computer {
        group
            .lines
            .push(value(tr("Computer"), &name_from_dn(&recovery.computer)));
    }
    group.lines.push(value(
        tr("Backed up"),
        if recovery.date.is_empty() {
            &recovery.created
        } else {
            &recovery.date
        },
    ));
    if let Some(volume) = &recovery.volume {
        group.lines.push(value(tr("Volume"), volume));
    }
    match &recovery.password {
        Some(password) => group.lines.push(SecretLine::Secret {
            title: tr("Recovery password"),
            secret: password.clone(),
        }),
        None => {
            group.description = Some(tr(
                "Your account is not allowed to read this recovery password: msFVE-RecoveryPassword is a confidential attribute.",
            ));
        }
    }
    group
}

/// The groups of the « BitLocker » tab for what was read.
pub fn bitlocker_groups(
    read: Result<Vec<Recovery>, SearchError>,
    domain: &str,
) -> Vec<SecretGroup> {
    match read {
        Err(error) => vec![SecretGroup {
            title: Some(tr("BitLocker")),
            description: Some(errors::search_problem(&error, domain).message),
            ..SecretGroup::default()
        }],
        Ok(found) if found.is_empty() => vec![SecretGroup {
            title: Some(tr("BitLocker")),
            description: Some(tr(
                "No BitLocker recovery password of this computer is in the directory, or your account cannot see them.",
            )),
            ..SecretGroup::default()
        }],
        Ok(found) => found.iter().map(|r| recovery_group(r, false)).collect(),
    }
}

/// The tooltips of the button that shows or hides a secret.
pub fn show_label(shown: bool) -> String {
    if shown { tr("Hide") } else { tr("Show") }
}

pub fn copy_label() -> String {
    tr("Copy")
}

/// What the sheet says once a secret is copied.
pub fn copied_text() -> String {
    fill(
        &tr("Copied. The clipboard is emptied in {n} seconds."),
        &[("n", &CLIPBOARD_SECONDS.to_string())],
    )
}

/// After [`CLIPBOARD_SECONDS`]: the clipboard is emptied only if it still holds the secret
/// copied (`text`: what it holds now).
pub fn clipboard_still_holds(text: Option<&str>, copied: &Secret) -> bool {
    text.is_some_and(|t| t == copied.reveal())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use annuaire_core::changes::Read;

    use super::*;

    fn managed(schema: Schema, state: State) -> Managed {
        Managed {
            schema,
            state,
            account: Some("Administrateur".to_owned()),
            password: Some(Secret::new("s3cret".to_owned())),
            updated: None,
            expiration: None,
            expiration_values: vec![b"1".to_vec()],
        }
    }

    fn reading(managed: Vec<Managed>, encrypted_extra: bool) -> Reading {
        Reading {
            dn: "CN=PC1,DC=lab,DC=test".to_owned(),
            managed,
            encrypted_extra,
            read: Read {
                dc: "dc1".into(),
                usn: 1,
            },
        }
    }

    #[test]
    fn tabs_read_once_per_generation() {
        let mut secrets = Secrets::default();
        assert!(secrets.laps_due(1, false));
        assert!(!secrets.laps_due(1, false));
        // After « Expire now »: read again, what was read is forgotten first.
        secrets.reading = Some(reading(Vec::new(), false));
        assert!(secrets.laps_due(1, true));
        assert!(secrets.reading.is_none());
        assert!(secrets.laps_due(2, false));
        assert!(secrets.bitlocker_due(2));
        assert!(!secrets.bitlocker_due(2));
        secrets.forget();
        assert!(secrets.bitlocker_due(2) && secrets.laps_due(2, false));
    }

    #[test]
    fn laps_groups_mask_the_password() {
        let read = reading(
            vec![
                managed(Schema::Windows, State::Readable),
                Managed {
                    password: None,
                    account: None,
                    expiration_values: Vec::new(),
                    ..managed(Schema::Legacy, State::Refused)
                },
            ],
            true,
        );
        let mut secrets = Secrets::default();
        let groups = secrets
            .laps_read(Ok(Some(read.clone())), "lab.test", false)
            .unwrap();
        assert_eq!(secrets.reading.as_ref(), Some(&read));
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].title.as_deref(), Some("Windows LAPS"));
        assert_eq!(groups[0].description, None);
        assert_eq!(groups[0].expire, Some(Schema::Windows));
        // The secret is a line of its own: nothing else of the view carries its text.
        assert!(matches!(
            &groups[0].lines[1],
            SecretLine::Secret { title, secret } if title == "Password" && secret.reveal() == "s3cret"
        ));
        assert!(!format!("{groups:?}").contains("s3cret"));
        assert_eq!(
            groups[0].lines[0],
            SecretLine::Value {
                title: "Managed account".to_owned(),
                value: "Administrateur".to_owned()
            }
        );
        // No date of update: no row for it; the expiration is always there.
        assert_eq!(groups[0].lines.len(), 3);
        assert_eq!(groups[1].title.as_deref(), Some("Microsoft LAPS (legacy)"));
        assert!(
            groups[1]
                .description
                .as_deref()
                .is_some_and(|d| d.contains("ms-Mcs-AdmPwd is a confidential attribute"))
        );
        // Without the values of the expiration attribute, nothing to expire.
        assert_eq!(groups[1].expire, None);
        assert_eq!(groups[2].title, None);
        assert!(groups[2].lines.is_empty());

        // A read-only profile does not offer « Expire Now… ».
        assert_eq!(laps_groups(&read, true)[0].expire, None);
        // Not managed: one group that says so.
        let none = laps_groups(&reading(Vec::new(), false), false);
        assert_eq!(none.len(), 1);
        assert_eq!(none[0].title.as_deref(), Some("LAPS"));
        // Nothing to say: the tab stays empty and nothing is kept.
        let mut secrets = Secrets::default();
        assert_eq!(secrets.laps_read(Ok(None), "lab.test", false), None);
        assert!(secrets.reading.is_none());
    }

    #[test]
    fn states_that_are_not_a_password() {
        assert_eq!(state_text(&managed(Schema::Windows, State::Readable)), None);
        assert!(
            state_text(&managed(Schema::Windows, State::Encrypted))
                .unwrap()
                .contains("msLAPS-EncryptedPassword")
        );
        assert!(
            state_text(&managed(Schema::Windows, State::Refused))
                .unwrap()
                .contains("msLAPS-Password is a confidential attribute")
        );
        assert_eq!(
            state_text(&managed(Schema::Windows, State::Malformed("x".to_owned()))).as_deref(),
            Some("The value of msLAPS-Password cannot be read.")
        );
    }

    fn recovery(password: Option<&str>) -> Recovery {
        Recovery {
            dn: "CN=2026-10-28T10:00:00-04:00{A},CN=PC1,DC=lab,DC=test".to_owned(),
            computer: "CN=PC1,DC=lab,DC=test".to_owned(),
            id: Some("ABCD".to_owned()),
            volume: None,
            date: String::new(),
            created: "20261028140000.0Z".to_owned(),
            password: password.map(|p| Secret::new(p.to_owned())),
        }
    }

    #[test]
    fn recovery_passwords() {
        let group = recovery_group(&recovery(Some("111111-222222")), true);
        assert_eq!(group.title.as_deref(), Some("Password ID ABCD"));
        assert_eq!(
            group.lines[0],
            SecretLine::Value {
                title: "Computer".to_owned(),
                value: "PC1".to_owned()
            }
        );
        // Without a date in the name, whenCreated.
        assert_eq!(
            group.lines[1],
            SecretLine::Value {
                title: "Backed up".to_owned(),
                value: "20261028140000.0Z".to_owned()
            }
        );
        assert!(
            matches!(&group.lines[2], SecretLine::Secret { title, .. } if title == "Recovery password")
        );
        assert_eq!(group.description, None);

        // Refused to the account: no secret row, and the group says why.
        let refused = recovery_group(&recovery(None), false);
        assert_eq!(refused.lines.len(), 1);
        assert!(refused.description.is_some());

        let none = bitlocker_groups(Ok(Vec::new()), "lab.test");
        assert_eq!(none.len(), 1);
        assert_eq!(none[0].title.as_deref(), Some("BitLocker"));
        assert!(none[0].lines.is_empty());
        let found = bitlocker_groups(Ok(vec![recovery(Some("x")), recovery(None)]), "lab.test");
        assert_eq!(found.len(), 2);
        // In the sheet of the computer, the computer is not named again.
        assert!(
            matches!(&found[0].lines[0], SecretLine::Value { title, .. } if title == "Backed up")
        );
    }

    #[test]
    fn clipboard_and_labels() {
        let secret = Secret::new("s3cret".to_owned());
        assert!(clipboard_still_holds(Some("s3cret"), &secret));
        // Something else was copied meanwhile, or the clipboard is empty: left alone.
        assert!(!clipboard_still_holds(Some("other"), &secret));
        assert!(!clipboard_still_holds(None, &secret));
        assert_eq!(
            copied_text(),
            "Copied. The clipboard is emptied in 30 seconds."
        );
        assert_eq!(show_label(false), "Show");
        assert_eq!(show_label(true), "Hide");
        assert_eq!(copy_label(), "Copy");
        assert_eq!(expire_button().0, "Expire Now…");
        assert_eq!(reading_text(), "Reading…");
        assert_eq!(HIDDEN.chars().count(), 12);
    }
}
