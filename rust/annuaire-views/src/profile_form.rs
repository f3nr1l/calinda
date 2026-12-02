// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The dialogs of the home screen (J2.2), without a toolkit: the profile of a domain and the
//! Kerberos ticket. Where the profiles are kept belongs to the interface (the GSettings key
//! `profils` for GNOME, a file for macOS); their form is `annuaire_core::profile::Profile`.
//!
//! Profile: the DCs are looked up in the DNS ([`find_dcs`], blocking; [`Discovery`] says what
//! to show and [`proposed_dcs`] what the lists of DCs become), the CA chosen shows its
//! fingerprint ([`ca_subtitle`]), « Save » checks the form ([`ProfileForm::profile`]).
//! Ticket: [`ticket_request`] checks the account typed, `kerberos::obtain_ticket` (blocking)
//! asks the KDC, [`ticket_message`] says why it refused.

use annuaire_core::kerberos::{self, PrincipalError, TicketError, TicketErrorKind};
use annuaire_core::profile::{self, FingerprintError, Mode, Profile};
use annuaire_core::srv::{self, ResolvConf, SrvError, SrvRecord};

use crate::i18n::{fill, tr};
use crate::texts;

/// The modes of connection, in the order of their list.
pub const MODES: [Mode; 3] = [Mode::Sealed, Mode::Ldaps, Mode::StartTls];

/// The mode at this row of the list (out of it: the sealed one).
pub fn mode_at(index: usize) -> Mode {
    MODES.get(index).copied().unwrap_or(Mode::Sealed)
}

/// What a banner shows: the message with its first letter in upper case (`_erreur`).
pub fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

// --- Discovery of the DCs ----------------------------------------------------------------

/// The domain to look up, as typed: None if nothing is typed.
pub fn domain_typed(text: &str) -> Option<String> {
    let domain = text.trim().to_lowercase();
    (!domain.is_empty()).then_some(domain)
}

/// What the row of the discovery says while the DNS is asked.
pub fn looking_up() -> String {
    tr("Looking up DNS…")
}

/// Looks the DCs of the domain up in the DNS (SRV), with the resolver of the system.
/// Blocking.
pub fn find_dcs(domain: &str) -> Result<Vec<SrvRecord>, SrvError> {
    srv::find_dcs(&ResolvConf::system(), domain)
}

pub fn srv_message(error: &SrvError, domain: &str) -> String {
    match error {
        SrvError::NotFound { .. } => fill(
            &tr("No domain controller found for “{domaine}”."),
            &[("domaine", domain)],
        ),
        SrvError::Unreachable { .. } => tr("This computer's DNS server is not responding."),
    }
}

/// What a discovery gives to show.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    /// Under the row of the domain: the DCs found, or why none.
    pub subtitle: String,
    /// The DCs to propose ([`proposed_dcs`]); None when the lists stay as they are.
    pub dcs: Option<Vec<String>>,
}

pub fn discovery(found: Result<Vec<SrvRecord>, SrvError>, domain: &str) -> Discovery {
    match found {
        Ok(records) => {
            let dcs: Vec<String> = records.into_iter().map(|r| r.target).collect();
            Discovery {
                subtitle: dcs.join(", "),
                dcs: Some(dcs),
            }
        }
        Err(error) => Discovery {
            subtitle: srv_message(&error, domain),
            dcs: None,
        },
    }
}

/// A list of DCs once the DNS answered: the names after the first row (the automatic
/// choice), and the row selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedDcs {
    pub names: Vec<String>,
    /// None: the selection stays where it is.
    pub selected: Option<usize>,
}

/// Replaces the proposed DCs after the automatic choice; keeps the chosen DC, even when the
/// DNS no longer announces it (`_proposer_dcs`). `selected`: the row chosen (0: automatic);
/// `chosen`: its text.
pub fn proposed_dcs(selected: usize, chosen: Option<&str>, dcs: &[String]) -> ProposedDcs {
    let mut names = dcs.to_vec();
    let position = chosen.and_then(|c| dcs.iter().position(|d| d == c));
    let selected = if let Some(i) = position {
        Some(i + 1)
    } else if let (true, Some(chosen)) = (selected != 0, chosen.filter(|c| !c.is_empty())) {
        names.push(chosen.to_owned());
        Some(dcs.len() + 1)
    } else {
        None
    };
    ProposedDcs { names, selected }
}

// --- Certificate of the CA ---------------------------------------------------------------

/// The title of the file chooser of the CA.
pub fn ca_chooser_title() -> String {
    tr("Certificate of the domain CA")
}

pub fn fingerprint_message(error: &FingerprintError) -> String {
    match error {
        FingerprintError::NoCertificate => tr("no PEM certificate"),
        FingerprintError::Unreadable => tr("unreadable PEM certificate"),
    }
}

/// What the row of the CA says of the file chosen: its path and its fingerprint, to compare
/// with the one of the DC. `content`: the file read, or why it could not be.
pub fn ca_subtitle(path: &str, content: Result<&[u8], String>) -> String {
    let fingerprint = content.and_then(|content| {
        profile::certificate_fingerprint(content).map_err(|e| fingerprint_message(&e))
    });
    match fingerprint {
        Ok(fingerprint) => fill(
            &tr("{chemin}\nSHA-256: {empreinte}"),
            &[("chemin", path), ("empreinte", &fingerprint)],
        ),
        Err(error) => fill(
            &tr("{chemin}\nUnreadable certificate: {erreur}"),
            &[("chemin", path), ("erreur", &error)],
        ),
    }
}

// --- The form of a profile ---------------------------------------------------------------

/// What the dialog of a profile holds when « Save » is pressed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProfileForm {
    /// The domain as typed.
    pub domain: String,
    /// The DC chosen for the readings; None: automatic.
    pub preferred_dc: Option<String>,
    /// The row of the list of modes ([`MODES`]).
    pub mode: usize,
    /// The file of the CA chosen, kept only for a TLS mode.
    pub ca: Option<String>,
    pub read_only: bool,
    /// The DC chosen for the writes; None: automatic.
    pub write_dc: Option<String>,
    pub cache: bool,
    pub smb2_signing: bool,
}

impl ProfileForm {
    /// The profile to save. `origin`: the profile being edited, None for a new one;
    /// `existing`: the domains that already have a profile. The error is the text of the
    /// banner (see [`capitalized`]).
    pub fn profile(
        &self,
        origin: Option<&Profile>,
        existing: &[String],
    ) -> Result<Profile, String> {
        let domain = self.domain.trim().to_lowercase();
        let mode = mode_at(self.mode);
        let profile = Profile {
            domain: domain.clone(),
            preferred_dc: self.preferred_dc.clone(),
            mode,
            ca: if mode.tls() {
                self.ca.clone().map(Into::into)
            } else {
                None
            },
            read_only: self.read_only,
            write_dc: self.write_dc.clone(),
            cache: self.cache,
            smb2_signing: self.smb2_signing,
            // Not edited here: kept as the « Shares » window left them.
            file_servers: origin.map(|p| p.file_servers.clone()).unwrap_or_default(),
        };
        if let Err(error) = profile.validate() {
            return Err(texts::profile_error(&error));
        }
        if origin.is_none() && existing.contains(&domain) {
            return Err(fill(
                &tr("A profile already exists for {domaine}."),
                &[("domaine", &domain)],
            ));
        }
        Ok(profile)
    }
}

// --- Ticket ------------------------------------------------------------------------------

/// The title of the group of the dialog of a ticket, for a known realm.
pub fn realm_title(realm: &str) -> String {
    fill(&tr("Realm {royaume}"), &[("royaume", realm)])
}

pub fn principal_message(error: &PrincipalError) -> String {
    match error {
        PrincipalError::Invalid => tr("Invalid user name: “user” or “user@REALM”."),
        PrincipalError::ForbiddenCharacter => {
            tr("The user name contains a character that is not allowed.")
        }
        PrincipalError::NoRealm => tr("Specify the realm: “user@REALM”."),
        PrincipalError::InvalidRealm(realm) => {
            fill(&tr("Invalid realm: {royaume}."), &[("royaume", realm)])
        }
    }
}

/// The principal to ask a ticket for, from the account typed (`realm`: the one of the
/// profile, if any) and whether a password was typed. The error is the text of the banner.
pub fn ticket_request(
    account: &str,
    realm: Option<&str>,
    password_typed: bool,
) -> Result<String, String> {
    let principal =
        kerberos::principal_from_input(account, realm).map_err(|e| principal_message(&e))?;
    if !password_typed {
        return Err(tr("Enter the password."));
    }
    Ok(principal)
}

/// What the banner says when the ticket could not even be asked.
pub fn ticket_failed() -> String {
    tr("Unable to obtain a Kerberos ticket.")
}

/// Message of a failure to obtain a ticket (`traduire_gss`, `obtenir_ticket`).
pub fn ticket_message(error: &TicketError, principal: &str) -> String {
    let realm = principal.rsplit_once('@').map_or("", |(_, r)| r);
    let fields = [("principal", principal), ("royaume", realm)];
    // Each message is written out for xgettext: `tr` takes literal strings.
    let text = match error.kind {
        TicketErrorKind::PasswordRefused => tr("Password rejected for {principal}."),
        TicketErrorKind::UnknownAccount => tr("The account {principal} is unknown to the domain."),
        TicketErrorKind::PasswordExpired => {
            tr("The password of {principal} has expired: it must be changed first.")
        }
        TicketErrorKind::Revoked => {
            tr("The account {principal} is disabled, locked out or expired.")
        }
        TicketErrorKind::ClockSkew => {
            tr("The clocks of this computer and of the domain controller differ too much.")
        }
        TicketErrorKind::NoKdc => tr("No Kerberos server responds for the realm {royaume}."),
        TicketErrorKind::Other => tr("Unable to obtain a Kerberos ticket."),
        TicketErrorKind::NotStored => {
            tr("The ticket was obtained but could not be stored in the Kerberos cache.")
        }
        TicketErrorKind::NotReadable => {
            tr("The ticket was obtained but cannot be read from the Kerberos cache.")
        }
    };
    fill(&text, &fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dcs() -> Vec<String> {
        vec!["dc1.lab.test".to_owned(), "dc2.lab.test".to_owned()]
    }

    #[test]
    fn the_dc_chosen_is_kept() {
        // Automatic: the list only.
        assert_eq!(
            proposed_dcs(0, Some("Automatic"), &dcs()),
            ProposedDcs {
                names: dcs(),
                selected: None,
            }
        );
        // Announced: selected where it is now.
        assert_eq!(
            proposed_dcs(1, Some("dc2.lab.test"), &dcs()).selected,
            Some(2)
        );
        // No longer announced: kept at the end.
        let kept = proposed_dcs(2, Some("old.lab.test"), &dcs());
        assert_eq!(kept.names.len(), 3);
        assert_eq!(kept.names.last().map(String::as_str), Some("old.lab.test"));
        assert_eq!(kept.selected, Some(3));
        assert_eq!(proposed_dcs(2, None, &dcs()).selected, None);
    }

    #[test]
    fn a_profile_is_checked_before_it_is_saved() {
        let form = ProfileForm {
            domain: "  LAB.Test ".to_owned(),
            mode: 0,
            ca: Some("/tmp/ca.pem".to_owned()),
            cache: true,
            ..ProfileForm::default()
        };
        let profile = form.profile(None, &[]).unwrap();
        assert_eq!(profile.domain, "lab.test");
        // Sealed mode: the CA is not kept.
        assert_eq!(profile.ca, None);
        assert!(profile.cache);
        // A second profile for the same domain is refused, the edition of one is not.
        assert_eq!(
            form.profile(None, &["lab.test".to_owned()]),
            Err("A profile already exists for lab.test.".to_owned())
        );
        assert!(
            form.profile(Some(&profile), &["lab.test".to_owned()])
                .is_ok()
        );
        let empty = ProfileForm::default();
        assert!(empty.profile(None, &[]).is_err());
    }

    #[test]
    fn a_ticket_needs_an_account_and_a_password() {
        assert_eq!(
            ticket_request("administrator", Some("LAB.TEST"), true),
            Ok("administrator@LAB.TEST".to_owned())
        );
        assert_eq!(
            ticket_request("administrator", Some("LAB.TEST"), false),
            Err("Enter the password.".to_owned())
        );
        assert_eq!(
            ticket_request("administrator", None, true),
            Err("Specify the realm: “user@REALM”.".to_owned())
        );
    }

    #[test]
    fn the_fingerprint_of_a_file_that_is_not_a_certificate() {
        assert_eq!(
            ca_subtitle("/tmp/ca.pem", Err("no such file".to_owned())),
            "/tmp/ca.pem\nUnreadable certificate: no such file"
        );
        assert_eq!(
            ca_subtitle("/tmp/ca.pem", Ok(b"text")),
            "/tmp/ca.pem\nUnreadable certificate: no PEM certificate"
        );
        assert_eq!(domain_typed("  Lab.Test "), Some("lab.test".to_owned()));
        assert_eq!(domain_typed("  "), None);
    }
}
