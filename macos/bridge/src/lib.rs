// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Bridge between the core of Calinda and its macOS interface (uniffi, proc-macros).
//!
//! The interface gets operations of its own level, not the modules of the core: the
//! profiles, the ticket of a realm, an open domain with its tree and its lists. What a
//! screen shows crosses as plain records whose texts are already made by `annuaire-views`,
//! in the language chosen at [`initialize`]; an error crosses as a message. The Swift side
//! holds no rule of the directory.
//!
//! Every operation that talks to the directory, to the KDC or to the Kerberos cache is
//! `async`: it runs on a thread of the bridge (`blocking`) or wakes up from the thread of
//! the connection (`listing`), never on the thread that awaits it.

#![cfg_attr(test, allow(clippy::indexing_slicing))]

mod accounts;
mod blocking;
mod bulk;
pub mod catalog;
mod deleted;
mod dns;
mod dns_health;
mod dns_writes;
mod domain;
mod error;
mod gpo;
mod gpo_editor;
mod gpo_editor_preferences;
mod gpo_editor_security;
mod kerberos;
mod listing;
mod machine;
mod ntfs;
mod policy;
pub mod profiles;
pub mod resolver;
mod security;
mod shares;
mod sheet;
mod sheet_account;
mod sheet_attributes;
mod swift_texts;
mod writes;
mod written;

use std::sync::{Arc, OnceLock};

use annuaire_core::profile::{Mode, Profile};
use annuaire_views::{i18n, texts};

use crate::blocking::blocking;
pub use crate::dns::{
    DnsActions, DnsBrowser, DnsEmpty, DnsIcon, DnsName, DnsNameView, DnsRecord, DnsSetting,
    DnsZone, ZoneReading, ZoneStep,
};
pub use crate::dns_health::{
    AnomalyRow, DnsHealth, HealthChoice, HealthGestures, HealthReport, HealthSettings,
    HealthSeverity,
};
pub use crate::domain::{Domain, DomainInfo, Node};
pub use crate::error::BridgeError;
pub use crate::gpo::{GpoFiltering, GpoLinkChoice, GpoRestore, GpoWindow};
pub use crate::gpo_editor::{GpoContentEditor, PolicySheet, RawEntryDialog};
pub use crate::kerberos::TicketState;
pub use crate::listing::{Column, Icon, Listing, Row, Update};
pub use crate::ntfs::{EffectiveAccess, NtfsEntryForm, NtfsSecurity, ShareFolders};
use crate::profiles::ProfileStore;
pub use crate::shares::{ShareFormModel, SharePermissions, SharesWindow};

uniffi::setup_scaffolding!();

// --- Start ---------------------------------------------------------------------------------

static LANGUAGE: OnceLock<&'static str> = OnceLock::new();

/// To call once, before anything else: chooses the language of the interface from the
/// preferred languages of the user (most wanted first, as `Locale.preferredLanguages`) and
/// makes the core find the domain controllers through the resolver of the system. Returns
/// the language chosen (`fr` or `en`); a second call changes nothing.
#[uniffi::export]
pub fn initialize(languages: Vec<String>) -> String {
    (*LANGUAGE.get_or_init(|| {
        let language = catalog::choose(&languages);
        if language == "fr" {
            i18n::set_translator(Box::new(catalog::French));
        }
        #[cfg(target_os = "macos")]
        annuaire_core::connection::install_system_resolver(Box::new(resolver::SystemResolver(
            resolver::DnsSd,
        )));
        language
    }))
    .to_owned()
}

/// A text of the interface itself, in the language chosen: the catalogue of the
/// application is the only one.
#[uniffi::export]
pub fn tr(msgid: String) -> String {
    i18n::tr(&msgid)
}

/// The same, for a message that a context tells from the same English text elsewhere.
#[uniffi::export]
pub fn tr_ctx(context: String, msgid: String) -> String {
    i18n::tr_ctx(&context, &msgid)
}

/// The same, with its `{name}` fields filled.
#[uniffi::export]
pub fn tr_fill(msgid: String, fields: std::collections::HashMap<String, String>) -> String {
    let fields: Vec<(&str, &str)> = fields
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    i18n::fill(&i18n::tr(&msgid), &fields)
}

// --- Profiles ------------------------------------------------------------------------------

/// Protection of the connection of a profile (`annuaire_core::profile::Mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum BindMode {
    Sealed,
    Ldaps,
    StartTls,
}

impl From<Mode> for BindMode {
    fn from(mode: Mode) -> Self {
        match mode {
            Mode::Sealed => Self::Sealed,
            Mode::Ldaps => Self::Ldaps,
            Mode::StartTls => Self::StartTls,
        }
    }
}

impl From<BindMode> for Mode {
    fn from(mode: BindMode) -> Self {
        match mode {
            BindMode::Sealed => Self::Sealed,
            BindMode::Ldaps => Self::Ldaps,
            BindMode::StartTls => Self::StartTls,
        }
    }
}

/// A choice of the list of the modes, with its name.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct BindModeChoice {
    pub mode: BindMode,
    pub label: String,
}

/// A domain profile, as the home screen shows and edits it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProfileRecord {
    pub domain: String,
    pub preferred_dc: Option<String>,
    pub mode: BindMode,
    /// PEM file of the CA of the domain, for the TLS modes.
    pub ca: Option<String>,
    pub read_only: bool,
    /// The DC of the writes; None: the PDC emulator found in the DNS.
    pub write_dc: Option<String>,
    /// SMB 2 with signing only allowed for the SYSVOL of older DCs.
    pub smb2_signing: bool,
    /// « Read-only · GSSAPI signed and sealed · Preferred DC: … ».
    pub summary: String,
}

impl From<&Profile> for ProfileRecord {
    fn from(profile: &Profile) -> Self {
        Self {
            domain: profile.domain.clone(),
            preferred_dc: profile.preferred_dc.clone(),
            mode: profile.mode.into(),
            ca: profile
                .ca
                .as_ref()
                .map(|path| path.to_string_lossy().into_owned()),
            read_only: profile.read_only,
            write_dc: profile.write_dc.clone(),
            smb2_signing: profile.smb2_signing,
            summary: texts::describe_profile(profile),
        }
    }
}

/// What the form of a profile gives back (the settings of `dialogue-profil.blp`, but the
/// local copy, which the macOS application does not keep).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProfileDraft {
    pub domain: String,
    pub preferred_dc: Option<String>,
    pub mode: BindMode,
    /// Kept only for a TLS mode, as `ProfileForm::profile` does.
    pub ca: Option<String>,
    #[uniffi(default = true)]
    pub read_only: bool,
    #[uniffi(default = None)]
    pub write_dc: Option<String>,
    #[uniffi(default = false)]
    pub smb2_signing: bool,
}

/// A name as typed: without spaces around, in lower case; None if nothing is left.
fn typed_name(input: Option<&str>) -> Option<String> {
    input
        .map(|text| text.trim().to_lowercase())
        .filter(|text| !text.is_empty())
}

/// The profile of a draft: `base` with the fields of the form (what the form does not show
/// stays: the local copy, the file servers), or a new profile.
fn profile_of(draft: &ProfileDraft, base: Option<Profile>) -> Profile {
    let domain = typed_name(Some(&draft.domain)).unwrap_or_default();
    let mut profile = base.unwrap_or_else(|| Profile::new(domain.clone()));
    profile.domain = domain;
    profile.preferred_dc = typed_name(draft.preferred_dc.as_deref());
    profile.mode = draft.mode.into();
    profile.ca = draft
        .ca
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty() && profile.mode.tls())
        .map(Into::into);
    profile.read_only = draft.read_only;
    profile.write_dc = typed_name(draft.write_dc.as_deref());
    profile.smb2_signing = draft.smb2_signing;
    profile
}

/// The form of a new profile: read-only, as in the dialog of GNOME.
#[uniffi::export]
pub fn new_profile_draft() -> ProfileDraft {
    let profile = Profile::new("");
    ProfileDraft {
        domain: String::new(),
        preferred_dc: None,
        mode: profile.mode.into(),
        ca: None,
        read_only: profile.read_only,
        write_dc: None,
        smb2_signing: profile.smb2_signing,
    }
}

/// The modes of connection a profile can choose, in the order of the form.
#[uniffi::export]
pub fn bind_modes() -> Vec<BindModeChoice> {
    [Mode::Sealed, Mode::Ldaps, Mode::StartTls]
        .into_iter()
        .map(|mode| BindModeChoice {
            mode: mode.into(),
            label: texts::mode_label(mode),
        })
        .collect()
}

/// The profiles, sorted by domain.
#[uniffi::export]
pub fn profiles() -> Result<Vec<ProfileRecord>, BridgeError> {
    Ok(ProfileStore::system()
        .load()?
        .iter()
        .map(ProfileRecord::from)
        .collect())
}

/// Adds a profile (`original` None), or replaces the one of the domain `original`. The
/// profile is checked first; the message says what is wrong.
#[uniffi::export]
pub fn save_profile(
    original: Option<String>,
    draft: ProfileDraft,
) -> Result<ProfileRecord, BridgeError> {
    let store = ProfileStore::system();
    let base = match &original {
        Some(domain) => store.find(domain)?,
        None => None,
    };
    let profile = profile_of(&draft, base);
    store.save(original.as_deref(), profile.clone())?;
    Ok(ProfileRecord::from(&profile))
}

/// Allows or forbids the writes in the domain of a profile (every new profile is read-only).
#[uniffi::export]
pub fn set_profile_read_only(
    domain: String,
    read_only: bool,
) -> Result<ProfileRecord, BridgeError> {
    let store = ProfileStore::system();
    let mut profile = store
        .find(&domain)?
        .ok_or_else(|| BridgeError::message(format!("no profile for {domain}"), String::new()))?;
    profile.read_only = read_only;
    store.save(Some(&domain), profile.clone())?;
    Ok(ProfileRecord::from(&profile))
}

#[uniffi::export]
pub fn delete_profile(domain: String) -> Result<(), BridgeError> {
    ProfileStore::system().delete(&domain)?;
    Ok(())
}

// --- Kerberos ------------------------------------------------------------------------------

/// The ticket of the realm of `domain` in the cache of the session.
#[uniffi::export]
pub async fn ticket_state(domain: String) -> TicketState {
    blocking("calinda ticket", move || kerberos::state(&domain)).await
}

/// Asks the KDC for a ticket, as `kinit`. `account`: a logon name alone (completed by the
/// realm of `domain`) or `user@REALM`. `password` (UTF-8) crosses the bridge once and its
/// bytes are overwritten on this side as soon as GSSAPI has read them; the caller erases
/// its own.
#[uniffi::export]
pub async fn obtain_ticket(
    domain: String,
    account: String,
    password: Vec<u8>,
) -> Result<TicketState, BridgeError> {
    blocking("calinda ticket", move || {
        kerberos::obtain(&domain, &account, password)
    })
    .await
}

// --- Domain --------------------------------------------------------------------------------

/// Opens the domain of a profile: finds a DC, binds with the ticket of the session.
#[uniffi::export]
pub async fn open_domain(domain: String) -> Result<Arc<Domain>, BridgeError> {
    blocking("calinda open", move || {
        let profile = ProfileStore::system().find(&domain)?.ok_or_else(|| {
            BridgeError::message(format!("no profile for {domain}"), String::new())
        })?;
        Domain::open(profile)
    })
    .await
}

// --- Diagnosis -----------------------------------------------------------------------------

/// What one way of finding the DCs of a domain answers.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Discovery {
    /// The DCs in the order of the attempts; empty on failure.
    pub dcs: Vec<String>,
    pub pdc: Option<String>,
    /// Why nothing was found; empty on success.
    pub failure: String,
    pub milliseconds: u64,
}

/// The two ways side by side, for the trials: the resolver of the system that the bridge
/// installs, and the own resolver of the core on `/etc/resolv.conf`, which the application
/// does not use on macOS.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DiscoveryComparison {
    pub system: Discovery,
    pub resolv_conf: Discovery,
}

fn discover(
    dcs: impl FnOnce() -> Result<Vec<String>, String>,
    pdc: impl FnOnce() -> Result<Option<String>, String>,
) -> Discovery {
    let start = std::time::Instant::now();
    let (dcs, pdc, failure) = match dcs() {
        Ok(dcs) => match pdc() {
            Ok(pdc) => (dcs, pdc, String::new()),
            Err(failure) => (dcs, None, failure),
        },
        Err(failure) => (Vec::new(), None, failure),
    };
    Discovery {
        dcs,
        pdc,
        failure,
        milliseconds: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

/// Not for the interface: what each resolver finds for `domain` (trials of `calinda-essai`).
#[uniffi::export]
pub async fn compare_discovery(domain: String) -> DiscoveryComparison {
    use annuaire_core::connection::{DnsResolver, ResolveError, Resolver};
    use annuaire_core::srv;
    blocking("calinda discovery", move || {
        let resolve = |e: ResolveError| {
            let kind = if e.unreachable {
                "unreachable"
            } else {
                "not found"
            };
            format!("{kind}: {}", e.detail)
        };
        // `DnsResolver` asks the installed resolver once `initialize` ran.
        let system = discover(
            || DnsResolver.dcs(&domain).map_err(resolve),
            || DnsResolver.pdc(&domain).map_err(resolve),
        );
        let conf = srv::ResolvConf::system();
        let targets = |records: Vec<srv::SrvRecord>| records.into_iter().map(|r| r.target);
        let resolv_conf = discover(
            || {
                srv::find_dcs(&conf, &domain)
                    .map(|r| targets(r).collect())
                    .map_err(|e| e.to_string())
            },
            || {
                srv::find_pdc(&conf, &domain)
                    .map(|r| r.map(|r| r.target))
                    .map_err(|e| e.to_string())
            },
        );
        DiscoveryComparison {
            system,
            resolv_conf,
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    #[test]
    fn profile_of_a_form() {
        let draft = ProfileDraft {
            domain: "  Lab.Test ".into(),
            preferred_dc: Some(" DC1.lab.test".into()),
            ca: Some("/Users/x/ca.pem".into()),
            write_dc: Some("  ".into()),
            ..new_profile_draft()
        };
        let new = profile_of(&draft, None);
        assert_eq!(new.domain, "lab.test");
        assert_eq!(new.preferred_dc.as_deref(), Some("dc1.lab.test"));
        // Read-only by default; no CA for the sealed mode, no blank DC of the writes.
        assert!(new.read_only && new.ca.is_none() && new.write_dc.is_none());
        assert!(!new.smb2_signing);
        assert!(new.validate().is_ok());
        // An edited profile keeps what the form does not show.
        let mut stored = Profile::new("lab.test");
        stored.cache = false;
        let edited = profile_of(
            &ProfileDraft {
                preferred_dc: None,
                mode: BindMode::Ldaps,
                read_only: false,
                write_dc: Some(" DC2.lab.test".into()),
                smb2_signing: true,
                ..draft
            },
            Some(stored),
        );
        assert!(!edited.read_only && edited.smb2_signing && !edited.cache);
        assert_eq!(edited.write_dc.as_deref(), Some("dc2.lab.test"));
        assert_eq!(edited.preferred_dc, None);
        assert_eq!(edited.ca, Some(PathBuf::from("/Users/x/ca.pem")));
        let record = ProfileRecord::from(&edited);
        assert_eq!(record.mode, BindMode::Ldaps);
        assert_eq!(record.summary, "Writes allowed · LDAPS");
    }

    #[test]
    fn modes_of_the_form() {
        let modes = bind_modes();
        assert_eq!(modes.len(), 3);
        assert_eq!(modes[0].label, "GSSAPI signed and sealed");
        for choice in modes {
            assert_eq!(BindMode::from(Mode::from(choice.mode)), choice.mode);
        }
    }

    fn swift_sources(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("Swift sources").flatten() {
            let path = entry.path();
            if path.is_dir() {
                swift_sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "swift") {
                out.push(path);
            }
        }
    }

    /// The literal messages of the calls `t("…")` of a Swift source.
    fn messages(text: &str) -> Vec<String> {
        let mut found = Vec::new();
        for (at, _) in text.match_indices("t(") {
            let before = text.get(..at).and_then(|b| b.chars().next_back());
            if before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                continue;
            }
            // The message may start on the next line.
            let Some(rest) = text
                .get(at + 2..)
                .map(str::trim_start)
                .and_then(|r| r.strip_prefix('"'))
            else {
                continue;
            };
            let mut message = String::new();
            let mut chars = rest.chars();
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => message.extend(chars.next()),
                    c => message.push(c),
                }
            }
            found.push(message);
        }
        found
    }

    /// The interface takes its own texts from the catalogue of the application, by the
    /// messages the other sources already declare. A text of the Swift sources that the
    /// catalogue does not know would stay in English: it is declared in `swift_texts.rs`,
    /// then translated in `po/fr.po`.
    #[test]
    fn swift_texts_are_in_the_catalogue() {
        let app = Path::new(env!("CARGO_MANIFEST_DIR")).join("../app/Sources/Calinda");
        let mut files = Vec::new();
        swift_sources(&app, &mut files);
        assert!(!files.is_empty(), "no Swift source under {}", app.display());
        let mut unknown = Vec::new();
        let mut count = 0;
        for file in &files {
            let text = std::fs::read_to_string(file).expect("source");
            for message in messages(&text) {
                count += 1;
                if !catalog::French::knows(&message) && !unknown.contains(&message) {
                    unknown.push(message);
                }
            }
        }
        assert!(count > 20, "the scan found {count} messages only");
        assert!(
            unknown.is_empty(),
            "not in po/fr.po (declare them in swift_texts.rs): {unknown:?}"
        );
        assert_eq!(
            messages("Text(t(\"Add a domain\")); format(\"no\"); t(\n  \"Open\", [:]); t(name)"),
            ["Add a domain", "Open"]
        );
    }
}
