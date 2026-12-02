// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The « Shares » window of a domain (`annuaire_views::share_form`): the file servers offered,
//! the shares of the server chosen, the form of a share and the one of its permissions. Every
//! write goes through the door of the writes: what a dialog gives is a [`Proposal`].
//!
//! **Where the state lives.** [`SharesWindow`] keeps the servers known, the server chosen and
//! what was read of it (`share_form::Listing`) behind a mutex. Its two readings (the servers of
//! the directory, the shares of a server) follow the convention of `machine.rs`: they run on
//! threads of their own and the interface awaits [`SharesWindow::next`] in a loop. An answer of
//! an older reading, or one that comes after [`SharesWindow::close`], is dropped.
//!
//! **Dialogs.** A share is read again just before its dialog or its deletion (the « before » of
//! the changeset). The form of a share ([`ShareFormModel`]) is plain data checked at each
//! keystroke; the draft of the permissions ([`SharePermissions`]) is kept behind a mutex with
//! the search of the groups and accounts to add.
//!
//! **Search of a principal.** [`PrincipalSearch`] is the one search of a group or an account of
//! this lot: the permissions of a share, the NTFS entries and owner (`ntfs.rs`) and the
//! effective access use it. It is `member_picker::Picker` with the filter of the delegations,
//! as the search of the joiner of a computer (`accounts.rs`) is with the filter of the members.
//!
//! Reads and writes go to the write connection of the domain (the PDC emulator) for the
//! directory, and to the file server itself, by SMB, for its shares.

use std::sync::{Arc, Mutex};

use annuaire_codecs::Sid;
use annuaire_core::Connection;
use annuaire_core::cache::Source;
use annuaire_core::changes::ShareSpec;
use annuaire_core::file_servers::Offered;
use annuaire_core::source::{DirectSource, Item};
use annuaire_core::srvsvc;
use annuaire_core::sysvol::Protection;
use annuaire_views::delegation_model::{object_sid, read_sid};
use annuaire_views::errors;
use annuaire_views::i18n::tr;
use annuaire_views::member_picker::{Picker, PickerEnd};
use annuaire_views::share_form::{
    self as sf, Known, Listing, PermissionsForm, ShareForm, ShareInput,
};
use annuaire_views::share_views::Names;
use annuaire_views::sheet_views::{self as shv, ElementView};

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::machine::Jobs;
use crate::ntfs::EffectiveAccess;
use crate::profiles::ProfileStore;
use crate::sheet::{Candidates, Element};
use crate::writes::{Proposal, WriteMessage};

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

/// The accessible name of a button of a row: « Permissions : Commun ».
fn labelled(text: &str, name: &str) -> String {
    format!("{text} : {name}")
}

// --- Search of a principal ------------------------------------------------------------------

/// An identity offered without a search (Everyone, Administrators…): its name and its SID.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WellKnownPrincipal {
    pub label: String,
    pub sid: String,
}

pub(crate) fn well_known(entries: &[(&str, &str)]) -> Vec<WellKnownPrincipal> {
    entries
        .iter()
        .map(|(label, sid)| WellKnownPrincipal {
            label: tr(label),
            sid: (*sid).to_owned(),
        })
        .collect()
}

/// A group or an account chosen among the results, its SID read.
#[derive(Debug, Clone)]
pub(crate) struct Principal {
    pub sid: Sid,
    pub name: String,
    pub dn: String,
}

#[derive(Debug, Default)]
struct Searching {
    picker: Picker,
    /// The SIDs the search gave, by DN (a local copy may not carry one).
    sids: Vec<(String, Option<Sid>)>,
    /// The last search started; an older one is dropped.
    generation: u64,
}

/// The search of a group or an account of the directory (see the head of this file).
#[derive(Debug)]
pub(crate) struct PrincipalSearch {
    source: Arc<DirectSource>,
    domain: String,
    state: Mutex<Searching>,
}

/// Every page of a search; the message of the error that ended it.
fn read_all(source: &DirectSource, filter: String, domain: &str) -> (Vec<Item>, Option<String>) {
    let flux = source.search_under(filter, None, Box::new(|| {}));
    let mut items: Vec<Item> = Vec::new();
    while let Some(page) = flux.next_page() {
        match page {
            Ok(page) => items.extend(page),
            Err(error) => return (items, Some(errors::search_problem(&error, domain).message)),
        }
    }
    (items, None)
}

impl PrincipalSearch {
    pub(crate) fn new(source: Arc<DirectSource>, domain: String) -> Self {
        Self {
            source,
            domain,
            state: Mutex::new(Searching::default()),
        }
    }

    /// The groups and accounts whose name or logon name starts with `text`; None if another
    /// search started meanwhile.
    pub(crate) async fn search(&self, text: String) -> Option<Candidates> {
        self.search_by(move |picker| picker.begin_principals(&text))
            .await
    }

    /// The same with a filter made by the screen (the group to restrict of a GPO); None: no
    /// search.
    pub(crate) async fn search_filtered(&self, filter: Option<String>) -> Option<Candidates> {
        self.search_by(move |picker| picker.begin_filter(filter))
            .await
    }

    async fn search_by(
        &self,
        begin: impl FnOnce(&mut Picker) -> Option<String>,
    ) -> Option<Candidates> {
        let (filter, generation) = {
            let mut state = lock(&self.state);
            state.generation += 1;
            state.sids.clear();
            (begin(&mut state.picker), state.generation)
        };
        let Some(filter) = filter else {
            return Some(Candidates {
                results: Vec::new(),
                empty: None,
                count: String::new(),
                error: None,
            });
        };
        let source = self.source.clone();
        let domain = self.domain.clone();
        let (items, error) = blocking("calinda principals", move || {
            read_all(&source, filter, &domain)
        })
        .await;
        let mut state = lock(&self.state);
        if state.generation != generation {
            return None;
        }
        for item in &items {
            let dn = shv::element_from_item(item).dn;
            state.sids.push((dn, object_sid(item)));
        }
        let results = state
            .picker
            .receive(&items)
            .iter()
            .map(Element::from)
            .collect();
        let (empty, error) = match state.picker.finish(error) {
            PickerEnd::Empty(title) => (Some(title), None),
            PickerEnd::Failed(message) => (None, Some(message)),
            PickerEnd::Done => (None, None),
        };
        Some(Candidates {
            results,
            empty,
            count: state.picker.count().text,
            error,
        })
    }

    /// A result of the last search, as shown.
    pub(crate) fn found(&self, dn: &str) -> Option<ElementView> {
        lock(&self.state).picker.choose(dn)
    }

    /// The result of DN `dn` chosen: its SID, read on the DC if the search did not give it.
    /// `Ok(None)`: not a result of the last search, or no SID.
    pub(crate) async fn choose(&self, dn: String) -> Result<Option<Principal>, WriteMessage> {
        let (view, sid) = {
            let state = lock(&self.state);
            let sid = state
                .sids
                .iter()
                .find(|(d, _)| *d == dn)
                .and_then(|(_, sid)| *sid);
            (state.picker.choose(&dn), sid)
        };
        let Some(view) = view else {
            return Ok(None);
        };
        let sid = match sid {
            Some(sid) => sid,
            None => {
                let source: Arc<dyn Source> = self.source.clone();
                let domain = self.domain.clone();
                let target = dn.clone();
                let read =
                    blocking("calinda principal sid", move || read_sid(&source, &target)).await;
                match read {
                    Ok(Some(sid)) => sid,
                    Ok(None) => return Ok(None),
                    Err(failure) => {
                        let problem = errors::failure_problem(&failure, &domain);
                        return Err(WriteMessage {
                            title: tr("Unreadable SID"),
                            text: problem.message,
                            detail: problem.detail,
                        });
                    }
                }
            }
        };
        Ok(Some(Principal {
            sid,
            name: view.title,
            dn: view.dn,
        }))
    }

    /// The dialog closes: an answer still to come is dropped.
    pub(crate) fn stop(&self) {
        let mut state = lock(&self.state);
        state.generation += 1;
        state.picker.stop();
    }
}

// --- Records --------------------------------------------------------------------------------

/// A file server offered: its DNS name and what is known of it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareServer {
    pub name: String,
    pub about: String,
}

fn servers_of(known: &[Known]) -> Vec<ShareServer> {
    known
        .iter()
        .map(|k| ShareServer {
            name: k.name.clone(),
            about: k.about.clone(),
        })
        .collect()
}

/// A share of the list (a disk share that is not special).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareItem {
    pub name: String,
    /// Path, comment, permissions and options, one per line.
    pub subtitle: String,
    /// Read whole and the profile writes: « Permissions », « Edit » and « Delete ».
    pub modifiable: bool,
    /// The accessible names of the buttons of the row.
    pub folders_label: String,
    pub access_label: String,
    pub permissions_label: String,
    pub edit_label: String,
    pub delete_label: String,
}

/// An administrative or special share (C$, IPC$, a printer…), shown apart.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SpecialShare {
    pub name: String,
    pub subtitle: String,
}

/// The shares of a server, as the window shows them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareList {
    pub server: String,
    pub shares: Vec<ShareItem>,
    pub special: Vec<SpecialShare>,
    /// Said above the list when the account may only list; empty otherwise.
    pub note: String,
    /// « New Share » can be pressed.
    pub can_create: bool,
}

/// What to show once a reading ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SharesUpdate {
    /// The servers offered changed (those of the directory, then those of the profile).
    Servers {
        servers: Vec<ShareServer>,
    },
    Listed {
        list: ShareList,
    },
    /// The shares of the server cannot be read: the page in place of the list.
    Failed {
        title: String,
        description: String,
    },
}

/// What a gesture on a share opens, once it is read again.
#[derive(Debug, uniffi::Enum)]
pub enum ShareOpened {
    Form {
        form: Arc<ShareFormModel>,
    },
    Permissions {
        permissions: Arc<SharePermissions>,
    },
    /// The deletion, for the preview.
    Deletion {
        proposal: Arc<Proposal>,
    },
    /// The share no longer exists: this notice; the list is read again.
    Gone {
        text: String,
    },
    Failed {
        message: WriteMessage,
    },
    /// Nothing to open (no server, read-only profile).
    Nothing,
}

// --- The window ------------------------------------------------------------------------------

/// What a job of the window returns.
enum Event {
    Servers(Result<Vec<Offered>, String>),
    Listed {
        generation: u64,
        server: String,
        read: Result<Listing, srvsvc::Error>,
    },
}

#[derive(Debug, Default)]
struct State {
    known: Vec<Known>,
    server: Option<String>,
    listing: Option<Listing>,
    generation: u64,
    closed: bool,
}

/// The « Shares » window of an open domain (see the head of this file).
#[derive(uniffi::Object)]
pub struct SharesWindow {
    state: Mutex<State>,
    jobs: Jobs<Event>,
    connection: Arc<Connection>,
    source: Arc<DirectSource>,
    domain: String,
    read_only: bool,
    protection: Protection,
}

impl std::fmt::Debug for SharesWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharesWindow")
            .field("domain", &self.domain)
            .field("read_only", &self.read_only)
            .field("jobs", &self.jobs)
            .finish_non_exhaustive()
    }
}

/// Keeps `server` among the file servers of the profile of `domain` (blocking).
fn remember(domain: &str, server: &str) {
    let store = ProfileStore::system();
    let Ok(Some(mut profile)) = store.find(domain) else {
        return;
    };
    if profile
        .file_servers
        .iter()
        .any(|s| s.eq_ignore_ascii_case(server))
    {
        return;
    }
    profile.file_servers.push(server.to_lowercase());
    let _ = store.save(Some(domain), profile);
}

impl SharesWindow {
    fn list_of(&self, server: &str, listing: &Listing) -> ShareList {
        let (ordinary, special) = listing.rows();
        let shares = ordinary
            .into_iter()
            .map(|row| ShareItem {
                folders_label: labelled(&tr("Folders and NTFS permissions"), &row.name),
                access_label: labelled(&tr("Effective Access"), &row.name),
                permissions_label: labelled(&tr("Permissions"), &row.name),
                edit_label: labelled(&tr("Edit"), &row.name),
                delete_label: labelled(&tr("Delete"), &row.name),
                modifiable: !self.read_only && row.complete,
                name: row.name,
                subtitle: row.subtitle,
            })
            .collect();
        ShareList {
            server: server.to_owned(),
            shares,
            special: special
                .into_iter()
                .map(|(name, subtitle)| SpecialShare { name, subtitle })
                .collect(),
            note: listing.note(),
            can_create: !self.read_only,
        }
    }

    fn handle(&self, event: Event) -> Vec<SharesUpdate> {
        let mut state = lock(&self.state);
        if state.closed {
            return Vec::new();
        }
        match event {
            // A directory that cannot be read leaves the servers of the profile: the error of
            // the server itself says more.
            Event::Servers(Err(_)) => Vec::new(),
            Event::Servers(Ok(found)) => {
                state.known = sf::offered(found, &state.known);
                vec![SharesUpdate::Servers {
                    servers: servers_of(&state.known),
                }]
            }
            Event::Listed {
                generation,
                server,
                read,
            } => {
                if generation != state.generation {
                    return Vec::new();
                }
                match read {
                    Ok(listing) => {
                        let list = self.list_of(&server, &listing);
                        state.listing = Some(listing);
                        let mut updates = Vec::new();
                        if !state.known.iter().any(|k| k.name == server) {
                            state.known.push(Known::remembered(server.clone()));
                            updates.push(SharesUpdate::Servers {
                                servers: servers_of(&state.known),
                            });
                        }
                        updates.push(SharesUpdate::Listed { list });
                        updates
                    }
                    Err(error) => {
                        state.listing = None;
                        let (title, description) = sf::list_failure(&error, &server);
                        vec![SharesUpdate::Failed { title, description }]
                    }
                }
            }
        }
    }

    /// Starts the reading of the shares of the server chosen; false if none is.
    fn start_listing(&self) -> bool {
        let mut state = lock(&self.state);
        let Some(server) = state.server.clone() else {
            return false;
        };
        state.generation += 1;
        let generation = state.generation;
        let (connection, protection, domain) = (
            self.connection.clone(),
            self.protection,
            self.domain.clone(),
        );
        self.jobs.spawn(
            "calinda shares",
            move || {
                let read = sf::list(&connection, &server, protection);
                if read.is_ok() {
                    remember(&domain, &server);
                }
                Event::Listed {
                    generation,
                    server,
                    read,
                }
            },
            None,
        );
        true
    }

    /// The share `name` of the server chosen, read again (blocking step off the main thread).
    async fn read_again(&self, name: String) -> Result<ShareSpec, ShareOpened> {
        let Some(server) = lock(&self.state).server.clone() else {
            return Err(ShareOpened::Nothing);
        };
        let protection = self.protection;
        let target = server.clone();
        let read = blocking("calinda share", move || {
            sf::read_again(&target, &name, protection)
        })
        .await;
        match read {
            Ok(Some(spec)) => Ok(spec),
            Ok(None) => {
                self.start_listing();
                Err(ShareOpened::Gone {
                    text: tr("This share no longer exists."),
                })
            }
            Err(error) => {
                let problem = errors::share_problem(&error, &server);
                Err(ShareOpened::Failed {
                    message: WriteMessage {
                        title: tr("Share cannot be read"),
                        text: problem.message,
                        detail: problem.detail,
                    },
                })
            }
        }
    }

    fn form(&self, origin: Option<ShareSpec>) -> Option<Arc<ShareFormModel>> {
        let state = lock(&self.state);
        let server = state.server.as_deref()?;
        let listing = state.listing.as_ref()?;
        let others = listing.others(origin.as_ref().map(|o| o.name.as_str()));
        Some(Arc::new(ShareFormModel {
            kept: listing.options_kept(origin.as_ref()),
            samba: listing.samba,
            names: listing.names.clone(),
            form: ShareForm::new(server, origin, others),
        }))
    }
}

#[uniffi::export]
impl SharesWindow {
    #[uniffi::constructor]
    pub fn new(domain: Arc<Domain>) -> Arc<Self> {
        let profile = &domain.write.profile;
        // The servers of the profile, in the order of their first opening.
        let known = profile
            .file_servers
            .iter()
            .cloned()
            .map(Known::remembered)
            .collect();
        Arc::new(Self {
            state: Mutex::new(State {
                known,
                ..State::default()
            }),
            jobs: Jobs::default(),
            connection: domain.write.connection.clone(),
            source: domain.source(),
            domain: profile.domain.clone(),
            read_only: profile.read_only,
            protection: Protection::of_profile(profile.smb2_signing),
        })
    }

    /// The servers offered now; [`SharesWindow::read_servers`] adds those of the directory.
    pub fn servers(&self) -> Vec<ShareServer> {
        servers_of(&lock(&self.state).known)
    }

    /// The server to put in the field when the window opens: the last one opened.
    pub fn last_server(&self) -> Option<String> {
        lock(&self.state).known.last().map(|k| k.name.clone())
    }

    /// The profile is read-only: no « New Share », no gesture that writes.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Reads the file servers of the directory; then await `next`.
    pub fn read_servers(&self) {
        let connection = self.connection.clone();
        self.jobs.spawn(
            "calinda file servers",
            move || Event::Servers(sf::read_servers(&connection)),
            None,
        );
    }

    /// Lists the shares of the server typed or chosen; None if nothing is typed. Gives the
    /// name of the server as it is read; then await `next`.
    pub fn open(&self, server: String) -> Option<String> {
        let name = sf::server_name(&server);
        if name.is_empty() {
            return None;
        }
        lock(&self.state).server = Some(name.clone());
        self.start_listing();
        Some(name)
    }

    /// Reads the shares of the server chosen again; false if none is chosen.
    pub fn reload(&self) -> bool {
        self.start_listing()
    }

    /// The server chosen.
    pub fn server(&self) -> Option<String> {
        lock(&self.state).server.clone()
    }

    /// What to show once the next job ends; None when no job runs. One caller at a time.
    pub async fn next(&self) -> Option<Vec<SharesUpdate>> {
        let event = self.jobs.next().await?;
        Some(self.handle(event))
    }

    /// The window closes: the answers still to come are dropped.
    pub fn close(&self) {
        let mut state = lock(&self.state);
        state.closed = true;
        state.generation += 1;
    }

    // --- Gestures ------------------------------------------------------------------------------

    /// The dialog of a new share on the server chosen; None if the list is not read or the
    /// profile is read-only.
    pub fn new_share(&self) -> Option<Arc<ShareFormModel>> {
        if self.read_only {
            return None;
        }
        self.form(None)
    }

    /// The dialog of the share `name`, read again.
    pub async fn edit(&self, name: String) -> ShareOpened {
        if self.read_only {
            return ShareOpened::Nothing;
        }
        match self.read_again(name).await {
            Ok(spec) => self
                .form(Some(spec))
                .map_or(ShareOpened::Nothing, |form| ShareOpened::Form { form }),
            Err(opened) => opened,
        }
    }

    /// The permissions of the share `name`, read again.
    pub async fn permissions(&self, name: String) -> ShareOpened {
        if self.read_only {
            return ShareOpened::Nothing;
        }
        let spec = match self.read_again(name).await {
            Ok(spec) => spec,
            Err(opened) => return opened,
        };
        let state = lock(&self.state);
        let (Some(server), Some(listing)) = (state.server.as_deref(), state.listing.as_ref())
        else {
            return ShareOpened::Nothing;
        };
        ShareOpened::Permissions {
            permissions: Arc::new(SharePermissions {
                form: Mutex::new(PermissionsForm::new(server, spec, listing.names.clone())),
                search: PrincipalSearch::new(self.source.clone(), self.domain.clone()),
            }),
        }
    }

    /// The deletion of the share `name`, read again, for the preview.
    pub async fn delete(&self, name: String) -> ShareOpened {
        if self.read_only {
            return ShareOpened::Nothing;
        }
        let spec = match self.read_again(name).await {
            Ok(spec) => spec,
            Err(opened) => return opened,
        };
        let Some(server) = lock(&self.state).server.clone() else {
            return ShareOpened::Nothing;
        };
        ShareOpened::Deletion {
            proposal: Proposal::changeset(sf::deletion(&server, spec)).as_destructive(),
        }
    }

    /// The effective access of an account to the root of the share `name` (read-only profile
    /// included).
    pub fn access(&self, name: String) -> Option<Arc<EffectiveAccess>> {
        let server = lock(&self.state).server.clone()?;
        Some(EffectiveAccess::new(
            self.connection.clone(),
            self.source.clone(),
            &self.domain,
            &server,
            &name,
            "",
            true,
            self.protection,
        ))
    }
}

// --- The form of a share -----------------------------------------------------------------------

/// What the dialog of a share holds, as typed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareFields {
    pub name: String,
    pub path: String,
    pub remark: String,
    /// Maximum connections; None: no limit.
    pub limit: Option<u32>,
    /// Place in `caching_choices`.
    pub caching: u32,
    /// Access-based enumeration.
    pub abe: bool,
}

impl From<&ShareFields> for ShareInput {
    fn from(fields: &ShareFields) -> Self {
        Self {
            name: fields.name.clone(),
            path: fields.path.clone(),
            remark: fields.remark.clone(),
            limit: fields.limit,
            caching: usize::try_from(fields.caching).unwrap_or(0),
            abe: fields.abe,
        }
    }
}

/// What the dialog of a share shows when it opens.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareFormShown {
    /// A new share: the name can be typed.
    pub new: bool,
    /// The UNC of the share, or where the new one goes.
    pub subtitle: String,
    pub initial: ShareFields,
    /// Why the name of a share read cannot be changed (its tooltip).
    pub rename_note: Option<String>,
    /// Under « Access-based enumeration » on a Samba server.
    pub enumeration_note: Option<String>,
    /// Under the options when Samba keeps them (a share of smb.conf).
    pub options_note: Option<String>,
    /// The row of the permissions: what they are, and where they are changed.
    pub permissions_title: String,
    pub permissions_subtitle: String,
    /// « Offline availability », in the order of `ShareFields::caching`.
    pub caching_choices: Vec<String>,
}

/// What « Continue » may do, after each keystroke.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareCheck {
    /// The reasons that prevent writing, one per line; empty when none.
    pub problems: String,
    pub can_continue: bool,
}

/// The dialog of a share, new or read again (`share_form::ShareForm`).
#[derive(Debug, uniffi::Object)]
pub struct ShareFormModel {
    form: ShareForm,
    names: Names,
    samba: bool,
    kept: bool,
}

#[uniffi::export]
impl ShareFormModel {
    pub fn shown(&self) -> ShareFormShown {
        let input = self.form.initial();
        let new = self.form.origin().is_none();
        let (permissions_title, permissions_subtitle) = self.form.permissions(&self.names);
        ShareFormShown {
            new,
            subtitle: self.form.subtitle(),
            initial: ShareFields {
                name: input.name,
                path: input.path,
                remark: input.remark,
                limit: input.limit,
                caching: index(input.caching),
                abe: input.abe,
            },
            rename_note: (!new).then(sf::rename_note),
            enumeration_note: self.samba.then(sf::samba_enumeration_note),
            options_note: self.kept.then(sf::options_kept_note),
            permissions_title,
            permissions_subtitle,
            // The choices of the template, in the order of `share_form::CACHING`.
            caching_choices: [
                "Only the files the user chooses",
                "All the files opened",
                "All the files opened, optimized for performance",
                "No file",
            ]
            .into_iter()
            .map(tr)
            .collect(),
        }
    }

    /// The fields checked, at each keystroke.
    pub fn check(&self, fields: ShareFields) -> ShareCheck {
        match self.form.read(&ShareInput::from(&fields)) {
            Ok(_) => ShareCheck {
                problems: String::new(),
                can_continue: true,
            },
            Err(errors) => ShareCheck {
                problems: errors.join("\n"),
                can_continue: false,
            },
        }
    }

    /// « Continue »: the write for the preview; None if the fields are refused.
    pub fn proposal(&self, fields: ShareFields) -> Option<Arc<Proposal>> {
        let spec = self.form.read(&ShareInput::from(&fields)).ok()?;
        Some(Proposal::changeset(self.form.changeset(spec)))
    }
}

// --- The permissions of a share ----------------------------------------------------------------

/// « Allowed » or « Denied » of a row, and its choices.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ShareLevelChoice {
    pub deny: bool,
    pub label: String,
    /// The accessible name of the choice: the label and the principal.
    pub accessible: String,
    pub choices: Vec<String>,
    pub selected: u32,
}

/// A group or an account of the permissions of a share.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SharePermissionRow {
    pub name: String,
    pub sid: String,
    /// « Allowed », then « Denied ».
    pub levels: Vec<ShareLevelChoice>,
    /// The accessible name of « Remove ».
    pub remove_label: String,
}

/// The permissions as the dialog shows them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SharePermissionsState {
    pub unc: String,
    pub rows: Vec<SharePermissionRow>,
    /// Nobody is allowed: said under the list.
    pub nobody: bool,
    /// Why nothing can be written (« Nothing has changed. » included); None when it can.
    pub problem: Option<String>,
    pub can_continue: bool,
}

/// What adding a group or an account came to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SharePrincipalAdded {
    State {
        state: SharePermissionsState,
    },
    /// Its SID could not be read: this alert.
    Failed {
        message: WriteMessage,
    },
    /// Not a result of the last search, or no SID.
    Nothing,
}

/// The identities the dialog offers without a search, as the template does.
const SHARE_WELL_KNOWN: [(&str, &str); 3] = [
    ("Everyone", "S-1-1-0"),
    ("Authenticated Users", "S-1-5-11"),
    ("Administrators", "S-1-5-32-544"),
];

/// The draft of the permissions of a share (`share_form::PermissionsForm`).
#[derive(Debug, uniffi::Object)]
pub struct SharePermissions {
    form: Mutex<PermissionsForm>,
    search: PrincipalSearch,
}

impl SharePermissions {
    fn shown(form: &PermissionsForm) -> SharePermissionsState {
        let read = form.read();
        SharePermissionsState {
            unc: form.unc(),
            rows: form
                .rows()
                .into_iter()
                .map(|row| SharePermissionRow {
                    levels: row
                        .levels
                        .into_iter()
                        .map(|level| ShareLevelChoice {
                            deny: level.deny,
                            label: level.label,
                            accessible: level.accessible,
                            choices: level.choices.into_iter().map(|(_, text)| text).collect(),
                            selected: index(level.selected),
                        })
                        .collect(),
                    name: row.name,
                    sid: row.sid,
                    remove_label: row.remove,
                })
                .collect(),
            nobody: form.nobody(),
            can_continue: read.is_ok(),
            problem: read.err(),
        }
    }
}

#[uniffi::export]
impl SharePermissions {
    pub fn state(&self) -> SharePermissionsState {
        Self::shown(&lock(&self.form))
    }

    /// The choice of rank `choice` of « Allowed » (`deny` false) or « Denied » of the row
    /// `index`.
    pub fn set_level(&self, index: u32, deny: bool, choice: u32) -> SharePermissionsState {
        let mut form = lock(&self.form);
        let (Ok(row), Ok(choice)) = (usize::try_from(index), usize::try_from(choice)) else {
            return Self::shown(&form);
        };
        let level = form
            .rows()
            .get(row)
            .and_then(|r| r.levels.iter().find(|l| l.deny == deny).cloned())
            .and_then(|l| l.choices.get(choice).map(|(level, _)| *level));
        if let Some(level) = level {
            form.set_level(row, deny, level);
        }
        Self::shown(&form)
    }

    pub fn remove(&self, index: u32) -> SharePermissionsState {
        let mut form = lock(&self.form);
        if let Ok(i) = usize::try_from(index) {
            form.remove(i);
        }
        Self::shown(&form)
    }

    /// Everyone, Authenticated Users, Administrators.
    pub fn well_known(&self) -> Vec<WellKnownPrincipal> {
        well_known(&SHARE_WELL_KNOWN)
    }

    /// The identity of SID `sid` added with « Read » (one already listed stays as it is).
    pub fn add_sid(&self, sid: String) -> SharePermissionsState {
        let mut form = lock(&self.form);
        if let Ok(sid) = sid.parse::<Sid>() {
            form.add(sid);
        }
        Self::shown(&form)
    }

    /// Every entry of SID `sid` removed (trials).
    pub fn remove_sid(&self, sid: String) -> SharePermissionsState {
        let mut form = lock(&self.form);
        if let Ok(sid) = sid.parse::<Sid>() {
            form.remove_sid(&sid);
        }
        Self::shown(&form)
    }

    /// Searches the groups and accounts to add; None if another search started meanwhile.
    pub async fn search(&self, text: String) -> Option<Candidates> {
        self.search.search(text).await
    }

    /// The result of DN `dn` added with « Read », under the name it was shown with.
    pub async fn add(&self, dn: String) -> SharePrincipalAdded {
        match self.search.choose(dn).await {
            Ok(Some(principal)) => {
                let mut form = lock(&self.form);
                form.add_name(principal.sid, &principal.name, &principal.dn);
                form.add(principal.sid);
                SharePrincipalAdded::State {
                    state: Self::shown(&form),
                }
            }
            Ok(None) => SharePrincipalAdded::Nothing,
            Err(message) => SharePrincipalAdded::Failed { message },
        }
    }

    /// « Continue »: the write for the preview; None if nothing can be written.
    pub fn proposal(&self) -> Option<Arc<Proposal>> {
        let form = lock(&self.form);
        let descriptor = form.read().ok()?;
        Some(Proposal::changeset(form.changeset(descriptor)))
    }

    /// The groups and accounts with their levels, one line each (trials).
    pub fn lines(&self) -> Vec<String> {
        lock(&self.form).lines()
    }

    /// The dialog closes: a search still running is dropped.
    pub fn close(&self) {
        self.search.stop();
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::profile::Profile;

    use super::*;

    fn spec() -> ShareSpec {
        // Everyone: Read.
        let descriptor =
            annuaire_codecs::sddl::sd_from_sddl("O:BAG:BAD:(A;;0x1200a9;;;WD)", None, false)
                .unwrap()
                .encode()
                .unwrap();
        ShareSpec {
            name: "ep-commun".into(),
            path: "/srv/ep/commun".into(),
            remark: String::new(),
            max_uses: u32::MAX,
            flags: 0,
            descriptor: Some(descriptor),
            registry: None,
        }
    }

    fn source() -> Arc<DirectSource> {
        Arc::new(DirectSource::new(Profile::new("lab.test")))
    }

    #[test]
    fn a_new_share_and_its_checks() {
        let model = ShareFormModel {
            form: ShareForm::new("fs1.lab.test", None, vec!["commun".into()]),
            names: Names::new(),
            samba: true,
            kept: false,
        };
        let shown = model.shown();
        assert!(shown.new);
        assert_eq!(shown.subtitle, "New share on fs1.lab.test");
        assert_eq!(shown.caching_choices.len(), 4);
        assert_eq!(shown.caching_choices[0], "Only the files the user chooses");
        assert!(shown.enumeration_note.is_some() && shown.options_note.is_none());
        assert!(shown.rename_note.is_none());
        let mut fields = shown.initial;
        let check = model.check(fields.clone());
        assert!(!check.can_continue);
        assert!(check.problems.contains('\n'), "{}", check.problems);
        fields.name = "Commun".into();
        fields.path = "/srv/ep/x".into();
        let check = model.check(fields.clone());
        assert_eq!(
            check.problems,
            "A share with this name already exists on this server."
        );
        assert!(model.proposal(fields.clone()).is_none());
        fields.name = "ep-nouveau".into();
        assert!(model.check(fields.clone()).can_continue);
        assert!(model.proposal(fields).is_some());
    }

    #[test]
    fn a_share_read_again() {
        let model = ShareFormModel {
            form: ShareForm::new("fs1.lab.test", Some(spec()), Vec::new()),
            names: Names::new(),
            samba: true,
            kept: true,
        };
        let shown = model.shown();
        assert!(!shown.new);
        assert_eq!(shown.subtitle, "\\\\fs1.lab.test\\ep-commun");
        assert!(shown.rename_note.is_some() && shown.options_note.is_some());
        assert_eq!(
            model.check(shown.initial.clone()).problems,
            "Nothing has changed."
        );
        let mut fields = shown.initial;
        fields.limit = Some(4);
        fields.caching = 3;
        assert!(model.check(fields).can_continue);
    }

    #[test]
    fn permissions_of_a_share() {
        let permissions = SharePermissions {
            form: Mutex::new(PermissionsForm::new("fs1.lab.test", spec(), Names::new())),
            search: PrincipalSearch::new(source(), "lab.test".into()),
        };
        let state = permissions.state();
        assert_eq!(state.unc, "\\\\fs1.lab.test\\ep-commun");
        assert_eq!(state.rows.len(), 1);
        assert_eq!(state.problem.as_deref(), Some("Nothing has changed."));
        let allowed = &state.rows[0].levels[0];
        assert!(!allowed.deny);
        assert_eq!(
            allowed.choices[usize::try_from(allowed.selected).unwrap()],
            "Read"
        );
        // Everyone: Change; then the Administrators added with Read.
        let change =
            u32::try_from(allowed.choices.iter().position(|c| c == "Change").unwrap()).unwrap();
        let state = permissions.set_level(0, false, change);
        assert!(state.can_continue && state.problem.is_none());
        assert_eq!(permissions.well_known().len(), 3);
        let state = permissions.add_sid("S-1-5-32-544".into());
        assert_eq!(state.rows.len(), 2);
        assert!(permissions.proposal().is_some());
        // Nobody allowed once the rows are removed.
        permissions.remove(1);
        let state = permissions.remove(0);
        assert!(state.nobody && state.rows.is_empty());
        // A row or a choice out of range changes nothing.
        assert_eq!(permissions.set_level(7, true, 9), state);
        assert!(matches!(
            crate::blocking::tests::wait(permissions.add("CN=x,DC=lab,DC=test".into())),
            SharePrincipalAdded::Nothing
        ));
    }

    #[test]
    fn nothing_to_search() {
        let search = PrincipalSearch::new(source(), "lab.test".into());
        let found = crate::blocking::tests::wait(search.search("  ".into())).unwrap();
        assert!(found.results.is_empty() && found.count.is_empty() && found.empty.is_none());
        assert!(search.found("CN=a,DC=lab,DC=test").is_none());
    }
}
