// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Folders and NTFS Permissions » of a share (`annuaire_views::share_session`), the
//! « Security » of a folder or file (`annuaire_views::ntfs_editor`) and the « Effective Access »
//! of an account (`annuaire_views::access_views`).
//!
//! **The SMB session.** [`ShareFolders`] holds the `ShareSession` of its share: opened at the
//! first reading, kept while the window is open, shared with the security dialogs it opens
//! (one negotiation instead of one per click). `ShareSession` and its `Session` are `Send`:
//! each reading runs it on a thread of the bridge (`blocking`), the session behind its own
//! mutex; no thread of the window is needed. [`ShareFolders::close`] closes the session when
//! the window closes (and so does dropping the object); a reading asked after it fails as a
//! lost session instead of opening a new one.
//!
//! **The editor.** `ntfs_editor::Editor` is plain data (`Send`): [`NtfsSecurity`] keeps it
//! behind a mutex, with the switches of the propagation. Every gesture is a synchronous method
//! that gives what to show again ([`NtfsShown`], the draft composed again by
//! `Editor::refresh`); the dialog of one entry is an [`NtfsEntryForm`] that writes into the
//! same editor. A write that touches what the children inherit is counted on the session,
//! confirmed apart ([`NtfsProceed::Confirm`]), then proposed with its count: the preview of the
//! door shows its progress, « Stop », and « Resume » after a stop.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use annuaire_codecs::Sid;
use annuaire_core::Connection;
use annuaire_core::effective_access::Target;
use annuaire_core::propagation;
use annuaire_core::source::DirectSource;
use annuaire_core::sysvol::{self, Protection, Session};
use annuaire_views::access_views as av;
use annuaire_views::errors;
use annuaire_views::i18n::tr;
use annuaire_views::ntfs_editor::{self as ne, AceForm, Editor, EntryRow};
use annuaire_views::share_session::{self as ss, ShareSession};

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::shares::{PrincipalSearch, WellKnownPrincipal, well_known};
use crate::sheet::Candidates;
use crate::writes::{Proposal, WriteMessage};

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

fn place(i: u32) -> usize {
    usize::try_from(i).unwrap_or(usize::MAX)
}

// --- The session -----------------------------------------------------------------------------

/// The session of the share, and whether its window closed it.
#[derive(Debug, Clone)]
struct Smb {
    session: ShareSession,
    closed: Arc<AtomicBool>,
}

impl Smb {
    /// `work` on the session, on a thread of the bridge; a lost session once closed.
    async fn run<T: Send + 'static>(
        &self,
        name: &str,
        work: impl FnOnce(&mut Session) -> sysvol::Result<T> + Send + 'static,
    ) -> sysvol::Result<T> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(ss::lost());
        }
        let session = self.session.clone();
        blocking(name, move || session.with(work)).await
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.session.close();
        }
    }
}

// --- Folders of a share ------------------------------------------------------------------------

/// A folder of the tree: its name and its path in the share (« » for the root).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FolderEntry {
    pub name: String,
    pub path: String,
}

/// A file of the folder chosen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FileEntry {
    pub path: String,
    pub name: String,
    /// In bytes: the interface says it in its own way.
    pub size: u64,
    /// The accessible names of its « Security » and « Effective Access » buttons.
    pub security_label: String,
    pub access_label: String,
}

/// The folders of a folder, or why they cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FoldersRead {
    Folders {
        folders: Vec<FolderEntry>,
    },
    /// `title` and `description`: the page shown in place of the tree when the root cannot be
    /// read; `message`: what is told for a folder below it.
    Failed {
        title: String,
        description: String,
        message: String,
    },
}

/// The files of a folder, or why they cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FilesRead {
    /// The files, and what is said under them (how many, or that there is none).
    Files {
        files: Vec<FileEntry>,
        text: String,
    },
    Failed {
        message: String,
    },
}

/// The folders of a share and their NTFS permissions (see the head of this file).
#[derive(Debug, uniffi::Object)]
pub struct ShareFolders {
    smb: Smb,
    connection: Arc<Connection>,
    source: Arc<DirectSource>,
    domain: String,
    read_only: bool,
    protection: Protection,
}

impl ShareFolders {
    /// What the session answered for the folder `path` alone.
    async fn children(
        &self,
        path: &str,
    ) -> Result<Option<Vec<sysvol::Entry>>, sysvol::SysvolError> {
        let target = path.to_owned();
        let read = self
            .smb
            .run("calinda folders", move |s| s.children(&[target]))
            .await;
        ss::only(read, path)
    }
}

impl Drop for ShareFolders {
    fn drop(&mut self) {
        self.smb.close();
    }
}

#[uniffi::export]
impl ShareFolders {
    #[uniffi::constructor]
    pub fn new(domain: Arc<Domain>, server: String, share: String) -> Arc<Self> {
        let profile = &domain.write.profile;
        let protection = Protection::of_profile(profile.smb2_signing);
        Arc::new(Self {
            smb: Smb {
                session: ShareSession::new(&server, &share, protection),
                closed: Arc::new(AtomicBool::new(false)),
            },
            connection: domain.write.connection.clone(),
            source: domain.source(),
            domain: profile.domain.clone(),
            read_only: profile.read_only,
            protection,
        })
    }

    pub fn server(&self) -> String {
        self.smb.session.server.clone()
    }

    pub fn share(&self) -> String {
        self.smb.session.share.clone()
    }

    /// `\\server\share\path`.
    pub fn unc(&self, path: String) -> String {
        self.smb.session.unc(&path)
    }

    /// The folders of the folder `path` (« »: the root, which opens the session).
    pub async fn folders(&self, path: String) -> FoldersRead {
        let failed = |error: &sysvol::SysvolError| {
            let (title, description) = ss::failure(error, &self.smb.session);
            FoldersRead::Failed {
                title,
                description,
                message: errors::file_problem(error, &self.smb.session.server).message,
            }
        };
        match self.children(&path).await {
            Ok(Some(entries)) => FoldersRead::Folders {
                folders: ss::folders(&entries)
                    .into_iter()
                    .map(|(name, path)| FolderEntry { name, path })
                    .collect(),
            },
            Ok(None) => failed(&ss::lost()),
            Err(error) => failed(&error),
        }
    }

    /// The files of the folder `path`, read when asked (a folder may hold thousands).
    pub async fn files(&self, path: String) -> FilesRead {
        match self.children(&path).await {
            Ok(Some(entries)) => {
                let files: Vec<FileEntry> = ss::files(&entries)
                    .into_iter()
                    .map(|f| FileEntry {
                        path: f.path,
                        name: f.name,
                        size: f.size,
                        security_label: f.security,
                        access_label: f.access,
                    })
                    .collect();
                FilesRead::Files {
                    text: ss::files_text(files.len()),
                    files,
                }
            }
            Ok(None) => FilesRead::Failed {
                message: errors::file_problem(&ss::lost(), &self.smb.session.server).message,
            },
            Err(error) => FilesRead::Failed {
                message: errors::file_problem(&error, &self.smb.session.server).message,
            },
        }
    }

    /// The « Security » of the folder (`folder`) or file `path`, on the session of the window;
    /// to read by [`NtfsSecurity::load`].
    pub fn security(&self, path: String, folder: bool) -> Arc<NtfsSecurity> {
        Arc::new(NtfsSecurity {
            smb: self.smb.clone(),
            connection: self.connection.clone(),
            protection: self.protection,
            server: self.smb.session.server.clone(),
            path,
            folder,
            shared: Arc::new(Shared {
                state: Mutex::new(NtfsState::default()),
                read_only: self.read_only,
            }),
            search: PrincipalSearch::new(self.source.clone(), self.domain.clone()),
        })
    }

    /// The « Effective Access » of an account to the folder or file `path`.
    pub fn access(&self, path: String, folder: bool) -> Arc<EffectiveAccess> {
        EffectiveAccess::new(
            self.connection.clone(),
            self.source.clone(),
            &self.domain,
            &self.smb.session.server,
            &self.smb.session.share,
            &path,
            folder,
            self.protection,
        )
    }

    /// The window closes: so does the session (in a thread of its own).
    pub fn close(&self) {
        self.smb.close();
    }
}

// --- Security of a folder or file -----------------------------------------------------------------

/// A permission or an auditing entry, as listed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NtfsEntry {
    pub who: String,
    /// Rights, scope and, for an inherited entry, where it comes from.
    pub subtitle: String,
    /// What the icon says: « Allow », « Deny », or the kind of auditing.
    pub mark: String,
    pub deny: bool,
    /// Place among the explicit entries, when it can be edited and removed; None: inherited,
    /// or the profile is read-only.
    pub explicit: Option<u32>,
    /// The accessible names of « Edit » and « Remove ».
    pub edit_label: String,
    pub remove_label: String,
}

/// The auditing entries, when they were read (J8.7).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NtfsAuditShown {
    pub entries: Vec<NtfsEntry>,
    pub inheritance: String,
    pub inheritance_button: String,
}

/// The « Security » of an element as the dialog shows it, after each gesture.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NtfsShown {
    pub unc: String,
    pub folder: bool,
    /// The profile writes: the gestures that change the draft are offered.
    pub editable: bool,
    /// The owner, named, and its SID.
    pub owner: String,
    pub entries: Vec<NtfsEntry>,
    /// What the row of the inheritance says, and the label of its button.
    pub inheritance: String,
    pub inheritance_button: String,
    pub audit: Option<NtfsAuditShown>,
    /// In place of the auditing entries when they were not read.
    pub audit_notice: Option<String>,
    /// The switches of the propagation (a folder only).
    pub replace: bool,
    pub replace_owner: bool,
    pub replace_audit: bool,
    /// Why nothing can be written, when it is worth showing.
    pub problem: Option<String>,
    pub can_continue: bool,
    /// Nobody but the owner can open the element: said under the list.
    pub nobody: bool,
}

/// What the reading of the element came to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NtfsLoad {
    Ready {
        shown: NtfsShown,
    },
    /// The page shown in place of the dialog.
    Failed {
        title: String,
        description: String,
    },
}

/// A switch of the propagation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NtfsReplace {
    /// « Replace all child object permission entries… ».
    Permissions,
    /// « Replace owner on subcontainers and objects ».
    Owner,
    /// « Replace all child object auditing entries… ».
    Auditing,
}

/// The button of the inheritance pressed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NtfsInheritance {
    /// Turned on again: what to show.
    Shown { shown: NtfsShown },
    /// To disable it, the question of Windows: what becomes of the inherited entries.
    Ask {
        title: String,
        text: String,
        cancel: String,
        /// The destructive answer.
        remove: String,
        /// The default answer.
        convert: String,
    },
}

/// What « Continue » leads to.
#[derive(Debug, uniffi::Enum)]
pub enum NtfsProceed {
    /// The write, for the preview.
    Proposal {
        proposal: Arc<Proposal>,
    },
    /// A propagation: this confirmation first, then [`NtfsSecurity::confirmed`].
    Confirm {
        heading: String,
        text: String,
        total: u64,
        cancel: String,
        confirm: String,
    },
    Failed {
        message: WriteMessage,
    },
    /// Nothing can be written.
    Nothing,
}

/// What choosing a group or an account in the directory came to.
#[derive(Debug, uniffi::Enum)]
pub enum NtfsAdded {
    /// The entry dialog of the entry offered for it.
    Form {
        form: Arc<NtfsEntryForm>,
    },
    Failed {
        message: WriteMessage,
    },
    Nothing,
}

/// What choosing an owner in the directory came to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum NtfsOwnerChosen {
    Shown { shown: NtfsShown },
    Failed { message: WriteMessage },
    Nothing,
}

/// A choice of the dialog of the owner offered without a search.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NtfsOwnerChoice {
    pub label: String,
    /// Under the label: the SID, or why it cannot be offered.
    pub subtitle: String,
    /// None: it cannot be chosen.
    pub sid: Option<String>,
}

#[derive(Debug, Default)]
struct NtfsState {
    editor: Option<Editor>,
    replace: bool,
    replace_owner: bool,
    replace_audit: bool,
    /// The elements counted for the confirmation being shown.
    total: Option<usize>,
}

/// The draft, shared by the dialog and the dialog of one entry.
#[derive(Debug)]
struct Shared {
    state: Mutex<NtfsState>,
    read_only: bool,
}

impl Shared {
    /// The switches given to the editor, the draft composed again, and what to show.
    fn shown(&self, state: &mut NtfsState) -> Option<NtfsShown> {
        let (replace, replace_owner, replace_audit) =
            (state.replace, state.replace_owner, state.replace_audit);
        let editor = state.editor.as_mut()?;
        editor.set_replace(replace);
        editor.set_replace_owner(replace_owner);
        editor.set_replace_audit(replace_audit);
        let status = editor.refresh();
        let editable = !self.read_only;
        let row = |entry: EntryRow, audit: bool| NtfsEntry {
            edit_label: ne::action_label(&tr("Edit"), &entry.who, audit),
            remove_label: ne::action_label(&tr("Remove"), &entry.who, audit),
            explicit: entry.explicit.filter(|_| editable).map(index),
            who: entry.who,
            subtitle: entry.subtitle,
            mark: entry.mark,
            deny: entry.deny,
        };
        let entries = editor
            .entries()
            .into_iter()
            .map(|e| row(e, false))
            .collect();
        let (inheritance, inheritance_button) = editor.inheritance();
        let audit = if editor.has_audit() {
            let entries = editor
                .audit_entries()
                .into_iter()
                .map(|e| row(e, true))
                .collect();
            let (inheritance, inheritance_button) = editor.audit_inheritance();
            Some(NtfsAuditShown {
                entries,
                inheritance,
                inheritance_button,
            })
        } else {
            None
        };
        Some(NtfsShown {
            unc: editor.unc(),
            folder: editor.folder(),
            editable,
            owner: editor.owner_text(),
            entries,
            inheritance,
            inheritance_button,
            audit,
            audit_notice: editor.audit_notice(),
            replace,
            replace_owner,
            replace_audit,
            problem: status.problems_visible.then_some(status.error),
            can_continue: status.can_continue && editable,
            nobody: status.nobody,
        })
    }

    /// `work` on the editor (when the profile writes), then what to show.
    fn change(&self, work: impl FnOnce(&mut Editor)) -> Option<NtfsShown> {
        let mut state = lock(&self.state);
        if !self.read_only
            && let Some(editor) = state.editor.as_mut()
        {
            work(editor);
        }
        self.shown(&mut state)
    }
}

/// The identities the dialog offers without a search, as the template does.
const NTFS_WELL_KNOWN: [(&str, &str); 5] = [
    ("Everyone", "S-1-1-0"),
    ("Authenticated Users", "S-1-5-11"),
    ("Users", "S-1-5-32-545"),
    ("Administrators", "S-1-5-32-544"),
    ("CREATOR OWNER", "S-1-3-0"),
];

/// The « Security » of a folder or file of a share (see the head of this file).
#[derive(Debug, uniffi::Object)]
pub struct NtfsSecurity {
    smb: Smb,
    connection: Arc<Connection>,
    protection: Protection,
    server: String,
    path: String,
    folder: bool,
    shared: Arc<Shared>,
    search: PrincipalSearch,
}

impl NtfsSecurity {
    fn form(
        &self,
        name: String,
        ace: annuaire_codecs::sd::Ace,
        target: EntryTarget,
    ) -> Arc<NtfsEntryForm> {
        let audit = match target {
            EntryTarget::Replace { audit, .. } | EntryTarget::Add { audit } => audit,
        };
        Arc::new(NtfsEntryForm {
            form: Mutex::new(AceForm::new(ace, self.folder, audit)),
            name,
            target,
            shared: self.shared.clone(),
        })
    }

    /// The entry Windows offers for `sid` (an auditing one if `audit` and the auditing entries
    /// were read), in its dialog.
    fn offer(&self, sid: Sid, audit: bool) -> Option<Arc<NtfsEntryForm>> {
        if self.shared.read_only {
            return None;
        }
        let (name, ace, audit) = {
            let state = lock(&self.shared.state);
            let editor = state.editor.as_ref()?;
            let audit = audit && editor.has_audit();
            let ace = if audit {
                editor.offered_audit(&sid)
            } else {
                editor.offered(&sid)
            }?;
            (editor.name_of(&sid), ace, audit)
        };
        Some(self.form(name, ace, EntryTarget::Add { audit }))
    }

    fn proposal(&self, count: Option<usize>) -> NtfsProceed {
        let state = lock(&self.shared.state);
        match state.editor.as_ref().and_then(|e| e.changeset(count)) {
            Some(changeset) => NtfsProceed::Proposal {
                proposal: Proposal::changeset(changeset),
            },
            None => NtfsProceed::Nothing,
        }
    }
}

#[uniffi::export]
impl NtfsSecurity {
    /// `\\server\share\path`.
    pub fn unc(&self) -> String {
        self.smb.session.unc(&self.path)
    }

    pub fn folder(&self) -> bool {
        self.folder
    }

    /// Reads the element and its ancestors in one batch, then the names of their SIDs.
    pub async fn load(&self) -> NtfsLoad {
        let path = self.path.clone();
        let fetched = self
            .smb
            .run("calinda ntfs read", move |s| ne::fetch(s, &path))
            .await;
        let decoded = match fetched {
            Ok(fetched) => fetched.decode(&self.path),
            Err(error) => Err(ne::Unreadable::Server(error)),
        };
        let descriptors = match decoded {
            Ok(Some(descriptors)) => descriptors,
            Ok(None) => {
                let (title, description) = ne::Unreadable::Server(ss::lost()).page(&self.server);
                return NtfsLoad::Failed { title, description };
            }
            Err(error) => {
                let (title, description) = error.page(&self.server);
                return NtfsLoad::Failed { title, description };
            }
        };
        let sids = descriptors.sids();
        let (connection, server, protection) = (
            self.connection.clone(),
            self.server.clone(),
            self.protection,
        );
        let names = blocking("calinda ntfs names", move || {
            ne::name_all(Some(connection), &server, sids, protection)
        })
        .await;
        let editor = Editor::new(
            &self.server,
            &self.smb.session.share,
            &self.path,
            self.folder,
            descriptors.named(names),
        );
        let mut state = lock(&self.shared.state);
        state.editor = Some(editor);
        match self.shared.shown(&mut state) {
            Some(shown) => NtfsLoad::Ready { shown },
            None => NtfsLoad::Failed {
                title: tr("Permissions cannot be read"),
                description: String::new(),
            },
        }
    }

    /// What to show now; None before the reading.
    pub fn shown(&self) -> Option<NtfsShown> {
        self.shared.shown(&mut lock(&self.shared.state))
    }

    /// The explicit entry of rank `index` removed.
    pub fn remove(&self, index: u32, audit: bool) -> Option<NtfsShown> {
        self.shared.change(|e| {
            if audit {
                e.remove_audit_entry(place(index));
            } else {
                e.remove_entry(place(index));
            }
        })
    }

    /// The dialog of the explicit entry of rank `index`.
    pub fn edit(&self, index: u32, audit: bool) -> Option<Arc<NtfsEntryForm>> {
        if self.shared.read_only {
            return None;
        }
        let (name, ace) = {
            let state = lock(&self.shared.state);
            let editor = state.editor.as_ref()?;
            if audit {
                editor.audit_entry(place(index))
            } else {
                editor.entry(place(index))
            }?
        };
        Some(self.form(
            name,
            ace,
            EntryTarget::Replace {
                index: place(index),
                audit,
            },
        ))
    }

    /// The button of the inheritance of the permissions (`audit` false) or of the auditing
    /// entries: turned on again, or the question before it is disabled.
    pub fn inheritance(&self, audit: bool) -> Option<NtfsInheritance> {
        let protected = {
            let state = lock(&self.shared.state);
            let editor = state.editor.as_ref()?;
            if audit {
                editor.audit_protected()
            } else {
                editor.protected()
            }
        };
        if protected {
            let shown = self.shared.change(|e| {
                if audit {
                    e.enable_audit_inheritance();
                } else {
                    e.enable_inheritance();
                }
            })?;
            return Some(NtfsInheritance::Shown { shown });
        }
        Some(NtfsInheritance::Ask {
            title: tr("Disable Inheritance"),
            text: if audit {
                tr("What should become of the auditing entries inherited from the parent folder?")
            } else {
                tr("What should become of the entries inherited from the parent folder?")
            },
            cancel: tr("Cancel"),
            remove: tr("Remove All Inherited Entries"),
            convert: tr("Convert into Explicit Entries"),
        })
    }

    /// The answer to the question: the inherited entries made explicit (`convert`), or removed.
    pub fn disable_inheritance(&self, audit: bool, convert: bool) -> Option<NtfsShown> {
        self.shared.change(|e| {
            if audit {
                e.disable_audit_inheritance(convert);
            } else {
                e.disable_inheritance(convert);
            }
        })
    }

    /// A switch of the propagation.
    pub fn set_replace(&self, which: NtfsReplace, on: bool) -> Option<NtfsShown> {
        let mut state = lock(&self.shared.state);
        if !self.shared.read_only {
            match which {
                NtfsReplace::Permissions => state.replace = on,
                NtfsReplace::Owner => state.replace_owner = on,
                NtfsReplace::Auditing => state.replace_audit = on,
            }
        }
        self.shared.shown(&mut state)
    }

    // --- Groups and accounts ---------------------------------------------------------------

    /// Everyone, Authenticated Users, Users, Administrators, CREATOR OWNER.
    pub fn well_known(&self) -> Vec<WellKnownPrincipal> {
        well_known(&NTFS_WELL_KNOWN)
    }

    /// The entry dialog for the identity of SID `sid`; an auditing entry if `audit` (« Kind of
    /// Entry ») and the auditing entries were read.
    pub fn add_sid(&self, sid: String, audit: bool) -> Option<Arc<NtfsEntryForm>> {
        self.offer(sid.parse().ok()?, audit)
    }

    /// Searches the groups and accounts; None if another search started meanwhile.
    pub async fn search(&self, text: String) -> Option<Candidates> {
        self.search.search(text).await
    }

    /// The result of DN `dn` chosen: the entry dialog of the entry offered for it.
    pub async fn add(&self, dn: String, audit: bool) -> NtfsAdded {
        match self.search.choose(dn).await {
            Ok(Some(principal)) => {
                if let Some(editor) = lock(&self.shared.state).editor.as_mut() {
                    editor.add_name(principal.sid, &principal.name, &principal.dn);
                }
                self.offer(principal.sid, audit)
                    .map_or(NtfsAdded::Nothing, |form| NtfsAdded::Form { form })
            }
            Ok(None) => NtfsAdded::Nothing,
            Err(message) => NtfsAdded::Failed { message },
        }
    }

    // --- Owner -----------------------------------------------------------------------------

    /// « Myself »: the account bound (`whoami`, then its SID).
    pub async fn myself(&self) -> NtfsOwnerChoice {
        let connection = self.connection.clone();
        let found = blocking("calinda own sid", move || {
            annuaire_core::security::own_sid(&connection)
        })
        .await;
        match found {
            Ok(Some(sid)) => NtfsOwnerChoice {
                label: tr("Myself"),
                subtitle: sid.to_string(),
                sid: Some(sid.to_string()),
            },
            _ => NtfsOwnerChoice {
                label: tr("Myself"),
                subtitle: tr("The account in use cannot be read in the directory."),
                sid: None,
            },
        }
    }

    /// « Administrators », as the template offers it.
    pub fn administrators(&self) -> NtfsOwnerChoice {
        NtfsOwnerChoice {
            label: tr("Administrators"),
            subtitle: "BUILTIN\\Administrators (S-1-5-32-544)".to_owned(),
            sid: Some("S-1-5-32-544".to_owned()),
        }
    }

    /// The owner of SID `sid` chosen.
    pub fn set_owner(&self, sid: String) -> Option<NtfsShown> {
        let sid: Sid = sid.parse().ok()?;
        self.shared.change(|e| e.set_owner(sid, None))
    }

    /// The result of DN `dn` chosen as the owner.
    pub async fn set_owner_from(&self, dn: String) -> NtfsOwnerChosen {
        match self.search.choose(dn).await {
            Ok(Some(principal)) => self
                .shared
                .change(|e| e.set_owner(principal.sid, Some(&principal.name)))
                .map_or(NtfsOwnerChosen::Nothing, |shown| NtfsOwnerChosen::Shown {
                    shown,
                }),
            Ok(None) => NtfsOwnerChosen::Nothing,
            Err(message) => NtfsOwnerChosen::Failed { message },
        }
    }

    // --- Writing ---------------------------------------------------------------------------

    /// « Continue »: the write for the preview, or, if it propagates, the descendants counted
    /// on the session and the confirmation to show first.
    pub async fn proceed(&self) -> NtfsProceed {
        let propagates = {
            let mut state = lock(&self.shared.state);
            match self.shared.shown(&mut state) {
                Some(shown) if shown.can_continue => {}
                _ => return NtfsProceed::Nothing,
            }
            state.editor.as_ref().is_some_and(Editor::propagates)
        };
        if !propagates {
            return self.proposal(None);
        }
        let path = self.path.clone();
        let counted = self
            .smb
            .run("calinda ntfs count", move |s| propagation::count(s, &path))
            .await;
        match counted {
            Ok((folders, files)) => {
                let mut state = lock(&self.shared.state);
                let Some(confirmation) = state
                    .editor
                    .as_ref()
                    .map(|e| e.confirmation(folders, files))
                else {
                    return NtfsProceed::Nothing;
                };
                state.total = Some(confirmation.total);
                NtfsProceed::Confirm {
                    heading: confirmation.heading,
                    text: confirmation.text,
                    total: u64::try_from(confirmation.total).unwrap_or(u64::MAX),
                    cancel: tr("Cancel"),
                    confirm: tr("Continue to the Preview"),
                }
            }
            Err(error) => {
                let problem = errors::file_problem(&error, &self.server);
                NtfsProceed::Failed {
                    message: WriteMessage {
                        title: tr("The subfolders cannot be counted"),
                        text: problem.message,
                        detail: problem.detail,
                    },
                }
            }
        }
    }

    /// The confirmation accepted: the write with its propagation, for the preview.
    pub fn confirmed(&self) -> Option<Arc<Proposal>> {
        let total = lock(&self.shared.state).total.take()?;
        match self.proposal(Some(total)) {
            NtfsProceed::Proposal { proposal } => Some(proposal),
            _ => None,
        }
    }

    /// The dialog closes: a search still running is dropped.
    pub fn close(&self) {
        self.search.stop();
    }
}

// --- One entry -------------------------------------------------------------------------------------

/// Where the entry of the dialog goes once accepted.
#[derive(Debug, Clone, Copy)]
enum EntryTarget {
    Replace { index: usize, audit: bool },
    Add { audit: bool },
}

/// A fine right of the entry.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NtfsRight {
    pub bit: u32,
    pub title: String,
    pub on: bool,
}

/// The dialog of one entry as it shows it, after each change.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NtfsEntryShown {
    /// « Permission Entry » or « Auditing Entry ».
    pub title: String,
    /// The group or account, named.
    pub principal: String,
    /// « Allow », « Deny »; or success, failure, both.
    pub kinds: Vec<String>,
    pub kind: u32,
    /// A folder: the scope and « Only apply… » are offered.
    pub folder: bool,
    pub scopes: Vec<String>,
    pub scope: u32,
    pub one_level: bool,
    pub levels: Vec<String>,
    pub level: u32,
    pub rights: Vec<NtfsRight>,
}

/// The dialog of one entry, permission or auditing (`ntfs_editor::AceForm`).
#[derive(Debug, uniffi::Object)]
pub struct NtfsEntryForm {
    form: Mutex<AceForm>,
    name: String,
    target: EntryTarget,
    shared: Arc<Shared>,
}

impl NtfsEntryForm {
    fn shown_of(&self, form: &AceForm) -> NtfsEntryShown {
        NtfsEntryShown {
            title: form.title().unwrap_or_else(|| tr("Permission Entry")),
            principal: self.name.clone(),
            kinds: form
                .kinds()
                .unwrap_or_else(|| vec![tr("Allow"), tr("Deny")]),
            kind: index(form.kind()),
            folder: form.folder(),
            scopes: form.scopes(),
            scope: index(form.scope()),
            one_level: form.one_level(),
            levels: form.levels(),
            level: index(form.level()),
            rights: form
                .rights()
                .into_iter()
                .map(|(bit, title, on)| NtfsRight { bit, title, on })
                .collect(),
        }
    }

    fn change(&self, work: impl FnOnce(&mut AceForm)) -> NtfsEntryShown {
        let mut form = lock(&self.form);
        work(&mut form);
        self.shown_of(&form)
    }
}

#[uniffi::export]
impl NtfsEntryForm {
    pub fn shown(&self) -> NtfsEntryShown {
        self.shown_of(&lock(&self.form))
    }

    pub fn set_kind(&self, kind: u32) -> NtfsEntryShown {
        self.change(|f| f.set_kind(place(kind)))
    }

    pub fn set_scope(&self, scope: u32) -> NtfsEntryShown {
        self.change(|f| f.set_scope(place(scope)))
    }

    pub fn set_one_level(&self, on: bool) -> NtfsEntryShown {
        self.change(|f| f.set_one_level(on))
    }

    /// A level chosen: the rights become those of the level (« Special permissions » changes
    /// nothing).
    pub fn set_level(&self, level: u32) -> NtfsEntryShown {
        self.change(|f| {
            f.choose_level(place(level));
        })
    }

    /// A fine right switched: the level becomes the one the rights match.
    pub fn set_right(&self, bit: u32, on: bool) -> NtfsEntryShown {
        self.change(|f| {
            let bits = f
                .rights()
                .into_iter()
                .filter(|(b, _, active)| if *b == bit { on } else { *active })
                .fold(0, |bits, (b, _, _)| bits | b);
            f.set_rights(bits);
        })
    }

    /// « OK »: the entry joins the draft of the dialog, which gives what to show again; None
    /// if the entry cannot be made.
    pub fn accept(&self) -> Option<NtfsShown> {
        let ace = lock(&self.form).entry()?;
        let target = self.target;
        self.shared.change(move |e| match target {
            EntryTarget::Replace {
                index,
                audit: false,
            } => e.replace_entry(index, ace),
            EntryTarget::Replace { index, audit: true } => e.replace_audit_entry(index, ace),
            EntryTarget::Add { audit: false } => e.add(ace),
            EntryTarget::Add { audit: true } => e.add_audit(ace),
        })
    }
}

// --- Effective access --------------------------------------------------------------------------------

/// A right of the list, granted or not, and why.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccessRight {
    pub name: String,
    /// What keeps it from the account, or nothing, then what decides it, one per line.
    pub subtitle: String,
    pub granted: bool,
    /// What the icon says.
    pub mark: String,
}

/// What the dialog shows once an account or a group is chosen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AccessResult {
    Shown {
        principal: String,
        dn: String,
        summary: String,
        /// Said under the summary when a group was given in place of an account.
        group_note: String,
        rights: Vec<AccessRight>,
        notes: String,
        identities: String,
        /// Summary, masks, then each right and what decides it (trials).
        lines: Vec<String>,
    },
    Failed {
        principal: String,
        dn: String,
        text: String,
    },
    /// Another account was chosen meanwhile.
    Stale,
}

/// The « Effective Access » of an account or a group to a folder or a file of a share.
#[derive(Debug, uniffi::Object)]
pub struct EffectiveAccess {
    connection: Arc<Connection>,
    target: Target,
    folder: bool,
    protection: Protection,
    domain: String,
    search: PrincipalSearch,
    generation: Mutex<u64>,
}

impl EffectiveAccess {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        connection: Arc<Connection>,
        source: Arc<DirectSource>,
        domain: &str,
        server: &str,
        share: &str,
        path: &str,
        folder: bool,
        protection: Protection,
    ) -> Arc<Self> {
        Arc::new(Self {
            connection,
            target: Target {
                server: server.to_owned(),
                share: share.to_owned(),
                path: path.to_owned(),
            },
            folder,
            protection,
            domain: domain.to_owned(),
            search: PrincipalSearch::new(source, domain.to_owned()),
            generation: Mutex::new(0),
        })
    }
}

#[uniffi::export]
impl EffectiveAccess {
    /// `\\server\share\path`.
    pub fn unc(&self) -> String {
        annuaire_core::changes::unc(&self.target.server, &self.target.share, &self.target.path)
    }

    /// What says that the reading goes on.
    pub fn reading_text(&self) -> String {
        av::reading_text()
    }

    /// Searches the accounts and groups; None if another search started meanwhile.
    pub async fn search(&self, text: String) -> Option<Candidates> {
        self.search.search(text).await
    }

    /// The access of the account or group `dn` (a result of the last search, or any DN),
    /// computed as the server would.
    pub async fn compute(&self, dn: String) -> AccessResult {
        let principal = self
            .search
            .found(&dn)
            .map_or_else(|| dn.clone(), |view| view.title);
        let generation = {
            let mut generation = lock(&self.generation);
            *generation += 1;
            *generation
        };
        let (connection, target, protection, who) = (
            self.connection.clone(),
            self.target.clone(),
            self.protection,
            dn.clone(),
        );
        let read = blocking("calinda access", move || {
            av::read(connection, &who, &target, protection)
        })
        .await;
        if *lock(&self.generation) != generation {
            return AccessResult::Stale;
        }
        match read {
            Ok((e, names)) => {
                let shown = av::shown(&e, self.folder, &names);
                AccessResult::Shown {
                    principal,
                    dn,
                    summary: shown.summary,
                    group_note: shown.group_note,
                    rights: shown
                        .rights
                        .into_iter()
                        .map(|r| AccessRight {
                            name: r.name,
                            subtitle: r.subtitle,
                            granted: r.granted,
                            mark: r.mark,
                        })
                        .collect(),
                    notes: shown.notes,
                    identities: shown.identities,
                    lines: av::trial_lines(&e, self.folder, &names),
                }
            }
            Err(error) => AccessResult::Failed {
                principal,
                dn,
                text: av::failure_text(&av::problem(&error, &self.target.server, &self.domain)),
            },
        }
    }

    /// The dialog closes: a search or a reading still running is dropped.
    pub fn close(&self) {
        self.search.stop();
        *lock(&self.generation) += 1;
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::sddl::sd_from_sddl;
    use annuaire_core::profile::Profile;
    use annuaire_views::share_views::Names;

    use super::*;

    fn security(read_only: bool) -> NtfsSecurity {
        let profile = Profile::new("lab.test");
        let descriptor = sd_from_sddl(
            "O:BAG:BAD:AI(A;OICI;0x1301bf;;;AU)(A;OICIID;0x1200a9;;;BU)",
            None,
            false,
        )
        .unwrap();
        let reading = ne::Reading {
            bytes: descriptor.encode().unwrap(),
            descriptor,
            ancestors: vec![
                Some(sd_from_sddl("O:BAG:BAD:(A;OICI;0x1200a9;;;BU)", None, false).unwrap()),
                Some(sd_from_sddl("O:BAG:BAD:(A;;FA;;;BA)", None, false).unwrap()),
            ],
            names: Names::new(),
            audit_refused: Some(0xC000_0061),
        };
        NtfsSecurity {
            smb: Smb {
                session: ShareSession::new("fs1.lab.test", "Commun", Protection::Encrypted),
                closed: Arc::new(AtomicBool::new(true)),
            },
            connection: Arc::new(annuaire_core::source::pdc_connection(&profile)),
            protection: Protection::Encrypted,
            server: "fs1.lab.test".into(),
            path: "a\\b".into(),
            folder: true,
            shared: Arc::new(Shared {
                state: Mutex::new(NtfsState {
                    editor: Some(Editor::new("fs1.lab.test", "Commun", "a\\b", true, reading)),
                    ..NtfsState::default()
                }),
                read_only,
            }),
            search: PrincipalSearch::new(Arc::new(DirectSource::new(profile)), "lab.test".into()),
        }
    }

    #[test]
    fn the_draft_and_its_gestures() {
        let security = security(false);
        let shown = security.shown().unwrap();
        assert_eq!(shown.unc, "\\\\fs1.lab.test\\Commun\\a\\b");
        assert_eq!(shown.entries.len(), 2);
        assert_eq!(shown.entries[0].explicit, Some(0));
        assert_eq!(shown.entries[1].explicit, None);
        assert!(shown.audit.is_none() && shown.audit_notice.is_some());
        assert!(!shown.can_continue && shown.problem.is_none());
        // Removing the explicit entry changes the draft: « Continue » can be pressed.
        let shown = security.remove(0, false).unwrap();
        assert_eq!(shown.entries.len(), 1);
        assert!(shown.can_continue);
        // Inheritance on: the question of Windows; its answer converts the inherited entry.
        assert!(matches!(
            security.inheritance(false),
            Some(NtfsInheritance::Ask { .. })
        ));
        let shown = security.disable_inheritance(false, true).unwrap();
        assert_eq!(shown.entries[0].explicit, Some(0));
        assert!(matches!(
            security.inheritance(false),
            Some(NtfsInheritance::Shown { .. })
        ));
        // A switch of the propagation is kept.
        assert!(
            security
                .set_replace(NtfsReplace::Owner, true)
                .unwrap()
                .replace_owner
        );
    }

    #[test]
    fn an_entry_added_then_edited() {
        let security = security(false);
        assert_eq!(security.well_known().len(), 5);
        // Everyone added: Windows offers Read & execute on the folder, its subfolders and files.
        let form = security.add_sid("S-1-1-0".into(), true).unwrap();
        let shown = form.shown();
        // The auditing entries were not read: a permission is offered.
        assert_eq!(shown.title, "Permission Entry");
        assert_eq!(shown.kinds, ["Allow", "Deny"]);
        assert!(shown.folder);
        let before = shown.level;
        // A fine right switched off: « Special permissions ».
        let read_data = shown.rights.iter().find(|r| r.on).unwrap().bit;
        let changed = form.set_right(read_data, false);
        assert_ne!(changed.level, before);
        assert!(!changed.rights.iter().any(|r| r.bit == read_data && r.on));
        // Back to the level chosen: its rights again.
        let again = form.set_level(before);
        assert!(again.rights.iter().any(|r| r.bit == read_data && r.on));
        let shown = form.set_kind(1);
        assert_eq!(shown.kind, 1);
        let after = form.accept().unwrap();
        assert_eq!(after.entries.len(), 3);
        assert!(after.entries.iter().any(|e| e.deny));
        assert!(after.can_continue);
        // The explicit entry of rank 0 in its dialog.
        assert!(security.edit(0, false).is_some());
        assert!(security.edit(9, false).is_none());
    }

    #[test]
    fn a_read_only_profile_changes_nothing() {
        let security = security(true);
        let shown = security.remove(0, false).unwrap();
        assert!(!shown.editable && !shown.can_continue);
        assert_eq!(shown.entries.len(), 2);
        assert!(shown.entries.iter().all(|e| e.explicit.is_none()));
        assert!(security.add_sid("S-1-1-0".into(), false).is_none());
        assert!(security.edit(0, false).is_none());
    }

    #[test]
    fn the_owner_and_a_closed_session() {
        let security = security(false);
        // The owner read is the Administrators: the same changes nothing.
        assert!(
            !security
                .set_owner("S-1-5-32-544".into())
                .unwrap()
                .can_continue
        );
        let shown = security.set_owner("S-1-5-18".into()).unwrap();
        assert!(shown.owner.contains("S-1-5-18"), "{}", shown.owner);
        assert!(shown.can_continue);
        assert_eq!(
            security.administrators().sid.as_deref(),
            Some("S-1-5-32-544")
        );
        // The session of a window closed is not opened again.
        assert!(matches!(
            crate::blocking::tests::wait(security.load()),
            NtfsLoad::Failed { .. }
        ));
        // Not a folder that propagates: the proposal at once.
        assert!(matches!(
            crate::blocking::tests::wait(security.proceed()),
            NtfsProceed::Proposal { .. }
        ));
        assert!(security.confirmed().is_none());
    }
}
