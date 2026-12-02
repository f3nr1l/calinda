// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The « Security » tab of a file or folder of a share, without its widgets (ADR 0023 § 5,
//! J8.4, J8.7): what is read, the draft of the entries, of their inheritance and of the owner,
//! what a « Continue » would write, and the changeset it gives.
//!
//! The reading has three blocking steps, each run off the thread of the interface: [`fetch`]
//! on the SMB session of the share (the element and its ancestors in one batch of compounds),
//! [`Fetched::decode`] (pure), then [`name_all`] (the directory, then the server by `lsarpc`).
//! Their result, a [`Reading`], opens an [`Editor`]: the interface shows its rows
//! ([`Editor::entries`], [`Editor::audit_entries`]), sends it the gestures of the user and
//! asks [`Editor::refresh`] what « Continue » may do. A write that touches what the children
//! inherit is confirmed apart ([`Editor::confirmation`], after `propagation::count`), then
//! [`Editor::changeset`] goes to the common preview.
//!
//! The dialog of one entry is an [`AceForm`].

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use annuaire_codecs::Sid;
use annuaire_codecs::sd::{
    self, Ace, FAILED_ACCESS_ACE, SUCCESSFUL_ACCESS_ACE, SYSTEM_AUDIT, SecurityDescriptor,
};
use annuaire_core::changes::{Changeset, Operation, unc};
use annuaire_core::connection::Connection;
use annuaire_core::ntfs;
use annuaire_core::propagation;
use annuaire_core::security::SidName;
use annuaire_core::sysvol::{self, INFO_OGD, INFO_SACL, Protection, Session, SysvolError};

use crate::errors::{self, Problem};
use crate::i18n::{fill, tr, tr_n};
use crate::security_views as sv;
use crate::share_views::{self as shv, FileLevel, Names, Scope};

/// NTSTATUS of a SACL the account may not read (J8.7).
const PRIVILEGE_NOT_HELD: u32 = 0xC000_0061;
const ACCESS_DENIED: u32 = 0xC000_0022;

/// The bits of the control that go with the SACL.
const SACL_BITS: u16 = sd::SE_SACL_PRESENT
    | sd::SE_SACL_PROTECTED
    | sd::SE_SACL_AUTO_INHERITED
    | sd::SE_SACL_AUTO_INHERIT_REQ;

/// Why the auditing entries are not shown: the privilege the server asks.
pub fn audit_refusal(status: Option<u32>) -> String {
    match status {
        Some(PRIVILEGE_NOT_HELD) => tr(
            "The auditing entries cannot be read: the account does not hold the “Manage auditing and security log” privilege (SeSecurityPrivilege) on the server. The permissions and the owner can still be changed.",
        ),
        Some(code) => fill(
            &tr(
                "The server refuses the auditing entries to this account (0x{statut:08X}). The permissions and the owner can still be changed.",
            ),
            &[("statut:08X", &format!("{code:08X}"))],
        ),
        None => tr("The server did not give the auditing entries."),
    }
}

/// The ancestors of `path`, the parent first, up to the root of the share (« »).
pub fn ancestors(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = path.to_owned();
    while !current.is_empty() {
        current = sysvol::parent(&current).to_owned();
        out.push(current.clone());
    }
    out
}

/// The SIDs of a descriptor: owner, group, ACEs.
pub fn sids_of(d: &SecurityDescriptor) -> Vec<Sid> {
    d.owner
        .iter()
        .chain(d.group.iter())
        .copied()
        .chain(ntfs::dacl_of(d).iter().filter_map(Ace::sid))
        .chain(ntfs::sacl_of(d).iter().filter_map(Ace::sid))
        .collect()
}

// --- Reading ------------------------------------------------------------------------------------

/// What the server answered for the element and its ancestors, not decoded yet.
#[derive(Debug, Clone)]
pub struct Fetched {
    reads: Vec<Result<Vec<u8>, u32>>,
    /// Why the SACL could not be read (NTSTATUS), if it could not (J8.7).
    audit_refused: Option<u32>,
}

/// The descriptors of `path` and of its ancestors in one batch (blocking, on the session of
/// the share). With the SACL first (J8.7); an account without SeSecurityPrivilege is refused
/// it, and reads the rest again without it.
pub fn fetch(session: &mut Session, path: &str) -> sysvol::Result<Fetched> {
    let mut paths = vec![path.to_owned()];
    paths.extend(ancestors(path));
    let with = session.descriptors(&paths, INFO_OGD | INFO_SACL)?;
    match with.first() {
        Some(Err(status)) if *status == PRIVILEGE_NOT_HELD || *status == ACCESS_DENIED => {
            Ok(Fetched {
                reads: session.descriptors(&paths, INFO_OGD)?,
                audit_refused: Some(*status),
            })
        }
        _ => Ok(Fetched {
            reads: with,
            audit_refused: None,
        }),
    }
}

/// Why the tab cannot be shown.
#[derive(Debug)]
pub enum Unreadable {
    /// The session, or the server for the element itself.
    Server(SysvolError),
    /// The descriptor of the element is not one.
    Descriptor,
}

impl Unreadable {
    /// The error in words, the file server named.
    pub fn problem(&self, server: &str) -> Problem {
        match self {
            Self::Server(error) => errors::file_problem(error, server),
            Self::Descriptor => Problem {
                message: tr("Unreadable permissions"),
                detail: String::new(),
                ticket: false,
                kerberos: false,
            },
        }
    }

    /// Title and description of the page shown in place of the tab.
    pub fn page(&self, server: &str) -> (String, String) {
        let problem = self.problem(server);
        (
            tr("Permissions cannot be read"),
            format!("{}\n\n{}", problem.message, problem.detail),
        )
    }
}

/// The element and its ancestors, decoded, before their SIDs are named.
#[derive(Debug, Clone)]
pub struct Descriptors {
    bytes: Vec<u8>,
    descriptor: SecurityDescriptor,
    /// The ancestors, the parent first; `None` where unreadable.
    ancestors: Vec<Option<SecurityDescriptor>>,
    audit_refused: Option<u32>,
}

impl Fetched {
    /// The descriptors decoded; `Ok(None)` when the server answered nothing for the element.
    pub fn decode(self, path: &str) -> Result<Option<Descriptors>, Unreadable> {
        let mut reads = self.reads.into_iter();
        let bytes = match reads.next() {
            Some(Ok(bytes)) => bytes,
            Some(Err(status)) => {
                return Err(Unreadable::Server(SysvolError::status(status, path)));
            }
            None => return Ok(None),
        };
        let Ok(mut descriptor) = SecurityDescriptor::decode(&bytes) else {
            return Err(Unreadable::Descriptor);
        };
        // Read with its SACL: said so, even without auditing entries (the « before » of
        // an undo that puts back an empty SACL).
        let bytes = if self.audit_refused.is_none() {
            ntfs::mark_sacl_read(&mut descriptor);
            descriptor.encode().unwrap_or(bytes)
        } else {
            bytes
        };
        let ancestors = reads
            .map(|r| r.ok().and_then(|b| SecurityDescriptor::decode(&b).ok()))
            .collect();
        Ok(Some(Descriptors {
            bytes,
            descriptor,
            ancestors,
            audit_refused: self.audit_refused,
        }))
    }
}

impl Descriptors {
    /// The SIDs to name: those of the element and of its ancestors.
    pub fn sids(&self) -> HashSet<Sid> {
        sids_of(&self.descriptor)
            .into_iter()
            .chain(self.ancestors.iter().flatten().flat_map(sids_of))
            .collect()
    }

    pub fn named(self, names: Names) -> Reading {
        Reading {
            bytes: self.bytes,
            descriptor: self.descriptor,
            ancestors: self.ancestors,
            names,
            audit_refused: self.audit_refused,
        }
    }
}

/// What is read for the tab: the element, its ancestors (`None` where unreadable), the names.
#[derive(Debug, Clone)]
pub struct Reading {
    pub bytes: Vec<u8>,
    pub descriptor: SecurityDescriptor,
    pub ancestors: Vec<Option<SecurityDescriptor>>,
    pub names: Names,
    /// Why the SACL could not be read (NTSTATUS), if it could not (J8.7).
    pub audit_refused: Option<u32>,
}

/// Names of SIDs: by the directory, then, for those it does not name, by the file server
/// (`lsarpc`); a name the server gives is `DOMAIN\name`. Blocking.
pub fn name_all(
    connection: Option<Arc<Connection>>,
    server: &str,
    sids: HashSet<Sid>,
    protection: Protection,
) -> Names {
    let mut names: Names = connection
        .and_then(|c| annuaire_core::security::name_sids(&c, sids.clone()).ok())
        .unwrap_or_default();
    let missing: Vec<Sid> = sids
        .into_iter()
        .filter(|s| names.get(s).is_none_or(|n| n.name.is_empty()))
        .filter(|s| sv::sid_name(s, None) == s.to_string())
        .collect();
    if missing.is_empty() {
        return names;
    }
    let options = protection.options(Duration::from_secs(30));
    if let Ok(found) = annuaire_core::lsarpc::name_sids(server, &missing, &options) {
        for (sid, name) in found {
            names.insert(
                sid,
                SidName {
                    sid,
                    name,
                    dn: String::new(),
                    classes: Vec::new(),
                },
            );
        }
    }
    names
}

// --- The draft ----------------------------------------------------------------------------------

/// The kind of an auditing entry, in the order of the choices of its dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    Success,
    Failure,
    All,
}

impl AuditKind {
    pub const ALL: [Self; 3] = [Self::Success, Self::Failure, Self::All];

    /// The kind at this place of the choices; success out of them.
    pub fn at(index: usize) -> Self {
        Self::ALL.get(index).copied().unwrap_or(Self::Success)
    }

    pub fn of_flags(flags: u8) -> Self {
        let success = flags & SUCCESSFUL_ACCESS_ACE != 0;
        let failure = flags & FAILED_ACCESS_ACE != 0;
        match (success, failure) {
            (true, true) => Self::All,
            (false, true) => Self::Failure,
            _ => Self::Success,
        }
    }

    pub fn flags(self) -> u8 {
        match self {
            Self::Success => SUCCESSFUL_ACCESS_ACE,
            Self::Failure => FAILED_ACCESS_ACE,
            Self::All => SUCCESSFUL_ACCESS_ACE | FAILED_ACCESS_ACE,
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|k| *k == self).unwrap_or(0)
    }
}

/// A permission entry made an auditing one of this kind.
fn as_audit(mut ace: Ace, kind: AuditKind) -> Ace {
    ace.ace_type = SYSTEM_AUDIT;
    ace.flags |= kind.flags();
    ace
}

/// The scope at this place of the choices of the entry dialog; a file has one only.
pub fn scope_at(index: usize, folder: bool) -> Scope {
    if folder {
        shv::SCOPES
            .get(index)
            .copied()
            .unwrap_or(Scope::FolderSubfoldersFiles)
    } else {
        Scope::ThisFolder
    }
}

/// A row of the list of the permissions, or of the auditing entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRow {
    /// The account or group, named.
    pub who: String,
    /// Rights, scope and, for an inherited entry, where it comes from.
    pub subtitle: String,
    /// What the icon says: « Allow », « Deny », or the kind of auditing.
    pub mark: String,
    pub deny: bool,
    /// Place among the explicit entries (they are edited and removed); `None`: inherited.
    pub explicit: Option<usize>,
}

/// The accessible name of a button of an explicit entry (`action`: « Edit », « Remove »).
pub fn action_label(action: &str, who: &str, audit: bool) -> String {
    if audit {
        fill(
            &tr("{action}: auditing of {principal}"),
            &[("action", action), ("principal", who)],
        )
    } else {
        format!("{action} : {who}")
    }
}

/// What « Continue » may do, after each change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Why nothing can be written; empty when something can.
    pub error: String,
    /// The error is one to show (« Nothing has changed » is not).
    pub problems_visible: bool,
    pub can_continue: bool,
    /// The permissions leave nobody but the owner: said under the list.
    pub nobody: bool,
}

/// The confirmation of a propagation, apart from the preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    pub heading: String,
    pub text: String,
    /// Elements that will be examined.
    pub total: usize,
}

/// The draft of the « Security » tab of one element.
#[derive(Debug, Clone)]
pub struct Editor {
    server: String,
    share: String,
    path: String,
    folder: bool,
    /// The descriptor read, as read (the « before ») and decoded.
    before: (Vec<u8>, SecurityDescriptor),
    ancestors: Vec<Option<SecurityDescriptor>>,
    explicit: Vec<Ace>,
    inherited: Vec<Ace>,
    protected: bool,
    /// The SACL read (J8.7): false when the account may not read it.
    audit: bool,
    audit_refused: Option<u32>,
    audit_explicit: Vec<Ace>,
    audit_inherited: Vec<Ace>,
    audit_protected: bool,
    names: Names,
    /// The owner chosen (« Change »), if it is not the one read.
    owner: Option<Sid>,
    /// « Replace all child permission entries… ».
    replace: bool,
    /// « Replace owner on subcontainers and objects ».
    replace_owner: bool,
    /// « Replace all child auditing entries… ».
    replace_audit: bool,
    /// What the last [`Editor::refresh`] composed.
    after: Option<SecurityDescriptor>,
}

impl Editor {
    /// The draft of `path` of the share `share` of `server`, as read.
    pub fn new(server: &str, share: &str, path: &str, folder: bool, reading: Reading) -> Self {
        let d = &reading.descriptor;
        Self {
            server: server.to_owned(),
            share: share.to_owned(),
            path: path.to_owned(),
            folder,
            explicit: ntfs::explicit_aces(d),
            inherited: ntfs::inherited_of(d),
            protected: ntfs::is_protected(d),
            audit: reading.audit_refused.is_none() && ntfs::has_sacl(d),
            audit_refused: reading.audit_refused,
            audit_explicit: ntfs::explicit_sacl(d),
            audit_inherited: ntfs::inherited_sacl(d),
            audit_protected: ntfs::is_sacl_protected(d),
            ancestors: reading.ancestors,
            names: reading.names,
            before: (reading.bytes, reading.descriptor),
            owner: None,
            replace: false,
            replace_owner: false,
            replace_audit: false,
            after: None,
        }
    }

    pub fn folder(&self) -> bool {
        self.folder
    }

    /// `\\server\share\path`.
    pub fn unc(&self) -> String {
        unc(&self.server, &self.share, &self.path)
    }

    /// The auditing entries were read: they are shown and edited.
    pub fn has_audit(&self) -> bool {
        self.audit
    }

    /// What stands in place of the auditing entries when they were not read.
    pub fn audit_notice(&self) -> Option<String> {
        (!self.audit).then(|| audit_refusal(self.audit_refused))
    }

    // --- Names and owner -------------------------------------------------------------------

    pub fn name_of(&self, sid: &Sid) -> String {
        sv::sid_name(sid, Some(&self.names))
    }

    /// A principal chosen in the directory keeps the name it was shown with.
    pub fn add_name(&mut self, sid: Sid, name: &str, dn: &str) {
        self.names.insert(
            sid,
            SidName {
                sid,
                name: name.to_owned(),
                dn: dn.to_owned(),
                classes: Vec::new(),
            },
        );
    }

    fn named(&self, sid: Option<Sid>) -> String {
        sid.map_or_else(|| tr("(unknown)"), |s| self.name_of(&s))
    }

    /// The owner the element will have: the one chosen, or the one read.
    pub fn owner(&self) -> Option<Sid> {
        self.owner.or(self.before.1.owner)
    }

    /// The owner as shown: its name and its SID.
    pub fn owner_text(&self) -> String {
        self.owner().map_or_else(
            || tr("(unknown)"),
            |o| format!("{} ({o})", self.name_of(&o)),
        )
    }

    /// « Change » answered: `sid`, with its name if the dialog knows it.
    pub fn set_owner(&mut self, sid: Sid, name: Option<&str>) {
        if let Some(name) = name {
            self.add_name(sid, name, "");
        }
        self.owner = (self.before.1.owner != Some(sid)).then_some(sid);
    }

    // --- Rows --------------------------------------------------------------------------------

    /// The ancestors read in a row from the parent: only they say where an entry comes from.
    fn read_ancestors(&self) -> Vec<SecurityDescriptor> {
        self.ancestors.iter().map_while(Clone::clone).collect()
    }

    fn ancestor_unc(&self, index: Option<usize>) -> Option<String> {
        ancestors(&self.path)
            .get(index?)
            .map(|p| unc(&self.server, &self.share, p))
    }

    /// The permissions: the explicit ones, in canonical order (the draft is put in that order),
    /// then the inherited ones with the nearest ancestor that holds them.
    pub fn entries(&mut self) -> Vec<EntryRow> {
        self.explicit = ntfs::canonical(&self.explicit);
        let read = self.read_ancestors();
        let row = |ace: &Ace, explicit: Option<usize>, from: Option<String>| EntryRow {
            who: self.named(ace.sid()),
            subtitle: shv::file_entry_subtitle(ace, self.folder, from.as_deref()),
            mark: if ace.is_deny() {
                tr("Deny")
            } else {
                tr("Allow")
            },
            deny: ace.is_deny(),
            explicit,
        };
        let mut rows: Vec<EntryRow> = self
            .explicit
            .iter()
            .enumerate()
            .map(|(index, ace)| row(ace, Some(index), None))
            .collect();
        rows.extend(self.inherited.iter().map(|ace| {
            let from = self.ancestor_unc(ntfs::inheritance_source(ace, &read));
            row(ace, None, from)
        }));
        rows
    }

    /// The auditing entries (J8.7), as [`Editor::entries`]; none when they were not read.
    pub fn audit_entries(&mut self) -> Vec<EntryRow> {
        if !self.audit {
            return Vec::new();
        }
        self.audit_explicit = ntfs::canonical(&self.audit_explicit);
        let read = self.read_ancestors();
        let row = |ace: &Ace, explicit: Option<usize>, from: Option<String>| EntryRow {
            who: self.named(ace.sid()),
            subtitle: shv::audit_entry_subtitle(ace, self.folder, from.as_deref()),
            mark: shv::audit_type_text(ace.flags),
            deny: false,
            explicit,
        };
        let mut rows: Vec<EntryRow> = self
            .audit_explicit
            .iter()
            .enumerate()
            .map(|(index, ace)| row(ace, Some(index), None))
            .collect();
        rows.extend(self.audit_inherited.iter().map(|ace| {
            let from = self.ancestor_unc(ntfs::audit_source(ace, &read));
            row(ace, None, from)
        }));
        rows
    }

    /// What the row of the inheritance says, and the label of its button.
    pub fn inheritance(&self) -> (String, String) {
        Self::inheritance_texts(self.protected, self.path.is_empty())
    }

    pub fn audit_inheritance(&self) -> (String, String) {
        Self::inheritance_texts(self.audit_protected, self.path.is_empty())
    }

    fn inheritance_texts(protected: bool, root: bool) -> (String, String) {
        (
            shv::inheritance_text(protected, root),
            if protected {
                tr("Enable Inheritance")
            } else {
                tr("Disable Inheritance…")
            },
        )
    }

    pub fn protected(&self) -> bool {
        self.protected
    }

    pub fn audit_protected(&self) -> bool {
        self.audit_protected
    }

    // --- Gestures ----------------------------------------------------------------------------

    /// The explicit permission at this place, with the name of its principal, for its dialog.
    pub fn entry(&self, index: usize) -> Option<(String, Ace)> {
        let ace = self.explicit.get(index)?.clone();
        Some((self.name_of(&ace.sid()?), ace))
    }

    pub fn audit_entry(&self, index: usize) -> Option<(String, Ace)> {
        let ace = self.audit_explicit.get(index)?.clone();
        Some((self.name_of(&ace.sid()?), ace))
    }

    /// The dialog of the entry at `index` answered.
    pub fn replace_entry(&mut self, index: usize, ace: Ace) {
        if let Some(slot) = self.explicit.get_mut(index) {
            *slot = ace;
        }
    }

    pub fn replace_audit_entry(&mut self, index: usize, ace: Ace) {
        if let Some(slot) = self.audit_explicit.get_mut(index) {
            *slot = ace;
        }
    }

    pub fn remove_entry(&mut self, index: usize) {
        if index < self.explicit.len() {
            self.explicit.remove(index);
        }
    }

    pub fn remove_audit_entry(&mut self, index: usize) {
        if index < self.audit_explicit.len() {
            self.audit_explicit.remove(index);
        }
    }

    /// The explicit permissions of `sid` removed.
    pub fn remove_sid(&mut self, sid: &Sid) {
        self.explicit.retain(|a| a.sid() != Some(*sid));
    }

    pub fn remove_audit_sid(&mut self, sid: &Sid) {
        self.audit_explicit.retain(|a| a.sid() != Some(*sid));
    }

    /// The entry Windows offers for a principal added, to open in the entry dialog.
    pub fn offered(&self, sid: &Sid) -> Option<Ace> {
        shv::new_entry(sid, self.folder)
    }

    /// An auditing entry for a principal added (J8.7): success, with the rights and the
    /// scope Windows offers for a permission.
    pub fn offered_audit(&self, sid: &Sid) -> Option<Ace> {
        self.offered(sid).map(|a| as_audit(a, AuditKind::Success))
    }

    /// A permission added. A principal already listed with the same flags: one entry, its
    /// rights joined, as Windows does (J8.8).
    pub fn add(&mut self, ace: Ace) {
        ntfs::merge_into(&mut self.explicit, ace);
    }

    pub fn add_audit(&mut self, ace: Ace) {
        ntfs::merge_into(&mut self.audit_explicit, ace);
    }

    /// A permission added without the entry dialog: `mask`, scope by its place in `SCOPES`.
    pub fn add_plain(&mut self, sid: &Sid, deny: bool, mask: u32, scope: usize) {
        if let Some(ace) = shv::entry_ace(deny, mask, scope_at(scope, self.folder), false, sid) {
            self.add(ace);
        }
    }

    pub fn add_plain_audit(&mut self, sid: &Sid, kind: AuditKind, mask: u32, scope: usize) {
        if let Some(ace) = shv::entry_ace(false, mask, scope_at(scope, self.folder), false, sid) {
            self.add_audit(as_audit(ace, kind));
        }
    }

    fn parent(&self) -> Option<SecurityDescriptor> {
        self.ancestors
            .first()
            .cloned()
            .flatten()
            .filter(|_| !self.path.is_empty())
    }

    /// Inheritance disabled: the inherited entries become explicit (`convert`) or go.
    pub fn disable_inheritance(&mut self, convert: bool) {
        let off = ntfs::without_inheritance(&self.compose(), convert);
        self.explicit = ntfs::explicit_aces(&off);
        self.inherited.clear();
        self.protected = true;
    }

    /// Inheritance turned on again: the entries of the parent, if it was read.
    pub fn enable_inheritance(&mut self) {
        let on = ntfs::with_inheritance(&self.compose(), self.parent().as_ref(), self.folder);
        self.inherited = ntfs::inherited_of(&on);
        self.protected = false;
    }

    pub fn disable_audit_inheritance(&mut self, convert: bool) {
        let off = ntfs::sacl_without_inheritance(&self.compose(), convert);
        self.audit_explicit = ntfs::explicit_sacl(&off);
        self.audit_inherited.clear();
        self.audit_protected = true;
    }

    pub fn enable_audit_inheritance(&mut self) {
        let on = ntfs::sacl_with_inheritance(&self.compose(), self.parent().as_ref(), self.folder);
        self.audit_inherited = ntfs::inherited_sacl(&on);
        self.audit_protected = false;
    }

    pub fn set_replace(&mut self, on: bool) {
        self.replace = on;
    }

    pub fn set_replace_owner(&mut self, on: bool) {
        self.replace_owner = on;
    }

    pub fn set_replace_audit(&mut self, on: bool) {
        self.replace_audit = on;
    }

    // --- What would be written -----------------------------------------------------------------

    /// The descriptor the choices give, as `SetSecurityInfo` writes it.
    pub fn compose(&self) -> SecurityDescriptor {
        let origin = &self.before.1;
        let mut composed = ntfs::composed(origin, &self.explicit, &self.inherited, self.protected);
        if let Some(owner) = self.owner {
            composed.owner = Some(owner);
        }
        // The SACL as read, unless its entries or their inheritance changed (J8.7): then as
        // `SetSecurityInfo` writes it.
        composed.sacl.clone_from(&origin.sacl);
        composed.control |= origin.control & SACL_BITS;
        if self.audit {
            let audit = ntfs::with_sacl(
                origin,
                &self.audit_explicit,
                &self.audit_inherited,
                self.audit_protected,
            );
            if !ntfs::same_audit(&audit, origin) {
                composed.sacl = audit.sacl;
                composed.control = (composed.control & !SACL_BITS) | (audit.control & SACL_BITS);
            }
        }
        composed
    }

    fn differs(after: &SecurityDescriptor, before: &SecurityDescriptor) -> bool {
        !ntfs::same_permissions(after, before)
            || after.owner != before.owner
            || !ntfs::same_audit(after, before)
    }

    /// Composes the descriptor again and says what « Continue » may do. Called after each
    /// change, and before a write.
    pub fn refresh(&mut self) -> Status {
        let after = self.compose();
        let unchanged = !Self::differs(&after, &self.before.1);
        let replace = self.folder
            && (self.replace || self.replace_owner || (self.audit && self.replace_audit));
        let error = if unchanged && !replace {
            tr("Nothing has changed.")
        } else {
            String::new()
        };
        let status = Status {
            problems_visible: !error.is_empty() && error != tr("Nothing has changed."),
            can_continue: error.is_empty(),
            nobody: ntfs::dacl_of(&after).is_empty(),
            error,
        };
        self.after = Some(after);
        status
    }

    /// Does the write call for a propagation (what the children inherit changes, « Replace »,
    /// or the owner replaced below)?
    pub fn propagates(&self) -> bool {
        self.folder && (self.propagates_dacl() || self.replace_owner || self.propagates_audit())
    }

    /// Does the propagation recompute the DACL of the descendants?
    pub fn propagates_dacl(&self) -> bool {
        if !self.folder {
            return false;
        }
        if self.replace {
            return true;
        }
        self.after
            .as_ref()
            .is_some_and(|after| ntfs::changes_children(&self.before.1, after))
    }

    /// Does the propagation recompute the auditing entries of the descendants (J8.7)?
    pub fn propagates_audit(&self) -> bool {
        if !self.folder || !self.audit {
            return false;
        }
        if self.replace_audit {
            return true;
        }
        self.after
            .as_ref()
            .is_some_and(|after| ntfs::changes_children_audit(&self.before.1, after))
    }

    /// The confirmation of a propagation to `folders` folders and `files` files: how many
    /// elements, where their descriptors are saved, that it can be stopped and undone.
    pub fn confirmation(&self, folders: usize, files: usize) -> Confirmation {
        let total = folders + files;
        let heading = fill(
            &tr_n(
                "Propagate to {n} element?",
                "Propagate to {n} elements?",
                total as u64,
            ),
            &[("n", &total.to_string())],
        );
        let what = if self.replace {
            tr(
                "The permissions of the {dossiers} folders and {fichiers} files under {chemin} will be replaced by those they inherit: their explicit entries removed, their inheritance turned on again.",
            )
        } else {
            tr(
                "The inherited permissions of the {dossiers} folders and {fichiers} files under {chemin} will be computed again; their explicit entries stay, and nothing changes under a folder whose inheritance is disabled.",
            )
        };
        let fields = [
            ("dossiers", folders.to_string()),
            ("fichiers", files.to_string()),
            ("chemin", self.unc()),
        ];
        let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let mut first = Vec::new();
        if self.propagates_dacl() {
            first.push(fill(&what, &fields));
        }
        if self.propagates_audit() {
            first.push(fill(
                &if self.replace_audit {
                    tr(
                        "The auditing entries of the {dossiers} folders and {fichiers} files under {chemin} will be replaced by those they inherit.",
                    )
                } else {
                    tr(
                        "The inherited auditing entries of the {dossiers} folders and {fichiers} files under {chemin} will be computed again.",
                    )
                },
                &fields,
            ));
        }
        if self.replace_owner {
            let owner = self.named(self.owner());
            let mut with_owner = fields.clone();
            with_owner.push(("proprietaire", &owner));
            first.push(fill(
                &tr(
                    "The owner of the {dossiers} folders and {fichiers} files under {chemin} will be {proprietaire}.",
                ),
                &with_owner,
            ));
        }
        let text = format!(
            "{}\n\n{}",
            first.join(" "),
            fill(
                &tr(
                    "Before an element is written, its descriptor is saved in {dossier}. The writing can be stopped: what is written stays written and saved. Ctrl+Z writes the saved descriptors back.",
                ),
                &[("dossier", &propagation::backup_dir().display().to_string(),)],
            )
        );
        Confirmation {
            heading,
            text,
            total,
        }
    }

    /// The changeset for the common preview: the descriptor if it changes, then the
    /// propagation to `count` elements if any. `None` before a [`Editor::refresh`], or when
    /// the descriptor cannot be encoded.
    pub fn changeset(&self, count: Option<usize>) -> Option<Changeset> {
        let after = self.after.clone()?;
        let (before, before_sd) = self.before.clone();
        let after_bytes = after.encode().ok()?;
        let unc = self.unc();
        let mut operations = Vec::new();
        let mut remarks = Vec::new();
        if Self::differs(&after, &before_sd) {
            operations.push(Operation::set_file_descriptor(
                &self.server,
                &self.share,
                &self.path,
                before,
                after_bytes,
            ));
            remarks.push(fill(
                &tr("NTFS permissions of {chemin}; the permissions of the share do not change."),
                &[("chemin", &unc)],
            ));
        }
        if after.owner != before_sd.owner {
            let owner = self.named(after.owner);
            remarks.push(fill(
                &tr("The owner of {chemin} becomes {proprietaire}."),
                &[("chemin", &unc), ("proprietaire", &owner)],
            ));
        }
        if let Some(n) = count {
            let parts = propagation::Parts {
                dacl: self.propagates_dacl(),
                sacl: self.propagates_audit().then_some(self.replace_audit),
                owner: if self.replace_owner {
                    after.owner
                } else {
                    None
                },
            };
            operations.push(Operation::propagate_parts(
                &self.server,
                &self.share,
                &self.path,
                self.replace,
                parts,
                &propagation::new_id(),
                n,
            ));
            remarks.push(tr(
                "The propagation can be stopped from this window while it writes; what is written stays saved.",
            ));
        }
        if ntfs::dacl_of(&after).is_empty() {
            remarks.push(tr(
                "Nobody but the owner will be able to open this element.",
            ));
        }
        Some(Changeset {
            operations,
            remarks,
        })
    }
}

// --- One permission entry -----------------------------------------------------------------------

/// The levels of the « Permissions » choice: the basic ones, then « Special permissions ».
fn levels() -> Vec<FileLevel> {
    let mut all = shv::FILE_LEVELS.to_vec();
    all.push(FileLevel::Special);
    all
}

/// The dialog of one entry, permission or auditing (SACL, J8.7), without its widgets.
#[derive(Debug, Clone)]
pub struct AceForm {
    original: Ace,
    folder: bool,
    audit: bool,
    mask: u32,
    /// Place in the first choice: allow or deny; for an auditing entry, an [`AuditKind`].
    kind: usize,
    /// Place in `SCOPES`.
    scope: usize,
    one_level: bool,
}

impl AceForm {
    pub fn new(ace: Ace, folder: bool, audit: bool) -> Self {
        let scope = shv::scope_of(ace.flags);
        Self {
            folder,
            audit,
            mask: shv::file_mask(ace.mask()),
            kind: if audit {
                AuditKind::of_flags(ace.flags).index()
            } else {
                usize::from(ace.is_deny())
            },
            scope: shv::SCOPES.iter().position(|s| *s == scope).unwrap_or(1),
            one_level: ace.flags & sd::NO_PROPAGATE_INHERIT_ACE != 0,
            original: ace,
        }
    }

    pub fn folder(&self) -> bool {
        self.folder
    }

    /// The title of the dialog of an auditing entry; a permission keeps the one it has.
    pub fn title(&self) -> Option<String> {
        self.audit.then(|| tr("Auditing Entry"))
    }

    /// The first choice of an auditing entry, as the « Auditing Entry » of Windows: success,
    /// failure, or both; a permission keeps « Allow » and « Deny ».
    pub fn kinds(&self) -> Option<Vec<String>> {
        self.audit
            .then(|| vec![tr("Success"), tr("Failure"), tr("All (auditing)")])
    }

    pub fn scopes(&self) -> Vec<String> {
        shv::SCOPES.iter().map(|s| shv::scope_text(*s)).collect()
    }

    pub fn levels(&self) -> Vec<String> {
        levels().iter().map(|l| shv::file_level_text(*l)).collect()
    }

    /// The fine rights: bit, title, whether the entry holds it.
    pub fn rights(&self) -> Vec<(u32, String, bool)> {
        shv::FINE_RIGHTS
            .iter()
            .map(|bit| {
                (
                    *bit,
                    shv::fine_right_text(*bit, self.folder),
                    self.mask & bit != 0,
                )
            })
            .collect()
    }

    pub fn kind(&self) -> usize {
        self.kind
    }

    pub fn scope(&self) -> usize {
        self.scope
    }

    pub fn one_level(&self) -> bool {
        self.one_level
    }

    pub fn mask(&self) -> u32 {
        self.mask
    }

    pub fn set_kind(&mut self, index: usize) {
        self.kind = index;
    }

    pub fn set_scope(&mut self, index: usize) {
        self.scope = index;
    }

    pub fn set_one_level(&mut self, on: bool) {
        self.one_level = on;
    }

    /// The place of the level the rights make, in [`AceForm::levels`].
    pub fn level(&self) -> usize {
        let level = shv::file_level(self.mask);
        levels().iter().position(|l| *l == level).unwrap_or(0)
    }

    /// A level chosen: the rights become those of the level, returned to set the switches.
    /// « Special permissions » changes nothing (`None`).
    pub fn choose_level(&mut self, index: usize) -> Option<u32> {
        let level = levels().get(index).copied()?;
        if level == FileLevel::Special {
            return None;
        }
        self.mask = shv::file_level_mask(level);
        Some(self.mask)
    }

    /// The switches of the fine rights changed: `bits` are those that are on.
    pub fn set_rights(&mut self, bits: u32) {
        let mut mask = (self.mask & shv::SYNCHRONIZE) | bits;
        if mask & !shv::SYNCHRONIZE != 0 {
            mask |= shv::SYNCHRONIZE;
        }
        self.mask = mask;
    }

    /// The entry chosen; the original kept as it is if nothing changed (a generic right
    /// read on Windows stays generic).
    pub fn entry(&self) -> Option<Ace> {
        let original = self.original.clone();
        let sid = original.sid()?;
        let scope = scope_at(self.scope, self.folder);
        let one_level = self.folder && self.one_level;
        let mut ace = shv::entry_ace(
            !self.audit && self.kind == 1,
            self.mask,
            scope,
            one_level,
            &sid,
        )?;
        if self.audit {
            ace = as_audit(ace, AuditKind::at(self.kind));
        }
        let same = ace.ace_type == original.ace_type
            && ace.flags == original.flags & !sd::INHERITED_ACE
            && ace.mask() == shv::file_mask(original.mask());
        Some(if same && !original.is_inherited() {
            original
        } else {
            ace
        })
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::sddl::{sd_from_sddl, sd_to_sddl};

    use super::*;

    fn sid(text: &str) -> Sid {
        text.parse().unwrap()
    }

    fn descriptor(text: &str) -> SecurityDescriptor {
        sd_from_sddl(text, None, false).unwrap()
    }

    fn reading(text: &str, parents: &[&str]) -> Reading {
        let descriptor = descriptor(text);
        Reading {
            bytes: descriptor.encode().unwrap(),
            descriptor,
            ancestors: parents.iter().map(|p| Some(self::descriptor(p))).collect(),
            names: Names::new(),
            audit_refused: None,
        }
    }

    fn sddl(d: &SecurityDescriptor) -> String {
        sd_to_sddl(d, None).unwrap()
    }

    /// A folder `a\b` whose parent gives the Users an inherited entry, with one explicit
    /// entry of its own.
    fn folder() -> Editor {
        Editor::new(
            "fs1.lab.test",
            "Commun",
            "a\\b",
            true,
            reading(
                "O:BAG:BAD:AI(A;OICI;0x1301bf;;;AU)(A;OICIID;0x1200a9;;;BU)",
                &["O:BAG:BAD:(A;OICI;0x1200a9;;;BU)", "O:BAG:BAD:(A;;FA;;;BA)"],
            ),
        )
    }

    #[test]
    fn ancestors_up_to_the_root() {
        assert_eq!(ancestors("a\\b\\c"), ["a\\b", "a", ""]);
        assert_eq!(ancestors("a"), [""]);
        assert!(ancestors("").is_empty());
    }

    #[test]
    fn decoding_what_the_server_answered() {
        let bytes = descriptor("O:BAG:BAD:(A;;FA;;;BA)").encode().unwrap();
        let fetched = Fetched {
            reads: vec![Ok(bytes.clone()), Err(0xC000_0022), Ok(bytes.clone())],
            audit_refused: Some(PRIVILEGE_NOT_HELD),
        };
        let read = fetched.decode("a\\b").unwrap().unwrap();
        // Refused the SACL: the bytes stay those the server gave.
        assert_eq!(read.bytes, bytes);
        assert_eq!(read.ancestors.len(), 2);
        assert!(read.ancestors.first().unwrap().is_none());
        assert!(read.ancestors.get(1).unwrap().is_some());
        assert_eq!(read.sids(), HashSet::from([sid("S-1-5-32-544")]));

        let refused = Fetched {
            reads: vec![Err(0xC000_0034)],
            audit_refused: None,
        };
        assert!(matches!(
            refused.decode("a"),
            Err(Unreadable::Server(SysvolError::Status {
                status: 0xC000_0034,
                ..
            }))
        ));
        let garbage = Fetched {
            reads: vec![Ok(vec![1, 2, 3])],
            audit_refused: None,
        };
        let error = garbage.decode("a").unwrap_err();
        assert_eq!(error.problem("fs1").message, "Unreadable permissions");
        assert_eq!(error.page("fs1").0, "Permissions cannot be read");
        let nothing = Fetched {
            reads: Vec::new(),
            audit_refused: None,
        };
        assert!(nothing.decode("a").unwrap().is_none());
    }

    #[test]
    fn a_sacl_read_is_marked_even_empty() {
        let bytes = descriptor("O:BAG:BAD:(A;;FA;;;BA)").encode().unwrap();
        let fetched = Fetched {
            reads: vec![Ok(bytes)],
            audit_refused: None,
        };
        let read = fetched.decode("").unwrap().unwrap();
        assert!(ntfs::has_sacl(&read.descriptor));
        let editor = Editor::new("s", "p", "", true, read.named(Names::new()));
        assert!(editor.has_audit());
        assert!(editor.audit_notice().is_none());
    }

    #[test]
    fn auditing_refused_is_said_and_left_alone() {
        let mut read = reading("O:BAG:BAD:(A;;FA;;;BA)", &[]);
        read.audit_refused = Some(PRIVILEGE_NOT_HELD);
        let mut editor = Editor::new("s", "p", "a", true, read);
        assert!(!editor.has_audit());
        assert!(
            editor
                .audit_notice()
                .unwrap()
                .contains("SeSecurityPrivilege")
        );
        assert!(editor.audit_entries().is_empty());
        editor.set_replace_audit(true);
        // Without the SACL, its switch does not count.
        assert_eq!(editor.refresh().error, "Nothing has changed.");
        assert!(!editor.propagates_audit());
        assert_eq!(
            audit_refusal(Some(ACCESS_DENIED)),
            "The server refuses the auditing entries to this account (0xC0000022). The permissions and the owner can still be changed."
        );
    }

    #[test]
    fn rows_say_where_an_inherited_entry_comes_from() {
        let mut editor = folder();
        let rows = editor.entries();
        assert_eq!(rows.len(), 2);
        let explicit = rows.first().unwrap();
        assert_eq!(explicit.explicit, Some(0));
        assert_eq!(explicit.mark, "Allow");
        assert!(!explicit.deny);
        let inherited = rows.get(1).unwrap();
        assert_eq!(inherited.explicit, None);
        assert!(inherited.subtitle.contains("\\\\fs1.lab.test\\Commun\\a"));
        assert_eq!(editor.unc(), "\\\\fs1.lab.test\\Commun\\a\\b");
        assert_eq!(action_label("Edit", "Users", false), "Edit : Users");
        assert_eq!(
            action_label("Edit", "Users", true),
            "Edit: auditing of Users"
        );
    }

    #[test]
    fn nothing_changed_then_an_entry_added() {
        let mut editor = folder();
        let status = editor.refresh();
        assert_eq!(status.error, "Nothing has changed.");
        assert!(!status.can_continue);
        assert!(!status.problems_visible);
        assert!(!editor.propagates());
        // Nothing to write: no operation.
        assert!(editor.changeset(None).unwrap().operations.is_empty());

        let everyone = sid("S-1-1-0");
        let offered = editor.offered(&everyone).unwrap();
        editor.add(offered);
        let status = editor.refresh();
        assert!(status.can_continue);
        assert_eq!(status.error, "");
        // An inheritable entry on a folder: its children are recomputed.
        assert!(editor.propagates());
        assert!(editor.propagates_dacl());
        assert!(!editor.propagates_audit());
        let changeset = editor.changeset(Some(12)).unwrap();
        assert_eq!(changeset.operations.len(), 2);
        assert!(matches!(
            changeset.operations.first(),
            Some(Operation::SetFileDescriptor { .. })
        ));
        assert!(matches!(
            changeset.operations.get(1),
            Some(Operation::PropagateInheritance { count: 12, .. })
        ));
        assert_eq!(changeset.remarks.len(), 2);
    }

    #[test]
    fn the_same_principal_and_flags_make_one_entry() {
        let mut editor = folder();
        let users = sid("S-1-5-11");
        editor.add_plain(&users, false, shv::WRITE, 1);
        assert_eq!(
            editor
                .entries()
                .iter()
                .filter(|r| r.explicit.is_some())
                .count(),
            1
        );
        editor.add_plain(&users, true, shv::WRITE, 1);
        let rows = editor.entries();
        // Canonical order: the denial first.
        assert!(rows.first().unwrap().deny);
        assert_eq!(rows.iter().filter(|r| r.explicit.is_some()).count(), 2);
        editor.remove_sid(&users);
        assert_eq!(
            editor
                .entries()
                .iter()
                .filter(|r| r.explicit.is_some())
                .count(),
            0
        );
    }

    #[test]
    fn editing_and_removing_by_place() {
        let mut editor = folder();
        let (name, ace) = editor.entry(0).unwrap();
        assert_eq!(name, sv::sid_name(&sid("S-1-5-11"), None));
        let mut form = AceForm::new(ace, true, false);
        form.set_kind(1);
        editor.replace_entry(0, form.entry().unwrap());
        assert!(editor.entries().first().unwrap().deny);
        // Out of the list: nothing happens.
        editor.replace_entry(7, editor.entry(0).unwrap().1);
        editor.remove_entry(7);
        assert!(editor.entry(1).is_none());
        editor.remove_entry(0);
        assert!(editor.entry(0).is_none());
        assert!(editor.refresh().can_continue);
    }

    #[test]
    fn inheritance_disabled_then_enabled() {
        let mut editor = folder();
        assert!(!editor.protected());
        assert_eq!(editor.inheritance().1, "Disable Inheritance…");
        editor.disable_inheritance(true);
        assert!(editor.protected());
        assert_eq!(editor.inheritance().1, "Enable Inheritance");
        // Converted: the inherited entry is now explicit.
        let rows = editor.entries();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.explicit.is_some()));
        assert!(editor.refresh().can_continue);
        assert_eq!(
            sddl(&editor.compose()),
            "O:BAG:BAD:PARAI(A;OICI;0x1301bf;;;AU)(A;OICI;0x1200a9;;;BU)"
        );

        let mut removed = folder();
        removed.disable_inheritance(false);
        assert_eq!(removed.entries().len(), 1);

        // Turned on again: the entries of the parent come back, inherited.
        removed.enable_inheritance();
        let rows = removed.entries();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.get(1).unwrap().explicit, None);
        assert_eq!(removed.refresh().error, "Nothing has changed.");
    }

    #[test]
    fn nobody_left_is_said() {
        let mut editor = Editor::new(
            "s",
            "p",
            "a",
            false,
            reading("O:BAG:BAD:PAI(A;;FA;;;BA)", &[]),
        );
        editor.remove_entry(0);
        let status = editor.refresh();
        assert!(status.nobody);
        assert!(status.can_continue);
        // A file: nothing to propagate, whatever the switches.
        editor.set_replace(true);
        editor.set_replace_owner(true);
        assert!(!editor.propagates());
        let changeset = editor.changeset(None).unwrap();
        assert_eq!(changeset.operations.len(), 1);
        assert_eq!(
            changeset.remarks.last().unwrap(),
            "Nobody but the owner will be able to open this element."
        );
    }

    #[test]
    fn the_owner_chosen_and_replaced_below() {
        let mut editor = folder();
        let admins = sid("S-1-5-32-544");
        assert_eq!(editor.owner(), Some(admins));
        // The owner read chosen again: nothing changes.
        editor.set_owner(admins, None);
        assert_eq!(editor.refresh().error, "Nothing has changed.");

        let other = sid("S-1-5-21-1-2-3-1105");
        editor.set_owner(other, Some("LAB\\paul"));
        assert_eq!(editor.owner(), Some(other));
        assert_eq!(editor.owner_text(), "LAB\\paul (S-1-5-21-1-2-3-1105)");
        assert!(editor.refresh().can_continue);
        // The owner alone: no propagation unless asked.
        assert!(!editor.propagates());
        let changeset = editor.changeset(None).unwrap();
        assert_eq!(changeset.operations.len(), 1);
        assert_eq!(
            changeset.remarks.get(1).unwrap(),
            "The owner of \\\\fs1.lab.test\\Commun\\a\\b becomes LAB\\paul."
        );

        editor.set_replace_owner(true);
        editor.refresh();
        assert!(editor.propagates());
        assert!(!editor.propagates_dacl());
        let confirmation = editor.confirmation(3, 9);
        assert_eq!(confirmation.total, 12);
        assert_eq!(confirmation.heading, "Propagate to 12 elements?");
        assert!(confirmation.text.starts_with(
            "The owner of the 3 folders and 9 files under \\\\fs1.lab.test\\Commun\\a\\b will be LAB\\paul."
        ));
        let changeset = editor.changeset(Some(12)).unwrap();
        let Some(Operation::PropagateInheritance { parts, replace, .. }) =
            changeset.operations.get(1)
        else {
            panic!("propagation expected");
        };
        assert!(!replace);
        assert!(!parts.dacl);
        assert_eq!(parts.sacl, None);
        assert_eq!(parts.owner, Some(other));
    }

    #[test]
    fn replace_alone_is_a_propagation_without_descriptor() {
        let mut editor = folder();
        editor.set_replace(true);
        let status = editor.refresh();
        assert!(status.can_continue);
        assert!(editor.propagates_dacl());
        let confirmation = editor.confirmation(1, 0);
        assert_eq!(confirmation.heading, "Propagate to 1 element?");
        assert!(
            confirmation
                .text
                .contains("will be replaced by those they inherit")
        );
        let changeset = editor.changeset(Some(1)).unwrap();
        assert_eq!(changeset.operations.len(), 1);
        assert!(matches!(
            changeset.operations.first(),
            Some(Operation::PropagateInheritance { replace: true, .. })
        ));
    }

    #[test]
    fn auditing_entries_are_drafted_apart() {
        let mut read = reading("O:BAG:BAD:AI(A;OICI;0x1301bf;;;AU)", &[]);
        ntfs::mark_sacl_read(&mut read.descriptor);
        read.bytes = read.descriptor.encode().unwrap();
        let mut editor = Editor::new("s", "p", "a", true, read);
        assert!(editor.has_audit());
        assert!(editor.audit_entries().is_empty());
        let everyone = sid("S-1-1-0");
        let offered = editor.offered_audit(&everyone).unwrap();
        assert_eq!(offered.ace_type, SYSTEM_AUDIT);
        assert_eq!(AuditKind::of_flags(offered.flags), AuditKind::Success);
        editor.add_audit(offered);
        editor.add_plain_audit(&everyone, AuditKind::Failure, shv::FULL, 1);
        let rows = editor.audit_entries();
        assert_eq!(rows.len(), 2);
        assert!(editor.refresh().can_continue);
        assert!(editor.propagates_audit());
        assert!(!editor.propagates_dacl());
        let changeset = editor.changeset(Some(4)).unwrap();
        let Some(Operation::PropagateInheritance { parts, .. }) = changeset.operations.get(1)
        else {
            panic!("propagation expected");
        };
        assert_eq!(parts.sacl, Some(false));
        assert!(!parts.dacl);
        // The permissions were not touched.
        assert!(ntfs::same_permissions(&editor.compose(), &editor.before.1));

        editor.remove_audit_sid(&everyone);
        assert_eq!(editor.refresh().error, "Nothing has changed.");
        editor.disable_audit_inheritance(false);
        assert!(editor.audit_protected());
        assert!(editor.refresh().can_continue);
        editor.enable_audit_inheritance();
        assert!(!editor.audit_protected());
    }

    #[test]
    fn the_entry_form_follows_levels_and_rights() {
        let users = sid("S-1-5-32-545");
        let ace = shv::new_entry(&users, true).unwrap();
        let mut form = AceForm::new(ace.clone(), true, false);
        assert!(form.title().is_none());
        assert!(form.kinds().is_none());
        assert_eq!(form.kind(), 0);
        assert_eq!(form.scope(), 1);
        assert!(!form.one_level());
        assert_eq!(form.levels().len(), 6);
        assert_eq!(form.rights().len(), shv::FINE_RIGHTS.len());
        let read_execute = form.level();
        // Unchanged: the entry read, as it is.
        assert_eq!(form.entry().unwrap(), ace);

        // « Full control », then one right taken off: « Special permissions ».
        assert_eq!(form.choose_level(0), Some(shv::FULL));
        assert_eq!(form.level(), 0);
        form.set_rights(shv::FULL & !shv::SYNCHRONIZE & !shv::DELETE);
        assert_eq!(form.level(), 5);
        assert_eq!(form.choose_level(5), None);
        assert_eq!(form.choose_level(99), None);
        // Every right off: nothing left, not even SYNCHRONIZE... which stays as it was.
        form.set_rights(0);
        assert_eq!(form.mask(), shv::SYNCHRONIZE);
        form.set_rights(shv::READ & !shv::SYNCHRONIZE);
        assert_eq!(form.mask(), shv::READ);
        assert_ne!(form.level(), read_execute);

        form.set_kind(1);
        form.set_scope(0);
        form.set_one_level(true);
        let denied = form.entry().unwrap();
        assert!(denied.is_deny());
        assert_eq!(shv::scope_of(denied.flags), Scope::ThisFolder);
        // « This folder only » has nothing to limit to one level.
        assert_eq!(denied.flags & sd::NO_PROPAGATE_INHERIT_ACE, 0);
    }

    #[test]
    fn the_form_of_a_file_and_of_an_auditing_entry() {
        let users = sid("S-1-5-32-545");
        let ace = shv::new_entry(&users, false).unwrap();
        let mut form = AceForm::new(ace, false, false);
        form.set_scope(3);
        form.set_one_level(true);
        // A file has no scope.
        assert_eq!(form.entry().unwrap().flags, 0);

        let audit = as_audit(shv::new_entry(&users, true).unwrap(), AuditKind::Failure);
        let mut form = AceForm::new(audit.clone(), true, true);
        assert_eq!(form.title().unwrap(), "Auditing Entry");
        assert_eq!(form.kinds().unwrap().len(), 3);
        assert_eq!(form.kind(), 1);
        assert_eq!(form.entry().unwrap(), audit);
        form.set_kind(2);
        let all = form.entry().unwrap();
        assert_eq!(all.ace_type, SYSTEM_AUDIT);
        assert_eq!(AuditKind::of_flags(all.flags), AuditKind::All);
        assert_eq!(AuditKind::at(9), AuditKind::Success);
    }

    #[test]
    fn an_inherited_entry_edited_becomes_explicit() {
        let d = descriptor("O:BAG:BAD:AI(A;OICIID;0x1200a9;;;BU)");
        let inherited = ntfs::inherited_of(&d).pop().unwrap();
        let form = AceForm::new(inherited, true, false);
        let entry = form.entry().unwrap();
        assert!(!entry.is_inherited());
        assert_eq!(scope_at(42, true), Scope::FolderSubfoldersFiles);
        assert_eq!(scope_at(3, false), Scope::ThisFolder);
    }
}
