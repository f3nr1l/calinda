// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The « Shares » window and its dialogs, without their widgets (ADR 0023, J8.2, J8.3, J8.6,
//! J8.7): the servers offered, the list of the shares of a server, the form of a share and
//! the one of its permissions, and the changesets they give.
//!
//! The readings are blocking steps, run off the thread of the interface: [`read_servers`]
//! (the file servers of the directory), [`list`] (the shares of a server, their options and
//! the names of their SIDs), [`read_again`] (one share, just before a dialog or a deletion:
//! what is read is the « before » of the changeset). The forms are data: a [`ShareForm`]
//! checks a [`ShareInput`] at each keystroke and gives the changeset of « Continue »; a
//! [`PermissionsForm`] holds the draft of the permissions of a share.

use std::collections::HashSet;

use annuaire_codecs::Sid;
use annuaire_core::changes::{Changeset, Operation, ShareSpec, unc};
use annuaire_core::connection::Connection;
use annuaire_core::file_servers::{self, Kind, Offered};
use annuaire_core::search::{PAGE_SIZE, Search};
use annuaire_core::security::SidName;
use annuaire_core::session::Scope;
use annuaire_core::share_write::{self as sw, Shares};
use annuaire_core::srvsvc::{self, Share, flags};
use annuaire_core::sysvol::Protection;

use crate::errors;
use crate::i18n::{fill, tr, tr_n};
use crate::security_views as sv;
use crate::share_views::{self as shv, Names, ShareEntry, ShareLevel};

// --- Servers ------------------------------------------------------------------------------------

/// A file server offered: its DNS name and what is known of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Known {
    pub name: String,
    pub about: String,
}

impl Known {
    /// A server offered, described by why it is (`file_servers::Kind`).
    pub fn of(offered: Offered) -> Self {
        let system = offered.system;
        let about = match offered.kind {
            Kind::DomainController if system.is_empty() => tr("Domain controller"),
            Kind::DomainController => {
                fill(&tr("{systeme}, domain controller"), &[("systeme", &system)])
            }
            Kind::Server => system,
            Kind::FileService if system.is_empty() => {
                tr("Domain member, operating system not declared")
            }
            Kind::FileService => system,
            Kind::Remembered => tr("Opened before"),
        };
        Self {
            name: offered.name,
            about,
        }
    }

    pub fn remembered(name: String) -> Self {
        Self {
            name,
            about: tr("Opened before"),
        }
    }
}

/// The name of a server as typed or chosen: without the `\\` of a UNC, lower case.
pub fn server_name(text: &str) -> String {
    text.trim().trim_start_matches('\\').to_lowercase()
}

/// The file servers of the directory (`file_servers`), read on the DC of the writes.
/// Blocking; the error is not shown (the servers of the profile and the field stay).
pub fn read_servers(connection: &Connection) -> Result<Vec<Offered>, String> {
    let base = connection
        .run(true, |link| {
            Ok(link.state.root_dse.default_naming_context.clone())
        })
        .map_err(|e| format!("{e:?}"))?;
    let search = Search {
        base,
        scope: Scope::Subtree,
        filter: file_servers::FILTER.into(),
        attributes: file_servers::ATTRIBUTES.map(str::to_owned).to_vec(),
        page_size: PAGE_SIZE,
        sd_flags: None,
        controls: Vec::new(),
    };
    let mut found = Vec::new();
    annuaire_core::source::search_blocking(connection, search, &mut |page| {
        for entry in page {
            let text = |a: &str| {
                entry
                    .values(a)
                    .first()
                    .map(|v| String::from_utf8_lossy(v).into_owned())
                    .unwrap_or_default()
            };
            let spns: Vec<String> = entry
                .values("servicePrincipalName")
                .iter()
                .map(|v| String::from_utf8_lossy(v).into_owned())
                .collect();
            found.extend(file_servers::classify(
                &text("dNSHostName"),
                &text("operatingSystem"),
                text("userAccountControl").parse().unwrap_or_default(),
                &spns,
            ));
        }
        true
    })
    .map(|()| found)
    .map_err(|e| format!("{e:?}"))
}

/// The servers offered once the directory is read: its own, then those of the profile it
/// does not offer.
pub fn offered(found: Vec<Offered>, known: &[Known]) -> Vec<Known> {
    let remembered: Vec<String> = known.iter().map(|k| k.name.clone()).collect();
    file_servers::offered(found, &remembered)
        .into_iter()
        .map(Known::of)
        .collect()
}

// --- The shares of a server ---------------------------------------------------------------------

/// A share of the list: as listed, with its options (`SHARE_INFO_1005`, disk shares only).
#[derive(Debug, Clone)]
pub struct Listed {
    pub share: Share,
    pub flags: u32,
}

/// What is read of a server for the list.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    pub shares: Vec<Listed>,
    pub names: Names,
    /// The server is a Samba server, whose registry configuration the account opens
    /// (J8.7): the options of the shares it holds are written, those of smb.conf kept.
    pub samba: bool,
    pub registry: bool,
}

/// The SIDs of the ACEs of a descriptor.
fn descriptor_sids(bytes: &[u8]) -> Vec<Sid> {
    annuaire_codecs::sd::SecurityDescriptor::decode(bytes)
        .ok()
        .and_then(|d| d.dacl)
        .map(|a| a.aces.iter().filter_map(|x| x.sid()).collect())
        .unwrap_or_default()
}

/// The shares of `server`, their options and the names of their SIDs. Blocking.
pub fn list(
    connection: &Connection,
    server: &str,
    protection: Protection,
) -> Result<Listing, srvsvc::Error> {
    let mut shares = Shares::new(protection);
    let service = shares.service(server)?;
    let mut listed = Vec::new();
    for share in service.shares()? {
        let flags = if share.is_disk() && share.level == 502 {
            service.share_flags(&share.name).unwrap_or(0)
        } else {
            0
        };
        listed.push(Listed { share, flags });
    }
    // A Samba server: the limit and the options of the shares of its registry
    // configuration, which srvsvc does not give (J8.7).
    let samba = shares.samba(server).unwrap_or(false);
    let registry = samba && matches!(shares.smbconf(server), Ok(Some(_)));
    if registry {
        for item in listed.iter_mut().filter(|l| l.share.is_disk()) {
            let mut spec = sw::spec_of(&item.share, item.flags);
            if sw::complete(&mut shares, server, &mut spec).is_ok() {
                item.share.max_uses = spec.max_uses;
                item.flags = spec.flags;
            }
        }
    }
    shares.close();
    // The SIDs named as the security tab names them; unnamed if the DC fails.
    let sids: HashSet<Sid> = listed
        .iter()
        .filter_map(|l| l.share.descriptor.as_deref())
        .flat_map(descriptor_sids)
        .collect();
    let names = annuaire_core::security::name_sids(connection, sids).unwrap_or_default();
    Ok(Listing {
        shares: listed,
        names,
        samba,
        registry,
    })
}

/// Title and description of the page shown when the shares of `server` cannot be read.
pub fn list_failure(error: &srvsvc::Error, server: &str) -> (String, String) {
    let problem = errors::share_problem(error, server);
    (
        fill(
            &tr("The shares of {serveur} cannot be read"),
            &[("serveur", server)],
        ),
        format!("{}\n\n{}", problem.message, problem.detail),
    )
}

/// A row of the list of the shares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareRow {
    /// Place in [`Listing::shares`].
    pub index: usize,
    pub name: String,
    pub subtitle: String,
    /// Read with its path and permissions (level 502): it can be modified and deleted.
    pub complete: bool,
}

impl Listing {
    /// The disk shares, then the special ones (administrative, IPC, printers): name and
    /// what is said of each.
    pub fn rows(&self) -> (Vec<ShareRow>, Vec<(String, String)>) {
        let mut ordinary = Vec::new();
        let mut special = Vec::new();
        for (index, item) in self.shares.iter().enumerate() {
            if item.share.is_disk() && !item.share.is_special() {
                ordinary.push(ShareRow {
                    index,
                    name: item.share.name.clone(),
                    subtitle: share_subtitle(item, &self.names),
                    complete: item.share.level == 502,
                });
            } else {
                special.push((item.share.name.clone(), special_subtitle(&item.share)));
            }
        }
        (ordinary, special)
    }

    /// What is said above the list when the account may only list; empty otherwise.
    pub fn note(&self) -> String {
        if self.shares.iter().any(|l| l.share.level != 502) {
            tr("This account may only list the shares: paths and permissions are not shown.")
        } else {
            String::new()
        }
    }

    /// The name of the share at `index`, if it was read whole (it can be modified).
    pub fn modifiable(&self, index: usize) -> Option<String> {
        self.shares
            .get(index)
            .filter(|l| l.share.level == 502)
            .map(|l| l.share.name.clone())
    }

    /// The names of the other shares, lower case: a new share may not take one.
    pub fn others(&self, except: Option<&str>) -> Vec<String> {
        self.shares
            .iter()
            .map(|l| l.share.name.to_lowercase())
            .filter(|n| except.is_none_or(|e| !e.eq_ignore_ascii_case(n)))
            .collect()
    }

    /// Does Samba keep the options of this share (J8.7)? A new one when the registry
    /// configuration is not open; one read when it is of smb.conf (one of the registry has
    /// its values).
    pub fn options_kept(&self, origin: Option<&ShareSpec>) -> bool {
        match origin {
            None => self.samba && !self.registry,
            Some(spec) => self.samba && spec.registry.is_none(),
        }
    }
}

/// Path, comment, permissions and options of a share, one per line.
pub fn share_subtitle(item: &Listed, names: &Names) -> String {
    let share = &item.share;
    let mut lines = Vec::new();
    if !share.path.is_empty() {
        lines.push(share.path.clone());
    }
    if !share.remark.is_empty() {
        lines.push(share.remark.clone());
    }
    if share.level == 502 {
        lines.push(shv::share_permissions_summary(
            share.descriptor.as_deref(),
            Some(names),
        ));
        let mut options = Vec::new();
        if item.flags != 0 {
            options.push(shv::flags_text(item.flags));
        }
        if share.max_uses != u32::MAX {
            options.push(fill(
                &tr_n(
                    "at most {n} connection",
                    "at most {n} connections",
                    u64::from(share.max_uses),
                ),
                &[("n", &share.max_uses.to_string())],
            ));
        }
        if !options.is_empty() {
            lines.push(options.join(", "));
        }
    }
    lines.join("\n")
}

pub fn special_subtitle(share: &Share) -> String {
    [
        shv::kind_text(share),
        share.path.clone(),
        share.remark.clone(),
    ]
    .into_iter()
    .filter(|t| !t.is_empty())
    .collect::<Vec<_>>()
    .join(" · ")
}

/// The share `name` of `server` read again, just before a dialog or a deletion; `None` when
/// it no longer exists. Blocking.
pub fn read_again(
    server: &str,
    name: &str,
    protection: Protection,
) -> Result<Option<ShareSpec>, srvsvc::Error> {
    let mut shares = Shares::new(protection);
    let found = sw::read_share(&mut shares, server, name);
    shares.close();
    found
}

/// The deletion of a share, for the common preview (destructive).
pub fn deletion(server: &str, spec: ShareSpec) -> Changeset {
    let unc = unc(server, &spec.name, "");
    let remarks = vec![
        fill(
            &tr(
                "Deletion of the share {partage}: the folder {chemin} and its content stay on the server.",
            ),
            &[("partage", &unc), ("chemin", &spec.path)],
        ),
        tr(
            "The open connections to the share are cut. Undoing recreates the share with its permissions and options.",
        ),
    ];
    Changeset {
        operations: vec![Operation::delete_share(server, spec)],
        remarks,
    }
}

// --- The form of a share ------------------------------------------------------------------------

/// Offline caching of `SHARE_INFO_1005`, in the order of the choices of the dialog.
pub const CACHING: [u32; 4] = [
    flags::CSC_MANUAL,
    flags::CSC_AUTO,
    flags::CSC_VDO,
    flags::CSC_NONE,
];

/// What the dialog of a share holds, as typed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ShareInput {
    pub name: String,
    pub path: String,
    pub remark: String,
    /// Maximum connections; `None`: no limit.
    pub limit: Option<u32>,
    /// Place in [`CACHING`].
    pub caching: usize,
    /// Access-based enumeration.
    pub abe: bool,
}

/// A share, new (`origin` None) or to modify.
#[derive(Debug, Clone)]
pub struct ShareForm {
    server: String,
    origin: Option<ShareSpec>,
    /// The names of the other shares of the server, lower case.
    others: Vec<String>,
}

impl ShareForm {
    pub fn new(server: &str, origin: Option<ShareSpec>, others: Vec<String>) -> Self {
        Self {
            server: server.to_owned(),
            origin,
            others,
        }
    }

    pub fn origin(&self) -> Option<&ShareSpec> {
        self.origin.as_ref()
    }

    /// What the fields show when the dialog opens.
    pub fn initial(&self) -> ShareInput {
        match &self.origin {
            None => ShareInput::default(),
            Some(spec) => {
                let csc = spec.flags & flags::CSC_MASK;
                ShareInput {
                    name: spec.name.clone(),
                    path: spec.path.clone(),
                    remark: spec.remark.clone(),
                    limit: (spec.max_uses != u32::MAX).then_some(spec.max_uses),
                    caching: CACHING.iter().position(|c| *c == csc).unwrap_or(0),
                    abe: spec.flags & flags::ACCESS_BASED_DIRECTORY_ENUM != 0,
                }
            }
        }
    }

    /// Under the title: the UNC of the share, or where the new one goes.
    pub fn subtitle(&self) -> String {
        match &self.origin {
            Some(spec) => unc(&self.server, &spec.name, ""),
            None => fill(&tr("New share on {serveur}"), &[("serveur", &self.server)]),
        }
    }

    /// The row of the permissions: what they are, and where they are changed.
    pub fn permissions(&self, names: &Names) -> (String, String) {
        match &self.origin {
            Some(spec) => (
                shv::share_permissions_summary(spec.descriptor.as_deref(), Some(names)),
                tr("Changed with “Permissions” in the list of the shares."),
            ),
            None => (
                shv::share_permissions_summary(None, None),
                tr(
                    "Change them after the creation with “Permissions”. The NTFS permissions of the folder apply too.",
                ),
            ),
        }
    }

    /// The share typed, or the reasons that prevent writing it.
    pub fn read(&self, input: &ShareInput) -> Result<ShareSpec, Vec<String>> {
        let mut errors = Vec::new();
        let origin = self.origin.clone();
        let name = input.name.trim().to_owned();
        if origin.is_none() {
            if let Some(problem) = shv::share_name_problem(&name) {
                errors.push(problem);
            } else if self.others.contains(&name.to_lowercase()) {
                errors.push(tr("A share with this name already exists on this server."));
            }
        }
        let path = input.path.trim().to_owned();
        if path.is_empty() {
            errors.push(tr("The folder on the server is not given."));
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let base = origin.clone().unwrap_or(ShareSpec {
            max_uses: u32::MAX,
            ..ShareSpec::default()
        });
        let csc = CACHING
            .get(input.caching)
            .copied()
            .unwrap_or(flags::CSC_MANUAL);
        let abe = if input.abe {
            flags::ACCESS_BASED_DIRECTORY_ENUM
        } else {
            0
        };
        let spec = ShareSpec {
            name: origin.as_ref().map_or(name, |o| o.name.clone()),
            path,
            remark: input.remark.clone(),
            max_uses: input.limit.unwrap_or(u32::MAX),
            flags: (base.flags & !(flags::CSC_MASK | flags::ACCESS_BASED_DIRECTORY_ENUM))
                | csc
                | abe,
            descriptor: base.descriptor.clone(),
            registry: base.registry.clone(),
        };
        if origin.as_ref() == Some(&spec) {
            return Err(vec![tr("Nothing has changed.")]);
        }
        Ok(spec)
    }

    /// The changeset of « Continue », for the common preview.
    pub fn changeset(&self, spec: ShareSpec) -> Changeset {
        let (operation, remarks) = match self.origin.clone() {
            None => (
                Operation::add_share(&self.server, spec.clone()),
                vec![fill(
                    &tr("The folder {chemin} must exist on {serveur}: Calinda does not create it."),
                    &[("chemin", &spec.path), ("serveur", &self.server)],
                )],
            ),
            Some(origin) => (
                Operation::change_share(&self.server, origin, spec),
                Vec::new(),
            ),
        };
        Changeset {
            operations: vec![operation],
            remarks,
        }
    }
}

/// Why the name of a share read is not a field: said on it.
pub fn rename_note() -> String {
    tr("A share cannot be renamed: create another one and delete this one.")
}

/// Samba's « access based share enum » hides the share itself (ADR 0023 § 9).
pub fn samba_enumeration_note() -> String {
    tr("Samba hides the share from the accounts its permissions refuse.")
}

/// Said only where Samba keeps the options: a share of smb.conf (J8.7).
pub fn options_kept_note() -> String {
    tr(
        "Samba takes the options of this share from smb.conf and keeps them: a change made here is then reported as not applied.",
    )
}

// --- The permissions of a share -----------------------------------------------------------------

/// The choices of « Allowed » and « Denied »: none, then the three levels, then « Special
/// permissions » when the mask read is none of them (kept as is).
pub fn level_choices(current: Option<ShareLevel>) -> Vec<(Option<ShareLevel>, String)> {
    let mut choices = vec![(None, tr("None"))];
    choices.extend(
        shv::SHARE_LEVELS
            .iter()
            .map(|l| (Some(*l), shv::share_level_text(*l))),
    );
    if current == Some(ShareLevel::Special) {
        choices.push((current, shv::share_level_text(ShareLevel::Special)));
    }
    choices
}

/// One of the two choices of a row: « Allowed » or « Denied ».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelChoice {
    pub deny: bool,
    /// « Allowed », « Denied ».
    pub label: String,
    /// The accessible name of the choice: the label and the principal.
    pub accessible: String,
    pub choices: Vec<(Option<ShareLevel>, String)>,
    pub selected: usize,
}

/// A group or an account of the permissions of a share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionRow {
    pub name: String,
    pub sid: String,
    /// « Allowed », then « Denied ».
    pub levels: [LevelChoice; 2],
    /// The accessible name of « Remove ».
    pub remove: String,
}

/// The permissions of a share, as the « Share » tab of Windows: the draft.
#[derive(Debug, Clone)]
pub struct PermissionsForm {
    server: String,
    before: ShareSpec,
    entries: Vec<ShareEntry>,
    names: Names,
}

impl PermissionsForm {
    pub fn new(server: &str, before: ShareSpec, names: Names) -> Self {
        Self {
            server: server.to_owned(),
            entries: shv::share_entries(before.descriptor.as_deref()),
            before,
            names,
        }
    }

    pub fn unc(&self) -> String {
        unc(&self.server, &self.before.name, "")
    }

    pub fn rows(&self) -> Vec<PermissionRow> {
        self.entries
            .iter()
            .map(|entry| {
                let name = sv::sid_name(&entry.sid, Some(&self.names));
                let choice = |deny: bool, label: String| {
                    let current = if deny { entry.deny } else { entry.allow };
                    let choices = level_choices(current);
                    LevelChoice {
                        deny,
                        accessible: fill(
                            &tr("{etat} for {nom}"),
                            &[("etat", &label), ("nom", &name)],
                        ),
                        selected: choices.iter().position(|(l, _)| *l == current).unwrap_or(0),
                        choices,
                        label,
                    }
                };
                PermissionRow {
                    sid: entry.sid.to_string(),
                    levels: [choice(false, tr("Allowed")), choice(true, tr("Denied"))],
                    remove: fill(&tr("Remove: {nom}"), &[("nom", &name)]),
                    name,
                }
            })
            .collect()
    }

    /// A level chosen for the entry at `index`.
    pub fn set_level(&mut self, index: usize, deny: bool, level: Option<ShareLevel>) {
        if let Some(entry) = self.entries.get_mut(index) {
            if deny {
                entry.deny = level;
            } else {
                entry.allow = level;
            }
        }
    }

    pub fn remove(&mut self, index: usize) {
        if index < self.entries.len() {
            self.entries.remove(index);
        }
    }

    /// Every entry of `sid` removed.
    pub fn remove_sid(&mut self, sid: &Sid) {
        self.entries.retain(|e| e.sid != *sid);
    }

    /// A principal added, with « Read »; one already listed stays as it is.
    pub fn add(&mut self, sid: Sid) {
        if !self.entries.iter().any(|e| e.sid == sid) {
            self.entries
                .push(ShareEntry::new(sid, Some(ShareLevel::Read)));
        }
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

    /// Nobody is allowed without being denied: said under the list, and in the preview.
    pub fn nobody(&self) -> bool {
        self.entries
            .iter()
            .all(|e| e.allow.is_none() || e.deny.is_some())
    }

    /// The descriptor of the choices, or why it cannot be written.
    pub fn read(&self) -> Result<Vec<u8>, String> {
        let Some(after) = shv::share_descriptor(self.before.descriptor.as_deref(), &self.entries)
        else {
            return Err(tr("These permissions cannot be encoded."));
        };
        if sw::same_share_descriptor(self.before.descriptor.as_deref(), Some(&after)) {
            return Err(tr("Nothing has changed."));
        }
        Ok(after)
    }

    /// The changeset of « Continue », for the common preview.
    pub fn changeset(&self, descriptor: Vec<u8>) -> Changeset {
        let before = self.before.clone();
        let mut after = before.clone();
        after.descriptor = Some(descriptor);
        let mut remarks = vec![fill(
            &tr(
                "Permissions of the share {partage}; the NTFS permissions of its folder do not change.",
            ),
            &[("partage", &self.unc())],
        )];
        if self.nobody() {
            remarks.push(tr("Nobody will be able to open the share."));
        }
        Changeset {
            operations: vec![Operation::change_share(&self.server, before, after)],
            remarks,
        }
    }

    /// The groups and accounts with their levels, one line each (trials).
    pub fn lines(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| {
                let level =
                    |l: Option<ShareLevel>| l.map_or_else(|| "-".into(), shv::share_level_text);
                format!(
                    "{} | {} | {}",
                    sv::sid_name(&e.sid, Some(&self.names)),
                    level(e.allow),
                    level(e.deny)
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::srvsvc::stype;

    use super::*;

    fn sddl(text: &str) -> Vec<u8> {
        annuaire_codecs::sddl::sd_from_sddl(text, None, false)
            .unwrap()
            .encode()
            .unwrap()
    }

    fn spec() -> ShareSpec {
        ShareSpec {
            name: "Commun".into(),
            path: "C:\\srv\\commun".into(),
            remark: "Partage commun".into(),
            max_uses: u32::MAX,
            descriptor: Some(sddl("O:BAG:BAD:(A;;0x1301bf;;;WD)(A;;FA;;;BA)")),
            flags: flags::CSC_MANUAL,
            registry: None,
        }
    }

    fn share(name: &str, kind: u32, level: u32) -> Share {
        sw::share_of(&ShareSpec {
            name: name.into(),
            path: format!("C:\\srv\\{name}"),
            max_uses: u32::MAX,
            ..ShareSpec::default()
        })
        .with(kind, level)
    }

    trait With {
        fn with(self, kind: u32, level: u32) -> Self;
    }

    impl With for Share {
        fn with(mut self, kind: u32, level: u32) -> Self {
            self.kind = kind;
            self.level = level;
            self
        }
    }

    #[test]
    fn servers_described_by_why_they_are_offered() {
        let of = |system: &str, kind| {
            Known::of(Offered {
                name: "s.lab.test".into(),
                system: system.into(),
                kind,
            })
            .about
        };
        assert_eq!(of("", Kind::DomainController), "Domain controller");
        assert_eq!(
            of("Windows Server 2025", Kind::DomainController),
            "Windows Server 2025, domain controller"
        );
        assert_eq!(
            of("Windows Server 2022", Kind::Server),
            "Windows Server 2022"
        );
        assert_eq!(
            of("", Kind::FileService),
            "Domain member, operating system not declared"
        );
        assert_eq!(of("x", Kind::Remembered), "Opened before");
        assert_eq!(server_name("  \\\\FS1.Lab.Test "), "fs1.lab.test");
    }

    #[test]
    fn the_servers_of_the_profile_stay_after_those_of_the_directory() {
        let known = [Known::remembered("old.lab.test".into())];
        let found = vec![Offered {
            name: "dc1.lab.test".into(),
            system: String::new(),
            kind: Kind::DomainController,
        }];
        let names: Vec<String> = offered(found, &known).into_iter().map(|k| k.name).collect();
        assert_eq!(names, ["dc1.lab.test", "old.lab.test"]);
    }

    #[test]
    fn the_list_separates_special_shares() {
        let listing = Listing {
            shares: vec![
                Listed {
                    share: share("Commun", stype::DISKTREE, 502),
                    flags: flags::ACCESS_BASED_DIRECTORY_ENUM,
                },
                Listed {
                    share: share("IPC$", stype::IPC | stype::SPECIAL, 502),
                    flags: 0,
                },
                Listed {
                    share: share("Vu", stype::DISKTREE, 1),
                    flags: 0,
                },
            ],
            names: Names::new(),
            samba: true,
            registry: false,
        };
        let (ordinary, special) = listing.rows();
        assert_eq!(ordinary.len(), 2);
        assert_eq!(special.len(), 1);
        let first = ordinary.first().unwrap();
        assert_eq!((first.index, first.complete), (0, true));
        assert!(first.subtitle.starts_with("C:\\srv\\Commun\n"));
        let listed_only = ordinary.get(1).unwrap();
        assert_eq!((listed_only.index, listed_only.complete), (2, false));
        assert_eq!(listed_only.subtitle, "C:\\srv\\Vu");
        assert!(listing.note().starts_with("This account may only list"));
        assert_eq!(listing.modifiable(0).as_deref(), Some("Commun"));
        assert_eq!(listing.modifiable(2), None);
        assert_eq!(listing.modifiable(9), None);
        assert_eq!(listing.others(None), ["commun", "ipc$", "vu"]);
        assert_eq!(listing.others(Some("COMMUN")), ["ipc$", "vu"]);
        // Samba without its registry configuration keeps the options of every share.
        assert!(listing.options_kept(None));
        assert!(listing.options_kept(Some(&spec())));
        assert!(!Listing::default().options_kept(None));
        assert_eq!(Listing::default().note(), "");
    }

    #[test]
    fn a_limit_is_said_in_the_subtitle() {
        let mut item = Listed {
            share: share("Commun", stype::DISKTREE, 502),
            flags: 0,
        };
        item.share.max_uses = 1;
        assert!(share_subtitle(&item, &Names::new()).ends_with("\nat most 1 connection"));
        item.share.max_uses = 5;
        assert!(share_subtitle(&item, &Names::new()).ends_with("\nat most 5 connections"));
    }

    #[test]
    fn a_new_share_is_checked_field_by_field() {
        let form = ShareForm::new("fs1.lab.test", None, vec!["commun".into()]);
        assert_eq!(form.initial(), ShareInput::default());
        assert_eq!(form.subtitle(), "New share on fs1.lab.test");
        let empty = form.read(&ShareInput::default()).unwrap_err();
        // The name, then the folder.
        assert_eq!(empty.len(), 2);
        assert_eq!(
            empty.get(1).unwrap(),
            "The folder on the server is not given."
        );
        let taken = form
            .read(&ShareInput {
                name: " Commun ".into(),
                path: "C:\\srv\\x".into(),
                ..ShareInput::default()
            })
            .unwrap_err();
        assert_eq!(
            taken,
            ["A share with this name already exists on this server."]
        );
        let input = ShareInput {
            name: " Projets ".into(),
            path: " C:\\srv\\projets ".into(),
            remark: " Les projets ".into(),
            limit: Some(4),
            caching: 3,
            abe: true,
        };
        let spec = form.read(&input).unwrap();
        assert_eq!(spec.name, "Projets");
        assert_eq!(spec.path, "C:\\srv\\projets");
        // The comment is kept as typed.
        assert_eq!(spec.remark, " Les projets ");
        assert_eq!(spec.max_uses, 4);
        assert_eq!(
            spec.flags,
            flags::CSC_NONE | flags::ACCESS_BASED_DIRECTORY_ENUM
        );
        assert_eq!(spec.descriptor, None);
        let changeset = form.changeset(spec);
        assert!(matches!(
            changeset.operations.as_slice(),
            [Operation::AddShare { .. }]
        ));
        assert_eq!(
            changeset.remarks,
            ["The folder C:\\srv\\projets must exist on fs1.lab.test: Calinda does not create it."]
        );
    }

    #[test]
    fn a_share_read_keeps_its_name_and_what_the_dialog_does_not_show() {
        let mut origin = spec();
        origin.flags = flags::CSC_VDO | 0x0000_0100;
        origin.max_uses = 12;
        let form = ShareForm::new("fs1.lab.test", Some(origin.clone()), Vec::new());
        let initial = form.initial();
        assert_eq!(initial.limit, Some(12));
        assert_eq!(initial.caching, 2);
        assert!(!initial.abe);
        assert_eq!(form.subtitle(), "\\\\fs1.lab.test\\Commun");
        assert_eq!(form.read(&initial).unwrap_err(), ["Nothing has changed."]);

        let mut input = initial;
        input.name = "Autre".into();
        input.limit = None;
        input.caching = 0;
        let after = form.read(&input).unwrap();
        // The name typed does not count; the other flags and the permissions stay.
        assert_eq!(after.name, "Commun");
        assert_eq!(after.max_uses, u32::MAX);
        assert_eq!(after.flags, flags::CSC_MANUAL | 0x0000_0100);
        assert_eq!(after.descriptor, origin.descriptor);
        let changeset = form.changeset(after);
        assert!(matches!(
            changeset.operations.as_slice(),
            [Operation::ChangeShare { .. }]
        ));
        assert!(changeset.remarks.is_empty());
        input.path = "  ".into();
        assert_eq!(
            form.read(&input).unwrap_err(),
            ["The folder on the server is not given."]
        );
    }

    #[test]
    fn the_permissions_of_a_share_are_drafted() {
        let mut form = PermissionsForm::new("fs1.lab.test", spec(), Names::new());
        assert_eq!(form.unc(), "\\\\fs1.lab.test\\Commun");
        let rows = form.rows();
        assert_eq!(rows.len(), 2);
        let everyone = rows.first().unwrap();
        assert_eq!(everyone.sid, "S-1-1-0");
        let [allowed, denied] = &everyone.levels;
        assert_eq!((allowed.label.as_str(), allowed.deny), ("Allowed", false));
        assert_eq!(allowed.choices.len(), 4);
        assert_eq!(
            allowed.choices.get(allowed.selected).unwrap().0,
            Some(ShareLevel::Change)
        );
        assert_eq!(denied.selected, 0);
        assert_eq!(denied.accessible, format!("Denied for {}", everyone.name));
        assert_eq!(everyone.remove, format!("Remove: {}", everyone.name));
        assert_eq!(form.read().unwrap_err(), "Nothing has changed.");
        assert!(!form.nobody());

        // Read for Everyone instead of Change.
        form.set_level(0, false, Some(ShareLevel::Read));
        let descriptor = form.read().unwrap();
        let changeset = form.changeset(descriptor);
        assert_eq!(changeset.remarks.len(), 1);
        let Some(Operation::ChangeShare { before, after, .. }) = changeset.operations.first()
        else {
            panic!("change expected");
        };
        assert_ne!(before.descriptor, after.descriptor);
        assert_eq!(before.name, after.name);

        // Already listed: stays as it is; a new one gets Read.
        let everyone: Sid = "S-1-1-0".parse().unwrap();
        form.add(everyone);
        assert_eq!(form.rows().len(), 2);
        let users: Sid = "S-1-5-11".parse().unwrap();
        form.add(users);
        form.add_name(users, "Utilisateurs", "");
        assert_eq!(
            form.lines().get(2).unwrap(),
            &format!(
                "Utilisateurs | {} | -",
                shv::share_level_text(ShareLevel::Read)
            )
        );
        form.remove_sid(&users);
        form.remove(7);
        assert_eq!(form.rows().len(), 2);
    }

    #[test]
    fn nobody_allowed_is_said_in_the_preview() {
        let mut form = PermissionsForm::new("fs1", spec(), Names::new());
        form.set_level(0, true, Some(ShareLevel::Full));
        form.set_level(1, false, None);
        assert!(form.nobody());
        let changeset = form.changeset(form.read().unwrap());
        assert_eq!(
            changeset.remarks.get(1).unwrap(),
            "Nobody will be able to open the share."
        );
        form.remove(0);
        form.remove(0);
        // Nobody listed: nobody allowed.
        assert!(form.nobody());
        assert!(form.rows().is_empty());
    }

    #[test]
    fn special_permissions_are_offered_only_where_read() {
        assert_eq!(level_choices(None).len(), 4);
        assert_eq!(level_choices(Some(ShareLevel::Full)).len(), 4);
        let special = level_choices(Some(ShareLevel::Special));
        assert_eq!(special.len(), 5);
        assert_eq!(special.last().unwrap().0, Some(ShareLevel::Special));
    }

    #[test]
    fn a_deletion_says_what_stays() {
        let changeset = deletion("fs1.lab.test", spec());
        assert!(matches!(
            changeset.operations.as_slice(),
            [Operation::DeleteShare { .. }]
        ));
        assert_eq!(
            changeset.remarks.first().unwrap(),
            "Deletion of the share \\\\fs1.lab.test\\Commun: the folder C:\\srv\\commun and its content stay on the server."
        );
    }
}
