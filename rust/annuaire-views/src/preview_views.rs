// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Preview of a changeset as a table object / attribute / before / after (J2.7,
//! `annuaire.vue.apercu`), and the report of an application in words
//! (`annuaire.core.ecriture.decrire`). A change of one value for another fits on one row
//! (before → after); otherwise each value removed is preceded by « − », each value added by
//! « + ». The secrets are hidden by `show_value`. The history: the entries of the local journal
//! for the open domain, and the change that Ctrl+Z undoes.

use std::collections::{HashMap, HashSet};

use annuaire_codecs::Sid;
use annuaire_codecs::sd::{Ace, SecurityDescriptor};
use annuaire_core::changes::{
    self, Applied, Changeset, Issue, Operation, Report, content_text, is_registry_pol, parent_dn,
    registry_lines, show_value, sysvol_path,
};
use annuaire_core::dn;
use annuaire_core::security::{self, SidName};
use annuaire_core::writer::Problem;

use crate::catalog::AppCatalog;
use crate::i18n::{fill, tr, tr_n};
use crate::security_views as sv;

/// A row of the table; `object` only on the first row of an operation (`LigneApercu`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreviewLine {
    pub object: String,
    pub action: String,
    pub attribute: String,
    pub before: String,
    pub after: String,
}

fn rdn(dn_text: &str) -> String {
    dn::split(dn_text)
        .ok()
        .and_then(|c| {
            c.first()
                .and_then(|f| dn::compose(std::slice::from_ref(f)).ok())
        })
        .unwrap_or_else(|| dn_text.to_owned())
}

fn same_rdn(dn_text: &str, new: &dn::Component) -> bool {
    dn::split(dn_text)
        .ok()
        .and_then(|c| c.first().cloned())
        .is_some_and(|old| {
            old.attribute.eq_ignore_ascii_case(&new.attribute) && old.value == new.value
        })
}

/// Short name of the operation (`action`).
pub fn action(op: &Operation) -> String {
    match op {
        Operation::CreateFolder { .. } => tr("Folder creation"),
        Operation::DeleteFolder { .. } => tr("Folder deletion"),
        Operation::WriteFile { old: None, .. } => tr("File creation"),
        Operation::WriteFile { .. } => tr("File replacement"),
        Operation::DeleteFile { .. } => tr("File deletion"),
        Operation::SetDescriptor { before, after, .. } if audit_only(before, after) => {
            tr("Auditing")
        }
        Operation::SetDescriptor { .. } => tr("Permissions"),
        Operation::Add { .. } => tr("Creation"),
        Operation::Modify { .. } => tr("Modification"),
        Operation::Delete { .. } => tr("Deletion"),
        Operation::Restore { .. } => tr("Restoration"),
        Operation::Rename { parent: None, .. } => tr("Rename"),
        Operation::Rename { dn, rdn, .. } if same_rdn(dn, rdn) => tr("Move"),
        Operation::Rename { .. } => tr("Rename and move"),
        Operation::AddShare { .. } => tr("Share creation"),
        Operation::ChangeShare { .. } => tr("Share modification"),
        Operation::DeleteShare { .. } => tr("Share deletion"),
        Operation::SetFileDescriptor { before, after, .. } if audit_only(before, after) => {
            tr("Auditing")
        }
        Operation::SetFileDescriptor { .. } => tr("Permissions"),
        Operation::PropagateInheritance {
            direction: annuaire_core::changes::Direction::Compute,
            ..
        } => tr("Propagation of inheritance"),
        Operation::PropagateInheritance { .. } => tr("Permissions saved before a propagation"),
        Operation::CreateShareFolder { .. } => tr("Folder creation"),
        Operation::DeleteShareFolder { .. } => tr("Folder deletion"),
    }
}

type Names = HashMap<Sid, SidName>;
type Detail = (String, String, String);

/// Only the auditing (SACL) differs between two descriptors.
fn audit_only(before: &[u8], after: &[u8]) -> bool {
    match (
        SecurityDescriptor::decode(before),
        SecurityDescriptor::decode(after),
    ) {
        (Ok(a), Ok(b)) => {
            a.sacl != b.sacl && a.dacl == b.dacl && (a.owner, a.group) == (b.owner, b.group)
        }
        _ => false,
    }
}

fn is_audit(ace: &Ace) -> bool {
    use annuaire_codecs::sd;
    matches!(
        ace.ace_type,
        sd::SYSTEM_AUDIT
            | sd::SYSTEM_AUDIT_OBJECT
            | sd::SYSTEM_AUDIT_CALLBACK
            | sd::SYSTEM_AUDIT_CALLBACK_OBJECT
    )
}

/// The ACEs removed (« − ») then added (« + »), each in a sentence of `sentence`.
fn aces_diff(
    attribute: &str,
    old: Vec<Ace>,
    mut new: Vec<Ace>,
    sentence: &dyn Fn(&Ace) -> String,
) -> Vec<Detail> {
    let mut lines = Vec::new();
    for ace in old {
        if let Some(position) = new.iter().position(|a| *a == ace) {
            new.remove(position);
        } else {
            lines.push((
                attribute.to_owned(),
                format!("− {}", sentence(&ace)),
                String::new(),
            ));
        }
    }
    lines.extend(new.iter().map(|a| {
        (
            attribute.to_owned(),
            String::new(),
            format!("+ {}", sentence(a)),
        )
    }));
    lines
}

fn sacl_aces(d: Option<&SecurityDescriptor>) -> Vec<Ace> {
    d.and_then(|d| d.sacl.as_ref())
        .map(|a| a.aces.clone())
        .unwrap_or_default()
}

fn value(attribute: &str, v: &[u8]) -> String {
    show_value(attribute, v, &AppCatalog).unwrap_or_default()
}

/// An ACE of the preview: kind, sentence in clear and SDDL (`decrire_ace`).
pub fn describe_ace(ace: &Ace, names: Option<&Names>) -> String {
    let kind = if ace.is_deny() {
        tr("Deny")
    } else if ace.is_allow() {
        tr("Allow")
    } else if is_audit(ace) {
        crate::share_views::audit_type_text(ace.flags)
    } else {
        fill(
            &tr("Entry of type {t}"),
            &[("t", &ace.ace_type.to_string())],
        )
    };
    let text = fill(
        &tr("{genre}: {phrase} {sddl}"),
        &[
            ("genre", &kind),
            ("phrase", &sv::ace_sentence(ace, &[], None, names)),
            ("sddl", &sv::ace_sddl(ace, None)),
        ],
    );
    if ace.is_inherited() {
        format!("{text}{}", tr(" (inherited)"))
    } else {
        text
    }
}

/// ACEs removed and added; `before` None: descriptor set on a new item, all its ACEs shown
/// (`_details_sd`).
fn descriptor_details(
    attribute: &str,
    before: Option<&[u8]>,
    after: &[u8],
    names: &Names,
) -> Vec<Detail> {
    let old = before.map(SecurityDescriptor::decode);
    let new = SecurityDescriptor::decode(after);
    let (old, new) = match (old, new) {
        (Some(Err(_)), _) | (_, Err(_)) => {
            return vec![(
                attribute.to_owned(),
                before.map(|b| value(attribute, b)).unwrap_or_default(),
                value(attribute, after),
            )];
        }
        (old, Ok(new)) => (old.and_then(Result::ok), new),
    };
    let aces = |d: &SecurityDescriptor| -> Vec<Ace> {
        d.dacl.as_ref().map(|a| a.aces.clone()).unwrap_or_default()
    };
    let sentence = |a: &Ace| describe_ace(a, Some(names));
    let audit = tr("Auditing (SACL)");
    let Some(old) = old else {
        return aces_diff(attribute, Vec::new(), aces(&new), &sentence);
    };
    let mut lines = aces_diff(attribute, aces(&old), aces(&new), &sentence);
    lines.extend(aces_diff(
        &audit,
        sacl_aces(Some(&old)),
        sacl_aces(Some(&new)),
        &sentence,
    ));
    if (old.owner, old.group) != (new.owner, new.group) {
        lines.push((attribute.to_owned(), tr("owner or group"), tr("modified")));
    }
    if lines.is_empty() {
        lines.push((attribute.to_owned(), tr("(unchanged)"), tr("(unchanged)")));
    }
    lines
}

/// The permissions removed and added, each in a sentence of `sentence` (shares, files);
/// then, with `audit`, the auditing entries.
fn ace_diff(
    attribute: &str,
    before: Option<&[u8]>,
    after: Option<&[u8]>,
    sentence: &dyn Fn(&Ace) -> String,
    audit: Option<&dyn Fn(&Ace) -> String>,
) -> Vec<Detail> {
    let decoded = |b: Option<&[u8]>| b.and_then(|b| SecurityDescriptor::decode(b).ok());
    let (old, new) = (decoded(before), decoded(after));
    let aces = |d: &Option<SecurityDescriptor>| -> Vec<Ace> {
        d.as_ref()
            .and_then(|d| d.dacl.as_ref())
            .map(|a| a.aces.clone())
            .unwrap_or_default()
    };
    let mut lines = aces_diff(attribute, aces(&old), aces(&new), sentence);
    if let Some(audit) = audit {
        lines.extend(aces_diff(
            &tr("Auditing (SACL)"),
            sacl_aces(old.as_ref()),
            sacl_aces(new.as_ref()),
            audit,
        ));
    }
    let owners = |b: Option<&[u8]>| {
        b.and_then(|b| SecurityDescriptor::decode(b).ok())
            .map(|d| (d.owner, d.group))
    };
    if before.is_some() && after.is_some() && owners(before) != owners(after) {
        lines.push((attribute.to_owned(), tr("owner or group"), tr("modified")));
    }
    if lines.is_empty() && before != after {
        lines.push((
            attribute.to_owned(),
            crate::share_views::share_permissions_summary(before, None),
            crate::share_views::share_permissions_summary(after, None),
        ));
    }
    lines
}

fn share_details(op: &Operation, names: &Names) -> Vec<Detail> {
    use crate::share_views as shv;
    use annuaire_core::changes::ShareSpec;
    let share_sentence = |a: &Ace| shv::share_ace_sentence(a, Some(names));
    let fields = |s: &ShareSpec| -> Vec<(String, String)> {
        vec![
            (tr("path"), s.path.clone()),
            (tr("comment"), s.remark.clone()),
            (tr("connections"), shv::max_uses_text(s.max_uses)),
            (tr("options"), shv::flags_text(s.flags)),
        ]
    };
    let permissions = tr("share permissions");
    match op {
        Operation::AddShare { share, .. } => {
            let mut lines: Vec<Detail> = fields(share)
                .into_iter()
                .map(|(k, v)| (k, String::new(), v))
                .collect();
            if share.descriptor.is_none() {
                lines.push((
                    permissions,
                    String::new(),
                    shv::share_permissions_summary(None, None),
                ));
            } else {
                lines.extend(ace_diff(
                    &permissions,
                    None,
                    share.descriptor.as_deref(),
                    &share_sentence,
                    None,
                ));
            }
            lines
        }
        Operation::DeleteShare { share, .. } => vec![
            (tr("share"), share.name.clone(), tr("(deleted)")),
            (tr("folder"), share.path.clone(), tr("(kept)")),
        ],
        Operation::ChangeShare { before, after, .. } => {
            let mut lines: Vec<Detail> = fields(before)
                .into_iter()
                .zip(fields(after))
                .filter(|((_, a), (_, b))| a != b)
                .map(|((k, a), (_, b))| (k, a, b))
                .collect();
            if before.descriptor != after.descriptor {
                // No descriptor: Everyone, Full control, as the server applies it.
                let open = annuaire_core::share_write::open_descriptor();
                lines.extend(ace_diff(
                    &permissions,
                    Some(before.descriptor.as_deref().unwrap_or(&open)),
                    Some(after.descriptor.as_deref().unwrap_or(&open)),
                    &share_sentence,
                    None,
                ));
            }
            lines
        }
        Operation::SetFileDescriptor {
            path,
            before,
            after,
            ..
        } => {
            let folder = path.is_empty()
                || [before, after].iter().any(|d| {
                    SecurityDescriptor::decode(d)
                        .ok()
                        .and_then(|d| d.dacl)
                        .is_some_and(|a| {
                            a.aces.iter().any(|x| {
                                x.flags
                                    & (annuaire_codecs::sd::OBJECT_INHERIT_ACE
                                        | annuaire_codecs::sd::CONTAINER_INHERIT_ACE)
                                    != 0
                            })
                        })
                });
            let sentence = |a: &Ace| shv::file_ace_sentence(a, folder, Some(names));
            let audit = |a: &Ace| shv::file_audit_sentence(a, folder, Some(names));
            let mut lines = ace_diff(
                &tr("permissions"),
                Some(before),
                Some(after),
                &sentence,
                Some(&audit),
            );
            let protected =
                |b: &[u8]| SecurityDescriptor::decode(b).is_ok_and(|d| d.is_protected());
            if protected(before) != protected(after) {
                lines.push((
                    tr("inheritance"),
                    if protected(before) {
                        tr("disabled")
                    } else {
                        tr("enabled")
                    },
                    if protected(after) {
                        tr("disabled")
                    } else {
                        tr("enabled")
                    },
                ));
            }
            lines
        }
        Operation::PropagateInheritance {
            replace,
            backup,
            direction,
            count,
            ..
        } => {
            use annuaire_core::changes::Direction;
            let file = annuaire_core::propagation::backup_path(backup, None)
                .display()
                .to_string();
            let mut lines = Vec::new();
            match direction {
                Direction::Compute => {
                    lines.push((
                        tr("descendants"),
                        String::new(),
                        fill(
                            &tr_n(
                                "{n} element examined",
                                "{n} elements examined",
                                *count as u64,
                            ),
                            &[("n", &count.to_string())],
                        ),
                    ));
                    lines.push((
                        tr("inherited permissions"),
                        String::new(),
                        if *replace {
                            tr("replaced on every descendant")
                        } else {
                            tr("recomputed where inheritance is on")
                        },
                    ));
                }
                Direction::Undo => lines.push((
                    tr("descendants"),
                    tr("as the propagation left them"),
                    tr("as saved before it"),
                )),
                Direction::Redo => lines.push((
                    tr("descendants"),
                    tr("as saved before the propagation"),
                    tr("as the propagation left them"),
                )),
            }
            lines.push((tr("backup"), String::new(), file));
            lines
        }
        // A home folder (ADR 0027): its explicit entries, then those it inherits, kept.
        Operation::CreateShareFolder { descriptor, .. } => {
            let sentence = |a: &Ace| shv::file_ace_sentence(a, true, Some(names));
            let mut lines = vec![(tr("folder"), String::new(), tr("(created)"))];
            lines.extend(ace_diff(
                &tr("permissions"),
                None,
                Some(descriptor),
                &sentence,
                None,
            ));
            lines.push((
                tr("inheritance"),
                String::new(),
                tr("entries inherited from the parent folder kept"),
            ));
            lines
        }
        Operation::DeleteShareFolder { .. } => vec![(
            tr("folder"),
            String::new(),
            tr("deleted only if it is empty"),
        )],
        _ => Vec::new(),
    }
}

fn registry_details(old: Option<&[u8]>, new: Option<&[u8]>) -> Option<Vec<Detail>> {
    let lines = registry_lines(old, new)?;
    let name = tr("registry");
    Some(
        lines
            .into_iter()
            .map(|x| {
                let rest: String = x.chars().skip(2).collect();
                if x.starts_with('−') {
                    (name.clone(), rest, String::new())
                } else {
                    (name.clone(), String::new(), rest)
                }
            })
            .collect(),
    )
}

fn sysvol_details(op: &Operation, names: &Names) -> Vec<Detail> {
    let sd = tr("permissions");
    match op {
        Operation::WriteFile {
            path,
            content,
            old,
            descriptor,
            ..
        } if is_registry_pol(path) => {
            if let Some(mut lines) = registry_details(old.as_deref(), Some(content)) {
                if old.is_none()
                    && let Some(d) = descriptor
                {
                    lines.extend(descriptor_details(&sd, None, d, names));
                }
                return lines;
            }
            write_file_details(content, old.as_deref(), descriptor.as_deref(), &sd, names)
        }
        Operation::DeleteFile { path, content, .. } if is_registry_pol(path) => {
            registry_details(Some(content), None).unwrap_or_else(|| {
                vec![(
                    tr("content"),
                    content_text(content, &AppCatalog),
                    tr("(deleted)"),
                )]
            })
        }
        Operation::CreateFolder { descriptor, .. } => descriptor
            .as_ref()
            .map(|d| descriptor_details(&sd, None, d, names))
            .unwrap_or_default(),
        Operation::DeleteFolder { path, .. } => vec![(tr("folder"), path.clone(), tr("(deleted)"))],
        Operation::WriteFile {
            content,
            old,
            descriptor,
            ..
        } => write_file_details(content, old.as_deref(), descriptor.as_deref(), &sd, names),
        Operation::DeleteFile { content, .. } => {
            vec![(
                tr("content"),
                content_text(content, &AppCatalog),
                tr("(deleted)"),
            )]
        }
        Operation::SetDescriptor { before, after, .. } => {
            descriptor_details(&sd, Some(before), after, names)
        }
        _ => Vec::new(),
    }
}

fn write_file_details(
    content: &[u8],
    old: Option<&[u8]>,
    descriptor: Option<&[u8]>,
    sd: &str,
    names: &Names,
) -> Vec<Detail> {
    match old {
        None => {
            let mut lines = vec![(
                tr("content"),
                String::new(),
                content_text(content, &AppCatalog),
            )];
            if let Some(d) = descriptor {
                lines.extend(descriptor_details(sd, None, d, names));
            }
            lines
        }
        Some(old) => vec![(
            tr("content"),
            content_text(old, &AppCatalog),
            content_text(content, &AppCatalog),
        )],
    }
}

fn dns_type(v: &[u8]) -> i64 {
    match (v.get(2), v.get(3)) {
        (Some(&a), Some(&b)) => i64::from(u16::from_le_bytes([a, b])),
        _ => -1,
    }
}

/// DNS records: one value removed and one added of the same type make a row before → after;
/// the others are shown alone (`_details_dns`).
fn dns_details(attribute: &str, removed: &[Vec<u8>], added: &[Vec<u8>]) -> Vec<Detail> {
    let mut left: Vec<&Vec<u8>> = added.iter().collect();
    let mut lines = Vec::new();
    let mut alone = Vec::new();
    for v in removed {
        match left.iter().position(|a| dns_type(a) == dns_type(v)) {
            None => alone.push((
                attribute.to_owned(),
                format!("− {}", value(attribute, v)),
                String::new(),
            )),
            Some(p) => {
                let pair = left.remove(p);
                lines.push((
                    attribute.to_owned(),
                    value(attribute, v),
                    value(attribute, pair),
                ));
            }
        }
    }
    alone.extend(left.iter().map(|v| {
        (
            attribute.to_owned(),
            String::new(),
            format!("+ {}", value(attribute, v)),
        )
    }));
    lines.extend(alone);
    lines
}

fn details(op: &Operation, names: &Names) -> Vec<Detail> {
    match op {
        Operation::Add { attributes, .. } => {
            let mut lines = Vec::new();
            for (a, values) in attributes {
                for v in values {
                    if a.eq_ignore_ascii_case("ntsecuritydescriptor") {
                        lines.extend(descriptor_details(a, None, v, names));
                    } else {
                        lines.push((a.clone(), String::new(), value(a, v)));
                    }
                }
            }
            lines
        }
        Operation::Modify { changes, .. } => {
            let mut lines = Vec::new();
            for c in changes {
                let lower = c.attribute.to_lowercase();
                if lower == "ntsecuritydescriptor"
                    && let (Some(before), Some(after)) = (c.removed.first(), c.added.first())
                {
                    lines.extend(descriptor_details(&c.attribute, Some(before), after, names));
                    continue;
                }
                if lower == "dnsrecord" {
                    lines.extend(dns_details(&c.attribute, &c.removed, &c.added));
                    continue;
                }
                if let ([before], [after]) = (c.removed.as_slice(), c.added.as_slice()) {
                    lines.push((
                        c.attribute.clone(),
                        value(&c.attribute, before),
                        value(&c.attribute, after),
                    ));
                    continue;
                }
                lines.extend(c.removed.iter().map(|v| {
                    (
                        c.attribute.clone(),
                        format!("− {}", value(&c.attribute, v)),
                        String::new(),
                    )
                }));
                lines.extend(c.added.iter().map(|v| {
                    (
                        c.attribute.clone(),
                        String::new(),
                        format!("+ {}", value(&c.attribute, v)),
                    )
                }));
            }
            lines
        }
        Operation::Rename {
            dn: old,
            rdn: new,
            parent,
            ..
        } => {
            let mut lines = Vec::new();
            if !same_rdn(old, new) {
                let new_dn = op.dn_after().unwrap_or_default();
                lines.push((tr("name (RDN)"), rdn(old), rdn(&new_dn)));
            }
            if let Some(parent) = parent {
                lines.push((
                    tr("location"),
                    parent_dn(old).unwrap_or_default(),
                    parent.clone(),
                ));
            }
            lines
        }
        Operation::Delete { dn, .. } => vec![(tr("object"), dn.clone(), tr("(deleted)"))],
        Operation::Restore { dn, deleted, .. } => {
            vec![(tr("object"), deleted.clone(), dn.clone())]
        }
        share if share.is_file_share() => share_details(share, names),
        _ => sysvol_details(op, names),
    }
}

fn descriptors(op: &Operation) -> Vec<&[u8]> {
    match op {
        Operation::CreateFolder {
            descriptor: Some(d),
            ..
        }
        | Operation::WriteFile {
            descriptor: Some(d),
            ..
        } => vec![d],
        Operation::SetDescriptor { before, after, .. }
        | Operation::SetFileDescriptor { before, after, .. } => vec![before, after],
        Operation::CreateShareFolder { descriptor, .. } => vec![descriptor],
        Operation::AddShare { share, .. } | Operation::DeleteShare { share, .. } => {
            share.descriptor.as_deref().into_iter().collect()
        }
        Operation::ChangeShare { before, after, .. } => before
            .descriptor
            .as_deref()
            .into_iter()
            .chain(after.descriptor.as_deref())
            .collect(),
        Operation::Add { attributes, .. } => attributes
            .iter()
            .filter(|(a, _)| a.eq_ignore_ascii_case("ntsecuritydescriptor"))
            .flat_map(|(_, v)| v.iter().map(Vec::as_slice))
            .collect(),
        Operation::Modify { changes, .. } => changes
            .iter()
            .filter(|c| c.attribute.eq_ignore_ascii_case("ntsecuritydescriptor"))
            .flat_map(|c| c.removed.iter().chain(c.added.iter()).map(Vec::as_slice))
            .collect(),
        _ => Vec::new(),
    }
}

/// SIDs of the ACEs of the descriptors of the changeset, and those their conditions quote
/// (`sids_cites`).
pub fn quoted_sids(changeset: &Changeset) -> HashSet<Sid> {
    let mut sids = HashSet::new();
    for op in &changeset.operations {
        for raw in descriptors(op) {
            let Ok(sd) = SecurityDescriptor::decode(raw) else {
                continue;
            };
            for acl in [&sd.dacl, &sd.sacl].into_iter().flatten() {
                for ace in &acl.aces {
                    sids.extend(security::ace_sids(ace));
                }
            }
        }
    }
    sids
}

/// The table of the preview: one or more rows per operation, in order (`lignes_apercu`).
pub fn lines(changeset: &Changeset, names: Option<&Names>) -> Vec<PreviewLine> {
    let empty = Names::new();
    let names = names.unwrap_or(&empty);
    let mut out = Vec::new();
    for op in &changeset.operations {
        let mut found = details(op, names);
        if found.is_empty() {
            found.push(Default::default());
        }
        for (rank, (attribute, before, after)) in found.into_iter().enumerate() {
            let first = rank == 0;
            out.push(PreviewLine {
                object: if !first {
                    String::new()
                } else if op.is_sysvol() {
                    sysvol_path(op.path().unwrap_or_default())
                } else {
                    op.dn().to_owned()
                },
                action: if first { action(op) } else { String::new() },
                attribute,
                before,
                after,
            });
        }
    }
    out
}

/// One sentence: how many objects and operations (`resume`).
pub fn summary(changeset: &Changeset) -> String {
    let n = changeset.operations.len();
    let objects: HashSet<String> = changeset
        .operations
        .iter()
        .map(|o| o.dn().to_lowercase())
        .collect();
    fill(
        &tr_n(
            "{n} operation on {objets} object(s).",
            "{n} operations on {objets} object(s).",
            n as u64,
        ),
        &[
            ("n", &n.to_string()),
            ("objets", &objects.len().to_string()),
        ],
    )
}

fn read_of(op: &Operation) -> Option<bool> {
    match op {
        Operation::Modify { read, .. }
        | Operation::Rename { read, .. }
        | Operation::Delete { read, .. }
        | Operation::Restore { read, .. } => Some(read.is_some()),
        _ => None,
    }
}

/// What must be known before confirming: irreversible deletions, remarks (`avertissements`).
pub fn warnings(changeset: &Changeset) -> Vec<String> {
    let mut texts = Vec::new();
    if changeset
        .operations
        .iter()
        .any(|o| matches!(o, Operation::Delete { .. }))
    {
        texts.push(tr(
            "Undoing a deletion restores the object from the deleted objects while it is there (same objectGUID and objectSid); otherwise it recreates a new object (new objectGUID and objectSid, password and permissions not restored).",
        ));
    }
    if changeset
        .operations
        .iter()
        .any(|o| read_of(o) == Some(false))
    {
        texts.push(tr(
            "Some operations have no version check (object created in the meantime?).",
        ));
    }
    texts.extend(changeset.remarks.iter().cloned());
    texts
}

/// A problem of the prior verification, with the number of the operation (`texte_probleme`).
pub fn problem_text(problem: &Problem) -> String {
    fill(
        &tr("Operation {k} ({dn}): {message}"),
        &[
            ("k", &(problem.index + 1).to_string()),
            ("dn", &problem.dn),
            ("message", &problem.message),
        ],
    )
}

/// An operation of the SYSVOL by its path there; one of a file server by its UNC path
/// (`\\server\share\path`), as the preview of the shares names it (J8.8).
fn sysvol_title(op: &Operation) -> String {
    let path = if op.is_file_share() {
        op.dn().to_owned()
    } else {
        format!("SYSVOL\\{}", op.path().unwrap_or_default())
    };
    let template = match op {
        Operation::CreateFolder { .. } | Operation::CreateShareFolder { .. } => {
            tr("creation of folder {c}")
        }
        Operation::DeleteFolder { .. } | Operation::DeleteShareFolder { .. } => {
            tr("deletion of folder {c}")
        }
        Operation::WriteFile { .. } => tr("writing of file {c}"),
        Operation::DeleteFile { .. } => tr("deletion of file {c}"),
        Operation::AddShare { .. } => tr("creation of share {c}"),
        Operation::ChangeShare { .. } => tr("modification of share {c}"),
        Operation::DeleteShare { .. } => tr("deletion of share {c}"),
        Operation::PropagateInheritance {
            direction: annuaire_core::changes::Direction::Compute,
            ..
        } => tr("propagation of inheritance under {c}"),
        Operation::PropagateInheritance { .. } => {
            tr("permissions written back from the backup of a propagation under {c}")
        }
        _ => tr("permissions of {c}"),
    };
    fill(&template, &[("c", &path)])
}

/// `_titre`.
fn title(op: &Operation) -> String {
    match op {
        Operation::Add { dn, .. } => fill(&tr("creation of {dn}"), &[("dn", dn)]),
        Operation::Modify { dn, .. } => fill(&tr("modification of {dn}"), &[("dn", dn)]),
        Operation::Rename { dn, .. } => fill(
            &tr("renaming of {dn} to {nouveau}"),
            &[("dn", dn), ("nouveau", &op.dn_after().unwrap_or_default())],
        ),
        Operation::Delete { dn, .. } => fill(&tr("deletion of {dn}"), &[("dn", dn)]),
        Operation::Restore { dn, .. } => fill(&tr("restoration of {dn}"), &[("dn", dn)]),
        _ => sysvol_title(op),
    }
}

/// What to tell the user of the result, in clear (never a silent failure) (`decrire`).
pub fn describe(report: &Report, problems: &[Problem]) -> String {
    let n = report.changeset.operations.len();
    let mut lines: Vec<String> = Vec::new();
    match report.issue {
        Issue::Applied => {
            return fill(&tr("{n} operation(s) applied."), &[("n", &n.to_string())]);
        }
        Issue::Refused => {
            lines.push(
                report
                    .error
                    .as_ref()
                    .map_or_else(|| tr("Changeset refused."), |e| e.message.clone()),
            );
            if report
                .error
                .as_ref()
                .is_some_and(|e| e.class == "ErreurPrealable")
            {
                lines.extend(
                    problems
                        .iter()
                        .map(|p| format!("  - {}. {}", p.index + 1, p.message)),
                );
            }
            return lines.join("\n");
        }
        Issue::Ignored => {
            return tr(
                "Marked as settled without writing anything: the change was finished or undone outside Calinda.",
            );
        }
        Issue::Interrupted => lines.push(fill(
            &tr("Application interrupted (abrupt stop) after {k} of {n} operation(s). The directory may be in an intermediate state: undo or complete it."),
            &[("k", &report.applied.len().to_string()), ("n", &n.to_string())],
        )),
        _ => {
            if let Some(error) = &report.error {
                lines.push(fill(
                    &tr("Failed at operation {k} of {n}: {message}"),
                    &[
                        ("k", &(report.applied.len() + 1).to_string()),
                        ("n", &n.to_string()),
                        ("message", &error.message),
                    ],
                ));
            }
        }
    }
    // Operations on file servers only: the servers, not the directory (J8.8).
    let servers_only = report
        .changeset
        .operations
        .iter()
        .all(Operation::is_file_share);
    if report.issue == Issue::Cancelled {
        let text = if servers_only {
            tr(
                "The {k} operation(s) already performed have been undone: the server is back to its previous state.",
            )
        } else {
            tr(
                "The {k} operation(s) already performed have been undone: the directory is back to its previous state.",
            )
        };
        lines.push(fill(&text, &[("k", &report.applied.len().to_string())]));
    }
    if let Some(error) = &report.rollback_error {
        lines.push(fill(
            &tr("Rollback failed: {message} Another administrator may have modified an object in the meantime."),
            &[("message", &error.message)],
        ));
    }
    let remaining: Vec<&Applied> = report
        .remaining_indices()
        .into_iter()
        .filter_map(|i| report.applied.get(i))
        .collect();
    if matches!(report.issue, Issue::Incomplete | Issue::Interrupted) && !remaining.is_empty() {
        lines.push(tr("Still applied:"));
        lines.extend(
            remaining
                .iter()
                .map(|a| format!("  - {}", title(&a.operation))),
        );
    }
    for doubtful in [&report.doubtful, &report.doubtful_rollback]
        .into_iter()
        .flatten()
    {
        let text = if doubtful.operation.is_file_share() {
            tr("Uncertain effect, to be checked on the server: {op}.")
        } else {
            tr("Uncertain effect, to be checked in the directory: {op}.")
        };
        lines.push(fill(&text, &[("op", &title(&doubtful.operation))]));
    }
    lines.join("\n")
}

/// The inverse of what a report left applied, to undo it; `journal`: the later applications,
/// whose versions the inverse expects (ADR 0006 § 5.1) (`inverse`).
pub fn inverse(report: &Report, journal: &[Report]) -> Option<Changeset> {
    changes::inverse(report, journal, &AppCatalog).ok()
}

/// Short title: the action and the object if there is only one, else the actions counted
/// (`titre_changeset`).
pub fn changeset_title(changeset: &Changeset) -> String {
    let ops = &changeset.operations;
    let Some(first) = ops.first() else {
        return tr("No change");
    };
    let objects: HashSet<String> = ops.iter().map(|o| o.dn().to_lowercase()).collect();
    if objects.len() == 1 {
        let mut actions: Vec<String> = Vec::new();
        for a in ops.iter().map(action) {
            if !actions.contains(&a) {
                actions.push(a);
            }
        }
        let name = dn::split(first.dn())
            .ok()
            .and_then(|c| c.first().map(|c| c.value.clone()))
            .unwrap_or_else(|| first.dn().to_owned());
        return fill(
            &tr("{actions}: {nom}"),
            &[("actions", &actions.join(", ")), ("nom", &name)],
        );
    }
    let mut counts: Vec<(String, usize)> = Vec::new();
    for a in ops.iter().map(action) {
        match counts.iter_mut().find(|(k, _)| *k == a) {
            Some((_, n)) => *n += 1,
            None => counts.push((a, 1)),
        }
    }
    counts
        .iter()
        .map(|(a, n)| format!("{a} ({n})"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// An application of the journal, as the history shows it (`EntreeHistorique`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub detail: String,
    /// Something stays applied and no application resumed it yet.
    pub undoable: bool,
}

fn issue_label(issue: Issue) -> String {
    match issue {
        Issue::Applied => tr("Applied"),
        Issue::Refused => tr("Refused"),
        Issue::Cancelled => tr("Failed, undone"),
        Issue::Incomplete => tr("Incomplete"),
        Issue::Interrupted => tr("Interrupted"),
        Issue::Ignored => tr("Ignored"),
    }
}

/// The applications of the journal for this domain, from the most recent to the oldest
/// (`entrees_historique`).
pub fn history_entries(reports: &[Report], domain: &str) -> Vec<HistoryEntry> {
    reports
        .iter()
        .rev()
        .filter(|r| r.domain == domain)
        .map(|report| {
            let when = crate::localtime::unix_from_iso8601(&report.timestamp)
                .map(crate::views::format_unix)
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| report.timestamp.clone());
            let ignored = report.issue == Issue::Ignored;
            let by = |id: &Option<String>| {
                id.as_ref()
                    .and_then(|id| reports.iter().find(|r| &r.id == id))
            };
            let mut state = issue_label(report.issue);
            if let Some(later) = by(&report.resumed_by) {
                let text = if later.issue == Issue::Ignored {
                    tr("{etat}, ignored since")
                } else {
                    tr("{etat}, undone or resumed since")
                };
                state = fill(&text, &[("etat", &state)]);
            } else if report.resumes.is_some() && !ignored {
                state = fill(&tr("{etat} (undo or resume)"), &[("etat", &state)]);
            }
            let user = report
                .user
                .strip_prefix("u:")
                .unwrap_or(&report.user)
                .to_owned();
            let subtitle = [when, state, user, report.dc.clone()]
                .into_iter()
                .filter(|p| !p.is_empty())
                .collect::<Vec<_>>()
                .join(" · ");
            let mut detail = changes::preview(&report.changeset, &AppCatalog).unwrap_or_default();
            let mut title = changeset_title(&report.changeset);
            if ignored {
                // What was ignored: the change it settles, if the journal still holds it.
                detail = describe(report, &[]);
                if let Some(settled) = by(&report.resumes) {
                    title = fill(
                        &tr("Ignored: {titre}"),
                        &[("titre", &changeset_title(&settled.changeset))],
                    );
                }
            } else if report.issue != Issue::Applied {
                detail = format!("{}\n\n{detail}", describe(report, &[]));
            }
            HistoryEntry {
                id: report.id.clone(),
                title,
                subtitle,
                detail,
                undoable: !report.remaining_indices().is_empty() && report.resumed_by.is_none(),
            }
        })
        .collect()
}

/// The change that Ctrl+Z undoes: the most recent of the domain of which something stays
/// applied, that no application resumed, and that is not itself an undo or a resume. Two
/// Ctrl+Z thus undo the last two changes, instead of restoring the first; the history can undo
/// an undo (`derniere_annulable`).
pub fn last_undoable<'a>(reports: &'a [Report], domain: &str) -> Option<&'a Report> {
    reports.iter().rev().find(|r| {
        r.domain == domain
            && r.resumes.is_none()
            && r.resumed_by.is_none()
            && !r.remaining_indices().is_empty()
    })
}

#[cfg(test)]
mod tests {
    use annuaire_core::changes::{Change, Read};

    use super::*;

    #[test]
    fn rows_of_a_modification() {
        let op = Operation::modify(
            "CN=a,DC=x",
            vec![
                Change::new("description", vec![b"old".to_vec()], vec![b"new".to_vec()]).unwrap(),
                Change::new(
                    "otherTelephone",
                    Vec::new(),
                    vec![b"1".to_vec(), b"2".to_vec()],
                )
                .unwrap(),
            ],
            Some(Read {
                dc: "dc1".into(),
                usn: 4,
            }),
        )
        .unwrap();
        let changeset = Changeset {
            operations: vec![op],
            remarks: Vec::new(),
        };
        let rows = lines(&changeset, None);
        let [first, second, third] = rows.as_slice() else {
            panic!("three rows expected");
        };
        assert_eq!(first.object, "CN=a,DC=x");
        assert_eq!(first.action, "Modification");
        assert_eq!(second.object, "");
        assert!(third.after.starts_with("+ "));
        assert_eq!(summary(&changeset), "1 operation on 1 object(s).");
        assert!(warnings(&changeset).is_empty());
    }

    /// A change of the auditing alone shows the SACL entries, not « Permissions » with the
    /// same text before and after.
    #[test]
    fn audit_only_change_shows_the_sacl() {
        use annuaire_codecs::sd::{self, Acl};
        let everyone: Sid = "S-1-1-0".parse().unwrap();
        let allow = Ace::simple(sd::ACCESS_ALLOWED, 0x001F_01FF, &everyone, 0).unwrap();
        let audit = Ace::simple(
            sd::SYSTEM_AUDIT,
            0x001F_01FF,
            &everyone,
            sd::FAILED_ACCESS_ACE,
        )
        .unwrap();
        let descriptor = |sacl: Option<Acl>| {
            SecurityDescriptor {
                revision: 1,
                control: sd::SE_SELF_RELATIVE
                    | sd::SE_DACL_PRESENT
                    | if sacl.is_some() {
                        sd::SE_SACL_PRESENT
                    } else {
                        0
                    },
                owner: Some(everyone),
                group: None,
                sacl,
                dacl: Some(Acl {
                    revision: 2,
                    aces: vec![allow.clone()],
                }),
            }
            .encode()
            .unwrap()
        };
        let before = descriptor(None);
        let after = descriptor(Some(Acl {
            revision: 2,
            aces: vec![audit.clone()],
        }));
        let changeset = Changeset {
            operations: vec![Operation::set_file_descriptor(
                "fs1.lab.test",
                "Commun",
                "Compta",
                before.clone(),
                after.clone(),
            )],
            remarks: Vec::new(),
        };
        let rows = lines(&changeset, None);
        let [row] = rows.as_slice() else {
            panic!("one row expected: {rows:?}");
        };
        assert_eq!(row.action, "Auditing");
        assert_eq!(row.attribute, "Auditing (SACL)");
        assert_eq!(row.before, "");
        assert!(row.after.starts_with("+ "), "{}", row.after);
        assert!(row.after.contains("(Failure)"), "{}", row.after);

        // The same on a directory object.
        let changeset = Changeset {
            operations: vec![Operation::SetDescriptor {
                dn: "CN=a,DC=x".into(),
                path: "Policies/{A}".into(),
                before,
                after,
            }],
            remarks: Vec::new(),
        };
        let rows = lines(&changeset, None);
        assert!(rows.first().is_some_and(|r| r.action == "Auditing"));
        assert!(
            rows.iter()
                .any(|r| r.attribute == "Auditing (SACL)" && r.after.starts_with("+ Failure"))
        );
    }

    /// The report of the incident of J8.8: the descriptor of the root of a share left applied
    /// after a failed propagation is named by its UNC path, not as a path of the SYSVOL.
    #[test]
    fn share_operations_named_by_their_unc_path() {
        let root = Operation::set_file_descriptor(
            "fs1.lab.test",
            "Commun",
            "Compta",
            b"avant".to_vec(),
            b"apres".to_vec(),
        );
        let propagation = Operation::propagate_inheritance(
            "fs1.lab.test",
            "Commun",
            "Compta",
            false,
            "20261023080000-0a1b2c3d",
            4365,
        );
        assert_eq!(
            title(&root),
            "permissions of \\\\fs1.lab.test\\Commun\\Compta"
        );
        assert_eq!(
            title(&propagation),
            "propagation of inheritance under \\\\fs1.lab.test\\Commun\\Compta"
        );
        let undo = annuaire_core::changes::inverse_sysvol(&propagation);
        assert!(title(&undo).starts_with("permissions written back"));
        let share = Operation::add_share(
            "fs1.lab.test",
            annuaire_core::changes::ShareSpec {
                name: "Essai".into(),
                ..annuaire_core::changes::ShareSpec::default()
            },
        );
        assert_eq!(title(&share), "creation of share \\\\fs1.lab.test\\Essai");
        let folder = Operation::CreateFolder {
            dn: "CN={1},CN=Policies".into(),
            path: "lab.test\\Policies\\{1}".into(),
            descriptor: None,
        };
        assert_eq!(
            title(&folder),
            "creation of folder SYSVOL\\lab.test\\Policies\\{1}"
        );
    }
}
