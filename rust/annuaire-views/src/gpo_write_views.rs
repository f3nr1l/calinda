// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Writes of the « Group Policy » window (J5.3 to J5.6, `annuaire.ui.actions_gpo`), without a
//! toolkit: what each gesture asks of the core, and how a refusal is said.
//!
//! A gesture on the chosen node becomes a [`WriteRequest`]: the blocking step that prepares
//! the changeset on the write DC, the title of the error if the preparation fails, and the key
//! of the node to choose again once the write is done. The interface runs `prepare` off its
//! main thread, shows the changeset through its preview, then reads the window again
//! ([`crate::gpo_window_views::GpoWindowModel::begin_reload`]) with `after`.

use std::collections::HashSet;
use std::sync::Arc;

use annuaire_codecs::Sid;
use annuaire_codecs::gplink;
use annuaire_core::Connection;
use annuaire_core::actions::{self, ReadObject};
use annuaire_core::changes::{Change, Changeset, Operation};
use annuaire_core::gpo::{Container, Gpo, GpoDirectory};
use annuaire_core::gpo_backup::{self, Backup, BackupError};
use annuaire_core::gpo_write::{self as gw, GpoError};
use annuaire_core::messages::Catalog;

use crate::catalog::AppCatalog;
use crate::errors;
use crate::gpo_views::GpoNode;
use crate::i18n::{fill, tr};

/// A preparation error said plainly: (message, detail).
pub fn gpo_error_message(error: &GpoError, domain: &str) -> (String, String) {
    let text = |t: String| (t, String::new());
    match error {
        GpoError::Failure(failure) => {
            let problem = errors::failure_problem(failure, domain);
            (problem.message, problem.detail)
        }
        GpoError::Sysvol(e) => {
            let (_, problem) = errors::sysvol_problem(e, "");
            (problem.message, problem.detail)
        }
        GpoError::OffPdc(msg) => {
            use annuaire_core::writer::WriteCatalog as _;
            text(AppCatalog.write_text(msg))
        }
        GpoError::EmptyName => text(tr("The GPO name is empty.")),
        GpoError::NoPermission => text(tr(
            "The GPO's security descriptor grants no permission: refused.",
        )),
        GpoError::DomainSidUnreadable => text(tr("The domain SID cannot be read.")),
        GpoError::DefaultDescriptorUnreadable => text(tr(
            "The default security descriptor of GPOs cannot be read.",
        )),
        GpoError::DescriptorUnreadable { .. } => {
            text(tr("The GPO's security descriptor cannot be read."))
        }
        GpoError::Missing { dn } => {
            text(fill(&tr("The GPO “{dn}” does not exist."), &[("dn", dn)]))
        }
        GpoError::NotAGpo { dn } => text(fill(&tr("“{dn}” is not a GPO."), &[("dn", dn)])),
        GpoError::ContainerMissing { dn } => {
            text(fill(&tr("“{dn}” does not exist."), &[("dn", dn)]))
        }
        GpoError::AlreadyLinked => text(tr("This GPO is already linked to this container.")),
        GpoError::NoLongerLinked => text(tr(
            "This GPO is no longer linked to this container: read it again.",
        )),
        GpoError::OrderOutOfRange { order, n } => text(fill(
            &tr("link order out of range: {ordre} (1 to {n})"),
            &[("ordre", &order.to_string()), ("n", &n.to_string())],
        )),
        GpoError::OrphanGone { name, dc } => text(fill(
            &tr("The folder “{nom}” is no longer in the SYSVOL of {dc}."),
            &[("nom", name), ("dc", dc)],
        )),
        GpoError::NotOrphan { name, dn } => text(fill(
            &tr("The folder “{nom}” is not orphaned: the GPO {dn} has this GUID."),
            &[("nom", name), ("dn", dn)],
        )),
        GpoError::InvalidFolderName { name } => text(fill(
            &tr("invalid GPO folder name: {nom}"),
            &[("nom", &format!("'{name}'"))],
        )),
        GpoError::Invalid(detail) => (crate::codec_texts::codec_message(detail), String::new()),
        GpoError::Backup(e) => backup_error_message(e),
        GpoError::NotRead { path } => text(fill(
            &tr("GPO file not read: {chemin}"),
            &[("chemin", path)],
        )),
        GpoError::IsFolder { path, .. } => text(fill(
            &tr("“{chemin}” is a folder, not a file."),
            &[("chemin", path)],
        )),
        GpoError::IsFile { path, .. } => text(fill(
            &tr("“{chemin}” is a file, not a folder."),
            &[("chemin", path)],
        )),
        GpoError::FolderAbsent { name, .. } => text(fill(
            &tr("The folder of “{nom}” is missing from this DC's SYSVOL."),
            &[("nom", name)],
        )),
        GpoError::DomainUnreadable { .. } => text(tr("The domain object cannot be read.")),
        GpoError::Security(problems) => text(
            problems
                .iter()
                .map(crate::gpo_security_views::problem_text)
                .collect::<Vec<_>>()
                .join(" "),
        ),
        GpoError::Preferences { path, error } => text(fill(
            &tr("The file “{chemin}” cannot be read: {erreur}"),
            &[
                ("chemin", path),
                ("erreur", &crate::preference_views::error_text(error)),
            ],
        )),
        GpoError::PreferenceGone { .. } => text(tr(
            "An item changed in the draft is no longer in the file (removed by another tool): reload the GPO.",
        )),
    }
}

/// `ErreurSauvegarde` said plainly: (message, detail).
pub fn backup_error_message(error: &BackupError) -> (String, String) {
    match error {
        BackupError::ArchiveExists(path) => (
            fill(&tr("The archive “{c}” already exists."), &[("c", path)]),
            String::new(),
        ),
        BackupError::NoManifest => (
            tr("Archive without a manifest: this is not a backup."),
            String::new(),
        ),
        BackupError::UnknownFormat(f) => (tr("Unknown backup format."), f.clone()),
        BackupError::PathRefused(p) => (tr("Path rejected in the archive."), p.clone()),
        BackupError::FileMissing(p) => (tr("File missing from the archive."), p.clone()),
        BackupError::UnexpectedSize(p) => (tr("Unexpected size in the archive."), p.clone()),
        BackupError::Altered(p) => (tr("Corrupted file in the archive."), p.clone()),
        BackupError::Unreadable(d) => (tr("Unreadable archive."), d.clone()),
        BackupError::InvalidGuid(g) => (tr("Invalid GUID in the archive."), g.clone()),
        BackupError::NoDescriptor => (
            tr("Security descriptor missing from the archive."),
            String::new(),
        ),
        BackupError::InvalidObject(o) => (tr("Invalid object in the archive."), o.clone()),
        BackupError::OtherDomain(d) => (
            fill(&tr("This backup comes from the domain {d}."), &[("d", d)]),
            String::new(),
        ),
    }
}

// --- Gestures -----------------------------------------------------------------------------------

/// What an action of the window does (`_activer`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gesture {
    Create,
    Link,
    Unlink,
    MoveUp,
    MoveDown,
    Filtering,
    Align,
    BackUp,
    Restore,
    RemoveOrphans,
    Delete,
    DeleteOrphan,
    Edit,
    Security,
}

/// The gesture of the action `name` of the group « gpo »; « retirer » (Delete) is the one the
/// chosen node gives (`remove`, from `gpo_views::ActionsState`). `None`: nothing to do.
pub fn gesture(name: &str, remove: &str) -> Option<Gesture> {
    let name = if name == "retirer" { remove } else { name };
    Some(match name {
        "creer" => Gesture::Create,
        "lier" => Gesture::Link,
        "delier" => Gesture::Unlink,
        "monter" => Gesture::MoveUp,
        "descendre" => Gesture::MoveDown,
        "filtrage" => Gesture::Filtering,
        "aligner" => Gesture::Align,
        "sauvegarder" => Gesture::BackUp,
        "restaurer" => Gesture::Restore,
        "orphelins" => Gesture::RemoveOrphans,
        "supprimer" => Gesture::Delete,
        "supprimer-orphelin" => Gesture::DeleteOrphan,
        "modifier" => Gesture::Edit,
        "securite" => Gesture::Security,
        _ => return None,
    })
}

// --- Requests -----------------------------------------------------------------------------------

/// How a changeset is prepared: blocking, on a thread apart.
pub type Preparation = Box<dyn FnOnce(&Connection) -> Result<Changeset, GpoError> + Send>;

/// A write asked by a gesture: `prepare` builds the changeset (blocking), `failure_title`
/// heads the error if it fails, `after` is the key of the node to choose once the write is
/// done (`None`: the chosen one, if it is still there).
pub struct WriteRequest {
    pub failure_title: String,
    pub after: Option<String>,
    pub prepare: Preparation,
}

impl std::fmt::Debug for WriteRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteRequest")
            .field("failure_title", &self.failure_title)
            .field("after", &self.after)
            .finish_non_exhaustive()
    }
}

fn catalog() -> Arc<dyn Catalog + Send + Sync> {
    Arc::new(AppCatalog)
}

/// « No domain is open »: (title, message) of the error of a write without a connection.
pub fn no_domain_error() -> (String, String) {
    (tr("Cannot write"), tr("No domain is open."))
}

/// One of the three toggles (`gpo_views::TOGGLES`) set to `wanted` on the chosen node; `None`
/// if the node carries no link or no container (`_basculer`).
pub fn toggle(node: &GpoNode, name: &str, wanted: bool) -> Option<WriteRequest> {
    let key = node.key();
    if name == "bloquer-heritage" {
        let container = node.container.clone()?;
        return Some(WriteRequest {
            failure_title: tr("Inheritance not changed"),
            after: Some(key),
            prepare: Box::new(move |connection| {
                gw::prepare_inheritance(connection, &container.dn, wanted)
            }),
        });
    }
    let (link, container) = (node.link.clone()?, node.container.clone()?);
    let enabling = name == "lien-actif";
    Some(WriteRequest {
        failure_title: tr("Link not changed"),
        after: Some(key),
        prepare: Box::new(move |connection| {
            let change = if enabling {
                gw::link_options(&link.dn, Some(!wanted), None)
            } else {
                gw::link_options(&link.dn, None, Some(wanted))
            };
            gw::prepare_links(connection, &container.dn, change)
        }),
    })
}

/// A new GPO named `name`, under a GUID drawn here: the window chooses it once created
/// (`_creer`).
pub fn creation(name: String) -> WriteRequest {
    let guid = gw::new_guid();
    WriteRequest {
        failure_title: tr("GPO not created"),
        after: Some(format!("gpo:{guid}")),
        prepare: Box::new(move |connection| {
            gw::prepare_creation(connection, &name, Some(&guid), catalog())
        }),
    }
}

/// Whether the chosen node allows a rename: a GPO, under « Group Policy Objects » or
/// through a link, on a profile that writes (as « Delete the GPO… »). The GTK window has no
/// rename; the macOS one offers it.
pub fn can_rename(node: Option<&GpoNode>, read_only: bool) -> bool {
    !read_only && node.is_some_and(|n| n.gpo.is_some())
}

/// The GPO renamed: its `displayName` alone, as the GPMC does (the object, its folder and
/// `GPT.INI` keep their GUID, the links keep pointing at it); `None` while the name typed is
/// empty. The object is read again on the write DC first: its present name is the « before »
/// of the preview, its `uSNChanged` the guard of the write.
pub fn renaming(gpo: &Gpo, text: &str, after: Option<String>) -> Option<WriteRequest> {
    let name = crate::gpo_dialog_views::gpo_name(text)?;
    let dn = gpo.dn.clone();
    Some(WriteRequest {
        failure_title: tr("GPO not renamed"),
        after,
        prepare: Box::new(move |connection| {
            let read = actions::read_objects(
                connection,
                std::slice::from_ref(&dn),
                &["displayName", "objectClass"],
            )
            .map_err(GpoError::Failure)?;
            let Some(object) = read.into_iter().next() else {
                return Err(GpoError::Missing { dn: dn.clone() });
            };
            renamed(&object, &name)
        }),
    })
}

/// Changeset that gives the GPO read `object` the name `name` (pure); empty if it has it
/// already.
pub fn renamed(object: &ReadObject, name: &str) -> Result<Changeset, GpoError> {
    let is_gpo = object
        .values("objectClass")
        .iter()
        .any(|v| v.eq_ignore_ascii_case(b"groupPolicyContainer"));
    if !is_gpo {
        return Err(GpoError::NotAGpo {
            dn: object.dn.clone(),
        });
    }
    let before = object.values("displayName");
    let after = vec![name.as_bytes().to_vec()];
    if before == after {
        return Ok(Changeset::default());
    }
    let change = Change::new("displayName", before, after)?;
    Ok(Changeset {
        operations: vec![Operation::modify(
            &object.dn,
            vec![change],
            Some(object.read.clone()),
        )?],
        remarks: Vec::new(),
    })
}

/// `_supprimer`.
pub fn deletion(gpo: &Gpo) -> WriteRequest {
    let dn = gpo.dn.clone();
    WriteRequest {
        failure_title: tr("GPO not deleted"),
        after: None,
        prepare: Box::new(move |connection| gw::prepare_deletion(connection, &dn, catalog())),
    }
}

/// Folder of the SYSVOL without a GPO object: the core reads again that no GPO carries this
/// GUID, then the preview shows each file and folder removed; `None` if the node is not a
/// folder (`_supprimer_orphelin`).
pub fn orphan_deletion(node: &GpoNode) -> Option<WriteRequest> {
    if node.folder.is_empty() {
        return None;
    }
    let name = node.folder.clone();
    Some(WriteRequest {
        failure_title: tr("Orphaned folder not deleted"),
        after: None,
        prepare: Box::new(move |connection| {
            gw::prepare_orphan_deletion(connection, &name, catalog())
        }),
    })
}

/// The GPOs of the domain not yet linked to `container`, in no order (`_lier`).
pub fn link_candidates(container: &Container, directory: &GpoDirectory) -> Vec<Gpo> {
    let already: HashSet<String> = container.gplink.links().filter_map(|l| l.guid()).collect();
    directory
        .gpos
        .values()
        .filter(|g| !already.contains(&g.guid))
        .cloned()
        .collect()
}

/// (title, message) when every GPO is already linked to the container.
pub fn no_candidate_error() -> (String, String) {
    (
        tr("No GPO to link"),
        tr("All the domain's GPOs are already linked to this container."),
    )
}

/// `gpo` linked last to `container`, enforced or not; the new link is chosen.
pub fn linking(container: &Container, gpo: &Gpo, enforced: bool) -> WriteRequest {
    let options = if enforced { gplink::ENFORCED } else { 0 };
    let order = container.gplink.links().count() + 1;
    let key = format!(
        "lien:{}:{order}:{}",
        container.dn.to_lowercase(),
        gpo.dn.to_lowercase()
    );
    let (container_dn, gpo_dn) = (container.dn.clone(), gpo.dn.clone());
    WriteRequest {
        failure_title: tr("GPO not linked"),
        after: Some(key),
        prepare: Box::new(move |connection| {
            gw::prepare_links(connection, &container_dn, gw::link_gpo(&gpo_dn, options))
        }),
    }
}

/// What is done to the chosen link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMove {
    Unlink,
    Up,
    Down,
}

/// The chosen link removed or moved by one rank; `None` if the node is not a link. Once
/// unlinked, the container is chosen; once moved, the link at its new order (`_sur_lien`).
pub fn link_move(node: &GpoNode, what: LinkMove) -> Option<WriteRequest> {
    let (link, container) = (node.link.clone()?, node.container.clone()?);
    let moved = |shift: i64| {
        let order = i64::try_from(node.order).unwrap_or(0) + shift;
        format!(
            "lien:{}:{order}:{}",
            container.dn.to_lowercase(),
            link.dn.to_lowercase()
        )
    };
    let (failure_title, key) = match what {
        LinkMove::Unlink => (
            tr("Link not removed"),
            format!("conteneur:{}", container.dn.to_lowercase()),
        ),
        LinkMove::Up => (tr("Link not moved"), moved(-1)),
        LinkMove::Down => (tr("Link not moved"), moved(1)),
    };
    Some(WriteRequest {
        failure_title,
        after: Some(key),
        prepare: Box::new(move |connection| {
            let change = match what {
                LinkMove::Unlink => gw::unlink(&link.dn),
                LinkMove::Up => gw::move_up(&link.dn),
                LinkMove::Down => gw::move_down(&link.dn),
            };
            gw::prepare_links(connection, &container.dn, change)
        }),
    })
}

/// Security filtering of `gpo`: accounts and groups added and removed (`_filtrage`).
pub fn filtering(
    gpo_dn: &str,
    after: Option<String>,
    add: Vec<Sid>,
    remove: Vec<Sid>,
) -> WriteRequest {
    let dn = gpo_dn.to_owned();
    WriteRequest {
        failure_title: tr("Filtering not changed"),
        after,
        prepare: Box::new(move |connection| {
            gw::prepare_filtering(connection, &dn, add, remove, catalog())
        }),
    }
}

/// ACL of the folder set back from the descriptor of the GPO (`sysvolreset` of a GPO)
/// (`_aligner`).
pub fn alignment(gpo: &Gpo, after: Option<String>) -> WriteRequest {
    let dn = gpo.dn.clone();
    WriteRequest {
        failure_title: tr("Permissions not aligned"),
        after,
        prepare: Box::new(move |connection| gw::prepare_alignment(connection, &dn, catalog())),
    }
}

/// `{GUID}` folders of the SYSVOL of the PDC without an object in the directory, removed
/// through the preview (`_orphelins`).
pub fn orphans_removal(after: Option<String>) -> WriteRequest {
    WriteRequest {
        failure_title: tr("Folders not removed"),
        after,
        prepare: Box::new(move |connection| gw::prepare_orphans_removal(connection, catalog())),
    }
}

/// `backup` restored in place, or as a copy named `name`; restored in place, the GPO is
/// chosen (`_restaurer`).
pub fn restoration(backup: Backup, copy: bool, name: String) -> WriteRequest {
    let guid = backup.guid.clone();
    WriteRequest {
        failure_title: tr("GPO not restored"),
        after: (!copy).then(|| format!("gpo:{guid}")),
        prepare: Box::new(move |connection| {
            gpo_backup::prepare_restoration(
                connection,
                &backup,
                copy,
                copy.then_some(name.as_str()),
                catalog(),
            )
        }),
    }
}

/// How a GPO is backed up into a folder: blocking, on a thread apart (`_sauvegarder`).
pub type BackUp =
    Box<dyn FnOnce(std::path::PathBuf) -> Result<std::path::PathBuf, GpoError> + Send>;

/// The backup of the GPO `gpo_dn`, read on `connection`.
pub fn backing_up(connection: Arc<Connection>, gpo_dn: &str) -> BackUp {
    let dn = gpo_dn.to_owned();
    Box::new(move |folder| gpo_backup::back_up(&connection, &dn, &folder))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::gpo_views::Kind;
    use crate::gpo_window_views::fixtures::{A, B, MISSING, directory, gpo};
    use crate::gpo_window_views::{find_node, path_to};

    fn roots() -> Vec<GpoNode> {
        crate::gpo_views::tree(&directory(), None)
    }

    fn node(roots: &[GpoNode], spec: &str) -> GpoNode {
        let key = find_node(roots, spec).expect("node");
        (*path_to(roots, &key).last().expect("path")).clone()
    }

    #[test]
    fn gestures_by_name() {
        assert_eq!(gesture("creer", ""), Some(Gesture::Create));
        assert_eq!(gesture("securite", ""), Some(Gesture::Security));
        // Delete does what the chosen node says, nothing where it says nothing.
        assert_eq!(gesture("retirer", "delier"), Some(Gesture::Unlink));
        assert_eq!(gesture("retirer", "supprimer"), Some(Gesture::Delete));
        assert_eq!(
            gesture("retirer", "supprimer-orphelin"),
            Some(Gesture::DeleteOrphan)
        );
        assert_eq!(gesture("retirer", ""), None);
        // The toggles are not gestures.
        assert_eq!(gesture("lien-actif", ""), None);
        assert_eq!(gesture("inconnue", ""), None);
        for name in crate::gpo_views::ACTIONS {
            let toggle = crate::gpo_views::TOGGLES.contains(&name);
            assert_eq!(
                gesture(name, "supprimer").is_some(),
                !toggle,
                "action {name}"
            );
        }
    }

    #[test]
    fn toggles_need_their_node() {
        let roots = roots();
        let ou = node(&roots, "conteneur:X");
        let request = toggle(&ou, "bloquer-heritage", true).expect("a container");
        assert_eq!(request.failure_title, "Inheritance not changed");
        assert_eq!(
            request.after.as_deref(),
            Some("conteneur:ou=x,dc=lab,dc=test")
        );
        // A container carries no link.
        assert!(toggle(&ou, "lien-actif", false).is_none());
        assert!(toggle(&ou, "lien-applique", true).is_none());
        let link = node(&roots, "lien:X:beta");
        let request = toggle(&link, "lien-applique", true).expect("a link");
        assert_eq!(request.failure_title, "Link not changed");
        assert_eq!(request.after, Some(link.key()));
        assert!(toggle(&link, "lien-actif", false).is_some());
        // A GPO of « Group Policy Objects » has neither.
        let alone = node(&roots, "gpo:Alpha");
        assert!(toggle(&alone, "bloquer-heritage", true).is_none());
        assert!(toggle(&alone, "lien-actif", true).is_none());
    }

    #[test]
    fn creation_chooses_the_new_gpo() {
        let (first, second) = (creation("Essai".into()), creation("Essai".into()));
        assert_eq!(first.failure_title, "GPO not created");
        let key = first.after.expect("key of the new GPO");
        assert!(key.starts_with("gpo:{") && key.ends_with('}'));
        // A GUID drawn at each request.
        assert_ne!(Some(key), second.after);
    }

    #[test]
    fn deletions() {
        let request = deletion(&gpo(A, "Alpha"));
        assert_eq!(request.failure_title, "GPO not deleted");
        assert_eq!(request.after, None);
        let roots = roots();
        // Not a folder of the SYSVOL: nothing to delete.
        assert!(orphan_deletion(&node(&roots, "gpo:Alpha")).is_none());
        let mut orphan = node(&roots, "gpo:Alpha");
        orphan.kind = Kind::Orphan;
        orphan.folder = "{D0000000-0000-0000-0000-000000000000}".into();
        let request = orphan_deletion(&orphan).expect("an orphan folder");
        assert_eq!(request.failure_title, "Orphaned folder not deleted");
        assert_eq!(request.after, None);
    }

    #[test]
    fn renaming_changes_the_display_name() {
        let roots = roots();
        assert!(can_rename(Some(&node(&roots, "gpo:Alpha")), false));
        assert!(can_rename(Some(&node(&roots, "lien:X:beta")), false));
        assert!(!can_rename(Some(&node(&roots, "gpo:Alpha")), true));
        assert!(!can_rename(Some(&node(&roots, "conteneur:X")), false));
        assert!(!can_rename(None, false));

        let alpha = gpo(A, "Alpha");
        assert!(renaming(&alpha, "   ", None).is_none());
        let request = renaming(&alpha, " Alpha 2 ", Some("gpo:x".into())).expect("a name");
        assert_eq!(request.failure_title, "GPO not renamed");
        assert_eq!(request.after.as_deref(), Some("gpo:x"));

        let object = |classes: &[&str], name: &str| ReadObject {
            dn: alpha.dn.clone(),
            attributes: vec![
                (
                    "objectClass".into(),
                    classes.iter().map(|c| c.as_bytes().to_vec()).collect(),
                ),
                ("displayName".into(), vec![name.as_bytes().to_vec()]),
            ],
            read: annuaire_core::changes::Read {
                dc: "dc1".into(),
                usn: 42,
            },
        };
        let gpo_classes = ["top", "container", "groupPolicyContainer"];
        let changeset = renamed(&object(&gpo_classes, "Alpha"), "Alpha 2").expect("renamed");
        let [Operation::Modify { dn, changes, read }] = changeset.operations.as_slice() else {
            panic!("one modification: {changeset:?}");
        };
        assert_eq!(dn, &alpha.dn);
        assert_eq!(read.as_ref().map(|r| r.usn), Some(42));
        assert_eq!(
            changes.as_slice(),
            [Change::new(
                "displayName",
                vec![b"Alpha".to_vec()],
                vec![b"Alpha 2".to_vec()]
            )
            .unwrap()]
        );
        // The same name: nothing to write.
        assert!(
            renamed(&object(&gpo_classes, "Alpha"), "Alpha")
                .expect("read")
                .operations
                .is_empty()
        );
        assert!(matches!(
            renamed(&object(&["top", "container"], "Alpha"), "Alpha 2"),
            Err(GpoError::NotAGpo { .. })
        ));
    }

    #[test]
    fn candidates_and_linking() {
        let directory = directory();
        let (domain, ou) = (&directory.containers[0], &directory.containers[1]);
        let names = |c: &Container| {
            let mut n: Vec<String> = link_candidates(c, &directory)
                .into_iter()
                .map(|g| g.name)
                .collect();
            n.sort();
            n
        };
        assert_eq!(names(domain), ["beta"]);
        // Every GPO of the domain is linked to X: none to offer.
        assert!(names(ou).is_empty());
        assert_eq!(no_candidate_error().0, "No GPO to link");
        let request = linking(domain, &gpo(B, "beta"), true);
        assert_eq!(request.failure_title, "GPO not linked");
        // Linked last: order 2 under the domain, which has one link.
        assert_eq!(
            request.after,
            Some(format!(
                "lien:dc=lab,dc=test:2:cn={},cn=policies,cn=system,dc=lab,dc=test",
                B.to_lowercase()
            ))
        );
        assert!(MISSING.starts_with('{'));
    }

    #[test]
    fn moves_of_a_link() {
        let roots = roots();
        let link = node(&roots, "lien:X:Alpha");
        assert_eq!(link.order, 2);
        let dn = link.link.as_ref().expect("link").dn.to_lowercase();
        let up = link_move(&link, LinkMove::Up).expect("a link");
        assert_eq!(up.failure_title, "Link not moved");
        assert_eq!(up.after, Some(format!("lien:ou=x,dc=lab,dc=test:1:{dn}")));
        let down = link_move(&link, LinkMove::Down).expect("a link");
        assert_eq!(down.after, Some(format!("lien:ou=x,dc=lab,dc=test:3:{dn}")));
        // Unlinked, the container is chosen.
        let unlink = link_move(&link, LinkMove::Unlink).expect("a link");
        assert_eq!(unlink.failure_title, "Link not removed");
        assert_eq!(
            unlink.after.as_deref(),
            Some("conteneur:ou=x,dc=lab,dc=test")
        );
        assert!(link_move(&node(&roots, "conteneur:X"), LinkMove::Up).is_none());
        assert!(link_move(&node(&roots, "gpo:Alpha"), LinkMove::Unlink).is_none());
    }

    #[test]
    fn other_requests() {
        let key = Some("gpo:x".to_owned());
        let request = filtering("CN=x", key.clone(), Vec::new(), Vec::new());
        assert_eq!(
            (request.failure_title.as_str(), &request.after),
            ("Filtering not changed", &key)
        );
        let request = alignment(&gpo(A, "Alpha"), key.clone());
        assert_eq!(request.failure_title, "Permissions not aligned");
        assert_eq!(request.after, key);
        let request = orphans_removal(None);
        assert_eq!(request.failure_title, "Folders not removed");
        assert_eq!(request.after, None);
        assert_eq!(
            no_domain_error(),
            ("Cannot write".to_owned(), "No domain is open.".to_owned())
        );
    }

    #[test]
    fn errors_said() {
        assert_eq!(
            gpo_error_message(&GpoError::AlreadyLinked, "lab.test"),
            (
                "This GPO is already linked to this container.".to_owned(),
                String::new()
            )
        );
        assert_eq!(
            gpo_error_message(&GpoError::OrderOutOfRange { order: 4, n: 2 }, "lab.test").0,
            "link order out of range: 4 (1 to 2)"
        );
        // A backup error keeps its detail.
        assert_eq!(
            gpo_error_message(
                &GpoError::Backup(BackupError::Altered("Machine/Registry.pol".into())),
                "lab.test"
            ),
            (
                "Corrupted file in the archive.".to_owned(),
                "Machine/Registry.pol".to_owned()
            )
        );
        assert_eq!(
            backup_error_message(&BackupError::OtherDomain("win.test".into())).0,
            "This backup comes from the domain win.test."
        );
    }
}
