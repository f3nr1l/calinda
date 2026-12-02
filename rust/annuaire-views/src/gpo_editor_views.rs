// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Content editor of a GPO (J7.3, `annuaire.vue.editeur_gpo`), without GTK: the tree and what
//! the sections exchange.
//!
//! The tree follows that of the GPMC editor:
//!
//! ```text
//! Computer Configuration
//!   Policies
//!     Windows Settings                  (Anchor::WindowsSettings: security, J7.5)
//!     Administrative Templates          (Anchor::Templates: ADMX categories, J7.3)
//!   Preferences
//!     Windows Settings                  (Anchor::PreferencesWindows: J7.6)
//!     Control Panel Settings            (Anchor::PreferencesControlPanel)
//! User Configuration
//!   (likewise)
//! ```
//!
//! Each **section** (administrative templates, security, preferences) puts its nodes under an
//! anchor, reads the files it declares (`ContentFile`) and gives its draft as `Modification`:
//! new whole content of a file, extension to declare, lines in clear for the preview. An
//! anchor without a node is not shown, but « Administrative Templates ».

use std::collections::HashMap;
use std::sync::Arc;

use annuaire_codecs::extensions::Pair;
use annuaire_core::Connection;
use annuaire_core::changes::Changeset;
use annuaire_core::gpo::Part;
use annuaire_core::gpo_content::{self as gc, ContentChange, Work};
use annuaire_core::gpo_write::GpoError;
use annuaire_core::gpp::Family;

use crate::catalog::AppCatalog;
use crate::gpo_write_views::gpo_error_message;
use crate::i18n::{fill, tr};
use crate::template_views::TemplateView;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Anchor {
    WindowsSettings,
    Templates,
    PreferencesWindows,
    PreferencesControlPanel,
}

impl Anchor {
    pub fn value(self) -> &'static str {
        match self {
            Self::WindowsSettings => "parametres-windows",
            Self::Templates => "modeles",
            Self::PreferencesWindows => "preferences-windows",
            Self::PreferencesControlPanel => "preferences-panneau",
        }
    }

    pub fn title(self) -> String {
        match self {
            Self::WindowsSettings | Self::PreferencesWindows => tr("Windows Settings"),
            Self::Templates => tr("Administrative Templates"),
            Self::PreferencesControlPanel => tr("Control Panel Settings"),
        }
    }
}

/// The value of a part in the keys of the tree (`Partie.value`).
pub fn part_value(part: Part) -> &'static str {
    match part {
        Part::Computer => "ordinateur",
        Part::User => "utilisateur",
    }
}

pub fn part_label(part: Part) -> String {
    match part {
        Part::Computer => tr("Computer Configuration"),
        Part::User => tr("User Configuration"),
    }
}

/// What a section wants to find again in one of its nodes (`donnee`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeData {
    None,
    Templates(TemplateView),
    Security(String),
    Preferences(Part, Family),
}

/// A node of the tree. `key` is unique in the tree (prefixed by the section); `section`: the
/// one that shows the page of the node (empty for the nodes of the editor) (`Noeud`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorNode {
    pub key: String,
    pub title: String,
    pub section: &'static str,
    pub icon: &'static str,
    pub children: Vec<EditorNode>,
    pub data: NodeData,
    pub accessible: String,
}

impl EditorNode {
    pub fn new(key: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            title: title.into(),
            section: "",
            icon: "folder-symbolic",
            children: Vec::new(),
            data: NodeData::None,
            accessible: String::new(),
        }
    }

    pub fn section(mut self, section: &'static str) -> Self {
        self.section = section;
        self
    }

    pub fn icon(mut self, icon: &'static str) -> Self {
        self.icon = icon;
        self
    }

    pub fn children(mut self, children: Vec<EditorNode>) -> Self {
        self.children = children;
        self
    }

    pub fn data(mut self, data: NodeData) -> Self {
        self.data = data;
        self
    }

    /// The name AT-SPI says.
    pub fn accessible_name(&self) -> &str {
        if self.accessible.is_empty() {
            &self.title
        } else {
            &self.accessible
        }
    }
}

/// A content file of a GPO: `path` relative to the folder of the part (`Machine` or `User`),
/// separated by `\` (`Fichier`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContentFile {
    pub part: Part,
    pub path: String,
}

impl ContentFile {
    pub fn new(part: Part, path: &str) -> Self {
        Self {
            part,
            path: path.to_owned(),
        }
    }
}

/// The new whole content of a file (`None`: delete it) from the content **read again when
/// writing** (`None`: absent).
pub type Modify = Arc<dyn Fn(Option<&[u8]>) -> Result<Option<Vec<u8>>, GpoError> + Send + Sync>;

/// What a section wants to write in a file (`Modification`). `modify` gives the new content
/// from the content read again when writing: a change made meanwhile by another tool is kept if
/// the section knows how to replay it. `extension`: the pair (client-side extension, tool) to
/// declare in the GPO (`None`: nothing); `lines`: what the preview says in clear;
/// `remove_extensions`: pairs to remove from the GPO (last element of a family of preferences
/// gone).
#[derive(Clone)]
pub struct Modification {
    pub file: ContentFile,
    pub modify: Modify,
    pub extension: Option<Pair>,
    pub lines: Vec<String>,
    pub remove_extensions: Vec<Pair>,
}

impl std::fmt::Debug for Modification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Modification")
            .field("file", &self.file)
            .field("lines", &self.lines)
            .finish_non_exhaustive()
    }
}

pub fn part_key(part: Part) -> String {
    format!("partie:{}", part_value(part))
}

/// Key of the node of an anchor. A section that gives, for an anchor, one node of this key
/// replaces the node of the editor: its page is then its own (`cle_ancre`).
pub fn anchor_key(part: Part, anchor: Anchor) -> String {
    format!("ancre:{}:{}", part_value(part), anchor.value())
}

fn anchor_node(
    part: Part,
    a: Anchor,
    by_anchor: &[(Anchor, Vec<EditorNode>)],
) -> Option<EditorNode> {
    let children: Vec<EditorNode> = by_anchor
        .iter()
        .filter(|(x, _)| *x == a)
        .flat_map(|(_, n)| n.iter().cloned())
        .collect();
    if children.is_empty() && a != Anchor::Templates {
        return None;
    }
    let key = anchor_key(part, a);
    if let [only] = children.as_slice()
        && only.key == key
    {
        // The section gives the node of the anchor itself (and so its page).
        return Some(only.clone());
    }
    Some(EditorNode::new(key, a.title()).children(children))
}

/// The nodes of the sections, by anchor.
pub type AnchoredNodes = Vec<(Anchor, Vec<EditorNode>)>;

/// The two parts, with under each the nodes of the sections under their anchors
/// (« Administrative Templates » always there, the other anchors only if they have nodes;
/// « Preferences » only if one of its anchors has some) (`arbre`).
pub fn tree(nodes: &[(Part, AnchoredNodes)]) -> Vec<EditorNode> {
    let mut roots = Vec::new();
    for part in [Part::Computer, Part::User] {
        let by_anchor: Vec<(Anchor, Vec<EditorNode>)> = nodes
            .iter()
            .filter(|(p, _)| *p == part)
            .flat_map(|(_, n)| n.iter().cloned())
            .collect();
        let p = part_value(part);
        let policies: Vec<EditorNode> = [Anchor::WindowsSettings, Anchor::Templates]
            .into_iter()
            .filter_map(|a| anchor_node(part, a, &by_anchor))
            .collect();
        let preferences: Vec<EditorNode> =
            [Anchor::PreferencesWindows, Anchor::PreferencesControlPanel]
                .into_iter()
                .filter_map(|a| anchor_node(part, a, &by_anchor))
                .collect();
        let mut children = vec![
            EditorNode::new(format!("ancre:{p}:strategies"), tr("Policies")).children(policies),
        ];
        if !preferences.is_empty() {
            children.push(
                EditorNode::new(format!("ancre:{p}:preferences"), tr("Preferences"))
                    .children(preferences),
            );
        }
        let icon = match part {
            Part::Computer => "computer-symbolic",
            Part::User => "avatar-default-symbolic",
        };
        roots.push(
            EditorNode::new(part_key(part), part_label(part))
                .icon(icon)
                .children(children),
        );
    }
    roots
}

/// Nodes from the root down to the one of key `key` (empty if not in the tree) (`chemin_vers`).
pub fn path_to<'a>(nodes: &'a [EditorNode], key: &str) -> Vec<&'a EditorNode> {
    for n in nodes {
        if n.key == key {
            return vec![n];
        }
        let rest = path_to(&n.children, key);
        if !rest.is_empty() {
            let mut out = vec![n];
            out.extend(rest);
            return out;
        }
    }
    Vec::new()
}

pub fn part_of(key: &str, nodes: &[EditorNode]) -> Option<Part> {
    let path = path_to(nodes, key);
    let first = path.first()?;
    [Part::Computer, Part::User]
        .into_iter()
        .find(|p| first.key == part_key(*p))
}

/// « n unsaved change(s) », empty without change (`resume_modifications`).
pub fn changes_summary(modifications: &[Modification]) -> String {
    let n: usize = modifications.iter().map(|m| m.lines.len().max(1)).sum();
    if n == 0 {
        return String::new();
    }
    fill(&tr("{n} unsaved change(s)"), &[("n", &n.to_string())])
}

// --- The editor: what is read, the draft, the write (J7.3, J7.4) ---------------------------------

/// What the editor shows of the GPO: its DN, its GUID, its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditedGpo {
    pub dn: String,
    pub guid: String,
    pub name: String,
}

/// Title of the window of the editor.
pub fn editor_title(gpo: &EditedGpo) -> String {
    fill(&tr("Edit “{nom}”"), &[("nom", &gpo.name)])
}

/// The files read, by file (`None`: file absent).
pub type Contents = HashMap<ContentFile, Option<Vec<u8>>>;

/// The files of every section, each once, in the order the sections give them.
pub fn files_to_read(files: impl IntoIterator<Item = ContentFile>) -> Vec<ContentFile> {
    let mut out: Vec<ContentFile> = Vec::new();
    for f in files {
        if !out.contains(&f) {
            out.push(f);
        }
    }
    out
}

/// The share of a section in what was read: its `files`, absent if not read.
pub fn contents_of(files: Vec<ContentFile>, contents: &Contents) -> Contents {
    files
        .into_iter()
        .map(|f| {
            let content = contents.get(&f).cloned().flatten();
            (f, content)
        })
        .collect()
}

/// The files of the sections, read on the SYSVOL of the write DC (the PDC emulator)
/// (`lire_contenus`). Blocking.
pub fn read_contents(
    connection: &Connection,
    dn: &str,
    files: &[ContentFile],
) -> Result<Contents, GpoError> {
    let mut by_part: Vec<(Part, Vec<String>)> = Vec::new();
    for f in files {
        match by_part.iter_mut().find(|(p, _)| *p == f.part) {
            Some((_, paths)) => paths.push(f.path.clone()),
            None => by_part.push((f.part, vec![f.path.clone()])),
        }
    }
    let reads = gc::read_files(connection, dn, by_part.clone())?;
    let mut out = HashMap::new();
    for ((part, paths), read) in by_part.iter().zip(reads) {
        for path in paths {
            out.insert(
                ContentFile::new(*part, path),
                read.content(path)?.map(<[u8]>::to_vec),
            );
        }
    }
    Ok(out)
}

fn work(modifications: Vec<Modification>) -> Work {
    Arc::new(move |read| {
        let mut change = ContentChange::default();
        for m in &modifications {
            let new = (m.modify)(read.content(&m.file.path)?)?;
            change.files.push((m.file.path.clone(), new));
            if let Some(e) = &m.extension
                && !change.add_extensions.contains(e)
            {
                change.add_extensions.push(e.clone());
            }
            for e in &m.remove_extensions {
                if !change.remove_extensions.contains(e) {
                    change.remove_extensions.push(e.clone());
                }
            }
            change.remarks.extend(m.lines.iter().cloned());
        }
        Ok(change)
    })
}

/// The modifications of each part touched, with the paths they write.
fn by_part(modifications: &[Modification]) -> Vec<(Part, Vec<String>, Vec<Modification>)> {
    let mut out = Vec::new();
    for part in [Part::Computer, Part::User] {
        let mine: Vec<Modification> = modifications
            .iter()
            .filter(|m| m.file.part == part)
            .cloned()
            .collect();
        if mine.is_empty() {
            continue;
        }
        let paths = mine.iter().map(|m| m.file.path.clone()).collect();
        out.push((part, paths, mine));
    }
    out
}

/// One changeset for every change: files, version and extensions of each part touched; each
/// `modify` replayed on the content read again on the PDC; on Samba, the account policy of a
/// GPO linked to the root goes to the domain object too (`preparer_ecriture`). Blocking.
pub fn prepare_write(
    connection: &Connection,
    dn: &str,
    modifications: &[Modification],
) -> Result<Changeset, GpoError> {
    let works = by_part(modifications)
        .into_iter()
        .map(|(part, paths, mine)| (part, paths, work(mine)))
        .collect();
    gc::prepare_contents(connection, dn, works, true, Arc::new(AppCatalog))
}

/// True if two modifications write the same file: two sections of the editor would overwrite
/// each other.
pub fn same_file_twice(modifications: &[Modification]) -> bool {
    let mut files: Vec<&ContentFile> = modifications.iter().map(|m| &m.file).collect();
    files.sort_by(|a, b| (a.part == Part::User, &a.path).cmp(&(b.part == Part::User, &b.path)));
    files.windows(2).any(|w| w.first() == w.get(1))
}

/// An error to show: title, message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub title: String,
    pub message: String,
}

/// What Ctrl+S does with the draft (`_enregistrer`).
#[derive(Debug)]
pub enum Save {
    /// Empty draft.
    Nothing,
    Refused(Refusal),
    /// [`prepare_write`] is to run with these modifications (blocking), then the preview; a
    /// failure is said by [`save_failure`].
    Prepare(Vec<Modification>),
}

/// `domain_open`: a write connection is there.
pub fn save(modifications: Vec<Modification>, domain_open: bool) -> Save {
    if modifications.is_empty() {
        return Save::Nothing;
    }
    if !domain_open {
        return Save::Refused(Refusal {
            title: tr("Cannot write"),
            message: tr("No domain is open."),
        });
    }
    if same_file_twice(&modifications) {
        return Save::Refused(Refusal {
            title: tr("Cannot write"),
            message: tr("Two sections of the editor change the same file."),
        });
    }
    Save::Prepare(modifications)
}

/// The preparation of the write failed: (title, message, detail).
pub fn save_failure(error: &GpoError, domain: &str) -> (String, String, String) {
    let (message, detail) = gpo_error_message(error, domain);
    (tr("GPO not changed"), message, detail)
}

/// The bar of the draft at the bottom, and the two actions on it (`modifie`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DraftState {
    pub summary: String,
    pub revealed: bool,
    pub can_save: bool,
    pub can_discard: bool,
}

pub fn draft_state(modifications: &[Modification], read_only: bool) -> DraftState {
    let changed = !modifications.is_empty();
    DraftState {
        summary: changes_summary(modifications),
        revealed: changed,
        can_save: changed && !read_only,
        can_discard: changed,
    }
}

/// A question asked before a draft is lost: `confirm` is the destructive answer, `cancel` the
/// default one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    pub title: String,
    pub body: String,
    pub cancel: String,
    pub confirm: String,
}

/// Closing with a draft (`_fermeture`).
pub fn close_confirmation() -> Confirmation {
    Confirmation {
        title: tr("Discard the changes?"),
        body: tr("The changes to this GPO have not been saved."),
        cancel: tr("Continue"),
        confirm: tr("Discard"),
    }
}

/// F5 with a draft.
pub fn reload_confirmation() -> Confirmation {
    Confirmation {
        title: tr("Reload the GPO?"),
        body: tr("Unsaved changes will be discarded."),
        cancel: tr("Cancel"),
        confirm: tr("Read Again"),
    }
}

/// What the answer of a reading changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Loaded {
    /// Answer of an older reading, or of a window closed: nothing to do.
    Stale,
    /// The reading failed: shown in place of the tree.
    Failed { message: String, detail: String },
    /// The contents are kept: each section loads its share ([`contents_of`]), then the tree
    /// is built again.
    Read,
}

/// A row of the page of a node of the editor (part, anchor): one of its children, opened by
/// Enter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderRow {
    pub key: String,
    pub title: String,
    pub icon: &'static str,
}

/// The children of a node of the editor (`_montrer_dossier`).
pub fn folder_rows(node: &EditorNode) -> Vec<FolderRow> {
    node.children
        .iter()
        .map(|child| FolderRow {
            key: child.key.clone(),
            title: child.title.clone(),
            icon: child.icon,
        })
        .collect()
}

/// What the editor has read and its tree, between the readings (`AnnuaireEditeurGpo`). The
/// sections keep their own drafts; the interface gathers their nodes and their modifications.
#[derive(Debug, Default)]
pub struct EditorModel {
    contents: Contents,
    roots: Vec<EditorNode>,
    generation: u64,
    close_anyway: bool,
}

impl EditorModel {
    pub fn new() -> Self {
        Self::default()
    }

    /// A reading starts ([`read_contents`] with [`files_to_read`]): its generation, to give
    /// back with the answer (`relire`).
    pub fn begin_reload(&mut self) -> u64 {
        self.generation += 1;
        self.generation
    }

    /// Answer of [`read_contents`].
    pub fn loaded(
        &mut self,
        generation: u64,
        read: Result<Contents, GpoError>,
        domain: &str,
    ) -> Loaded {
        if generation != self.generation {
            return Loaded::Stale;
        }
        match read {
            Ok(contents) => {
                self.contents = contents;
                Loaded::Read
            }
            Err(error) => {
                let (message, detail) = gpo_error_message(&error, domain);
                Loaded::Failed { message, detail }
            }
        }
    }

    pub fn contents(&self) -> &Contents {
        &self.contents
    }

    /// The tree made again from the nodes of the sections, by part (`_construire_arbre`).
    pub fn set_nodes(&mut self, nodes: &[(Part, AnchoredNodes)]) -> &[EditorNode] {
        self.roots = tree(nodes);
        &self.roots
    }

    pub fn roots(&self) -> &[EditorNode] {
        &self.roots
    }

    /// The node chosen when none was: the administrative templates of the computer.
    pub fn default_key() -> String {
        anchor_key(Part::Computer, Anchor::Templates)
    }

    /// Nodes from the root down to the one of key `key`; empty: the first row is chosen.
    pub fn path_to(&self, key: &str) -> Vec<&EditorNode> {
        path_to(&self.roots, key)
    }

    /// Title of the page of `node`, and its parents joined as a subtitle (`_montrer`).
    pub fn heading(&self, node: &EditorNode) -> (String, String) {
        let path = path_to(&self.roots, &node.key);
        let parents: Vec<&str> = path
            .iter()
            .take(path.len().saturating_sub(1))
            .map(|n| n.title.as_str())
            .collect();
        (node.title.clone(), parents.join(" › "))
    }

    /// Ctrl+F on a page without a search: the node to choose, the administrative templates
    /// of the part of the chosen node (`chosen`, its key), of the computer otherwise.
    pub fn search_key(&self, chosen: Option<&str>) -> String {
        let part = chosen
            .and_then(|key| part_of(key, &self.roots))
            .unwrap_or(Part::Computer);
        anchor_key(part, Anchor::Templates)
    }

    /// The window is asked to close with `draft` or not: true if it closes (the answers
    /// still to come are then dropped), false if [`close_confirmation`] is to ask first.
    pub fn close(&mut self, draft: bool) -> bool {
        if !draft || self.close_anyway {
            self.generation += 1;
            return true;
        }
        false
    }

    /// The draft is given up: the next [`EditorModel::close`] closes.
    pub fn close_anyway(&mut self) {
        self.close_anyway = true;
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn tree_of_the_gpmc() {
        let security = EditorNode::new("secu:ordinateur", "Security");
        let nodes = vec![(
            Part::Computer,
            vec![(Anchor::WindowsSettings, vec![security])],
        )];
        let t = tree(&nodes);
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].key, "partie:ordinateur");
        let policies = &t[0].children[0];
        assert_eq!(policies.key, "ancre:ordinateur:strategies");
        let keys: Vec<&str> = policies.children.iter().map(|n| n.key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "ancre:ordinateur:parametres-windows",
                "ancre:ordinateur:modeles"
            ]
        );
        // No preference node: no « Preferences ».
        assert_eq!(t[0].children.len(), 1);
        assert_eq!(t[1].children[0].children.len(), 1);
        let path = path_to(&t, "secu:ordinateur");
        assert_eq!(path.len(), 4);
        assert_eq!(part_of("secu:ordinateur", &t), Some(Part::Computer));
        assert_eq!(part_of("absent", &t), None);
        // A section that gives the node of the anchor itself replaces it.
        let own = EditorNode::new(anchor_key(Part::User, Anchor::Templates), "Own").section("admx");
        let t = tree(&[(Part::User, vec![(Anchor::Templates, vec![own.clone()])])]);
        assert_eq!(t[1].children[0].children[0], own);
    }

    fn modification(part: Part, path: &str, lines: &[&str]) -> Modification {
        Modification {
            file: ContentFile::new(part, path),
            modify: Arc::new(|_| Ok(None)),
            extension: None,
            lines: lines.iter().map(|l| (*l).to_owned()).collect(),
            remove_extensions: Vec::new(),
        }
    }

    #[test]
    fn files_once_and_share_of_a_section() {
        let a = ContentFile::new(Part::Computer, "Registry.pol");
        let b = ContentFile::new(Part::User, "Registry.pol");
        let files = files_to_read([a.clone(), b.clone(), a.clone()]);
        assert_eq!(files, [a.clone(), b.clone()]);
        let contents: Contents = HashMap::from([(a.clone(), Some(vec![1u8])), (b.clone(), None)]);
        let c = ContentFile::new(Part::User, "absent");
        let mine = contents_of(vec![a.clone(), c.clone()], &contents);
        assert_eq!(mine.len(), 2);
        assert_eq!(mine[&a], Some(vec![1u8]));
        assert_eq!(mine[&c], None);
    }

    #[test]
    fn save_decisions() {
        assert!(matches!(save(Vec::new(), true), Save::Nothing));
        // Nothing to write is said before the missing domain.
        assert!(matches!(save(Vec::new(), false), Save::Nothing));
        let one = vec![modification(Part::Computer, "a", &["x"])];
        match save(one.clone(), false) {
            Save::Refused(r) => {
                assert_eq!(r.title, "Cannot write");
                assert_eq!(r.message, "No domain is open.");
            }
            other => panic!("{other:?}"),
        }
        let twice = vec![
            modification(Part::Computer, "a", &[]),
            modification(Part::User, "b", &[]),
            modification(Part::Computer, "a", &[]),
        ];
        assert!(same_file_twice(&twice));
        match save(twice, true) {
            Save::Refused(r) => {
                assert_eq!(
                    r.message,
                    "Two sections of the editor change the same file."
                );
            }
            other => panic!("{other:?}"),
        }
        // The same path in the two parts is two files.
        let both = vec![
            modification(Part::Computer, "a", &[]),
            modification(Part::User, "a", &[]),
        ];
        assert!(!same_file_twice(&both));
        assert!(matches!(save(both, true), Save::Prepare(m) if m.len() == 2));
    }

    #[test]
    fn modifications_by_part() {
        let all = vec![
            modification(Part::User, "u1", &[]),
            modification(Part::Computer, "c1", &[]),
            modification(Part::User, "u2", &[]),
        ];
        let parts = by_part(&all);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].0, Part::Computer);
        assert_eq!(parts[0].1, ["c1"]);
        assert_eq!(parts[1].0, Part::User);
        assert_eq!(parts[1].1, ["u1", "u2"]);
        assert!(by_part(&[]).is_empty());
    }

    #[test]
    fn draft_bar() {
        let none = draft_state(&[], false);
        assert_eq!(
            none,
            DraftState {
                summary: String::new(),
                revealed: false,
                can_save: false,
                can_discard: false
            }
        );
        let m = [
            modification(Part::Computer, "a", &["x", "y"]),
            modification(Part::User, "b", &[]),
        ];
        let draft = draft_state(&m, false);
        assert_eq!(draft.summary, "3 unsaved change(s)");
        assert!(draft.revealed && draft.can_save && draft.can_discard);
        let read_only = draft_state(&m, true);
        assert!(read_only.revealed && !read_only.can_save && read_only.can_discard);
    }

    #[test]
    fn readings_and_generations() {
        let mut model = EditorModel::new();
        let first = model.begin_reload();
        let second = model.begin_reload();
        let file = ContentFile::new(Part::Computer, "f");
        let contents: Contents = HashMap::from([(file.clone(), Some(vec![7u8]))]);
        // The answer of the first reading comes after the second was asked: dropped.
        assert_eq!(
            model.loaded(first, Ok(contents.clone()), "lab.test"),
            Loaded::Stale
        );
        assert!(model.contents().is_empty());
        assert_eq!(model.loaded(second, Ok(contents), "lab.test"), Loaded::Read);
        assert_eq!(model.contents()[&file], Some(vec![7u8]));
        let third = model.begin_reload();
        match model.loaded(third, Err(GpoError::EmptyName), "lab.test") {
            Loaded::Failed { message, detail } => {
                assert_eq!(message, "The GPO name is empty.");
                assert!(detail.is_empty());
            }
            other => panic!("{other:?}"),
        }
        // A failed reading keeps what was read before.
        assert_eq!(model.contents().len(), 1);
    }

    #[test]
    fn closing_with_a_draft() {
        let mut model = EditorModel::new();
        let generation = model.begin_reload();
        assert!(!model.close(true));
        // Still open: the answer of the reading is taken.
        assert_eq!(
            model.loaded(generation, Ok(Contents::new()), "d"),
            Loaded::Read
        );
        model.close_anyway();
        assert!(model.close(true));
        assert_eq!(
            model.loaded(generation, Ok(Contents::new()), "d"),
            Loaded::Stale
        );
        let mut model = EditorModel::new();
        assert!(model.close(false));
        let close = close_confirmation();
        assert_eq!(
            (close.cancel.as_str(), close.confirm.as_str()),
            ("Continue", "Discard")
        );
        let reload = reload_confirmation();
        assert_eq!(
            (reload.cancel.as_str(), reload.confirm.as_str()),
            ("Cancel", "Read Again")
        );
    }

    #[test]
    fn page_heading_folder_and_search() {
        let mut model = EditorModel::new();
        let security = EditorNode::new("secu:ordinateur", "Security").icon("x-symbolic");
        let roots = model
            .set_nodes(&[(
                Part::Computer,
                vec![(Anchor::WindowsSettings, vec![security.clone()])],
            )])
            .to_vec();
        assert_eq!(
            model.heading(&security),
            (
                "Security".to_owned(),
                "Computer Configuration › Policies › Windows Settings".to_owned()
            )
        );
        // A root has no parent; a node out of the tree neither.
        assert_eq!(model.heading(&roots[0]).1, "");
        assert_eq!(model.heading(&EditorNode::new("absent", "Gone")).1, "");
        let anchor = model.path_to("ancre:ordinateur:parametres-windows");
        let rows = folder_rows(anchor.last().expect("anchor in the tree"));
        assert_eq!(
            rows,
            [FolderRow {
                key: "secu:ordinateur".into(),
                title: "Security".into(),
                icon: "x-symbolic"
            }]
        );
        assert_eq!(EditorModel::default_key(), "ancre:ordinateur:modeles");
        assert_eq!(model.search_key(None), "ancre:ordinateur:modeles");
        assert_eq!(model.search_key(Some("absent")), "ancre:ordinateur:modeles");
        assert_eq!(
            model.search_key(Some("ancre:utilisateur:strategies")),
            "ancre:utilisateur:modeles"
        );
        assert_eq!(
            editor_title(&EditedGpo {
                dn: String::new(),
                guid: String::new(),
                name: "Alpha".into()
            }),
            "Edit “Alpha”"
        );
    }
}
