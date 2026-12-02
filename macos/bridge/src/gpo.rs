// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The « Group Policy » window of a domain: the inventory of the GPOs, the tree (domain, OUs,
//! linked GPOs, « Group Policy Objects », inconsistencies), the detail of the node chosen,
//! the comparison of the SYSVOL of the DCs, and the writes on the GPOs, each through the door
//! of the writes.
//!
//! **Where the state lives.** `annuaire_views::gpo_window_views::GpoWindowModel` holds what
//! is read and the tree. It is plain data, so [`GpoWindow`] keeps it behind a mutex, with the
//! key of the node chosen. The three readings of the window (the directory and the SYSVOL of
//! the PDC at the same time, then the SYSVOL of the other DCs) follow the convention of
//! `machine.rs`: [`GpoWindow::reload`] and [`GpoWindow::compare`] start jobs on threads of
//! their own, and the interface awaits [`GpoWindow::next`] in a loop, which gives what to show
//! once the model took the answer (a tree built again, a banner, an error). An answer of an
//! older reading is dropped by the model.
//!
//! **Writes.** A gesture becomes a `gpo_write_views::WriteRequest`; [`GpoWindow::prepare`]
//! (and its neighbours for the gestures that need a dialog) runs its blocking step off the
//! main thread and gives a [`Proposal`] for `Domain::propose`, with the key of the node to
//! choose once written: the interface then calls `reload` with it. No changeset crosses.
//!
//! Reads and writes go to the write connection of the domain (the PDC emulator), as in the
//! GTK window: what was just written is read again on the DC that wrote it.

use std::sync::{Arc, Mutex};

use annuaire_core::Connection;
use annuaire_core::cache::Source;
use annuaire_core::connection::Failure;
use annuaire_core::gpo::{self as core_gpo, Container, GpoDirectory, SysvolDc};
use annuaire_core::source::{DirectSource, Item};
use annuaire_core::sysvol::Protection;
use annuaire_views::delegation_model::{object_sid, read_sid};
use annuaire_views::errors;
use annuaire_views::gpo_dialog_views::{
    self as gd, ArchiveChosen, BackupReport, FilteringDraft, LinkChoice, RestoreChoice,
};
use annuaire_views::gpo_views::{self as gv, GpoNode, Kind, Line};
use annuaire_views::gpo_window_views::{
    self as wv, Comparison, Detail, DirectoryOutcome, GpoWindowModel,
};
use annuaire_views::gpo_write_views::{self as ww, LinkMove, WriteRequest, gpo_error_message};
use annuaire_views::i18n::tr;
use annuaire_views::security_views as secv;
use annuaire_views::sheet_views as shv;

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::machine::Jobs;
use crate::sheet::Element;
use crate::writes::{Proposal, WriteMessage};

// --- Records -------------------------------------------------------------------------------

/// The picture of a row of the tree (the interface chooses its symbol).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GpoIcon {
    Domain,
    Ou,
    Gpo,
    Link,
    /// A disabled link: the GPO does not apply through it.
    LinkDisabled,
    /// « Group Policy Objects ».
    All,
    Inconsistencies,
    /// A folder of the SYSVOL without a GPO.
    Orphan,
}

impl GpoIcon {
    fn of(node: &GpoNode) -> Self {
        match (node.kind, node.icon) {
            (Kind::Orphan, _) => Self::Orphan,
            (_, gv::ICON_DOMAIN) => Self::Domain,
            (_, gv::ICON_OU) => Self::Ou,
            (_, gv::ICON_LINK) => Self::Link,
            (_, gv::ICON_LINK_DISABLED) => Self::LinkDisabled,
            (_, gv::ICON_ALL) => Self::All,
            (_, gv::ICON_INCONSISTENCIES) => Self::Inconsistencies,
            _ => Self::Gpo,
        }
    }
}

/// A row of the tree, depth first: the rows that follow it with a greater depth are below it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoRow {
    /// The identity of the node between two readings.
    pub key: String,
    pub title: String,
    pub subtitle: String,
    /// Title, subtitle and « alert » for VoiceOver.
    pub accessible: String,
    pub icon: GpoIcon,
    /// A deviation between the directory and the SYSVOL, or a disabled link.
    pub alert: bool,
    pub depth: u32,
}

fn rows_of(nodes: &[GpoNode], depth: u32, out: &mut Vec<GpoRow>) {
    for node in nodes {
        let mut accessible = node.accessible();
        if node.alert {
            accessible.push_str(&tr(", alert"));
        }
        out.push(GpoRow {
            key: node.key(),
            title: node.title.clone(),
            subtitle: node.subtitle.clone(),
            accessible,
            icon: GpoIcon::of(node),
            alert: node.alert,
            depth,
        });
        rows_of(&node.children, depth + 1, out);
    }
}

/// The banner of the SYSVOL.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoBanner {
    pub title: String,
    /// « Details » is offered (`GpoWindow::sysvol_comparison`).
    pub details: bool,
    /// The banner is shown: something deserves to be seen.
    pub revealed: bool,
}

/// What the « Details » of the banner show.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoComparison {
    pub title: String,
    pub text: String,
    /// One line per deviation found.
    pub details: Vec<String>,
}

/// What the window shows after a step of its readings, in order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GpoUpdate {
    /// The directory could not be read: in place of the tree.
    Failed { message: String, detail: String },
    /// The tree built again: its rows, the rows to unfold (the domain, the parents of the
    /// node chosen), the node to choose (the one asked, else the one chosen, else the domain).
    Tree {
        rows: Vec<GpoRow>,
        expand: Vec<String>,
        choose: Option<String>,
        banner: GpoBanner,
    },
    /// The banner alone changed.
    Banner { banner: GpoBanner },
}

/// A row of the detail: a title, its value, an alert or not.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoLine {
    pub title: String,
    pub value: String,
    pub alert: bool,
}

impl From<&Line> for GpoLine {
    fn from(line: &Line) -> Self {
        Self {
            title: line.title.clone(),
            value: line.value.clone(),
            alert: line.alert,
        }
    }
}

fn lines(lines: &[Line]) -> Vec<GpoLine> {
    lines.iter().map(GpoLine::from).collect()
}

/// What the right side shows for the node chosen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GpoDetailView {
    /// Leave the detail as it is.
    Unchanged,
    /// Nothing chosen, or nothing read.
    Empty,
    /// A GPO, under « Group Policy Objects » or through a link. `alerts` empty: the group
    /// is hidden.
    Gpo {
        title: String,
        subtitle: String,
        alerts: Vec<GpoLine>,
        state: Vec<GpoLine>,
        versions: Vec<GpoLine>,
        links: Vec<GpoLine>,
        filtering: Vec<GpoLine>,
        details: Vec<GpoLine>,
    },
    /// A container, « Group Policy Objects », the inconsistencies, an orphaned folder.
    List {
        title: String,
        subtitle: String,
        group_title: String,
        description: String,
        rows: Vec<GpoLine>,
    },
}

impl From<Detail> for GpoDetailView {
    fn from(detail: Detail) -> Self {
        match detail {
            Detail::Unchanged => Self::Unchanged,
            Detail::Empty => Self::Empty,
            Detail::Gpo(d) => Self::Gpo {
                title: d.title,
                subtitle: d.subtitle,
                alerts: lines(&d.alerts),
                state: lines(&d.state),
                versions: lines(&d.versions),
                links: lines(&d.links),
                filtering: lines(&d.filtering),
                details: lines(&d.details),
            },
            Detail::List(d) => Self::List {
                title: d.title,
                subtitle: d.subtitle,
                group_title: d.group_title,
                description: d.description,
                rows: lines(&d.rows),
            },
        }
    }
}

/// What the key Delete does on the node chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GpoRemove {
    Nothing,
    Unlink,
    Delete,
    DeleteOrphan,
}

/// The gestures the node chosen allows, and the state of the three toggles
/// (`gpo_views::actions_state`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoActions {
    pub create: bool,
    pub rename: bool,
    /// The content editor (a later step of the macOS application).
    pub edit: bool,
    /// The security settings of the GPO (a later step).
    pub security: bool,
    pub link: bool,
    pub unlink: bool,
    pub move_up: bool,
    pub move_down: bool,
    pub toggle_link_enabled: bool,
    pub link_enabled: bool,
    pub toggle_enforced: bool,
    pub enforced: bool,
    pub toggle_inheritance: bool,
    pub inheritance_blocked: bool,
    pub filtering: bool,
    pub align: bool,
    pub back_up: bool,
    pub restore: bool,
    pub remove_orphans: bool,
    pub delete: bool,
    pub delete_orphan: bool,
    pub remove: GpoRemove,
}

fn actions_of(node: Option<&GpoNode>, read_only: bool) -> GpoActions {
    let state = gv::actions_state(node, read_only);
    let has = |name: &str| state.allowed.contains(name);
    GpoActions {
        create: has("creer"),
        rename: ww::can_rename(node, read_only),
        edit: has("modifier"),
        security: has("securite"),
        link: has("lier"),
        unlink: has("delier"),
        move_up: has("monter"),
        move_down: has("descendre"),
        toggle_link_enabled: has("lien-actif"),
        link_enabled: state.link_enabled,
        toggle_enforced: has("lien-applique"),
        enforced: state.link_enforced,
        toggle_inheritance: has("bloquer-heritage"),
        inheritance_blocked: state.inheritance_blocked,
        filtering: has("filtrage"),
        align: has("aligner"),
        back_up: has("sauvegarder"),
        restore: has("restaurer"),
        remove_orphans: has("orphelins"),
        delete: has("supprimer"),
        delete_orphan: has("supprimer-orphelin"),
        remove: if !has("retirer") {
            GpoRemove::Nothing
        } else {
            match state.remove {
                "delier" => GpoRemove::Unlink,
                "supprimer" => GpoRemove::Delete,
                "supprimer-orphelin" => GpoRemove::DeleteOrphan,
                _ => GpoRemove::Nothing,
            }
        },
    }
}

/// The node chosen: what the detail shows and what the gestures allow.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoChosen {
    pub detail: GpoDetailView,
    pub actions: GpoActions,
    /// The name of the GPO chosen (for the title of a dialog); empty for another node.
    pub gpo_name: String,
}

/// One of the three toggles of the node chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GpoToggle {
    LinkEnabled,
    Enforced,
    BlockInheritance,
}

impl GpoToggle {
    fn name(self) -> &'static str {
        match self {
            Self::LinkEnabled => "lien-actif",
            Self::Enforced => "lien-applique",
            Self::BlockInheritance => "bloquer-heritage",
        }
    }
}

/// What is done to the link chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum GpoLinkMove {
    Unlink,
    Up,
    Down,
}

/// A gesture of the window that needs no dialog, or only a name.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GpoGesture {
    Toggle {
        toggle: GpoToggle,
        wanted: bool,
    },
    /// A new GPO, named; the name as typed (`gpo_name_accepted`).
    Create {
        name: String,
    },
    /// The GPO chosen renamed.
    Rename {
        name: String,
    },
    Delete,
    DeleteOrphan,
    MoveLink {
        change: GpoLinkMove,
    },
    /// The ACL of the folder of the GPO chosen set back from its descriptor.
    Align,
    /// Every folder of the SYSVOL of the PDC without a GPO.
    RemoveOrphans,
}

/// What a gesture comes to before the preview.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum GpoPrepared {
    /// To give to `Domain::propose`; once written, `reload(after)`.
    Proposal {
        proposal: Arc<Proposal>,
        after: Option<String>,
    },
    /// The preparation failed: this alert.
    Failed { message: WriteMessage },
    /// The node chosen does not allow the gesture (anymore): nothing to do.
    Nothing,
}

/// The name typed for a GPO is accepted: « Continue » can be pressed.
#[uniffi::export]
pub fn gpo_name_accepted(text: String) -> bool {
    gd::gpo_name(&text).is_some()
}

/// The folder typed for a backup is accepted.
#[uniffi::export]
pub fn gpo_backup_folder_accepted(text: String) -> bool {
    gd::backup_folder(&text).is_some()
}

/// The folder a backup or a restoration offers first.
#[uniffi::export]
pub fn gpo_default_backup_folder() -> String {
    gd::default_folder_text()
}

// --- The window ----------------------------------------------------------------------------

/// What a job of the window returns.
enum Event {
    Directory {
        generation: u64,
        read: Result<GpoDirectory, Failure>,
    },
    Sysvol {
        generation: u64,
        read: Option<SysvolDc>,
    },
    Compared {
        generation: u64,
        others: Vec<SysvolDc>,
    },
}

#[derive(Debug, Default)]
struct State {
    model: GpoWindowModel,
    /// The key of the node chosen.
    chosen: Option<String>,
    /// « Details » of the banner as last shown: an unreadable SYSVOL leaves it as it was.
    details: bool,
}

/// The « Group Policy » window of an open domain (see the head of this file).
#[derive(uniffi::Object)]
pub struct GpoWindow {
    state: Mutex<State>,
    jobs: Jobs<Event>,
    connection: Arc<Connection>,
    source: Arc<DirectSource>,
    domain: String,
    read_only: bool,
    protection: Protection,
}

impl std::fmt::Debug for GpoWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GpoWindow")
            .field("domain", &self.domain)
            .field("read_only", &self.read_only)
            .field("jobs", &self.jobs)
            .finish_non_exhaustive()
    }
}

impl GpoWindow {
    fn banner(state: &mut State) -> GpoBanner {
        let banner = state.model.banner();
        if !banner.unreadable {
            state.details = banner.button;
        }
        GpoBanner {
            title: banner.title,
            details: state.details,
            revealed: banner.revealed,
        }
    }

    fn node(state: &State) -> Option<GpoNode> {
        let key = state.chosen.as_deref()?;
        state.model.path_to(key).last().map(|n| (*n).clone())
    }

    /// The tree built again from what is read; the node to choose becomes the one chosen.
    fn tree(state: &mut State) -> GpoUpdate {
        let Some(key) = state.model.build_tree(state.chosen.clone()) else {
            return GpoUpdate::Banner {
                banner: Self::banner(state),
            };
        };
        let mut rows = Vec::new();
        rows_of(state.model.roots(), 0, &mut rows);
        let domain = usize::try_from(state.model.domain_rank())
            .ok()
            .and_then(|rank| state.model.roots().get(rank))
            .map(GpoNode::key);
        let path: Vec<String> = key
            .as_deref()
            .map(|key| state.model.path_to(key).iter().map(|n| n.key()).collect())
            .unwrap_or_default();
        let mut expand: Vec<String> = domain.iter().cloned().collect();
        if let Some((_, parents)) = path.split_last() {
            expand.extend(parents.iter().cloned());
        }
        let choose = path.last().cloned().or(domain);
        state.chosen.clone_from(&choose);
        GpoUpdate::Tree {
            rows,
            expand,
            choose,
            banner: Self::banner(state),
        }
    }

    /// The comparison of the DCs starts if the directory and the SYSVOL of the PDC are read.
    fn start_comparison(&self, state: &mut State) {
        let Some(Comparison {
            directory,
            pdc,
            generation,
        }) = state.model.begin_compare()
        else {
            return;
        };
        let protection = self.protection;
        self.jobs.spawn(
            "calinda gpo compare",
            move || Event::Compared {
                generation,
                others: core_gpo::compare_dcs(&directory, &pdc, protection),
            },
            None,
        );
    }

    fn handle(&self, event: Event) -> Vec<GpoUpdate> {
        let mut state = lock(&self.state);
        match event {
            Event::Directory { generation, read } => {
                match state.model.directory_read(generation, read, &self.domain) {
                    DirectoryOutcome::Stale => Vec::new(),
                    DirectoryOutcome::Failed(problem) => vec![GpoUpdate::Failed {
                        message: problem.message,
                        detail: problem.detail,
                    }],
                    DirectoryOutcome::Read { sysvol_ready } => {
                        if sysvol_ready {
                            self.start_comparison(&mut state);
                        }
                        vec![Self::tree(&mut state)]
                    }
                }
            }
            Event::Sysvol { generation, read } => {
                if generation != state.model.generation() {
                    return Vec::new();
                }
                if state.model.sysvol_read(generation, read) {
                    self.start_comparison(&mut state);
                    vec![Self::tree(&mut state)]
                } else {
                    vec![GpoUpdate::Banner {
                        banner: Self::banner(&mut state),
                    }]
                }
            }
            Event::Compared { generation, others } => {
                if state.model.compared(generation, others) {
                    vec![Self::tree(&mut state)]
                } else {
                    Vec::new()
                }
            }
        }
    }

    /// The write request of `gesture` on the node chosen; None if it does not allow it.
    fn request(&self, gesture: GpoGesture) -> Option<WriteRequest> {
        let state = lock(&self.state);
        let node = Self::node(&state);
        let key = state.chosen.clone();
        match gesture {
            GpoGesture::Toggle { toggle, wanted } => ww::toggle(&node?, toggle.name(), wanted),
            GpoGesture::Create { name } => gd::gpo_name(&name).map(ww::creation),
            GpoGesture::Rename { name } => {
                let node = node?;
                ww::renaming(node.gpo.as_ref()?, &name, Some(node.key()))
            }
            GpoGesture::Delete => Some(ww::deletion(node?.gpo.as_ref()?)),
            GpoGesture::DeleteOrphan => ww::orphan_deletion(&node?),
            GpoGesture::MoveLink { change } => ww::link_move(
                &node?,
                match change {
                    GpoLinkMove::Unlink => LinkMove::Unlink,
                    GpoLinkMove::Up => LinkMove::Up,
                    GpoLinkMove::Down => LinkMove::Down,
                },
            ),
            GpoGesture::Align => {
                let node = node?;
                Some(ww::alignment(node.gpo.as_ref()?, Some(node.key())))
            }
            GpoGesture::RemoveOrphans => Some(ww::orphans_removal(key)),
        }
    }

    /// Runs the preparation of `request` off the main thread.
    async fn run(&self, request: WriteRequest) -> GpoPrepared {
        let connection = self.connection.clone();
        let domain = self.domain.clone();
        let WriteRequest {
            failure_title,
            after,
            prepare,
        } = request;
        blocking("calinda gpo prepare", move || match prepare(&connection) {
            Ok(changeset) => GpoPrepared::Proposal {
                proposal: Proposal::changeset(changeset),
                after,
            },
            Err(error) => {
                let (text, detail) = gpo_error_message(&error, &domain);
                GpoPrepared::Failed {
                    message: WriteMessage {
                        title: failure_title,
                        text,
                        detail,
                    },
                }
            }
        })
        .await
    }
}

#[uniffi::export]
impl GpoWindow {
    #[uniffi::constructor]
    pub fn new(domain: Arc<Domain>) -> Arc<Self> {
        let profile = &domain.write.profile;
        Arc::new(Self {
            state: Mutex::new(State::default()),
            jobs: Jobs::default(),
            connection: domain.write.connection.clone(),
            source: domain.source(),
            domain: profile.domain.clone(),
            read_only: profile.read_only,
            protection: Protection::of_profile(profile.smb2_signing),
        })
    }

    /// Reads the directory and the SYSVOL of the PDC again, then compares the other DCs;
    /// `key`: the node to choose once read, otherwise the one chosen. Gives the banner at
    /// once; then await `next` until None. The tree shown stays until the new one comes.
    pub fn reload(&self, key: Option<String>) -> GpoBanner {
        let mut state = lock(&self.state);
        let chosen = state.chosen.clone();
        let generation = state.model.begin_reload(key, chosen);
        let connection = self.connection.clone();
        self.jobs.spawn(
            "calinda gpo directory",
            move || Event::Directory {
                generation,
                read: core_gpo::read_directory(&connection),
            },
            None,
        );
        let connection = self.connection.clone();
        self.jobs.spawn(
            "calinda gpo sysvol",
            move || Event::Sysvol {
                generation,
                read: core_gpo::read_pdc_sysvol(&connection).ok(),
            },
            None,
        );
        Self::banner(&mut state)
    }

    /// « Compare the DCs' SYSVOL » again; the banner at once (None: nothing to compare
    /// yet), then await `next`.
    pub fn compare(&self) -> Option<GpoBanner> {
        let mut state = lock(&self.state);
        if state.model.sysvol().is_none() || state.model.directory().is_none() {
            return None;
        }
        self.start_comparison(&mut state);
        Some(Self::banner(&mut state))
    }

    /// What to show once the next job ends; None when no job runs. One caller at a time.
    pub async fn next(&self) -> Option<Vec<GpoUpdate>> {
        let event = self.jobs.next().await?;
        Some(self.handle(event))
    }

    /// The window closes: the answers still to come are dropped.
    pub fn close(&self) {
        lock(&self.state).model.close();
    }

    /// The directory and the comparison are read.
    pub fn ready(&self) -> bool {
        lock(&self.state).model.ready()
    }

    /// The node of key `key` is chosen (None: none): its detail and its gestures.
    pub fn choose(&self, key: Option<String>) -> GpoChosen {
        let mut state = lock(&self.state);
        state.chosen = key;
        let node = Self::node(&state);
        GpoChosen {
            detail: state.model.detail(node.as_ref()).into(),
            actions: actions_of(node.as_ref(), self.read_only),
            gpo_name: node
                .as_ref()
                .and_then(|n| n.gpo.as_ref())
                .map(|g| g.name.clone())
                .unwrap_or_default(),
        }
    }

    /// The GPO chosen, for its content editor (`gpo_editor.rs`); None if no GPO is chosen.
    pub fn edited_gpo(&self) -> Option<crate::gpo_editor::EditedGpoView> {
        let state = lock(&self.state);
        let gpo = Self::node(&state)?.gpo?;
        Some(crate::gpo_editor::EditedGpoView {
            dn: gpo.dn,
            guid: gpo.guid,
            name: gpo.name,
        })
    }

    /// What « Details » of the banner shows.
    pub fn sysvol_comparison(&self) -> GpoComparison {
        let state = lock(&self.state).model.sysvols_state();
        GpoComparison {
            title: tr("SYSVOL Comparison"),
            text: state.text,
            details: state.details,
        }
    }

    /// The key of a node found by a description (`gpo:NAME`, `conteneur:NAME`,
    /// `lien:CONTAINER:GPO`, `orphelin:NAME`), for the trials.
    pub fn find(&self, spec: String) -> Option<String> {
        wv::find_node(lock(&self.state).model.roots(), &spec)
    }

    /// Every node of the tree, one per line, indented (trials).
    pub fn tree_lines(&self) -> Vec<String> {
        wv::tree_lines(lock(&self.state).model.roots())
    }

    // --- Writes ----------------------------------------------------------------------------

    /// Prepares `gesture` on the node chosen, on the write DC.
    pub async fn prepare(&self, gesture: GpoGesture) -> GpoPrepared {
        let destructive = matches!(
            gesture,
            GpoGesture::Delete | GpoGesture::DeleteOrphan | GpoGesture::RemoveOrphans
        );
        let Some(request) = self.request(gesture) else {
            return GpoPrepared::Nothing;
        };
        match self.run(request).await {
            // A deletion: its preview says so.
            GpoPrepared::Proposal { proposal, after } if destructive => GpoPrepared::Proposal {
                proposal: proposal.as_destructive(),
                after,
            },
            prepared => prepared,
        }
    }

    /// The GPOs that can be linked to the container chosen, or why none.
    pub fn link_offer(&self) -> GpoLinkOffer {
        let state = lock(&self.state);
        let Some(container) = Self::node(&state).and_then(|n| n.container) else {
            return GpoLinkOffer::Nothing;
        };
        let Some(directory) = state.model.directory() else {
            return GpoLinkOffer::Nothing;
        };
        let candidates = ww::link_candidates(&container, directory);
        if candidates.is_empty() {
            let (title, text) = ww::no_candidate_error();
            return GpoLinkOffer::Failed {
                message: WriteMessage {
                    title,
                    text,
                    detail: String::new(),
                },
            };
        }
        GpoLinkOffer::Choice {
            choice: Arc::new(GpoLinkChoice {
                container,
                choice: LinkChoice::new(candidates),
            }),
        }
    }

    /// The GPO of the row `index` of `choice` linked last to its container.
    pub async fn prepare_link(
        &self,
        choice: Arc<GpoLinkChoice>,
        index: u32,
        enforced: bool,
    ) -> GpoPrepared {
        let Some(gpo) = usize::try_from(index)
            .ok()
            .and_then(|i| choice.choice.gpo(i))
        else {
            return GpoPrepared::Nothing;
        };
        let request = ww::linking(&choice.container, gpo, enforced);
        self.run(request).await
    }

    /// The security filtering of the GPO chosen, to change in a dialog; None if no GPO is
    /// chosen or nothing is read.
    pub fn filtering(&self) -> Option<Arc<GpoFiltering>> {
        let state = lock(&self.state);
        let node = Self::node(&state)?;
        let gpo = node.gpo.as_ref()?;
        let directory = state.model.directory()?;
        Some(Arc::new(GpoFiltering {
            gpo_dn: gpo.dn.clone(),
            gpo_name: gpo.name.clone(),
            after: Some(node.key()),
            source: self.source.clone(),
            domain: self.domain.clone(),
            state: Mutex::new(FilteringState {
                draft: FilteringDraft::new(gv::filtering_principals(gpo, &directory.names)),
                generation: 0,
            }),
        }))
    }

    /// The filtering of `filtering` written; Nothing if it changes nothing.
    pub async fn prepare_filtering(&self, filtering: Arc<GpoFiltering>) -> GpoPrepared {
        let Some((add, remove)) = lock(&filtering.state).draft.result() else {
            return GpoPrepared::Nothing;
        };
        let request = ww::filtering(&filtering.gpo_dn, filtering.after.clone(), add, remove);
        self.run(request).await
    }

    /// Backs the GPO chosen up into the folder typed (read on the PDC emulator).
    pub async fn back_up(&self, folder: String) -> GpoBackupOutcome {
        let dn = {
            let state = lock(&self.state);
            match Self::node(&state).and_then(|n| n.gpo) {
                Some(gpo) => gpo.dn,
                None => return GpoBackupOutcome::Nothing,
            }
        };
        let Some(folder) = gd::backup_folder(&folder) else {
            return GpoBackupOutcome::Nothing;
        };
        let back_up = ww::backing_up(self.connection.clone(), &dn);
        let domain = self.domain.clone();
        blocking("calinda gpo backup", move || {
            match gd::backup_report(&back_up(folder), &domain) {
                BackupReport::Done(text) => GpoBackupOutcome::Done { text },
                BackupReport::Failed {
                    title,
                    message,
                    detail,
                } => GpoBackupOutcome::Failed {
                    message: WriteMessage {
                        title,
                        text: message,
                        detail,
                    },
                },
            }
        })
        .await
    }

    /// The archive chosen in `restore` restored in place, or as a copy named `name`.
    pub async fn prepare_restoration(
        &self,
        restore: Arc<GpoRestore>,
        copy: bool,
        name: String,
    ) -> GpoPrepared {
        let Some((backup, copy, name)) = lock(&restore.choice).result(copy, &name) else {
            return GpoPrepared::Nothing;
        };
        if copy && name.is_empty() {
            return GpoPrepared::Nothing;
        }
        self.run(ww::restoration(backup, copy, name)).await
    }
}

// --- Link a GPO ----------------------------------------------------------------------------

/// What « Link an Existing GPO… » offers.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum GpoLinkOffer {
    Choice {
        choice: Arc<GpoLinkChoice>,
    },
    /// Every GPO is already linked there: this alert.
    Failed {
        message: WriteMessage,
    },
    Nothing,
}

/// A GPO offered to a container.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoLinkRow {
    /// The identity of the row for `GpoWindow::prepare_link`.
    pub index: u32,
    pub title: String,
    pub subtitle: String,
}

/// The GPOs offered to the container chosen, by name.
#[derive(Debug, uniffi::Object)]
pub struct GpoLinkChoice {
    container: Container,
    choice: LinkChoice,
}

#[uniffi::export]
impl GpoLinkChoice {
    /// The container the GPO will be linked to.
    pub fn container(&self) -> String {
        self.container.dn.clone()
    }

    /// The rows kept by the filter typed (all of them when it is empty).
    pub fn rows(&self, filter: String) -> Vec<GpoLinkRow> {
        self.choice
            .rows()
            .into_iter()
            .enumerate()
            .filter(|(index, _)| self.choice.keeps(*index, &filter))
            .map(|(index, (title, subtitle))| GpoLinkRow {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                title,
                subtitle,
            })
            .collect()
    }
}

// --- Security filtering --------------------------------------------------------------------

/// An account or a group the GPO applies to today.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoPrincipal {
    pub index: u32,
    pub name: String,
    pub kept: bool,
    /// « Keep (uncheck to remove) » or « Will be removed ».
    pub subtitle: String,
}

/// An account or a group to add.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoAddition {
    pub index: u32,
    pub name: String,
    /// The accessible name of the button that takes it back.
    pub remove_label: String,
}

/// The filtering as the dialog shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoFilteringState {
    pub present: Vec<GpoPrincipal>,
    /// The row shown when nobody receives the GPO: (title, value); None otherwise.
    pub nobody: Option<GpoLine>,
    pub additions: Vec<GpoAddition>,
    /// Something changes: « Continue » can be pressed.
    pub can_continue: bool,
}

/// What a search of the accounts and groups found.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoCandidates {
    /// The first ones (`gpo_dialog_views::MAX_RESULTS`).
    pub results: Vec<Element>,
    /// The count, or the error of the search; empty while nothing is typed.
    pub count: String,
}

/// What adding a candidate came to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GpoAdded {
    State {
        state: GpoFilteringState,
    },
    /// The SID of the candidate could not be read: this alert.
    Failed {
        message: WriteMessage,
    },
    /// Not a candidate of the last search.
    Nothing,
}

#[derive(Debug)]
struct FilteringState {
    draft: FilteringDraft,
    /// The last search started; an older one is dropped.
    generation: u64,
}

/// The security filtering of a GPO being changed (`gpo_dialog_views::FilteringDraft`).
#[derive(uniffi::Object)]
pub struct GpoFiltering {
    gpo_dn: String,
    gpo_name: String,
    after: Option<String>,
    source: Arc<DirectSource>,
    domain: String,
    state: Mutex<FilteringState>,
}

impl std::fmt::Debug for GpoFiltering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GpoFiltering")
            .field("gpo_dn", &self.gpo_dn)
            .field("state", &*lock(&self.state))
            .finish_non_exhaustive()
    }
}

fn index(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

impl GpoFiltering {
    fn shown(draft: &FilteringDraft) -> GpoFilteringState {
        GpoFilteringState {
            present: draft
                .present()
                .iter()
                .enumerate()
                .map(|(i, p)| GpoPrincipal {
                    index: index(i),
                    name: p.name.clone(),
                    kept: p.kept,
                    subtitle: FilteringDraft::present_subtitle(p.kept),
                })
                .collect(),
            nobody: draft.present().is_empty().then(|| {
                let (title, value) = FilteringDraft::nobody_row();
                GpoLine {
                    title,
                    value,
                    alert: false,
                }
            }),
            additions: draft
                .added()
                .iter()
                .enumerate()
                .map(|(i, (_, name))| GpoAddition {
                    index: index(i),
                    name: name.clone(),
                    remove_label: FilteringDraft::remove_added_label(name),
                })
                .collect(),
            can_continue: draft.can_continue(),
        }
    }
}

#[uniffi::export]
impl GpoFiltering {
    /// The name of the GPO, for the subtitle of the dialog.
    pub fn gpo_name(&self) -> String {
        self.gpo_name.clone()
    }

    pub fn state(&self) -> GpoFilteringState {
        Self::shown(&lock(&self.state).draft)
    }

    /// A present account kept, or to remove.
    pub fn set_kept(&self, index: u32, kept: bool) -> GpoFilteringState {
        let mut state = lock(&self.state);
        if let Ok(i) = usize::try_from(index) {
            state.draft.set_kept(i, kept);
        }
        Self::shown(&state.draft)
    }

    /// « Do not add » the addition of rank `index`.
    pub fn remove_addition(&self, index: u32) -> GpoFilteringState {
        let mut state = lock(&self.state);
        let sid = usize::try_from(index)
            .ok()
            .and_then(|i| state.draft.added().get(i).map(|(sid, _)| *sid));
        if let Some(sid) = sid {
            state.draft.remove_added(sid);
        }
        Self::shown(&state.draft)
    }

    /// Searches the groups and accounts whose name or logon name starts with `text`; None
    /// if another search started meanwhile.
    pub async fn search(&self, text: String) -> Option<GpoCandidates> {
        let (filter, generation) = {
            let mut state = lock(&self.state);
            state.generation += 1;
            state.draft.search_started();
            (secv::delegates_filter(&text), state.generation)
        };
        let Some(filter) = filter else {
            return Some(GpoCandidates {
                results: Vec::new(),
                count: String::new(),
            });
        };
        let source = self.source.clone();
        let domain = self.domain.clone();
        let (items, error) = blocking("calinda gpo principals", move || {
            let flux = source.search_under(filter, None, Box::new(|| {}));
            let mut items: Vec<Item> = Vec::new();
            while let Some(page) = flux.next_page() {
                match page {
                    Ok(page) => items.extend(page),
                    Err(error) => {
                        return (items, Some(errors::search_problem(&error, &domain).message));
                    }
                }
            }
            (items, None)
        })
        .await;
        let mut state = lock(&self.state);
        if state.generation != generation {
            return None;
        }
        let mut results = Vec::new();
        for item in &items {
            let view = shv::element_from_item(item);
            if state.draft.receive(view.clone(), object_sid(item)) {
                results.push(Element::from(&view));
            }
        }
        Some(GpoCandidates {
            results,
            count: error.unwrap_or_else(|| state.draft.count_text(true)),
        })
    }

    /// The candidate of DN `dn` (of the last search) added; its SID read on the DC if the
    /// search did not give it.
    pub async fn add(&self, dn: String) -> GpoAdded {
        let Some((view, sid)) = lock(&self.state).draft.found(&dn) else {
            return GpoAdded::Nothing;
        };
        let sid = match sid {
            Some(sid) => sid,
            None => {
                let source: Arc<dyn Source> = self.source.clone();
                let domain = self.domain.clone();
                let read = blocking("calinda gpo sid", move || read_sid(&source, &dn)).await;
                match read {
                    Ok(Some(sid)) => sid,
                    Ok(None) => return GpoAdded::Nothing,
                    Err(failure) => {
                        let problem = errors::failure_problem(&failure, &domain);
                        return GpoAdded::Failed {
                            message: WriteMessage {
                                title: tr("Unreadable SID"),
                                text: problem.message,
                                detail: problem.detail,
                            },
                        };
                    }
                }
            }
        };
        let mut state = lock(&self.state);
        state.draft.add(sid, &view.title);
        GpoAdded::State {
            state: Self::shown(&state.draft),
        }
    }
}

// --- Backup and restoration ----------------------------------------------------------------

/// What a backup came to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GpoBackupOutcome {
    /// A short notice (« GPO backed up: … »).
    Done {
        text: String,
    },
    Failed {
        message: WriteMessage,
    },
    /// No GPO chosen, or no folder typed.
    Nothing,
}

/// An archive of the folder read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoArchiveRow {
    pub index: u32,
    pub title: String,
    pub subtitle: String,
}

/// The archives of a folder, the most recent first, and what is said under them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GpoArchives {
    pub rows: Vec<GpoArchiveRow>,
    pub state: String,
}

/// The archive chosen, read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GpoArchive {
    None,
    /// Its summary, and the name offered for a copy.
    Read {
        summary: Vec<GpoLine>,
        copy_name: String,
    },
    Unreadable {
        message: WriteMessage,
    },
}

/// The restoration being chosen (`gpo_dialog_views::RestoreChoice`). The readings touch
/// the disk only.
#[derive(Debug, Default, uniffi::Object)]
pub struct GpoRestore {
    choice: Arc<Mutex<RestoreChoice>>,
}

#[uniffi::export]
impl GpoRestore {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Reads the archives of the folder typed; the archive chosen is dropped.
    pub async fn read_folder(&self, folder: String) -> GpoArchives {
        let choice = self.choice.clone();
        blocking("calinda gpo archives", move || {
            let mut choice = lock(&choice);
            let rows = choice
                .read_folder(&folder)
                .into_iter()
                .enumerate()
                .map(|(i, (title, subtitle))| GpoArchiveRow {
                    index: index(i),
                    title,
                    subtitle,
                })
                .collect();
            GpoArchives {
                rows,
                state: choice.state_text(),
            }
        })
        .await
    }

    /// The archive of the row `index` read (None: no row chosen).
    pub async fn choose(&self, index: Option<u32>) -> GpoArchive {
        let choice = self.choice.clone();
        blocking("calinda gpo archive", move || {
            let index = index.and_then(|i| usize::try_from(i).ok());
            match lock(&choice).choose(index) {
                ArchiveChosen::None => GpoArchive::None,
                ArchiveChosen::Read { summary, copy_name } => GpoArchive::Read {
                    summary: lines(&summary),
                    copy_name,
                },
                ArchiveChosen::Unreadable {
                    title,
                    message,
                    detail,
                } => GpoArchive::Unreadable {
                    message: WriteMessage {
                        title,
                        text: message,
                        detail,
                    },
                },
            }
        })
        .await
    }

    /// The row of the archive whose file name contains `text` (a GUID), for the trials.
    pub fn index_containing(&self, text: String) -> Option<u32> {
        lock(&self.choice).index_containing(&text).map(index)
    }

    /// « Continue » can be pressed: an archive is read and, for a copy, a name is typed.
    pub fn ready(&self, copy: bool, name: String) -> bool {
        lock(&self.choice).ready(copy, &name)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use annuaire_core::gpo::Gpo;

    use super::*;

    const A: &str = "{A0000000-0000-0000-0000-000000000000}";
    const B: &str = "{B0000000-0000-0000-0000-000000000000}";

    fn gpo(guid: &str, name: &str) -> Gpo {
        Gpo {
            dn: format!("CN={guid},CN=Policies,CN=System,DC=lab,DC=test"),
            guid: guid.into(),
            name: name.into(),
            flags: 0,
            version: 0,
            path: String::new(),
            computer_extensions: String::new(),
            user_extensions: String::new(),
            wmi_filter: String::new(),
            created: None,
            modified: None,
            descriptor: None,
        }
    }

    fn container(dn: &str, links: &[(&str, u8)]) -> Container {
        let text: String = links
            .iter()
            .map(|(guid, options)| {
                format!("[LDAP://cn={guid},cn=policies,cn=system,DC=lab,DC=test;{options}]")
            })
            .collect();
        Container {
            dn: dn.into(),
            name: core_gpo::name_from_dn(dn),
            class: if dn.starts_with("DC=") {
                "domainDNS".into()
            } else {
                "organizationalUnit".into()
            },
            gplink: annuaire_codecs::gplink::GpLink::parse(&text),
            gpoptions: 0,
        }
    }

    /// The domain links Alpha; the OU X links beta then Alpha.
    fn directory() -> GpoDirectory {
        GpoDirectory {
            domain: "DC=lab,DC=test".into(),
            dns_name: "lab.test".into(),
            gpos: HashMap::from([
                (A.to_owned(), gpo(A, "Alpha")),
                (B.to_owned(), gpo(B, "beta")),
            ]),
            containers: vec![
                container("DC=lab,DC=test", &[(A, 0)]),
                container("OU=X,DC=lab,DC=test", &[(B, 0), (A, 0)]),
            ],
            linked_sites: Vec::new(),
            wmi_filters: HashMap::new(),
            dcs: vec!["dc1".into()],
            dc: "dc1".into(),
            names: HashMap::new(),
        }
    }

    fn sysvol() -> SysvolDc {
        SysvolDc {
            dc: "dc1".into(),
            folders: HashMap::new(),
            error: None,
            round_trips: 0,
            names: HashMap::new(),
        }
    }

    /// A state read as the jobs would leave it.
    fn read_state(key: Option<String>) -> (State, Vec<GpoUpdate>) {
        let mut state = State::default();
        let generation = state.model.begin_reload(key, None);
        let mut updates = Vec::new();
        assert!(matches!(
            state
                .model
                .directory_read(generation, Ok(directory()), "lab.test"),
            DirectoryOutcome::Read { .. }
        ));
        updates.push(GpoWindow::tree(&mut state));
        assert!(state.model.sysvol_read(generation, Some(sysvol())));
        assert!(state.model.begin_compare().is_some());
        assert!(state.model.compared(generation, Vec::new()));
        updates.push(GpoWindow::tree(&mut state));
        (state, updates)
    }

    #[test]
    fn tree_rows_depth_first() {
        let (state, updates) = read_state(None);
        let GpoUpdate::Tree {
            rows,
            expand,
            choose,
            banner,
        } = &updates[1]
        else {
            panic!("a tree: {updates:?}");
        };
        // « Group Policy Objects » first, its GPOs below; the domain last, chosen, unfolded.
        assert_eq!(rows[0].icon, GpoIcon::All);
        assert_eq!(rows[0].depth, 0);
        assert_eq!(rows[1].depth, 1);
        let domain = rows.iter().rfind(|r| r.depth == 0).expect("domain");
        assert_eq!(domain.icon, GpoIcon::Domain);
        assert_eq!(choose.as_deref(), Some(domain.key.as_str()));
        assert_eq!(expand, std::slice::from_ref(&domain.key));
        assert_eq!(state.chosen.as_deref(), Some(domain.key.as_str()));
        assert_eq!(banner.title, "Only one DC: nothing to compare.");
        // Every GPO deviates (no folder in the SYSVOL): an alert, said to VoiceOver.
        assert!(rows[1].alert);
        assert!(rows[1].accessible.ends_with(", alert"));
    }

    #[test]
    fn node_asked_is_chosen_with_its_parents_unfolded() {
        let mut probe = State::default();
        let generation = probe.model.begin_reload(None, None);
        let _ = probe
            .model
            .directory_read(generation, Ok(directory()), "lab.test");
        let _ = probe.model.build_tree(None);
        let link = wv::find_node(probe.model.roots(), "lien:X:beta").expect("link");
        let (state, updates) = read_state(Some(link.clone()));
        let GpoUpdate::Tree { expand, choose, .. } = &updates[0] else {
            panic!("a tree");
        };
        assert_eq!(choose.as_deref(), Some(link.as_str()));
        // The domain, then the parents of the link: the domain and the OU.
        assert_eq!(expand.len(), 3);
        assert!(expand[2].starts_with("conteneur:ou=x"));
        // Chosen: the link, a GPO through it.
        let node = GpoWindow::node(&state).expect("chosen");
        let actions = actions_of(Some(&node), false);
        assert!(actions.unlink && actions.toggle_enforced && actions.rename && actions.delete);
        assert!(actions.move_up && !actions.move_down);
        assert_eq!(actions.remove, GpoRemove::Unlink);
        let read_only = actions_of(Some(&node), true);
        assert!(!read_only.unlink && !read_only.rename && read_only.back_up);
        assert_eq!(read_only.remove, GpoRemove::Nothing);
        let GpoDetailView::Gpo { title, links, .. } =
            GpoDetailView::from(state.model.detail(Some(&node)))
        else {
            panic!("a GPO");
        };
        assert_eq!(title, "beta");
        assert_eq!(links.len(), 1);
    }

    #[test]
    fn link_choice_filters_by_name() {
        let choice = GpoLinkChoice {
            container: directory().containers[0].clone(),
            choice: LinkChoice::new(vec![gpo(B, "beta"), gpo(A, "Alpha")]),
        };
        let all = choice.rows(String::new());
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].index, all[0].title.as_str()), (0, "Alpha"));
        let kept = choice.rows(" BET ".into());
        assert_eq!(kept.len(), 1);
        assert_eq!((kept[0].index, kept[0].title.as_str()), (1, "beta"));
        assert_eq!(choice.container(), "DC=lab,DC=test");
    }

    #[test]
    fn names_and_folders_accepted() {
        assert!(gpo_name_accepted(" eg-essai ".into()));
        assert!(!gpo_name_accepted("  ".into()));
        assert!(gpo_backup_folder_accepted("~/x".into()));
        assert!(!gpo_backup_folder_accepted(" ".into()));
        assert!(!gpo_default_backup_folder().is_empty());
    }

    #[test]
    fn restoration_without_archive() {
        let restore = GpoRestore::new();
        let archives =
            crate::blocking::tests::wait(restore.read_folder("/nonexistent/calinda-bridge".into()));
        assert!(archives.rows.is_empty());
        assert_eq!(archives.state, "No backup in this folder.");
        assert_eq!(
            crate::blocking::tests::wait(restore.choose(Some(0))),
            GpoArchive::None
        );
        assert!(!restore.ready(false, String::new()));
    }
}
