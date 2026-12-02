// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The content editor of a GPO: the tree of the GPMC (computer and user configuration,
//! administrative templates, security settings, preferences), the page of the node chosen,
//! the draft of every section and its writing through the door of the writes.
//!
//! **Where the state lives.** [`GpoContentEditor`] holds, behind one mutex, the
//! `gpo_editor_views::EditorModel` (what is read, the tree, the generations) and the models
//! of the sections: `template_model::TemplatesModel`, `gpo_security_model::SecuritySession`
//! and `preference_models::Section`. They are plain data (`Send`), so no thread of the window
//! is needed. The readings follow the convention of `machine.rs`: [`GpoContentEditor::reload`]
//! starts the reading of the files of every section on a thread of its own; once read, each
//! section takes its share, and the reading of the central store of templates and that of the
//! security settings (SIDs named, domain object) start in turn. The interface awaits
//! [`GpoContentEditor::next`] in a loop, which gives what to show again ([`EditorUpdate`]).
//!
//! **Pages.** The interface asks the page of the node chosen ([`GpoContentEditor::page`])
//! whenever an update says so, or when the search or the filter changes. The rows of the page
//! shown are kept here, so that a gesture names a row by its rank.
//!
//! **Writing.** Cmd+S gathers the modifications of the sections (`gpo_editor_views::save`),
//! prepares one changeset off the main thread, and gives a [`Proposal`] for `Domain::propose`
//! (a [`GpoPrepared`], as the « Group Policy » window). Once written, the interface reads the
//! GPO again. No changeset crosses.

use std::sync::{Arc, Mutex, MutexGuard};

use annuaire_codecs::registry_pol::{self as rp, Entry};
use annuaire_core::Connection;
use annuaire_core::admx_store::{LoadError, Loading};
use annuaire_core::gpo::Part;
use annuaire_core::gpo_write::GpoError;
use annuaire_core::policies::State as PolicyStateCore;
use annuaire_views::gpo_editor_views::{
    self as ev, AnchoredNodes, Contents, EditorModel, EditorNode, Loaded, Modification, NodeData,
};
use annuaire_views::gpo_security_model::{ReadOutcome, SecuritySession};
use annuaire_views::i18n::tr;
use annuaire_views::preference_models as pm;
use annuaire_views::template_model::{
    self as tm, FieldInput, FieldKind, Opening, OptionItem, PageContent, PolicyForm, StoreEffect,
    TemplatesModel,
};
use annuaire_views::template_views::{self as tv, RawForm, Row, TemplateView};

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::gpo::GpoPrepared;
use crate::machine::Jobs;
use crate::writes::{Proposal, WriteMessage};

const PARTS: [Part; 2] = [Part::Computer, Part::User];

// --- Records -------------------------------------------------------------------------------

/// The GPO to edit, as the « Group Policy » window gives it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EditedGpoView {
    pub dn: String,
    pub guid: String,
    pub name: String,
}

/// The picture of a node of the tree (the interface chooses its symbol).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum EditorIcon {
    Computer,
    User,
    Folder,
    /// « All Settings ».
    List,
    /// « Extra Registry Settings ».
    Question,
    /// « Registry (raw) », the registry of the preferences.
    Text,
    Password,
    Lock,
    Rights,
    Groups,
    Shield,
    Drive,
    Printer,
    Shortcut,
}

impl EditorIcon {
    fn of(name: &str) -> Self {
        match name {
            "computer-symbolic" => Self::Computer,
            "avatar-default-symbolic" => Self::User,
            "view-list-symbolic" => Self::List,
            "dialog-question-symbolic" => Self::Question,
            "text-x-generic-symbolic" => Self::Text,
            "dialog-password-symbolic" => Self::Password,
            "system-lock-screen-symbolic" => Self::Lock,
            "emblem-system-symbolic" => Self::Rights,
            "system-users-symbolic" => Self::Groups,
            "security-high-symbolic" => Self::Shield,
            "drive-harddisk-symbolic" => Self::Drive,
            "printer-symbolic" => Self::Printer,
            "emblem-symbolic-link-symbolic" => Self::Shortcut,
            _ => Self::Folder,
        }
    }
}

/// A row of the tree, depth first: the rows that follow it with a greater depth are below it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EditorRow {
    pub key: String,
    pub title: String,
    /// What VoiceOver says (the title, or the title and the number of items).
    pub accessible: String,
    pub icon: EditorIcon,
    pub depth: u32,
}

fn rows_of(nodes: &[EditorNode], depth: u32, out: &mut Vec<EditorRow>) {
    for node in nodes {
        out.push(EditorRow {
            key: node.key.clone(),
            title: node.title.clone(),
            accessible: node.accessible_name().to_owned(),
            icon: EditorIcon::of(node.icon),
            depth,
        });
        rows_of(&node.children, depth + 1, out);
    }
}

/// The bar of the draft and the two gestures on it (`gpo_editor_views::draft_state`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EditorDraft {
    /// « 3 unsaved change(s) »; empty without a change.
    pub summary: String,
    pub revealed: bool,
    pub can_save: bool,
    pub can_discard: bool,
}

/// A question asked before a draft is lost; `confirm` is the destructive answer.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EditorQuestion {
    pub title: String,
    pub body: String,
    pub cancel: String,
    pub confirm: String,
}

impl From<ev::Confirmation> for EditorQuestion {
    fn from(c: ev::Confirmation) -> Self {
        Self {
            title: c.title,
            body: c.body,
            cancel: c.cancel,
            confirm: c.confirm,
        }
    }
}

/// What the window shows again after a step of its readings, in order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum EditorUpdate {
    /// The GPO could not be read: in place of the tree.
    Failed { message: String, detail: String },
    /// The tree built again: its rows, the rows to unfold (the two parts, the parents of the
    /// node chosen), the node chosen.
    Tree {
        rows: Vec<EditorRow>,
        expand: Vec<String>,
        choose: Option<String>,
    },
    /// The banner of the editor; empty: hidden.
    Banner { text: String },
    /// The bar of the draft.
    Draft { draft: EditorDraft },
    /// The page of the node chosen is to be asked again.
    Page,
}

/// A row of the page of a folder of the editor (a part, an anchor): one of its children.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct EditorFolderRow {
    pub key: String,
    pub title: String,
    pub icon: EditorIcon,
}

/// What the row of a policy (or of a subcategory) shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PolicyRowKind {
    Folder,
    NotConfigured,
    Enabled,
    Disabled,
    /// Values the template does not expect.
    Undetermined,
}

impl PolicyRowKind {
    fn of(row: &Row) -> Self {
        if row.policy.is_none() {
            return Self::Folder;
        }
        match row.state {
            PolicyStateCore::NotConfigured => Self::NotConfigured,
            PolicyStateCore::Enabled => Self::Enabled,
            PolicyStateCore::Disabled => Self::Disabled,
            PolicyStateCore::Undetermined => Self::Undetermined,
        }
    }
}

/// A row of the list of policies; `index`: its rank, to give back to open it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyRow {
    pub index: u32,
    pub title: String,
    /// The state, and the path of the categories in « All Settings » or a search.
    pub subtitle: String,
    pub accessible: String,
    pub kind: PolicyRowKind,
    /// Changed in the draft, not saved yet.
    pub changed: bool,
}

/// A raw entry of a `Registry.pol`; `index`: its rank, to edit or remove it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RawEntryRow {
    pub index: u32,
    pub name: String,
    pub detail: String,
    pub editable: bool,
    /// Typed in the draft, not saved yet.
    pub typed: bool,
    /// Accessible name of its « remove » button.
    pub remove_label: String,
}

/// The raw entries of a part (« Registry (raw) », « Extra Registry Settings »).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RawEntriesView {
    pub title: String,
    pub description: String,
    /// The part can be written: entries can be added and removed.
    pub writable: bool,
    pub rows: Vec<RawEntryRow>,
    pub typed_tooltip: String,
    pub typed_description: String,
    pub remove_tooltip: String,
    pub empty_title: String,
    pub empty_subtitle: String,
}

/// What the page of the administrative templates shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum TemplatesContent {
    /// The central store is being read.
    Waiting {
        text: String,
    },
    /// No central store (absent or unreadable: the banner says why).
    Absent {
        title: String,
        text: String,
    },
    /// Subcategories and policies; `empty_*` when there is no row.
    List {
        rows: Vec<PolicyRow>,
        empty_title: String,
        empty_text: String,
    },
    Entries {
        entries: RawEntriesView,
    },
}

/// The page of the node chosen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum EditorPage {
    /// Nothing chosen, or nothing read.
    Empty,
    /// A node of the editor: its children.
    Folder {
        title: String,
        subtitle: String,
        rows: Vec<EditorFolderRow>,
    },
    /// A node of the administrative templates; `search_visible`: the search and the filter
    /// are offered.
    Templates {
        title: String,
        subtitle: String,
        search_visible: bool,
        content: TemplatesContent,
    },
    /// A page of the security settings (`gpo_editor_security.rs`).
    Security {
        title: String,
        subtitle: String,
        page: crate::gpo_editor_security::SecurityPageView,
    },
    /// The elements of a family of preferences (`gpo_editor_preferences.rs`).
    Preferences {
        title: String,
        subtitle: String,
        page: crate::gpo_editor_preferences::PreferencePageView,
    },
}

/// What a row of the list of policies opens.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum TemplateOpening {
    /// The node of a category, to choose in the tree.
    Category {
        key: String,
    },
    /// The sheet of a policy.
    Policy {
        sheet: Arc<PolicySheet>,
    },
    Nothing,
}

/// A raw entry removed in the draft: what to announce, and the draft.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RawEntryRemoved {
    pub text: String,
    pub draft: EditorDraft,
}

// --- The editor ----------------------------------------------------------------------------

/// What a job of the editor returns.
enum Event {
    Contents {
        generation: u64,
        read: Result<Contents, GpoError>,
    },
    Store(Result<Loading, LoadError>),
    Security(ReadOutcome),
    Netbios(Option<String>),
}

/// What the page shown lists, for the gestures that name a row by its rank.
#[derive(Debug, Default)]
enum Shown {
    #[default]
    Nothing,
    Policies(TemplateView, Vec<Row>),
    Entries(Part, Vec<Entry>),
}

#[derive(Debug, Default)]
pub(crate) struct State {
    pub(crate) model: EditorModel,
    pub(crate) templates: TemplatesModel,
    pub(crate) security: SecuritySession,
    pub(crate) preferences: pm::Section,
    /// The page of the family of preferences chosen (`gpo_editor_preferences.rs`).
    pub(crate) preference_page: Option<pm::Page>,
    /// The uid of the item to select at the next refresh of that page.
    pub(crate) preference_choose: Option<String>,
    /// The row chosen in that page.
    pub(crate) preference_chosen: Option<usize>,
    /// The key of the node chosen.
    chosen: Option<String>,
    shown: Shown,
}

impl State {
    pub(crate) fn modifications(&self) -> Vec<Modification> {
        let mut out = self.templates.modifications();
        out.extend(self.security.modifications());
        out.extend(self.preferences.modifications());
        out
    }

    pub(crate) fn chosen_node(&self) -> Option<EditorNode> {
        let key = self.chosen.as_deref()?;
        self.model.path_to(key).last().map(|n| (*n).clone())
    }
}

/// The content editor of a GPO (see the head of this file).
#[derive(uniffi::Object)]
pub struct GpoContentEditor {
    state: Mutex<State>,
    jobs: Jobs<Event>,
    pub(crate) connection: Arc<Connection>,
    /// The directory, for the search of the accounts and groups of the security settings.
    pub(crate) source: Arc<annuaire_core::source::DirectSource>,
    pub(crate) domain: String,
    pub(crate) read_only: bool,
    pub(crate) gpo: EditedGpoView,
}

impl std::fmt::Debug for GpoContentEditor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GpoContentEditor")
            .field("domain", &self.domain)
            .field("gpo", &self.gpo.name)
            .field("jobs", &self.jobs)
            .finish_non_exhaustive()
    }
}

impl GpoContentEditor {
    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    pub(crate) fn draft_of(&self, state: &State) -> EditorDraft {
        let draft = ev::draft_state(&state.modifications(), self.read_only);
        EditorDraft {
            summary: draft.summary,
            revealed: draft.revealed,
            can_save: draft.can_save,
            can_discard: draft.can_discard,
        }
    }

    fn banner(state: &State) -> EditorUpdate {
        let mut texts: Vec<String> = state.templates.banner().into_iter().collect();
        let passwords = state.preferences.passwords_alert();
        if !passwords.is_empty() {
            texts.push(passwords);
        }
        EditorUpdate::Banner {
            text: texts.join(" "),
        }
    }

    /// The tree built again from the nodes of the sections; the node chosen is kept if it is
    /// still there, else the administrative templates of the computer, else the first row.
    pub(crate) fn tree(state: &mut State) -> EditorUpdate {
        let by_part: Vec<(Part, AnchoredNodes)> = PARTS
            .into_iter()
            .map(|part| {
                let mut nodes = state.templates.nodes(part);
                nodes.extend(SecuritySession::nodes(part));
                nodes.extend(state.preferences.nodes(part));
                (part, nodes)
            })
            .collect();
        state.model.set_nodes(&by_part);
        let mut rows = Vec::new();
        rows_of(state.model.roots(), 0, &mut rows);
        let path_of = |key: &str| -> Vec<String> {
            state
                .model
                .path_to(key)
                .iter()
                .map(|n| n.key.clone())
                .collect()
        };
        let mut path = state.chosen.as_deref().map(path_of).unwrap_or_default();
        if path.is_empty() {
            path = path_of(&EditorModel::default_key());
        }
        let mut expand: Vec<String> = state.model.roots().iter().map(|n| n.key.clone()).collect();
        if let Some((_, parents)) = path.split_last() {
            expand.extend(parents.iter().cloned());
        }
        let choose = path
            .last()
            .cloned()
            .or_else(|| rows.first().map(|r| r.key.clone()));
        state.chosen.clone_from(&choose);
        EditorUpdate::Tree {
            rows,
            expand,
            choose,
        }
    }

    fn handle(&self, event: Event) -> Vec<EditorUpdate> {
        let mut state = self.state();
        match event {
            Event::Contents { generation, read } => {
                match state.model.loaded(generation, read, &self.domain) {
                    Loaded::Stale => Vec::new(),
                    Loaded::Failed { message, detail } => {
                        vec![EditorUpdate::Failed { message, detail }]
                    }
                    Loaded::Read => {
                        let contents = state.model.contents().clone();
                        let share = ev::contents_of(state.templates.files(), &contents);
                        if state.templates.load(&share) {
                            state.templates.store_reading();
                            let connection = self.connection.clone();
                            self.jobs.spawn(
                                "calinda gpo editor store",
                                move || Event::Store(tm::read_store(&connection)),
                                None,
                            );
                        }
                        let share = ev::contents_of(SecuritySession::files(), &contents);
                        let step = state.security.load(&share);
                        let (connection, dn) = (self.connection.clone(), self.gpo.dn.clone());
                        self.jobs.spawn(
                            "calinda gpo editor security",
                            move || Event::Security(step.run(&connection, &dn)),
                            None,
                        );
                        state
                            .preferences
                            .load(&ev::contents_of(pm::Section::files(), &contents));
                        if state.preferences.netbios().is_none() {
                            let connection = self.connection.clone();
                            self.jobs.spawn(
                                "calinda gpo editor netbios",
                                move || {
                                    Event::Netbios(
                                        annuaire_core::gpo_preferences::netbios_name(&connection)
                                            .ok(),
                                    )
                                },
                                Some(Event::Netbios(None)),
                            );
                        }
                        vec![
                            Self::tree(&mut state),
                            Self::banner(&state),
                            EditorUpdate::Draft {
                                draft: self.draft_of(&state),
                            },
                            EditorUpdate::Page,
                        ]
                    }
                }
            }
            Event::Store(read) => match state.templates.store_read(read, &self.domain) {
                StoreEffect::Rebuild => vec![
                    Self::tree(&mut state),
                    Self::banner(&state),
                    EditorUpdate::Page,
                ],
                StoreEffect::Refresh => vec![Self::banner(&state), EditorUpdate::Page],
            },
            Event::Security(outcome) => {
                if state.security.loaded(outcome) {
                    vec![
                        EditorUpdate::Draft {
                            draft: self.draft_of(&state),
                        },
                        EditorUpdate::Page,
                    ]
                } else {
                    Vec::new()
                }
            }
            Event::Netbios(read) => {
                state.preferences.set_netbios(read);
                Vec::new()
            }
        }
    }

    fn templates_page(
        &self,
        state: &mut State,
        view: &TemplateView,
        search: &str,
        configured: bool,
    ) -> (bool, TemplatesContent) {
        let page = state
            .templates
            .page(view, search, configured, self.read_only);
        let content = match page.content {
            PageContent::Waiting => {
                state.shown = Shown::Nothing;
                TemplatesContent::Waiting {
                    text: tr("Reading the administrative templates…"),
                }
            }
            PageContent::Absent => {
                state.shown = Shown::Nothing;
                TemplatesContent::Absent {
                    title: tr("No Central Store"),
                    text: tr(
                        "The SYSVOL has no Policies\\PolicyDefinitions folder: administrative templates cannot be shown. The GPO's registry content remains visible under “Registry (raw)”.",
                    ),
                }
            }
            PageContent::List(list) => {
                let rows = list
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(i, row)| PolicyRow {
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        title: row.title.clone(),
                        subtitle: row.subtitle.clone(),
                        accessible: row.accessible(),
                        kind: PolicyRowKind::of(row),
                        changed: row.changed,
                    })
                    .collect();
                let (empty_title, empty_text) = list
                    .empty
                    .map(|e| (e.title, e.description))
                    .unwrap_or_default();
                state.shown = Shown::Policies(view.clone(), list.rows);
                TemplatesContent::List {
                    rows,
                    empty_title,
                    empty_text,
                }
            }
            PageContent::Entries(entries) => {
                let rows = entries
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(i, row)| RawEntryRow {
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        name: row.name.clone(),
                        detail: row.detail.clone(),
                        editable: row.editable,
                        typed: row.typed,
                        remove_label: row.remove_label.clone(),
                    })
                    .collect();
                state.shown = Shown::Entries(
                    view.part,
                    entries.rows.into_iter().map(|r| r.entry).collect(),
                );
                TemplatesContent::Entries {
                    entries: RawEntriesView {
                        title: entries.title,
                        description: entries.description,
                        writable: entries.writable,
                        rows,
                        typed_tooltip: entries.typed_tooltip,
                        typed_description: entries.typed_description,
                        remove_tooltip: entries.remove_tooltip,
                        empty_title: entries.empty_title,
                        empty_subtitle: entries.empty_subtitle,
                    },
                }
            }
        };
        (page.search_visible, content)
    }

    fn shown_entry(state: &State, index: u32) -> Option<(Part, Entry)> {
        let Shown::Entries(part, entries) = &state.shown else {
            return None;
        };
        let entry = entries.get(usize::try_from(index).ok()?)?;
        Some((*part, entry.clone()))
    }
}

#[uniffi::export]
impl GpoContentEditor {
    /// The editor of `gpo`, on the write connection of the domain (the PDC emulator, as in
    /// the GTK editor). Nothing is read before `reload`.
    #[uniffi::constructor]
    pub fn new(domain: Arc<Domain>, gpo: EditedGpoView) -> Arc<Self> {
        let profile = &domain.write.profile;
        Arc::new(Self {
            state: Mutex::new(State::default()),
            jobs: Jobs::default(),
            connection: domain.write.connection.clone(),
            source: domain.source(),
            domain: profile.domain.clone(),
            read_only: profile.read_only,
            gpo,
        })
    }

    /// Title of the window: « Edit “NAME” ».
    pub fn title(&self) -> String {
        ev::editor_title(&ev::EditedGpo {
            dn: self.gpo.dn.clone(),
            guid: self.gpo.guid.clone(),
            name: self.gpo.name.clone(),
        })
    }

    pub fn gpo(&self) -> EditedGpoView {
        self.gpo.clone()
    }

    /// Reads every file of the sections again on the PDC emulator; the drafts are discarded
    /// once read. Then await `next` until None.
    pub fn reload(&self) {
        let mut state = self.state();
        let generation = state.model.begin_reload();
        let files = ev::files_to_read(
            state
                .templates
                .files()
                .into_iter()
                .chain(SecuritySession::files())
                .chain(pm::Section::files()),
        );
        let (connection, dn) = (self.connection.clone(), self.gpo.dn.clone());
        self.jobs.spawn(
            "calinda gpo editor read",
            move || Event::Contents {
                generation,
                read: ev::read_contents(&connection, &dn, &files),
            },
            None,
        );
    }

    /// What to show once the next job ends; None when no job runs. One caller at a time.
    pub async fn next(&self) -> Option<Vec<EditorUpdate>> {
        let event = self.jobs.next().await?;
        Some(self.handle(event))
    }

    /// The node of key `key` is chosen (None: none); gives its parents, to unfold. Then ask
    /// its page.
    pub fn choose(&self, key: Option<String>) -> Vec<String> {
        let mut state = self.state();
        let parents = key.as_deref().map_or_else(Vec::new, |key| {
            let path = state.model.path_to(key);
            path.iter()
                .take(path.len().saturating_sub(1))
                .map(|n| n.key.clone())
                .collect()
        });
        state.chosen = key;
        state.shown = Shown::Nothing;
        state.preference_page = None;
        state.preference_chosen = None;
        parents
    }

    /// The node chosen.
    pub fn chosen(&self) -> Option<String> {
        self.state().chosen.clone()
    }

    /// The page of the node chosen, with the text of the search (of the administrative
    /// templates, or the filter of the rights) and the « configured only » filter.
    pub fn page(&self, search: String, configured: bool) -> EditorPage {
        let mut state = self.state();
        let Some(node) = state.chosen_node() else {
            state.shown = Shown::Nothing;
            return EditorPage::Empty;
        };
        let (title, subtitle) = state.model.heading(&node);
        match &node.data {
            NodeData::Templates(view) => {
                let (search_visible, content) =
                    self.templates_page(&mut state, view, &search, configured);
                EditorPage::Templates {
                    title,
                    subtitle,
                    search_visible,
                    content,
                }
            }
            NodeData::Security(_) => {
                state.shown = Shown::Nothing;
                let page = self.security_page(&state, &node, &search);
                EditorPage::Security {
                    title,
                    subtitle,
                    page,
                }
            }
            NodeData::Preferences(part, family) => {
                state.shown = Shown::Nothing;
                let page = self.preference_page_of(&mut state, *part, *family);
                EditorPage::Preferences {
                    title,
                    subtitle,
                    page,
                }
            }
            NodeData::None => {
                state.shown = Shown::Nothing;
                EditorPage::Folder {
                    title,
                    subtitle,
                    rows: ev::folder_rows(&node)
                        .into_iter()
                        .map(|row| EditorFolderRow {
                            key: row.key,
                            title: row.title,
                            icon: EditorIcon::of(row.icon),
                        })
                        .collect(),
                }
            }
        }
    }

    /// The bar of the draft.
    pub fn draft(&self) -> EditorDraft {
        let state = self.state();
        self.draft_of(&state)
    }

    /// Every section drops its draft; the bar of the draft, then the page again.
    pub fn discard(&self) -> EditorDraft {
        let mut state = self.state();
        state.templates.discard();
        state.security.discard();
        state.preferences.discard();
        self.draft_of(&state)
    }

    /// Asked before reading again: None if there is no draft to lose.
    pub fn reload_question(&self) -> Option<EditorQuestion> {
        let state = self.state();
        (!state.modifications().is_empty()).then(|| ev::reload_confirmation().into())
    }

    /// The window is asked to close: None if it closes (the answers still to come are then
    /// dropped), else the question to ask first.
    pub fn close_question(&self) -> Option<EditorQuestion> {
        let mut state = self.state();
        let draft = !state.modifications().is_empty();
        if state.model.close(draft) {
            None
        } else {
            Some(ev::close_confirmation().into())
        }
    }

    /// The draft is given up: the window closes.
    pub fn close_anyway(&self) {
        let mut state = self.state();
        state.model.close_anyway();
        state.model.close(true);
    }

    /// Cmd+F on a page without a search: the node to choose (the administrative templates of
    /// the part of the node chosen).
    pub fn search_key(&self) -> String {
        let state = self.state();
        state.model.search_key(state.chosen.as_deref())
    }

    /// Cmd+S: the modifications of every section prepared in one changeset, on the PDC.
    /// Once written, `reload`.
    pub async fn prepare_save(&self) -> GpoPrepared {
        let modifications = self.state().modifications();
        let modifications = match ev::save(modifications, true) {
            ev::Save::Nothing => return GpoPrepared::Nothing,
            ev::Save::Refused(refusal) => {
                return GpoPrepared::Failed {
                    message: WriteMessage {
                        title: refusal.title,
                        text: refusal.message,
                        detail: String::new(),
                    },
                };
            }
            ev::Save::Prepare(modifications) => modifications,
        };
        let (connection, dn) = (self.connection.clone(), self.gpo.dn.clone());
        let domain = self.domain.clone();
        blocking("calinda gpo editor save", move || {
            match ev::prepare_write(&connection, &dn, &modifications) {
                Ok(changeset) => GpoPrepared::Proposal {
                    proposal: Proposal::changeset(changeset),
                    after: None,
                },
                Err(error) => {
                    let (title, text, detail) = ev::save_failure(&error, &domain);
                    GpoPrepared::Failed {
                        message: WriteMessage {
                            title,
                            text,
                            detail,
                        },
                    }
                }
            }
        })
        .await
    }

    /// Every node of the tree, one per line, indented, with its key (trials).
    pub fn tree_lines(&self) -> Vec<String> {
        fn walk(nodes: &[EditorNode], depth: usize, out: &mut Vec<String>) {
            for n in nodes {
                out.push(format!("{}{} [{}]", "  ".repeat(depth), n.title, n.key));
                walk(&n.children, depth + 1, out);
            }
        }
        let mut out = Vec::new();
        walk(self.state().model.roots(), 0, &mut out);
        out
    }

    /// The lines in clear of the draft, as the preview will say them (trials).
    pub fn draft_lines(&self) -> Vec<String> {
        self.state()
            .modifications()
            .iter()
            .flat_map(|m| m.lines.clone())
            .collect()
    }

    // --- Administrative templates ----------------------------------------------------------

    /// What the row `index` of the list shown opens.
    pub fn open_policy_row(&self, index: u32) -> TemplateOpening {
        let state = self.state();
        let Shown::Policies(view, rows) = &state.shown else {
            return TemplateOpening::Nothing;
        };
        let Some(row) = usize::try_from(index).ok().and_then(|i| rows.get(i)) else {
            return TemplateOpening::Nothing;
        };
        match state.templates.open(view, row, self.read_only) {
            Some(Opening::Category(key)) => TemplateOpening::Category { key },
            Some(Opening::Policy(form)) => TemplateOpening::Policy {
                sheet: Arc::new(PolicySheet { form: *form }),
            },
            None => TemplateOpening::Nothing,
        }
    }

    /// « Apply » of the sheet of a policy: the setting in the draft; None if the sheet
    /// refuses it (no state chosen, an option refused, the part cannot be written).
    pub fn apply_policy(
        &self,
        sheet: Arc<PolicySheet>,
        state: Option<PolicyState>,
        inputs: Vec<FieldValue>,
    ) -> Option<EditorDraft> {
        let inputs: Vec<FieldInput> = inputs.into_iter().map(FieldInput::from).collect();
        let setting = sheet
            .form
            .setting(state.map(PolicyStateCore::from), &inputs)?;
        let mut guard = self.state();
        guard
            .templates
            .set(sheet.form.part, &sheet.form.policy.ident, setting);
        Some(self.draft_of(&guard))
    }

    /// The dialog of a raw entry: a new one (`index` None, in the part of the page shown) or
    /// the entry `index` of the page shown; None if the dialog cannot reproduce it.
    pub fn raw_entry_dialog(&self, index: Option<u32>) -> Option<Arc<RawEntryDialog>> {
        let state = self.state();
        let (part, old) = match index {
            Some(index) => {
                let (part, entry) = Self::shown_entry(&state, index)?;
                (part, Some(entry))
            }
            None => {
                let part = match (&state.shown, state.chosen_node().map(|n| n.data)) {
                    (Shown::Entries(part, _), _) => *part,
                    (_, Some(NodeData::Templates(view))) => view.part,
                    _ => Part::Computer,
                };
                (part, None)
            }
        };
        let form = tv::raw_form(old.as_ref())?;
        let refusals = PARTS
            .into_iter()
            .map(|p| (p, state.templates.refusal(p, self.read_only)))
            .collect();
        Some(Arc::new(RawEntryDialog {
            part,
            old,
            form,
            refusals,
        }))
    }

    /// « Apply » of the dialog of a raw entry: the entry in the draft; None if refused.
    pub fn put_raw_entry(
        &self,
        dialog: Arc<RawEntryDialog>,
        input: RawEntryInput,
    ) -> Option<EditorDraft> {
        let (part, form) = dialog.form_of(&input);
        let refusal = dialog.refusal(part);
        if !tv::check_raw(&form, refusal.clone()).can_apply {
            return None;
        }
        let entry = tv::checked_entry(&form, refusal.as_deref())?;
        let mut state = self.state();
        state.templates.put(part, dialog.old.as_ref(), entry);
        Some(self.draft_of(&state))
    }

    /// The entry `index` of the page shown removed in the draft (Delete key, « remove »).
    pub fn remove_raw_entry(&self, index: u32) -> Option<RawEntryRemoved> {
        let mut state = self.state();
        let (part, entry) = Self::shown_entry(&state, index)?;
        if state.templates.refusal(part, self.read_only).is_some() {
            return None;
        }
        let text = tm::removed_text(part, &entry);
        state.templates.remove(part, &entry);
        Some(RawEntryRemoved {
            text,
            draft: self.draft_of(&state),
        })
    }
}

// --- The sheet of a policy -----------------------------------------------------------------

/// The three states a sheet offers; « values not expected » is no state to choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PolicyState {
    NotConfigured,
    Enabled,
    Disabled,
}

impl From<PolicyState> for PolicyStateCore {
    fn from(state: PolicyState) -> Self {
        match state {
            PolicyState::NotConfigured => Self::NotConfigured,
            PolicyState::Enabled => Self::Enabled,
            PolicyState::Disabled => Self::Disabled,
        }
    }
}

fn policy_state(state: PolicyStateCore) -> Option<PolicyState> {
    match state {
        PolicyStateCore::NotConfigured => Some(PolicyState::NotConfigured),
        PolicyStateCore::Enabled => Some(PolicyState::Enabled),
        PolicyStateCore::Disabled => Some(PolicyState::Disabled),
        PolicyStateCore::Undetermined => None,
    }
}

/// An integer of a template as Swift holds it (an `Int64`): a bound beyond is brought back.
fn clamp(n: i128) -> i64 {
    i64::try_from(n).unwrap_or(if n < 0 { i64::MIN } else { i64::MAX })
}

/// How an option is typed, with its starting value.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FieldView {
    Toggle {
        on: bool,
    },
    Number {
        minimum: i64,
        maximum: i64,
        step: i64,
        value: Option<i64>,
    },
    Text {
        text: String,
        suggestions: Vec<String>,
    },
    /// A choice in a list: the labels as shown, the rank selected.
    Choice {
        labels: Vec<String>,
        selected: Option<u32>,
    },
    /// One value per line; `hint` says which form.
    Lines {
        hint: String,
        text: String,
    },
}

impl From<&FieldKind> for FieldView {
    fn from(kind: &FieldKind) -> Self {
        match kind {
            FieldKind::Switch { active } => Self::Toggle { on: *active },
            FieldKind::Number {
                minimum,
                maximum,
                step,
                value,
            } => Self::Number {
                minimum: clamp(*minimum),
                maximum: clamp(*maximum),
                step: clamp(*step),
                value: value.map(clamp),
            },
            FieldKind::Text { text, suggestions } => Self::Text {
                text: text.clone(),
                suggestions: suggestions.clone(),
            },
            FieldKind::Choice { labels, selected } => Self::Choice {
                labels: labels.clone(),
                selected: selected.and_then(|s| u32::try_from(s).ok()),
            },
            FieldKind::Lines { hint, text, .. } => Self::Lines {
                hint: hint.clone(),
                text: text.clone(),
            },
        }
    }
}

/// What the group of the options shows, in order.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PolicyItem {
    /// A text of the presentation.
    Note { text: String },
    /// An option; its inputs go in the order of the fields.
    Field { title: String, field: FieldView },
}

/// What the control of an option holds, in the order of the fields of the sheet.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FieldValue {
    Toggle { on: bool },
    Number { value: i64 },
    Text { text: String },
    Choice { rank: Option<u32> },
    Lines { text: String },
}

impl From<FieldValue> for FieldInput {
    fn from(value: FieldValue) -> Self {
        match value {
            FieldValue::Toggle { on } => Self::Switch(on),
            FieldValue::Number { value } => Self::Number(i128::from(value)),
            FieldValue::Text { text } => Self::Text(text),
            FieldValue::Choice { rank } => Self::Choice(rank.and_then(|r| usize::try_from(r).ok())),
            FieldValue::Lines { text } => Self::Lines(text),
        }
    }
}

/// The sheet of a policy when it opens.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicySheetView {
    pub title: String,
    pub subtitle: String,
    /// Under the three states: the part, a warning, or why nothing can be applied.
    pub description: String,
    pub supported: String,
    pub registry: String,
    pub file: String,
    pub help: String,
    /// The state checked first; None: none (values not expected).
    pub state: Option<PolicyState>,
    pub has_options: bool,
    pub items: Vec<PolicyItem>,
    /// Why « Apply » is refused, if it is.
    pub refusal: Option<String>,
}

/// What the sheet shows for a state and inputs.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyCheckView {
    /// The options can be typed (the policy is enabled).
    pub options_sensitive: bool,
    /// The error of each field, in the order of the fields.
    pub errors: Vec<Option<String>>,
    /// The errors in one text under the options.
    pub description: Option<String>,
    pub can_apply: bool,
}

/// The sheet of a policy (`template_model::PolicyForm`).
#[derive(Debug, uniffi::Object)]
pub struct PolicySheet {
    form: PolicyForm,
}

#[uniffi::export]
impl PolicySheet {
    pub fn view(&self) -> PolicySheetView {
        let f = &self.form;
        PolicySheetView {
            title: f.title.clone(),
            subtitle: f.subtitle.clone(),
            description: f.description.clone(),
            supported: f.supported.clone(),
            registry: f.registry.clone(),
            file: f.file.clone(),
            help: f.help.clone(),
            state: policy_state(f.state),
            has_options: f.has_options(),
            items: f
                .items
                .iter()
                .map(|item| match item {
                    OptionItem::Static(text) => PolicyItem::Note { text: text.clone() },
                    OptionItem::Field(field) => PolicyItem::Field {
                        title: field.title.clone(),
                        field: FieldView::from(&field.kind),
                    },
                })
                .collect(),
            refusal: f.refusal.clone(),
        }
    }

    /// What the sheet shows for the state chosen (None: none) and the inputs of the options.
    pub fn check(&self, state: Option<PolicyState>, inputs: Vec<FieldValue>) -> PolicyCheckView {
        let inputs: Vec<FieldInput> = inputs.into_iter().map(FieldInput::from).collect();
        let check = self.form.check(state.map(PolicyStateCore::from), &inputs);
        PolicyCheckView {
            options_sensitive: check.options_sensitive,
            errors: check.errors,
            description: check.description,
            can_apply: check.can_apply,
        }
    }

    /// The identifier of the policy (trials).
    pub fn ident(&self) -> String {
        self.form.policy.ident.clone()
    }
}

// --- The dialog of a raw entry -------------------------------------------------------------

/// The dialog when it opens: its lists, and the entry to change (empty for a new one).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RawDialogStart {
    pub title: String,
    pub parts: Vec<String>,
    pub part_rank: u32,
    /// An entry of the file stays in its part.
    pub part_locked: bool,
    pub actions: Vec<String>,
    pub action_rank: u32,
    pub types: Vec<String>,
    pub type_rank: u32,
    pub key: String,
    pub name: String,
    pub data: String,
    pub decimal: bool,
}

/// What the controls of the dialog hold.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RawEntryInput {
    pub part_rank: u32,
    pub action_rank: u32,
    pub key: String,
    pub name: String,
    pub type_rank: u32,
    pub data: String,
    pub decimal: bool,
}

/// What the dialog shows for what is typed: the rows shown, the fields in error, the
/// message, « Apply ».
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RawCheckView {
    pub name_visible: bool,
    pub type_visible: bool,
    /// The data on one line.
    pub data_visible: bool,
    /// The data, one string per line.
    pub multiple_visible: bool,
    pub decimal_visible: bool,
    pub part_error: bool,
    pub key_error: bool,
    pub name_error: bool,
    pub data_error: bool,
    pub message: String,
    pub can_apply: bool,
}

/// The dialog of a raw entry of a `Registry.pol` (`template_views::RawForm`).
#[derive(Debug, uniffi::Object)]
pub struct RawEntryDialog {
    part: Part,
    old: Option<Entry>,
    form: RawForm,
    /// Why each part cannot be written, as at the opening.
    refusals: Vec<(Part, Option<String>)>,
}

fn rank<T: PartialEq>(list: &[T], value: &T) -> u32 {
    list.iter()
        .position(|x| x == value)
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(0)
}

fn usize_of(rank: u32) -> Option<usize> {
    usize::try_from(rank).ok()
}

impl RawEntryDialog {
    fn refusal(&self, part: Part) -> Option<String> {
        self.refusals
            .iter()
            .find(|(p, _)| *p == part)
            .and_then(|(_, r)| r.clone())
    }

    fn form_of(&self, input: &RawEntryInput) -> (Part, RawForm) {
        let part = if self.old.is_some() {
            self.part
        } else {
            tv::part_at(usize_of(input.part_rank))
        };
        let form = RawForm {
            action: tv::raw_action_at(usize_of(input.action_rank)),
            key: input.key.clone(),
            name: input.name.clone(),
            rtype: tv::raw_type_at(usize_of(input.type_rank)),
            data: input.data.clone(),
            decimal: input.decimal,
        };
        (part, form)
    }
}

#[uniffi::export]
impl RawEntryDialog {
    pub fn start(&self) -> RawDialogStart {
        let f = &self.form;
        RawDialogStart {
            title: if self.old.is_some() {
                tr("Edit the registry entry")
            } else {
                tr("Add a registry entry")
            },
            parts: vec![
                tr("Computer Configuration (HKLM)"),
                tr("User Configuration (HKCU)"),
            ],
            part_rank: rank(&tv::PARTS, &self.part),
            part_locked: self.old.is_some(),
            actions: vec![
                tr("Set the value"),
                tr("Delete the value"),
                tr("Delete all values of the key"),
            ],
            action_rank: rank(&tv::RAW_ACTIONS, &f.action),
            types: tv::RAW_TYPES
                .iter()
                .map(|t| format!("REG_{}", rp::type_name(*t)))
                .collect(),
            type_rank: rank(&tv::RAW_TYPES, &f.rtype),
            key: f.key.clone(),
            name: f.name.clone(),
            data: f.data.clone(),
            decimal: f.decimal,
        }
    }

    pub fn check(&self, input: RawEntryInput) -> RawCheckView {
        let (part, form) = self.form_of(&input);
        let layout = tv::raw_layout(&form);
        let check = tv::check_raw(&form, self.refusal(part));
        RawCheckView {
            name_visible: layout.name,
            type_visible: layout.rtype,
            data_visible: layout.data,
            multiple_visible: layout.multiple,
            decimal_visible: layout.decimal,
            part_error: check.errors.contains_key("partie"),
            key_error: check.errors.contains_key("cle"),
            name_error: check.errors.contains_key("nom"),
            data_error: check.errors.contains_key("donnees") || check.errors.contains_key("type"),
            message: check.message,
            can_apply: check.can_apply,
        }
    }

    /// « Decimal » switched: the integer typed written again in the other base.
    pub fn convert(&self, text: String, decimal: bool) -> String {
        tv::convert_integer(&text, decimal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icons_of_the_nodes() {
        assert_eq!(EditorIcon::of("computer-symbolic"), EditorIcon::Computer);
        assert_eq!(EditorIcon::of("printer-symbolic"), EditorIcon::Printer);
        assert_eq!(EditorIcon::of("anything else"), EditorIcon::Folder);
    }

    #[test]
    fn tree_without_anything_read() {
        let mut state = State::default();
        let EditorUpdate::Tree {
            rows,
            expand,
            choose,
        } = GpoContentEditor::tree(&mut state)
        else {
            panic!("a tree");
        };
        // The two parts, unfolded; the administrative templates of the computer chosen.
        assert_eq!(
            rows.first().map(|r| r.key.as_str()),
            Some("partie:ordinateur")
        );
        assert!(expand.contains(&"partie:ordinateur".to_owned()));
        assert!(expand.contains(&"partie:utilisateur".to_owned()));
        assert_eq!(choose.as_deref(), Some("ancre:ordinateur:modeles"));
        assert!(expand.contains(&"ancre:ordinateur:strategies".to_owned()));
        // The raw registry is there without a store; the security settings of the computer.
        assert!(rows.iter().any(|r| r.key == "admx:ordinateur:brut"));
        assert!(rows.iter().any(|r| r.key == "secu:mot-de-passe"));
        assert!(
            rows.iter()
                .all(|r| !r.key.starts_with("secu:") || r.depth >= 3)
        );
        // A node chosen that is gone: back to the templates of the computer.
        state.chosen = Some("absent".into());
        let EditorUpdate::Tree { choose, .. } = GpoContentEditor::tree(&mut state) else {
            panic!("a tree");
        };
        assert_eq!(choose.as_deref(), Some("ancre:ordinateur:modeles"));
    }

    #[test]
    fn numbers_brought_back_to_int64() {
        assert_eq!(clamp(5), 5);
        assert_eq!(clamp(i128::from(u64::MAX)), i64::MAX);
        assert_eq!(clamp(-(i128::from(u64::MAX))), i64::MIN);
    }

    #[test]
    fn raw_dialog_of_a_new_entry() {
        let dialog = RawEntryDialog {
            part: Part::User,
            old: None,
            form: RawForm::default(),
            refusals: vec![
                (Part::Computer, None),
                (Part::User, Some("Read-only profile.".into())),
            ],
        };
        let start = dialog.start();
        assert_eq!(start.part_rank, 1);
        assert!(!start.part_locked);
        assert_eq!(start.types.first().map(String::as_str), Some("REG_SZ"));
        let mut input = RawEntryInput {
            part_rank: 1,
            action_rank: 0,
            key: "Software\\Calinda".into(),
            name: "Essai".into(),
            type_rank: 2,
            data: "12".into(),
            decimal: true,
        };
        // The user part is refused: « Apply » too.
        let check = dialog.check(input.clone());
        assert!(check.part_error && !check.can_apply && check.decimal_visible);
        input.part_rank = 0;
        let check = dialog.check(input.clone());
        assert!(check.can_apply, "{check:?}");
        input.key = "HKLM\\Software".into();
        assert!(dialog.check(input).key_error);
        assert_eq!(dialog.convert("255".into(), false), "FF");
    }
}
