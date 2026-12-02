// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The « Administrative Templates » section of the GPO editor without its widgets (J7.3,
//! `annuaire.ui.editeur_modeles`): what the section has read (the `Registry.pol` of each part,
//! the central store), its draft (settings of policies, raw entries added, changed or removed),
//! what its page shows for a node, and the sheet of a policy.
//!
//! An interface owns a [`TemplatesModel`] and drives it as the editor drives a section: the
//! files to read, the loading from their contents, the nodes, the modifications, the discard.
//! Reading the central store is the one blocking step ([`read_store`]): the interface runs it
//! off its main thread and gives the result back ([`TemplatesModel::store_read`]). A sheet
//! « Apply » gives a [`Setting`] ([`PolicyForm::setting`]) that the interface puts in the draft
//! ([`TemplatesModel::set`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use annuaire_codecs::registry_pol::{self as rp, Entry};
use annuaire_core::admx::{
    self as admx, Control, ControlKind, Element, ElementKind, Policy, Store,
};
use annuaire_core::admx_store::{self, LoadError, Loading};
use annuaire_core::connection::Connection;
use annuaire_core::gpo::Part;
use annuaire_core::gpo_content as gc;
use annuaire_core::gpo_write::GpoError;
use annuaire_core::policies::{
    self as pol, Footprint, OptionValue, Options, Registry, Setting, State,
};

use crate::errors;
use crate::gpo_editor_views::{
    Anchor, ContentFile, EditorNode, Modification, part_label, part_value,
};
use crate::i18n::{fill, tr, tr_ctx};
use crate::template_views::{self as tv, Addition, Row, States, TemplateView, ViewKind};

const PARTS: [Part; 2] = tv::PARTS;

// --- The section --------------------------------------------------------------------------

/// What the section knows of the store: not read yet, being read, read (`None`: no central
/// store on this DC), unreadable.
#[derive(Debug, Clone)]
pub enum StoreState {
    NotRead,
    Reading,
    Read(Option<Arc<Store>>),
    Error(String),
}

/// What the interface does once the reading of the store has come back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreEffect {
    /// The store is there: the banner, then the tree of the editor is built again.
    Rebuild,
    /// The store is unreadable: the banner, then the page is shown again.
    Refresh,
}

/// The central store read on the SYSVOL of the DC of the connection, in the languages of the
/// user. Blocking: to run off the main thread; the result goes to
/// [`TemplatesModel::store_read`].
pub fn read_store(connection: &Connection) -> Result<Loading, LoadError> {
    let preferred = admx::preferred_languages(&|n| std::env::var(n).ok());
    admx_store::load(connection, &preferred)
}

/// Administrative templates: the `Registry.pol` of each part and the central store
/// (`SectionModeles`), without the widgets.
#[derive(Debug)]
pub struct TemplatesModel {
    store: StoreState,
    entries: HashMap<Part, Vec<Entry>>,
    unreadable: HashMap<Part, String>,
    states: HashMap<Part, States>,
    removals: HashMap<Part, Vec<Entry>>,
    additions: HashMap<Part, Vec<Addition>>,
    known: HashMap<Part, Footprint>,
}

impl Default for TemplatesModel {
    fn default() -> Self {
        Self::new()
    }
}

impl TemplatesModel {
    pub fn new() -> Self {
        Self {
            store: StoreState::NotRead,
            entries: HashMap::new(),
            unreadable: HashMap::new(),
            states: HashMap::new(),
            removals: HashMap::new(),
            additions: HashMap::new(),
            known: HashMap::new(),
        }
    }

    pub fn store_state(&self) -> &StoreState {
        &self.store
    }

    pub fn store(&self) -> Option<Arc<Store>> {
        match &self.store {
            StoreState::Read(store) => store.clone(),
            _ => None,
        }
    }

    pub fn states(&self, part: Part) -> States {
        self.states.get(&part).cloned().unwrap_or_default()
    }

    // --- Draft --------------------------------------------------------------------------

    /// Takes a removal of a raw entry of the Registry.pol (« Extra Registry Settings » and
    /// « Registry (raw) »), put in the draft. An entry typed and not written yet leaves the
    /// draft; the one of the file it changed is removed (`retirer`).
    pub fn remove(&mut self, part: Part, entry: &Entry) {
        let additions = self.additions.entry(part).or_default();
        let addition = additions
            .iter()
            .position(|a| &a.1 == entry)
            .map(|i| additions.remove(i));
        let of_file = match addition {
            Some((old, _)) => old,
            None => Some(entry.clone()),
        };
        if let Some(e) = of_file {
            let removals = self.removals.entry(part).or_default();
            if !removals.contains(&e) {
                removals.push(e);
            }
        }
    }

    /// Raw entry added (`old` `None`) or changed, put in the draft. An entry already typed is
    /// replaced in the draft, which keeps the entry of the file it changed (`poser`).
    pub fn put(&mut self, part: Part, old: Option<&Entry>, new: Entry) {
        let additions = self.additions.entry(part).or_default();
        match old.and_then(|o| additions.iter_mut().find(|a| &a.1 == o)) {
            Some(slot) => slot.1 = new,
            None => additions.push((old.cloned(), new)),
        }
    }

    /// The entry comes from the draft (typed, not written yet) (`saisie`).
    pub fn typed(&self, part: Part, entry: &Entry) -> bool {
        self.additions
            .get(&part)
            .is_some_and(|a| a.iter().any(|x| &x.1 == entry))
    }

    /// The entries of the file as the draft of the raw registry will leave them (`brutes`).
    pub fn raw_entries(&self, part: Part) -> Vec<Entry> {
        tv::apply_raw(
            self.entries.get(&part).map_or(&[][..], Vec::as_slice),
            self.removals.get(&part).map_or(&[][..], Vec::as_slice),
            self.additions.get(&part).map_or(&[][..], Vec::as_slice),
        )
    }

    /// Puts a setting in the draft (or takes it out if it comes back to what is read)
    /// (`regler`).
    pub fn set(&mut self, part: Part, policy: &str, setting: Setting) {
        self.states.entry(part).or_default().set(policy, setting);
    }

    /// Reason to refuse a change of this part, else `None` (`modifiable`). `read_only`: the
    /// profile of the connection is read-only.
    pub fn refusal(&self, part: Part, read_only: bool) -> Option<String> {
        if let Some(error) = self.unreadable.get(&part) {
            return Some(fill(
                &tr(
                    "The Registry.pol of this part is unreadable ({erreur}): nothing will be written to it.",
                ),
                &[("erreur", error)],
            ));
        }
        if read_only {
            return Some(tr("Read-only profile."));
        }
        None
    }

    // --- Store and states ---------------------------------------------------------------

    /// The reading of the store starts ([`read_store`], off the main thread).
    pub fn store_reading(&mut self) {
        self.store = StoreState::Reading;
    }

    /// The reading of the store has come back: the store and the states of the policies it
    /// describes, or the message of the failure (`domain`: the domain of the profile, for the
    /// message).
    pub fn store_read(&mut self, read: Result<Loading, LoadError>, domain: &str) -> StoreEffect {
        match read {
            Ok(loading) => {
                self.store = StoreState::Read(loading.store.map(Arc::new));
                self.compute();
                StoreEffect::Rebuild
            }
            Err(error) => {
                let message = match error {
                    LoadError::Failure(f) => errors::failure_problem(&f, domain).message,
                    LoadError::Sysvol(e) => errors::sysvol_problem(&e, "").1.message,
                };
                self.store = StoreState::Error(message);
                StoreEffect::Refresh
            }
        }
    }

    /// States read of the policies configured, and what the templates know (`_calculer`).
    fn compute(&mut self) {
        let Some(store) = self.store() else { return };
        for part in PARTS {
            let class = tv::class_of(part);
            self.known
                .entry(part)
                .or_insert_with(|| pol::store_footprint(&store, class));
            let entries = self.entries.get(&part).cloned().unwrap_or_default();
            let registry = Registry::new(&entries);
            let read: HashMap<String, Setting> = pol::configured(&store, class, &entries)
                .into_iter()
                .filter_map(|ident| {
                    let p = store.policy(&ident)?;
                    Some((ident, pol::read_setting(p, &registry)))
                })
                .collect();
            self.states.entry(part).or_default().read = read;
        }
    }

    pub fn extra(&self, part: Part) -> Vec<Entry> {
        let Some(known) = self.known.get(&part) else {
            return Vec::new();
        };
        pol::extra(known, &self.raw_entries(part))
    }

    /// The text of the banner of the editor: store unreadable, absent or with problems,
    /// unreadable `Registry.pol`; `None` if there is nothing to say.
    pub fn banner(&self) -> Option<String> {
        let mut texts = Vec::new();
        match &self.store {
            StoreState::Error(e) => texts.push(fill(
                &tr("Unreadable administrative templates: {erreur}"),
                &[("erreur", e)],
            )),
            StoreState::Read(None) => {
                texts.push(tr(
                    "No central store of templates: only the raw registry is shown.",
                ));
            }
            StoreState::Read(Some(store)) if !store.errors.is_empty() => texts.push(fill(
                &tr("{n} problem(s) in the central store (files skipped or without texts)."),
                &[("n", &store.errors.len().to_string())],
            )),
            _ => {}
        }
        for part in PARTS {
            if let Some(error) = self.unreadable.get(&part) {
                texts.push(fill(
                    &tr("{partie}: unreadable Registry.pol ({erreur})."),
                    &[("partie", &part_label(part)), ("erreur", error)],
                ));
            }
        }
        let text = texts.join(" ");
        (!text.is_empty()).then_some(text)
    }

    // --- As a section of the editor -----------------------------------------------------

    /// The files the section reads: the `Registry.pol` of each part.
    pub fn files(&self) -> Vec<ContentFile> {
        PARTS
            .iter()
            .map(|p| ContentFile::new(*p, gc::REGISTRY_POL))
            .collect()
    }

    /// Takes the contents read by the editor: the entries of each part (an unreadable file is
    /// remembered and blocks the writing of its part), an empty draft, and the states if the
    /// store is there. True if the store has not been read yet: the interface starts its
    /// reading ([`Self::store_reading`], [`read_store`], [`Self::store_read`]).
    pub fn load(&mut self, contents: &HashMap<ContentFile, Option<Vec<u8>>>) -> bool {
        self.unreadable.clear();
        for part in PARTS {
            let raw = contents
                .get(&ContentFile::new(part, gc::REGISTRY_POL))
                .cloned()
                .flatten();
            let entries = match raw.as_deref() {
                Some(bytes) if !bytes.is_empty() => match rp::read(bytes) {
                    Ok(e) => e,
                    Err(e) => {
                        self.unreadable
                            .insert(part, crate::codec_texts::codec_message(&e.to_string()));
                        Vec::new()
                    }
                },
                _ => Vec::new(),
            };
            self.entries.insert(part, entries);
            self.states.insert(part, States::default());
            self.removals.insert(part, Vec::new());
            self.additions.insert(part, Vec::new());
        }
        let read_store = matches!(self.store, StoreState::NotRead);
        if self.store().is_some() {
            self.compute();
        }
        read_store
    }

    pub fn nodes(&self, part: Part) -> Vec<(Anchor, Vec<EditorNode>)> {
        let store = self.store();
        tv::nodes(store.as_deref(), part, !self.extra(part).is_empty())
    }

    pub fn modifications(&self) -> Vec<Modification> {
        let store = self.store();
        let mut out = Vec::new();
        for part in PARTS {
            let draft: Vec<(String, Setting)> = if store.is_some() {
                self.states
                    .get(&part)
                    .map(|s| s.draft.clone())
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let removals = self.removals.get(&part).cloned().unwrap_or_default();
            let additions = self.additions.get(&part).cloned().unwrap_or_default();
            if draft.is_empty() && removals.is_empty() && additions.is_empty() {
                continue;
            }
            let mut lines: Vec<String> = Vec::new();
            if let Some(store) = &store {
                lines.extend(draft.iter().filter_map(|(ident, setting)| {
                    store
                        .policy(ident)
                        .map(|p| tv::preview_line(p, part, setting))
                }));
            }
            lines.extend(removals.iter().map(|e| tv::removal_line(part, e)));
            lines.extend(
                additions
                    .iter()
                    .map(|(old, new)| tv::addition_line(part, old.as_ref(), new)),
            );
            let store = store.clone();
            out.push(Modification {
                file: ContentFile::new(part, gc::REGISTRY_POL),
                modify: Arc::new(move |raw: Option<&[u8]>| {
                    let current = match raw {
                        Some(bytes) if !bytes.is_empty() => {
                            rp::read(bytes).map_err(|e| GpoError::Invalid(e.to_string()))?
                        }
                        _ => Vec::new(),
                    };
                    let before = tv::apply_raw(&current, &removals, &additions);
                    let after = match &store {
                        Some(store) => tv::apply_settings(&before, store, &draft),
                        None => before,
                    };
                    rp::encode(&after)
                        .map(Some)
                        .map_err(|e| GpoError::Invalid(e.to_string()))
                }),
                extension: Some(gc::registry_extension(part)),
                lines,
                remove_extensions: Vec::new(),
            });
        }
        out
    }

    pub fn discard(&mut self) {
        for s in self.states.values_mut() {
            s.draft.clear();
        }
        for r in self.removals.values_mut() {
            r.clear();
        }
        for a in self.additions.values_mut() {
            a.clear();
        }
    }

    // --- The page -----------------------------------------------------------------------

    /// What the page shows for the node `view`, with the text of the search and the
    /// « configured only » filter (`read_only`: as for [`Self::refusal`]).
    pub fn page(
        &self,
        view: &TemplateView,
        search: &str,
        configured: bool,
        read_only: bool,
    ) -> Page {
        let store = self.store();
        let in_list = matches!(
            view.kind,
            ViewKind::Root | ViewKind::Category | ViewKind::All
        );
        let search_visible = in_list && store.is_some();
        let content = match view.kind {
            ViewKind::Raw => PageContent::Entries(self.entries_content(
                view.part,
                tr("All entries of Registry.pol"),
                tr("The file as it is, in its order, including what policies write."),
                &self.raw_entries(view.part),
                read_only,
            )),
            ViewKind::Extra => PageContent::Entries(self.entries_content(
                view.part,
                tr("Extra Registry Settings"),
                tr(
                    "Registry.pol entries that no administrative template of the central store describes. They are kept as they are on every write.",
                ),
                &self.extra(view.part),
                read_only,
            )),
            _ => match store {
                None => {
                    if matches!(self.store, StoreState::Reading | StoreState::NotRead) {
                        PageContent::Waiting
                    } else {
                        PageContent::Absent
                    }
                }
                Some(store) => {
                    let rows = tv::rows(
                        &store,
                        view.part,
                        view,
                        &self.states(view.part),
                        search,
                        configured,
                    );
                    let empty = rows.is_empty().then(|| empty_list(search, configured));
                    PageContent::List(ListContent { rows, empty })
                }
            },
        };
        Page {
            search_visible,
            content,
        }
    }

    fn entries_content(
        &self,
        part: Part,
        title: String,
        description: String,
        entries: &[Entry],
        read_only: bool,
    ) -> EntriesContent {
        let writable = self.refusal(part, read_only).is_none();
        let rows = entries
            .iter()
            .map(|entry| {
                let (name, detail) = tv::raw_row(part, entry);
                EntryRow {
                    editable: writable && tv::raw_form(Some(entry)).is_some(),
                    typed: self.typed(part, entry),
                    remove_label: fill(&tr("Remove the entry {nom}"), &[("nom", &name)]),
                    entry: entry.clone(),
                    name,
                    detail,
                }
            })
            .collect();
        EntriesContent {
            title,
            description,
            writable,
            rows,
            typed_tooltip: tr("Changed, not saved yet"),
            typed_description: tr_ctx("feminine", "Changed, not saved yet"),
            remove_tooltip: tr("Remove this entry from Registry.pol"),
            empty_title: tr("No entry"),
            empty_subtitle: tr("The file is missing or empty."),
        }
    }

    /// What a row of the list opens: the node of its category, or the sheet of its policy
    /// (`None`: the policy is not in the store any more).
    pub fn open(&self, view: &TemplateView, row: &Row, read_only: bool) -> Option<Opening> {
        if let Some(category) = &row.category {
            return Some(Opening::Category(format!(
                "{}:{}:{category}",
                tv::SECTION,
                part_value(view.part)
            )));
        }
        let ident = row.policy.as_ref()?;
        let store = self.store()?;
        let policy = store.policy(ident)?;
        Some(Opening::Policy(Box::new(PolicyForm::new(
            policy,
            view.part,
            &self.states(view.part).setting(ident),
            Some(&store),
            self.refusal(view.part, read_only),
        ))))
    }
}

/// What the page shows for a node: the search bar or not, and its content.
#[derive(Debug, Clone)]
pub struct Page {
    pub search_visible: bool,
    pub content: PageContent,
}

#[derive(Debug, Clone)]
pub enum PageContent {
    /// Raw entries (« Registry (raw) », « Extra Registry Settings »).
    Entries(EntriesContent),
    /// The store is not read yet.
    Waiting,
    /// No store (absent or unreadable): the banner says why.
    Absent,
    /// Subcategories and policies.
    List(ListContent),
}

/// The list of policies; `empty`: what to say when it has no row.
#[derive(Debug, Clone)]
pub struct ListContent {
    pub rows: Vec<Row>,
    pub empty: Option<EmptyList>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmptyList {
    pub title: String,
    pub description: String,
}

fn empty_list(search: &str, configured: bool) -> EmptyList {
    let text = search.trim();
    let description = if !text.is_empty() {
        fill(&tr("Nothing matches “{texte}”."), &[("texte", text)])
    } else if configured {
        tr("No setting configured here.")
    } else {
        tr("This folder is empty.")
    };
    EmptyList {
        title: tr("No Policy"),
        description,
    }
}

/// The rank, in the new rows, of the policy that was selected (`None`: it is not there any
/// more, or a folder was selected).
pub fn rank_of(rows: &[Row], policy: Option<&str>) -> Option<usize> {
    let policy = policy?;
    rows.iter()
        .position(|r| r.policy.as_deref() == Some(policy))
}

/// A raw entry in its list. `editable`: the dialog can reproduce it and the part can be
/// written; `typed`: it comes from the draft; `remove_label`: accessible name of its
/// « remove » button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRow {
    pub entry: Entry,
    pub name: String,
    pub detail: String,
    pub editable: bool,
    pub typed: bool,
    pub remove_label: String,
}

/// The raw entries of a part: title and description of the group, rows, whether the part can
/// be written (addition, removal), and the texts every row shares (mark of a typed entry,
/// tooltip of « remove », row shown when there is no entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntriesContent {
    pub title: String,
    pub description: String,
    pub writable: bool,
    pub rows: Vec<EntryRow>,
    pub typed_tooltip: String,
    pub typed_description: String,
    pub remove_tooltip: String,
    pub empty_title: String,
    pub empty_subtitle: String,
}

/// What is announced after the Delete key on a raw entry.
pub fn removed_text(part: Part, entry: &Entry) -> String {
    let (name, _) = tv::raw_row(part, entry);
    fill(
        &tr("Entry {nom} removed in the draft (Ctrl+S saves)."),
        &[("nom", &name)],
    )
}

/// What a row of the list opens.
#[derive(Debug, Clone)]
pub enum Opening {
    /// The key of the node of the category, to choose in the tree of the editor.
    Category(String),
    /// The sheet of the policy.
    Policy(Box<PolicyForm>),
}

// --- Sheet of a policy --------------------------------------------------------------------

/// How an option is typed, with its starting value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKind {
    /// A boolean.
    Switch { active: bool },
    /// An integer between `minimum` and `maximum`; `value` `None`: nothing to show first.
    Number {
        minimum: i128,
        maximum: i128,
        step: i128,
        value: Option<i128>,
    },
    /// A text, with suggestions if the template has some.
    Text {
        text: String,
        suggestions: Vec<String>,
    },
    /// A choice in a list: the labels as shown (sorted unless the template says not to) and
    /// the rank selected (`None`: none).
    Choice {
        labels: Vec<String>,
        selected: Option<usize>,
    },
    /// One value per line (`explicit`: one « name = value » per line); `hint` says which.
    Lines {
        explicit: bool,
        hint: String,
        text: String,
    },
}

/// An option in the sheet (`_Champ`): its element, its title, how it is typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionField {
    pub element: Element,
    pub title: String,
    pub kind: FieldKind,
    /// Rank in the choices of the element of each label shown (`Choice`).
    order: Vec<usize>,
}

impl OptionField {
    fn new(
        e: &Element,
        value: Option<OptionValue>,
        label: &str,
        control: Option<&Control>,
    ) -> Self {
        let trimmed = label.trim_end_matches([' ', ':']);
        let title = if trimmed.is_empty() { &e.id } else { trimmed }.to_owned();
        let mut order = Vec::new();
        let kind = match e.kind {
            ElementKind::Boolean => FieldKind::Switch {
                active: matches!(value, Some(OptionValue::Bool(true))),
            },
            ElementKind::Decimal | ElementKind::Long => FieldKind::Number {
                minimum: e.minimum,
                maximum: e.maximum,
                step: control.map_or(1, |c| c.step).max(1),
                value: match value {
                    Some(OptionValue::Int(n)) => Some(n),
                    _ => None,
                },
            },
            ElementKind::Text => FieldKind::Text {
                text: match &value {
                    Some(OptionValue::Text(t)) => t.clone(),
                    Some(OptionValue::Int(n)) => n.to_string(),
                    _ => String::new(),
                },
                suggestions: control.map(|c| c.suggestions.clone()).unwrap_or_default(),
            },
            ElementKind::Enum => {
                order = (0..e.choices.len()).collect();
                if control.is_none_or(|c| c.sort) {
                    order.sort_by_cached_key(|&i| e.choices.get(i).map(|c| admx::fold(&c.label)));
                }
                let labels = order
                    .iter()
                    .filter_map(|&i| e.choices.get(i).map(|c| c.label.clone()))
                    .collect();
                let selected = match value {
                    Some(OptionValue::Int(i)) => usize::try_from(i)
                        .ok()
                        .and_then(|i| order.iter().position(|&o| o == i)),
                    _ => None,
                };
                FieldKind::Choice { labels, selected }
            }
            ElementKind::List | ElementKind::MultiText => {
                // One value per line.
                let explicit = e.kind == ElementKind::List && e.explicit;
                FieldKind::Lines {
                    explicit,
                    hint: if explicit {
                        tr("One “name = value” line per entry")
                    } else {
                        tr("One value per line")
                    },
                    text: match &value {
                        Some(OptionValue::Pairs(p)) => p
                            .iter()
                            .map(|(n, v)| format!("{n} = {v}"))
                            .collect::<Vec<_>>()
                            .join("\n"),
                        Some(OptionValue::Texts(t)) => t.join("\n"),
                        _ => String::new(),
                    },
                }
            }
        };
        Self {
            element: e.clone(),
            title,
            kind,
            order,
        }
    }

    /// The value of the option from what its control holds; `None` when nothing is chosen in a
    /// list (or when the input is not that of this kind of field).
    pub fn value(&self, input: &FieldInput) -> Option<OptionValue> {
        match (&self.kind, input) {
            (FieldKind::Switch { .. }, FieldInput::Switch(active)) => {
                Some(OptionValue::Bool(*active))
            }
            (FieldKind::Number { .. }, FieldInput::Number(n)) => Some(OptionValue::Int(*n)),
            (FieldKind::Text { .. }, FieldInput::Text(text)) => {
                Some(OptionValue::Text(text.clone()))
            }
            (FieldKind::Choice { .. }, FieldInput::Choice(rank)) => self
                .order
                .get((*rank)?)
                .and_then(|&o| i128::try_from(o).ok())
                .map(OptionValue::Int),
            (FieldKind::Lines { explicit, .. }, FieldInput::Lines(text)) => {
                let lines = text_lines(text);
                Some(if *explicit {
                    OptionValue::Pairs(
                        lines
                            .iter()
                            .map(|l| {
                                let (n, v) = l.split_once('=').unwrap_or((l, ""));
                                (n.trim().to_owned(), v.trim().to_owned())
                            })
                            .collect(),
                    )
                } else {
                    OptionValue::Texts(lines.iter().map(|l| l.trim().to_owned()).collect())
                })
            }
            _ => None,
        }
    }
}

fn text_lines(text: &str) -> Vec<&str> {
    text.split('\n').filter(|l| !l.trim().is_empty()).collect()
}

/// What the control of an option holds, read by the interface when it checks or applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldInput {
    Switch(bool),
    Number(i128),
    Text(String),
    /// Rank selected in the labels shown; `None`: none.
    Choice(Option<usize>),
    /// The whole text typed.
    Lines(String),
}

/// What the group of the options shows, in order: a text of the presentation, or an option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptionItem {
    Static(String),
    Field(Box<OptionField>),
}

/// The sheet of a policy when it opens: its texts, the state to check first, its options.
/// The interface keeps the state chosen and the inputs of the options in its controls, and
/// asks at each change what to show ([`Self::check`]), then on « Apply » what to put in the
/// draft ([`Self::setting`]).
#[derive(Debug, Clone)]
pub struct PolicyForm {
    pub policy: Policy,
    pub part: Part,
    /// Title of the sheet: the label of the policy.
    pub title: String,
    /// The path of the categories, else the part.
    pub subtitle: String,
    /// Under the three states: the part, a warning on values the template does not expect, or
    /// the reason nothing can be applied.
    pub description: String,
    pub supported: String,
    pub registry: String,
    pub file: String,
    pub help: String,
    /// The state at the opening. `Undetermined`: none of the three states is checked.
    pub state: State,
    pub items: Vec<OptionItem>,
    /// Reason « Apply » is refused, else `None`.
    pub refusal: Option<String>,
}

/// What the sheet shows for a state and inputs: whether the options can be typed, the error
/// of each option (in the order of [`PolicyForm::fields`]), the errors in one text under the
/// options, whether « Apply » is offered. `valid`: no option is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCheck {
    pub options_sensitive: bool,
    pub errors: Vec<Option<String>>,
    pub description: Option<String>,
    pub can_apply: bool,
    pub valid: bool,
}

impl PolicyForm {
    pub fn new(
        policy: &Policy,
        part: Part,
        setting: &Setting,
        store: Option<&Store>,
        refusal: Option<String>,
    ) -> Self {
        let path: Vec<String> = store
            .map(|s| {
                s.path(policy.category.as_deref())
                    .iter()
                    .map(|c| c.label.clone())
                    .collect()
            })
            .unwrap_or_default();
        let subtitle = if path.is_empty() {
            part_label(part)
        } else {
            path.join(" › ")
        };
        let mut description = part_label(part);
        if setting.state == State::Undetermined {
            description = tr(
                "The Registry.pol sets values of this policy that its template does not expect. Choosing a state replaces them.",
            );
        }
        if let Some(r) = &refusal {
            description.clone_from(r);
        }
        let key = format!("{}\\{}", tv::hive(part), policy.key);
        let mut options = if setting.state == State::Enabled {
            setting.options.clone()
        } else {
            pol::default_options(policy)
        };
        if setting.state == State::Enabled {
            // An option the file does not say takes the value proposed by default.
            for (k, v) in pol::default_options(policy) {
                if options.get(&k).cloned().flatten().is_none() {
                    options.insert(k, v);
                }
            }
        }
        Self {
            policy: policy.clone(),
            part,
            title: policy.label.clone(),
            subtitle,
            description,
            supported: if policy.supported.is_empty() {
                tr("(not specified)")
            } else {
                policy.supported.clone()
            },
            registry: if policy.value_name.is_empty() {
                key
            } else {
                format!("{key}\\{}", policy.value_name)
            },
            file: format!("{} · {}", policy.file, policy.name),
            help: if policy.explain.is_empty() {
                tr("No explanation in the template.")
            } else {
                policy.explain.clone()
            },
            state: setting.state,
            items: Self::build_items(policy, &options),
            refusal,
        }
    }

    fn build_items(s: &Policy, options: &Options) -> Vec<OptionItem> {
        let mut items = Vec::new();
        let mut seen = Vec::new();
        for control in &s.presentation {
            if control.kind == ControlKind::Static {
                items.push(OptionItem::Static(control.label.clone()));
                continue;
            }
            let Some(element) = s.element(&control.ref_id) else {
                continue;
            };
            seen.push(element.id.clone());
            items.push(OptionItem::Field(Box::new(OptionField::new(
                element,
                options.get(&element.id).cloned().flatten(),
                &control.label,
                Some(control),
            ))));
        }
        // Options without presentation: under their identifier.
        for element in &s.elements {
            if !seen.contains(&element.id) {
                items.push(OptionItem::Field(Box::new(OptionField::new(
                    element,
                    options.get(&element.id).cloned().flatten(),
                    &element.id,
                    None,
                ))));
            }
        }
        items
    }

    /// The group of the options is shown: the policy has elements.
    pub fn has_options(&self) -> bool {
        !self.policy.elements.is_empty()
    }

    /// The options, in the order of the sheet: the order of the inputs of [`Self::check`] and
    /// [`Self::setting`].
    pub fn fields(&self) -> impl Iterator<Item = &OptionField> {
        self.items.iter().filter_map(|item| match item {
            OptionItem::Field(field) => Some(&**field),
            OptionItem::Static(_) => None,
        })
    }

    /// The options typed, by identifier of element.
    pub fn options(&self, inputs: &[FieldInput]) -> Options {
        self.fields()
            .zip(inputs)
            .map(|(f, input)| (f.element.id.clone(), f.value(input)))
            .collect()
    }

    fn errors(
        &self,
        state: Option<State>,
        inputs: &[FieldInput],
    ) -> BTreeMap<String, pol::OptionError> {
        if state == Some(State::Enabled) {
            pol::validate(&self.policy, &self.options(inputs))
        } else {
            BTreeMap::new()
        }
    }

    /// What the sheet shows for the state chosen (`None`: none of the three) and the inputs of
    /// the options.
    pub fn check(&self, state: Option<State>, inputs: &[FieldInput]) -> PolicyCheck {
        let errors = self.errors(state, inputs);
        let mut texts = Vec::new();
        let mut by_field = Vec::new();
        for f in self.fields() {
            let error = errors.get(&f.element.id).map(tv::option_error_text);
            if let Some(error) = &error {
                texts.push(format!(
                    "{} : {error}",
                    tv::element_label(&self.policy, &f.element)
                ));
            }
            by_field.push(error);
        }
        PolicyCheck {
            options_sensitive: state == Some(State::Enabled),
            errors: by_field,
            description: (!texts.is_empty()).then(|| texts.join("\n")),
            can_apply: errors.is_empty() && state.is_some() && self.refusal.is_none(),
            valid: errors.is_empty(),
        }
    }

    /// « Apply »: the setting to put in the draft; `None` if no state is chosen, if an option
    /// is refused or if the part cannot be written. The options only count when enabled.
    pub fn setting(&self, state: Option<State>, inputs: &[FieldInput]) -> Option<Setting> {
        let state = state?;
        if !self.errors(Some(state), inputs).is_empty() || self.refusal.is_some() {
            return None;
        }
        let options = if state == State::Enabled {
            self.options(inputs)
        } else {
            Options::new()
        };
        Some(Setting { state, options })
    }
}

#[cfg(test)]
mod tests;
