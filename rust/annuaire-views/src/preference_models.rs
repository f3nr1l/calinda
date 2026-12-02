// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Group Policy Preferences in the GPO editor (J7.6), without a toolkit: what the screens
//! decide and remember, for an interface that only shows it.
//!
//! Four models, each owned by the widget that shows it:
//!
//! - [`Section`]: the files read by part and family, the draft of each family
//!   (`gpo_preferences::Operation`, by uid), the nodes of the tree, the `Modification` given to
//!   the editor, the alert of a stored password;
//! - [`Page`]: the list of a family in a part, its buttons and its gestures ([`Gesture`]), which
//!   answer by what the interface has to do ([`Effect`]);
//! - [`ElementEditor`]: the dialog of an element, its form at opening, its targeting filters,
//!   the check as typed ([`Check`]) and what « Continue » gives ([`Outcome`]);
//! - [`TargetEditor`]: the dialog of a targeting filter, its search in the directory in three
//!   steps (`begin_search`, the blocking [`Search::run`], `end_search`) and the filter made.
//!
//! Nothing here reads the directory by itself but [`Search::run`] and
//! `gpo_preferences::netbios_name`, both blocking: each interface runs them out of its main
//! thread, its own way.

use std::collections::HashMap;
use std::sync::Arc;

use annuaire_core::Connection;
use annuaire_core::connection::Failure;
use annuaire_core::gpo::Part;
use annuaire_core::gpo_preferences::{self as gp, File, Operation, Principal};
use annuaire_core::gpp::{self, Common, Document, Element, Family, Filter, Target};

use crate::errors;
use crate::gpo_editor_views::{
    Anchor, ContentFile, EditorNode, Modification, NodeData, part_value,
};
use crate::i18n::{fill, tr};
use crate::preference_views::{self as pv, Form, Problem};

pub const SECTION: &str = "preferences";

const PARTS: [Part; 2] = [Part::Computer, Part::User];

pub fn anchor(family: Family) -> Anchor {
    match family {
        Family::Printers => Anchor::PreferencesControlPanel,
        _ => Anchor::PreferencesWindows,
    }
}

pub fn icon(family: Family) -> &'static str {
    match family {
        Family::Drives => "drive-harddisk-symbolic",
        Family::Printers => "printer-symbolic",
        Family::Shortcuts => "emblem-symbolic-link-symbolic",
        Family::Registry => "text-x-generic-symbolic",
    }
}

pub fn node_key(part: Part, family: Family) -> String {
    format!("pref:{}:{}", part_value(part), family.value())
}

// --- Section of the editor --------------------------------------------------------------------

/// The preferences of both parts: files read, draft by family (`SectionPreferences`).
#[derive(Debug, Default)]
pub struct Section {
    files: HashMap<(Part, Family), File>,
    drafts: Vec<((Part, Family), Vec<Operation>)>,
    netbios: Option<String>,
}

impl Section {
    pub fn new() -> Self {
        Self::default()
    }

    /// Files of the GPO to read for the section.
    pub fn files() -> Vec<ContentFile> {
        PARTS
            .iter()
            .flat_map(|p| {
                gp::families(*p)
                    .into_iter()
                    .map(move |f| ContentFile::new(*p, &f.path()))
            })
            .collect()
    }

    /// Contents read (`None`: file absent); the draft is emptied.
    pub fn load(&mut self, contents: &HashMap<ContentFile, Option<Vec<u8>>>) {
        self.drafts.clear();
        for part in PARTS {
            for f in gp::families(part) {
                let content = contents
                    .get(&ContentFile::new(part, &f.path()))
                    .cloned()
                    .flatten();
                self.files
                    .insert((part, f), gp::file(f, content.as_deref()));
            }
        }
    }

    pub fn file(&self, part: Part, family: Family) -> Option<&File> {
        self.files.get(&(part, family))
    }

    /// The operations of the draft of a family, in the order of the gestures.
    pub fn draft(&self, part: Part, family: Family) -> &[Operation] {
        self.drafts
            .iter()
            .find(|(k, _)| *k == (part, family))
            .map(|(_, ops)| ops.as_slice())
            .unwrap_or_default()
    }

    /// The document of the family with the draft applied (`document`).
    pub fn document(&self, part: Part, family: Family) -> Document {
        let base = self
            .files
            .get(&(part, family))
            .and_then(|f| f.document.clone())
            .unwrap_or_else(|| gpp::new_document(family));
        gp::apply(base.clone(), self.draft(part, family)).unwrap_or(base)
    }

    /// A gesture added to the draft of the family; the interface then tells the editor that
    /// the draft changed.
    pub fn add_operation(&mut self, part: Part, family: Family, op: Operation) {
        match self.drafts.iter_mut().find(|(k, _)| *k == (part, family)) {
            Some((_, ops)) => ops.push(op),
            None => self.drafts.push(((part, family), vec![op])),
        }
    }

    /// The nodes of the families of a part, under their anchors, with the number of elements
    /// in the accessible name.
    pub fn nodes(&self, part: Part) -> Vec<(Anchor, Vec<EditorNode>)> {
        let mut out: Vec<(Anchor, Vec<EditorNode>)> = Vec::new();
        for f in gp::families(part) {
            let n = self.document(part, f).elements().len();
            let title = pv::family_name(f);
            let mut node = EditorNode::new(node_key(part, f), title.clone())
                .section(SECTION)
                .icon(icon(f))
                .data(NodeData::Preferences(part, f));
            node.accessible = fill(
                &tr("{titre}, {n} item(s)"),
                &[("titre", &title), ("n", &n.to_string())],
            );
            match out.iter_mut().find(|(a, _)| *a == anchor(f)) {
                Some((_, list)) => list.push(node),
                None => out.push((anchor(f), vec![node])),
            }
        }
        out
    }

    /// The draft as the editor writes it: one `Modification` by family touched, which replays
    /// the operations on the content read again when writing, declares the extension of the
    /// family or removes it with its last element, and says the change in clear.
    pub fn modifications(&self) -> Vec<Modification> {
        let mut out = Vec::new();
        for ((part, family), ops) in self.drafts.clone() {
            if ops.is_empty() {
                continue;
            }
            let before = self
                .files
                .get(&(part, family))
                .and_then(|f| f.document.clone());
            let after = self.document(part, family);
            let (add, remove) = gp::extension_pairs(family, after.elements().is_empty());
            let lines = pv::remarks_text(family, part, &gp::remarks(before.as_ref(), &after));
            out.push(Modification {
                file: ContentFile::new(part, &family.path()),
                modify: Arc::new(move |current: Option<&[u8]>| gp::replay(family, current, &ops)),
                extension: add.into_iter().next(),
                lines,
                remove_extensions: remove,
            });
        }
        out
    }

    /// The draft dropped; the files read stay.
    pub fn discard(&mut self) {
        self.drafts.clear();
    }

    /// Text of the banner of the editor if a file read carries a stored password; empty
    /// otherwise.
    pub fn passwords_alert(&self) -> String {
        let documents: Vec<(Part, &Document)> = PARTS
            .into_iter()
            .flat_map(|part| gp::families(part).into_iter().map(move |f| (part, f)))
            .filter_map(|(part, f)| {
                self.files
                    .get(&(part, f))
                    .and_then(|file| file.document.as_ref())
                    .map(|d| (part, d))
            })
            .collect();
        pv::passwords_alert(&documents)
    }

    /// NetBIOS name of the domain, once read (`gpo_preferences::netbios_name`, blocking), to
    /// name the groups and accounts targeted; `None`: not read yet.
    pub fn netbios(&self) -> Option<&str> {
        self.netbios.as_deref()
    }

    /// Keeps the name read (`None`: the reading failed, the names then go without the domain)
    /// and gives it back; it is not read again.
    pub fn set_netbios(&mut self, read: Option<String>) -> String {
        let name = read.unwrap_or_default();
        self.netbios = Some(name.clone());
        name
    }
}

// --- Page of a family -----------------------------------------------------------------------------

/// What the buttons of a page allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Buttons {
    pub add: bool,
    pub edit: bool,
    pub delete: bool,
    pub up: bool,
    pub down: bool,
}

/// A row of the list as shown: rank in the title, summary and targeting on the lines of the
/// subtitle, mark of an element changed in the draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementRow {
    pub title: String,
    pub subtitle: String,
    pub action: String,
    /// Tooltip of the warning icon; empty: no icon.
    pub alert: String,
    /// « modified » if the element changed in the draft; empty otherwise.
    pub mark: String,
    pub accessible: String,
}

pub fn element_row(rank: usize, family: Family, element: &Element) -> ElementRow {
    let view = pv::row(family, element);
    let subtitle: Vec<&str> = [view.subtitle.as_str(), view.targeting.as_str()]
        .into_iter()
        .filter(|x| !x.is_empty())
        .collect();
    let changed = element.raw.is_none();
    let mut accessible = view.accessible();
    if changed {
        accessible.push_str(&tr(", changed"));
    }
    ElementRow {
        title: format!("{}. {}", rank + 1, view.title),
        subtitle: subtitle.join("\n"),
        action: view.action,
        alert: view.alert,
        mark: if changed {
            tr("modified")
        } else {
            String::new()
        },
        accessible: format!("{}. {accessible}", rank + 1),
    }
}

/// What a page shows after `Page::refresh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageView {
    /// Unreadable file or stored password; empty: no banner.
    pub banner: String,
    /// The elements in the order of processing; none: the page says so instead of the list.
    pub rows: Vec<ElementRow>,
    /// Rank of the row to select and to give the focus to.
    pub choose: Option<usize>,
}

/// A gesture on the list; those on an element apply to the row chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gesture {
    Add,
    Edit,
    Delete,
    Up,
    Down,
}

/// What the interface does after a gesture.
#[derive(Debug, Clone)]
pub enum Effect {
    /// The gesture is not allowed now.
    Nothing,
    /// Open the dialog of the element, new or to change.
    Open(ElementEditor),
    /// Say this, the draft did not change.
    Announce(String),
    /// The draft changed: tell the editor, refresh the page choosing the element of this uid,
    /// then say `announce` if any.
    Changed {
        choose: String,
        announce: Option<String>,
    },
}

/// The elements of a family in a part (`AnnuairePreferences`): the list shown and what its
/// buttons allowed when last updated.
#[derive(Debug, Clone)]
pub struct Page {
    part: Part,
    family: Family,
    shown: Vec<Element>,
    buttons: Buttons,
}

impl Page {
    pub fn new(part: Part, family: Family) -> Self {
        Self {
            part,
            family,
            shown: Vec::new(),
            buttons: Buttons::default(),
        }
    }

    pub fn part(&self) -> Part {
        self.part
    }

    pub fn family(&self) -> Family {
        self.family
    }

    /// The key of the node of the page.
    pub fn key(&self) -> String {
        node_key(self.part, self.family)
    }

    pub fn title(&self) -> String {
        pv::family_name(self.family)
    }

    pub fn description(&self) -> String {
        pv::part_name(self.part)
    }

    /// The elements shown, in the order of the rows.
    pub fn shown(&self) -> &[Element] {
        &self.shown
    }

    pub fn buttons(&self) -> Buttons {
        self.buttons
    }

    /// List made again from the file read and the draft; `choose`: uid to select again, by
    /// default that of the row `chosen` before (`rafraichir`). The interface shows the view,
    /// selects its row, then calls `update`.
    pub fn refresh(
        &mut self,
        section: &Section,
        choose: Option<String>,
        chosen: Option<usize>,
    ) -> PageView {
        let file = section.file(self.part, self.family);
        let banner = match file.and_then(|f| f.error.as_ref()) {
            Some(error) => fill(
                &tr("Unreadable file, cannot be edited here: {erreur}"),
                &[("erreur", &pv::error_text(error))],
            ),
            None => file
                .and_then(|f| f.document.as_ref())
                .filter(|d| !d.passwords().is_empty())
                .map(|d| pv::passwords_alert(&[(self.part, d)]))
                .unwrap_or_default(),
        };
        let choose = choose.or_else(|| {
            chosen
                .and_then(|rank| self.shown.get(rank))
                .map(|e| e.uid().to_owned())
        });
        let document = section.document(self.part, self.family);
        let elements: Vec<Element> = document.elements().into_iter().cloned().collect();
        let rows = elements
            .iter()
            .enumerate()
            .map(|(i, e)| element_row(i, self.family, e))
            .collect();
        let to_choose = elements
            .iter()
            .rposition(|e| choose.as_deref() == Some(e.uid()));
        self.shown = elements;
        PageView {
            banner,
            rows,
            choose: to_choose,
        }
    }

    /// What the buttons allow with the row `chosen`; kept for the gestures that follow.
    pub fn update(&mut self, section: &Section, read_only: bool, chosen: Option<usize>) -> Buttons {
        let unreadable = section
            .file(self.part, self.family)
            .is_some_and(|f| f.error.is_some());
        let editable = !read_only && !unreadable;
        let chosen = chosen.filter(|rank| *rank < self.shown.len());
        let n = self.shown.len();
        self.buttons = Buttons {
            add: editable,
            edit: editable && chosen.is_some(),
            delete: editable && chosen.is_some(),
            up: editable && chosen.is_some_and(|r| r > 0),
            down: editable && chosen.is_some_and(|r| r + 1 < n),
        };
        self.buttons
    }

    /// A gesture with the row `chosen`, refused if its button does not allow it.
    pub fn gesture(
        &self,
        section: &mut Section,
        gesture: Gesture,
        chosen: Option<usize>,
    ) -> Effect {
        match gesture {
            Gesture::Add => self.add(),
            Gesture::Edit => self.edit(chosen),
            Gesture::Delete => self.delete(section, chosen),
            Gesture::Up if self.buttons.up => self.shift(section, chosen, -1),
            Gesture::Down if self.buttons.down => self.shift(section, chosen, 1),
            Gesture::Up | Gesture::Down => Effect::Nothing,
        }
    }

    fn element(&self, chosen: Option<usize>) -> Option<(usize, &Element)> {
        let rank = chosen?;
        self.shown.get(rank).map(|e| (rank, e))
    }

    fn add(&self) -> Effect {
        if !self.buttons.add {
            return Effect::Nothing;
        }
        Effect::Open(ElementEditor::new(self.part, self.family, None))
    }

    fn edit(&self, chosen: Option<usize>) -> Effect {
        let Some((_, element)) = self.element(chosen) else {
            return Effect::Nothing;
        };
        if !self.buttons.edit {
            return Effect::Nothing;
        }
        if !element.editable(self.family.description()) {
            return Effect::Announce(tr(
                "This item cannot be edited here (type managed by the GPMC).",
            ));
        }
        Effect::Open(ElementEditor::new(
            self.part,
            self.family,
            Some(element.clone()),
        ))
    }

    fn delete(&self, section: &mut Section, chosen: Option<usize>) -> Effect {
        let Some((rank, element)) = self.element(chosen) else {
            return Effect::Nothing;
        };
        if !self.buttons.delete {
            return Effect::Nothing;
        }
        // The row that takes the place of the one removed: the next one, the previous one at
        // the end of the list.
        let shown = &self.shown;
        let mut next = shown
            .get((rank + 1).min(shown.len().saturating_sub(1)))
            .map(|e| e.uid().to_owned())
            .unwrap_or_default();
        if next == element.uid() && rank > 0 {
            next = shown
                .get(rank - 1)
                .map(|e| e.uid().to_owned())
                .unwrap_or_default();
        }
        section.add_operation(
            self.part,
            self.family,
            Operation::Remove {
                uid: element.uid().to_owned(),
            },
        );
        Effect::Changed {
            choose: next,
            announce: Some(fill(
                &tr("“{nom}” removed in the draft (Ctrl+S saves)."),
                &[("nom", element.name())],
            )),
        }
    }

    /// Moves the row `chosen` by `offset` rows in the draft, without asking the buttons
    /// (`gesture` does).
    pub fn shift(&self, section: &mut Section, chosen: Option<usize>, offset: isize) -> Effect {
        let Some((_, element)) = self.element(chosen) else {
            return Effect::Nothing;
        };
        let uid = element.uid().to_owned();
        section.add_operation(
            self.part,
            self.family,
            Operation::Shift {
                uid: uid.clone(),
                offset,
            },
        );
        Effect::Changed {
            choose: uid,
            announce: None,
        }
    }
}

// --- Dialog of an element -------------------------------------------------------------------------

/// A targeting filter in the list of the dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRow {
    pub text: String,
    /// Why the filter cannot be removed here; empty if it can.
    pub note: String,
    pub removable: bool,
}

/// The row shown in place of the filters when there is none.
pub fn no_filter_text() -> String {
    tr("No filter")
}

/// Name of the button that removes a filter.
pub fn remove_filter_text() -> String {
    tr("Remove this filter")
}

/// What prevents continuing, as typed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Check {
    pub problems: Vec<Problem>,
}

impl Check {
    /// True if « Continue » is allowed.
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }

    /// True if the field of this name is to be marked in error.
    pub fn in_error(&self, field: &str) -> bool {
        self.problems.iter().any(|p| p.field == field)
    }

    /// The messages, one by line; empty: nothing to show.
    pub fn message(&self) -> String {
        let text: Vec<&str> = self.problems.iter().map(|p| p.message.as_str()).collect();
        text.join("\n")
    }
}

/// What « Continue » gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The form does not pass the check: the dialog stays, nothing to say (the check shown
    /// says it).
    Refused,
    /// The element could not be made: an error to show, the dialog stays.
    Rejected { title: String, message: String },
    /// Close the dialog, add `operation` to the draft of the family
    /// (`Section::add_operation`) and refresh the page choosing the element of uid `choose`.
    Done {
        operation: Operation,
        choose: String,
    },
}

/// The dialog of an element of a family, new or to change (`_DialogueElement`): the element
/// changed and its targeting filters. The interface reads its fields into a `Form` and a
/// `Common` and asks `check` at each change, `proceed` on « Continue ».
#[derive(Debug, Clone)]
pub struct ElementEditor {
    part: Part,
    family: Family,
    old: Option<Element>,
    filters: Vec<Filter>,
}

impl ElementEditor {
    pub fn new(part: Part, family: Family, element: Option<Element>) -> Self {
        Self {
            part,
            family,
            filters: element.as_ref().map(Element::filters).unwrap_or_default(),
            old: element,
        }
    }

    pub fn part(&self) -> Part {
        self.part
    }

    pub fn family(&self) -> Family {
        self.family
    }

    /// Under the title of the dialog: the part.
    pub fn subtitle(&self) -> String {
        pv::part_name(self.part)
    }

    /// The fields of the family at opening.
    pub fn form(&self) -> Form {
        pv::form(self.family, self.old.as_ref(), self.part)
    }

    /// Rank in `gpp::ACTIONS` of the action at opening (« Update » for one unknown).
    pub fn action_rank(&self) -> usize {
        let form = self.form();
        gpp::ACTIONS
            .iter()
            .position(|a| *a == form.action())
            .unwrap_or(2)
    }

    /// The common options at opening.
    pub fn common(&self) -> Common {
        self.old
            .as_ref()
            .map_or_else(Common::default, Element::common)
    }

    pub fn filters(&self) -> &[Filter] {
        &self.filters
    }

    /// The filters in clear; one that the dialog does not know is kept and cannot be removed.
    pub fn targets(&self) -> Vec<TargetRow> {
        pv::filters_texts(&self.filters)
            .into_iter()
            .zip(&self.filters)
            .map(|(text, f)| {
                let raw = matches!(f, Filter::Raw(_));
                TargetRow {
                    text,
                    note: if raw {
                        tr("Cannot be edited here, kept as is")
                    } else {
                        String::new()
                    },
                    removable: !raw,
                }
            })
            .collect()
    }

    /// The dialog of a new filter of this target, named with the NetBIOS name of the domain.
    pub fn new_target(&self, target: Target, netbios: String) -> TargetEditor {
        TargetEditor::new(self.part, target, netbios)
    }

    pub fn add_filter(&mut self, filter: Filter) {
        self.filters.push(filter);
    }

    pub fn remove_filter(&mut self, rank: usize) {
        if rank < self.filters.len() {
            self.filters.remove(rank);
        }
    }

    /// What prevents continuing with these fields (the action is that of the form).
    pub fn check(&self, form: &Form, common: &Common) -> Check {
        let form = typed(form);
        let mut problems = pv::validate(&form, self.part);
        problems.extend(pv::validate_common(common, form.action()));
        Check { problems }
    }

    /// « Continue » now: a new uid for a new element, the instant of the change.
    pub fn proceed(&self, form: &Form, common: &Common) -> Outcome {
        self.proceed_at(
            form,
            common,
            &annuaire_core::gpo_write::new_guid(),
            gpp::now(),
        )
    }

    /// `proceed` with the uid of a new element and the instant given.
    pub fn proceed_at(&self, form: &Form, common: &Common, uid: &str, instant: i64) -> Outcome {
        if !self.check(form, common).ok() {
            return Outcome::Refused;
        }
        let made = pv::to_element(
            self.family,
            &typed(form),
            common,
            &self.filters,
            self.old.as_ref(),
            uid,
            instant,
        );
        let element = match made {
            Ok(e) => e,
            Err(message) => {
                return Outcome::Rejected {
                    title: tr("Item rejected"),
                    message,
                };
            }
        };
        match &self.old {
            None => Outcome::Done {
                choose: element.uid().to_owned(),
                operation: Operation::Add(element),
            },
            Some(old) => {
                let uid = old.uid().to_owned();
                Outcome::Done {
                    choose: uid.clone(),
                    operation: Operation::Replace { uid, element },
                }
            }
        }
    }
}

/// The form as the dialogs read it: spaces around the local port of a printer and around the
/// index of the icon of a shortcut do not count.
fn typed(form: &Form) -> Form {
    match form {
        Form::Printer(f) => Form::Printer(pv::PrinterForm {
            port: f.port.trim().to_owned(),
            ..f.clone()
        }),
        Form::Shortcut(f) => Form::Shortcut(pv::ShortcutForm {
            icon_index: f.icon_index.trim().to_owned(),
            ..f.clone()
        }),
        other => other.clone(),
    }
}

/// The letters of a mapped drive, in the order of the list.
pub const LETTERS: [&str; 26] = [
    "A", "B", "C", "D", "E", "F", "G", "H", "I", "J", "K", "L", "M", "N", "O", "P", "Q", "R", "S",
    "T", "U", "V", "W", "X", "Y", "Z",
];

/// Rank of `value` in the values of a list of choices; the first one if it is not there.
pub fn choice_rank(values: &[&str], value: &str) -> usize {
    values.iter().position(|v| *v == value).unwrap_or(0)
}

/// The value of rank `rank` in a list of choices; empty out of the list.
pub fn choice_value(values: &[&str], rank: usize) -> String {
    values.get(rank).copied().unwrap_or_default().to_owned()
}

/// What the dialog of a registry element shows according to the type and to « default
/// value ».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryLayout {
    /// REG_MULTI_SZ: the data are typed one value by line, in place of the single field.
    pub multiple: bool,
    /// The switch « decimal » (REG_DWORD, REG_QWORD).
    pub decimal: bool,
    /// The name of the value can be typed (not for the default value of the key).
    pub name: bool,
}

pub fn registry_layout(rtype: &str, default: bool) -> RegistryLayout {
    RegistryLayout {
        multiple: rtype == "REG_MULTI_SZ",
        decimal: rtype == "REG_DWORD" || rtype == "REG_QWORD",
        name: !default,
    }
}

// --- Targeting filter -----------------------------------------------------------------------------

pub fn target_title(target: Target) -> String {
    match target {
        Target::Group => tr("Security group"),
        Target::Ou => tr("Organizational unit"),
        Target::Computer => tr("Computer name"),
        Target::User => tr("User"),
    }
}

/// What the dialog of a filter shows for its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TargetLayout {
    /// The name of the computer is typed: no search in the directory, no row « chosen ».
    pub typed: bool,
    /// The switch « evaluate for the computer » is shown (group, OU)…
    pub for_computer: bool,
    /// … and set at opening (filter of the computer part).
    pub for_computer_set: bool,
    /// The switch « direct member only » is shown (OU).
    pub direct: bool,
}

/// A search to run out of the main thread (`run`), then to give back to
/// `TargetEditor::end_search` with its `generation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Search {
    pub generation: u64,
    pub target: Target,
    pub text: String,
}

/// What a search gives: `None` if there are too many results.
pub type Found = Result<Option<Vec<Principal>>, Failure>;

impl Search {
    /// Blocking.
    pub fn run(&self, connection: &Connection) -> Found {
        gp::search_principals(connection, self.target, &self.text)
    }
}

/// A result proposed: its name, its DN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub name: String,
    pub dn: String,
}

/// What the dialog shows after a search: the text under the field, the rows to choose from
/// (none: the list is hidden).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidates {
    pub count: String,
    pub rows: Vec<Candidate>,
}

/// The fields of the dialog of a filter, as typed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetInput {
    /// Name of the computer (target `Computer`).
    pub computer: String,
    /// Fully qualified DNS name, otherwise NetBIOS name (target `Computer`).
    pub dns: bool,
    pub not: bool,
    pub or: bool,
    /// Evaluated for the computer, otherwise for the user (group, OU).
    pub for_computer: bool,
    /// Direct member of the OU only.
    pub direct: bool,
}

/// How many results a search shows at most.
pub const CANDIDATES_SHOWN: usize = 20;

/// A targeting filter: group, OU or user searched in the directory, computer name typed
/// (`AnnuaireDialoguePrefCible`). The results of the last search, the one chosen, and the
/// number of the search running, which tells a late answer from the one awaited.
#[derive(Debug, Clone)]
pub struct TargetEditor {
    part: Part,
    target: Target,
    netbios: String,
    chosen: Option<Principal>,
    found: Vec<Principal>,
    generation: u64,
}

impl TargetEditor {
    pub fn new(part: Part, target: Target, netbios: String) -> Self {
        Self {
            part,
            target,
            netbios,
            chosen: None,
            found: Vec::new(),
            generation: 0,
        }
    }

    pub fn target(&self) -> Target {
        self.target
    }

    /// Under the title of the dialog: the kind of filter.
    pub fn title(&self) -> String {
        target_title(self.target)
    }

    pub fn layout(&self) -> TargetLayout {
        TargetLayout {
            typed: self.target == Target::Computer,
            for_computer: matches!(self.target, Target::Group | Target::Ou),
            for_computer_set: self.part == Part::Computer,
            direct: self.target == Target::Ou,
        }
    }

    /// The text of the search changed: the results shown are dropped, an answer still awaited
    /// is no longer wanted. `None`: nothing to search (no text, or no connection), the text
    /// under the field is emptied; else the search to run, « Searching… » meanwhile
    /// (`searching_text`).
    pub fn begin_search(&mut self, text: &str, connected: bool) -> Option<Search> {
        self.generation += 1;
        let text = text.trim();
        if !connected || text.is_empty() {
            return None;
        }
        Some(Search {
            generation: self.generation,
            target: self.target,
            text: text.to_owned(),
        })
    }

    pub fn searching_text() -> String {
        tr("Searching…")
    }

    /// The answer of the search of this `generation`; `None` if another search began since
    /// (nothing to show). `domain` names the domain in the message of a failure.
    pub fn end_search(
        &mut self,
        generation: u64,
        answer: Found,
        domain: &str,
    ) -> Option<Candidates> {
        if generation != self.generation {
            return None;
        }
        Some(match answer {
            Ok(None) => Candidates {
                count: tr("Too many results: refine the search."),
                rows: Vec::new(),
            },
            Ok(Some(found)) => {
                let rows = found
                    .iter()
                    .take(CANDIDATES_SHOWN)
                    .map(|x| Candidate {
                        name: x.name.clone(),
                        dn: x.dn.clone(),
                    })
                    .collect();
                let count = if found.is_empty() {
                    tr("No results.")
                } else {
                    fill(
                        &tr("{n} result(s); Enter on a row chooses it."),
                        &[("n", &found.len().to_string())],
                    )
                };
                self.found = found;
                Candidates { count, rows }
            }
            Err(failure) => Candidates {
                count: errors::failure_problem(&failure, domain).message,
                rows: Vec::new(),
            },
        })
    }

    /// The results of the last search answered.
    pub fn found(&self) -> &[Principal] {
        &self.found
    }

    /// How the filter names a result: the DN of an OU, else the account (the name without
    /// one) after the NetBIOS name of the domain, as the console.
    pub fn name_of(&self, x: &Principal) -> String {
        if self.target == Target::Ou {
            return x.dn.clone();
        }
        let account = if x.account.is_empty() {
            &x.name
        } else {
            &x.account
        };
        if self.netbios.is_empty() {
            account.clone()
        } else {
            format!("{}\\{account}", self.netbios)
        }
    }

    /// The result of rank `rank` chosen: what the row « chosen » says; `None` out of the
    /// results.
    pub fn choose(&mut self, rank: usize) -> Option<String> {
        let x = self.found.get(rank).cloned()?;
        let name = self.name_of(&x);
        self.chosen = Some(x);
        Some(name)
    }

    /// True if « Continue » is allowed: a computer name typed, or a result chosen (with a SID,
    /// but an OU).
    pub fn can_continue(&self, computer: &str) -> bool {
        if self.target == Target::Computer {
            !computer.trim().is_empty()
        } else {
            self.chosen
                .as_ref()
                .is_some_and(|x| self.target == Target::Ou || x.sid.is_some())
        }
    }

    /// The filter made on « Continue »; `None` if it is not allowed.
    pub fn filter(&self, input: &TargetInput) -> Option<Filter> {
        if !self.can_continue(&input.computer) {
            return None;
        }
        let (not, or) = (input.not, input.or);
        Some(match (self.target, &self.chosen) {
            (Target::Computer, _) => pv::computer_filter(input.computer.trim(), input.dns, not, or),
            (_, None) => return None,
            (Target::Group, Some(x)) => pv::group_filter(
                &self.name_of(x),
                x.sid.as_deref().unwrap_or_default(),
                input.for_computer,
                not,
                or,
            ),
            (Target::Ou, Some(x)) => {
                pv::ou_filter(&x.dn, input.for_computer, input.direct, not, or)
            }
            (Target::User, Some(x)) => pv::user_filter(
                &self.name_of(x),
                x.sid.as_deref().unwrap_or_default(),
                not,
                or,
            ),
        })
    }
}

#[cfg(test)]
mod tests;
