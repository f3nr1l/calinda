// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The preferences in the content editor of a GPO (`preference_models`): mapped drives,
//! shortcuts, registry items, shared printers, and the targeting of an item.
//!
//! The `Section` of the editor is read with the other sections (`gpo_editor.rs`); the page
//! of a family is a `preference_models::Page` kept in the state of the editor while its node
//! is chosen. Its gestures ([`PreferenceGesture`]) answer as the model does: open the dialog
//! of an item, say something, or change the draft.
//!
//! **The dialog of an item** ([`PreferenceDialog`]) holds the `ElementEditor`, the form of
//! its family and the common options. Its fields cross as a list ([`PreferenceField`]): an
//! identifier, a label, a kind (text, switch, choice, lines) and the value, so that the four
//! families share one sheet in Swift; every change goes back by its identifier and the
//! dialog answers with what to show again (fields shown, fields in error, the message,
//! « Continue »). The labels and the choices are those of the GTK dialogs
//! (`dialogue-pref-*.blp`). A targeting filter is made in a [`TargetDialog`]
//! (`TargetEditor`), whose search of the directory runs on a thread of its own.

use std::sync::{Arc, Mutex};

use annuaire_core::Connection;
use annuaire_core::gpo::Part;
use annuaire_core::gpp::{self, Common, Family, Target};
use annuaire_views::i18n::tr;
use annuaire_views::preference_models::{
    self as pm, Check, Effect, ElementEditor, Outcome, TargetEditor, TargetInput,
};
use annuaire_views::preference_views::{self as pv, Form};

use crate::blocking::{blocking, lock};
use crate::gpo_editor::{EditorDraft, GpoContentEditor, State};

// --- The page ------------------------------------------------------------------------------

/// What the buttons of the page allow, with the row chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct PreferenceButtons {
    pub add: bool,
    pub edit: bool,
    pub delete: bool,
    pub up: bool,
    pub down: bool,
}

impl From<pm::Buttons> for PreferenceButtons {
    fn from(b: pm::Buttons) -> Self {
        Self {
            add: b.add,
            edit: b.edit,
            delete: b.delete,
            up: b.up,
            down: b.down,
        }
    }
}

/// A row of the list: rank and name, summary and targeting, action, warning, mark.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreferenceRow {
    pub index: u32,
    pub title: String,
    pub subtitle: String,
    pub action: String,
    /// Tooltip of the warning; empty: none.
    pub alert: String,
    /// « modified » for an item changed in the draft; empty otherwise.
    pub mark: String,
    pub accessible: String,
}

/// What the page of a family shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreferencePageView {
    /// The part.
    pub description: String,
    /// Unreadable file or stored password; empty: none.
    pub banner: String,
    pub rows: Vec<PreferenceRow>,
    /// The row to select.
    pub choose: Option<u32>,
    pub buttons: PreferenceButtons,
}

/// A gesture on the list; those on an item apply to the row chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PreferenceGesture {
    Add,
    Edit,
    Delete,
    Up,
    Down,
}

impl From<PreferenceGesture> for pm::Gesture {
    fn from(g: PreferenceGesture) -> Self {
        match g {
            PreferenceGesture::Add => Self::Add,
            PreferenceGesture::Edit => Self::Edit,
            PreferenceGesture::Delete => Self::Delete,
            PreferenceGesture::Up => Self::Up,
            PreferenceGesture::Down => Self::Down,
        }
    }
}

/// What the interface does after a gesture.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum PreferenceOutcome {
    Nothing,
    /// The dialog of the item, new or to change.
    Open {
        dialog: Arc<PreferenceDialog>,
    },
    /// Say this; the draft did not change.
    Announce {
        text: String,
    },
    /// The draft changed: the bar, the page asked again, then `announce` if any.
    Changed {
        draft: EditorDraft,
        announce: Option<String>,
    },
}

/// What « Continue » of the dialog of an item did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PreferenceProceed {
    /// The check refuses: the dialog stays (it says why).
    Refused,
    /// The item could not be made: this error, the dialog stays.
    Rejected { title: String, message: String },
    /// The item is in the draft: the dialog closes, the page is asked again.
    Done { draft: EditorDraft },
}

fn usize_of(n: Option<u32>) -> Option<usize> {
    n.and_then(|n| usize::try_from(n).ok())
}

fn u32_of(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl GpoContentEditor {
    pub(crate) fn preference_page_of(
        &self,
        state: &mut State,
        part: Part,
        family: Family,
    ) -> PreferencePageView {
        let mut page = match state.preference_page.take() {
            Some(page) if page.part() == part && page.family() == family => page,
            _ => {
                state.preference_chosen = None;
                pm::Page::new(part, family)
            }
        };
        let choose = state.preference_choose.take();
        let view = page.refresh(&state.preferences, choose, state.preference_chosen);
        let buttons = page.update(&state.preferences, self.read_only, view.choose);
        state.preference_chosen = view.choose;
        let description = page.description();
        state.preference_page = Some(page);
        PreferencePageView {
            description,
            banner: view.banner,
            rows: view
                .rows
                .into_iter()
                .enumerate()
                .map(|(i, row)| PreferenceRow {
                    index: u32_of(i),
                    title: row.title,
                    subtitle: row.subtitle,
                    action: row.action,
                    alert: row.alert,
                    mark: row.mark,
                    accessible: row.accessible,
                })
                .collect(),
            choose: view.choose.map(u32_of),
            buttons: buttons.into(),
        }
    }
}

#[uniffi::export]
impl GpoContentEditor {
    /// The row `chosen` of the page of preferences selected: what the buttons allow.
    pub fn preference_select(&self, chosen: Option<u32>) -> PreferenceButtons {
        let mut state = self.state();
        let chosen = usize_of(chosen);
        state.preference_chosen = chosen;
        let Some(mut page) = state.preference_page.take() else {
            return pm::Buttons::default().into();
        };
        let buttons = page.update(&state.preferences, self.read_only, chosen);
        state.preference_page = Some(page);
        buttons.into()
    }

    /// A gesture of the page of preferences, with the row `chosen`.
    pub fn preference_gesture(
        &self,
        gesture: PreferenceGesture,
        chosen: Option<u32>,
    ) -> PreferenceOutcome {
        let mut state = self.state();
        let chosen = usize_of(chosen);
        let Some(mut page) = state.preference_page.take() else {
            return PreferenceOutcome::Nothing;
        };
        page.update(&state.preferences, self.read_only, chosen);
        let effect = page.gesture(&mut state.preferences, gesture.into(), chosen);
        state.preference_page = Some(page);
        match effect {
            Effect::Nothing => PreferenceOutcome::Nothing,
            Effect::Announce(text) => PreferenceOutcome::Announce { text },
            Effect::Open(editor) => {
                let netbios = state.preferences.netbios().unwrap_or_default().to_owned();
                PreferenceOutcome::Open {
                    dialog: Arc::new(PreferenceDialog::new(
                        editor,
                        netbios,
                        self.connection.clone(),
                        self.domain.clone(),
                    )),
                }
            }
            Effect::Changed { choose, announce } => {
                state.preference_choose = Some(choose);
                PreferenceOutcome::Changed {
                    draft: self.draft_of(&state),
                    announce,
                }
            }
        }
    }

    /// « Continue » of the dialog of an item: the item in the draft of its family.
    pub fn preference_continue(&self, dialog: Arc<PreferenceDialog>) -> PreferenceProceed {
        let (outcome, part, family) = {
            let d = lock(&dialog.state);
            (
                d.editor.proceed(&d.form, &d.common),
                d.editor.part(),
                d.editor.family(),
            )
        };
        match outcome {
            Outcome::Refused => PreferenceProceed::Refused,
            Outcome::Rejected { title, message } => PreferenceProceed::Rejected { title, message },
            Outcome::Done { operation, choose } => {
                let mut state = self.state();
                state.preferences.add_operation(part, family, operation);
                state.preference_choose = Some(choose);
                PreferenceProceed::Done {
                    draft: self.draft_of(&state),
                }
            }
        }
    }
}

// --- The dialog of an item -----------------------------------------------------------------

/// How a field is typed, with its value.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PreferenceFieldKind {
    Text {
        text: String,
    },
    Toggle {
        on: bool,
    },
    Choice {
        labels: Vec<String>,
        rank: u32,
    },
    /// One value per line.
    Lines {
        text: String,
    },
}

/// A field of the dialog; `id` names it to change it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreferenceField {
    pub id: String,
    pub label: String,
    /// Under the label (a condition); empty: none.
    pub subtitle: String,
    pub kind: PreferenceFieldKind,
    pub error: bool,
}

/// A group of fields.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreferenceSection {
    pub title: String,
    pub fields: Vec<PreferenceField>,
}

/// A targeting filter of the item.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreferenceTarget {
    pub index: u32,
    pub text: String,
    /// Why it cannot be removed here; empty if it can.
    pub note: String,
    pub removable: bool,
}

/// What the dialog of an item shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreferenceDialogView {
    pub title: String,
    pub subtitle: String,
    pub sections: Vec<PreferenceSection>,
    pub targeting_title: String,
    pub targeting_description: String,
    pub targets: Vec<PreferenceTarget>,
    pub no_filter: String,
    pub remove_filter: String,
    /// The kinds of filters to add, in the order of [`PreferenceTargetKind`].
    pub target_kinds: Vec<String>,
    /// What prevents continuing, one per line; empty: nothing.
    pub message: String,
    pub can_continue: bool,
}

/// The kind of a targeting filter to add.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PreferenceTargetKind {
    Group,
    Ou,
    Computer,
    User,
}

impl From<PreferenceTargetKind> for Target {
    fn from(k: PreferenceTargetKind) -> Self {
        match k {
            PreferenceTargetKind::Group => Self::Group,
            PreferenceTargetKind::Ou => Self::Ou,
            PreferenceTargetKind::Computer => Self::Computer,
            PreferenceTargetKind::User => Self::User,
        }
    }
}

#[derive(Debug)]
struct ItemState {
    editor: ElementEditor,
    form: Form,
    common: Common,
}

/// The dialog of an item of preferences (`preference_models::ElementEditor`).
#[derive(Debug, uniffi::Object)]
pub struct PreferenceDialog {
    state: Mutex<ItemState>,
    netbios: String,
    connection: Arc<Connection>,
    domain: String,
}

fn actions() -> Vec<String> {
    vec![tr("Create"), tr("Replace"), tr("Update"), tr("Delete")]
}

fn field(id: &str, label: String, kind: PreferenceFieldKind) -> PreferenceField {
    PreferenceField {
        id: id.to_owned(),
        label,
        subtitle: String::new(),
        kind,
        error: false,
    }
}

fn text(id: &str, label: String, value: &str) -> PreferenceField {
    field(
        id,
        label,
        PreferenceFieldKind::Text {
            text: value.to_owned(),
        },
    )
}

fn toggle(id: &str, label: String, on: bool) -> PreferenceField {
    field(id, label, PreferenceFieldKind::Toggle { on })
}

fn choice(
    id: &str,
    label: String,
    labels: Vec<String>,
    values: &[&str],
    value: &str,
) -> PreferenceField {
    field(
        id,
        label,
        PreferenceFieldKind::Choice {
            labels,
            rank: u32_of(pm::choice_rank(values, value)),
        },
    )
}

fn plain(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_owned()).collect()
}

fn display() -> Vec<String> {
    vec![tr("No change"), tr("Show"), tr("Hide")]
}

/// The fields of the form of a family (its title, its fields).
fn family_fields(form: &Form) -> (String, Vec<PreferenceField>) {
    match form {
        Form::Drive(f) => (
            tr("Drive"),
            vec![
                text("chemin", tr("Location (\\\\server\\share)"), &f.path),
                text("label", tr("Label as"), &f.label),
                choice(
                    "lettre",
                    tr("Drive letter"),
                    plain(&pm::LETTERS),
                    &pm::LETTERS,
                    &f.letter,
                ),
                toggle(
                    "first_free",
                    tr("Use the first available letter, starting at this one"),
                    f.first_free,
                ),
                toggle("reconnect", tr("Reconnect"), f.reconnect),
                choice(
                    "this_drive",
                    tr("This drive"),
                    display(),
                    &pv::DISPLAY,
                    &f.this_drive,
                ),
                choice(
                    "all_drives",
                    tr("All drives"),
                    display(),
                    &pv::DISPLAY,
                    &f.all_drives,
                ),
            ],
        ),
        Form::Printer(f) => {
            let mut delete_all = toggle(
                "delete_all",
                tr("Delete all shared connections"),
                f.delete_all,
            );
            delete_all.subtitle = tr("With the “Delete” action");
            (
                tr("Printer"),
                vec![
                    text("chemin", tr("Share path (\\\\server\\printer)"), &f.path),
                    toggle(
                        "default",
                        tr("Set this printer as the default printer"),
                        f.default,
                    ),
                    toggle(
                        "only_without_local",
                        tr("Only if a local printer is not present"),
                        f.only_without_local,
                    ),
                    delete_all,
                    text("location", tr("Location"), &f.location),
                    text("comment", tr("Comment"), &f.comment),
                    text("port", tr("Local port (LPT1…, optional)"), &f.port),
                    toggle("reconnect", tr("Reconnect"), f.reconnect),
                    toggle("delete_port", tr("Unmap the local port"), f.delete_port),
                ],
            )
        }
        Form::Shortcut(f) => (
            tr("Shortcut"),
            vec![
                text(
                    "chemin",
                    tr("Location and name (%DesktopDir%\\Name)"),
                    &f.path,
                ),
                choice(
                    "genre",
                    tr("Target type"),
                    vec![tr("File System Object"), tr("URL")],
                    &pv::TARGET_KINDS,
                    &f.kind,
                ),
                text("cible", tr("Target path"), &f.target),
                text("arguments", tr("Arguments"), &f.arguments),
                text("start_in", tr("Start in"), &f.start_in),
                choice(
                    "fenetre",
                    tr("Run"),
                    vec![tr("Normal window"), tr("Minimized"), tr("Maximized")],
                    &pv::WINDOWS,
                    &f.window,
                ),
                text("comment", tr("Comment"), &f.comment),
                text("icon", tr("Icon file path"), &f.icon),
                text("indice_icone", tr("Icon index"), &f.icon_index),
            ],
        ),
        Form::Registry(f) => {
            let layout = pm::registry_layout(&f.rtype, f.default);
            let mut fields = vec![
                choice("ruche", tr("Hive"), plain(&pv::HIVES), &pv::HIVES, &f.hive),
                text("cle", tr("Key path"), &f.key),
                toggle("default", tr("Default value"), f.default),
            ];
            if layout.name {
                fields.push(text("nom", tr("Value name"), &f.name));
            }
            fields.push(choice(
                "type",
                tr("Value type"),
                plain(&pv::REGISTRY_TYPES),
                &pv::REGISTRY_TYPES,
                &f.rtype,
            ));
            if layout.multiple {
                let mut lines = field(
                    "donnees",
                    tr("Value data"),
                    PreferenceFieldKind::Lines {
                        text: f.data.clone(),
                    },
                );
                lines.subtitle = tr("Value data, one string per line");
                fields.push(lines);
            } else {
                fields.push(text("donnees", tr("Value data"), &f.data));
            }
            if layout.decimal {
                fields.push(toggle(
                    "decimal",
                    tr("Decimal (otherwise hexadecimal)"),
                    f.decimal,
                ));
            }
            (tr("Registry"), fields)
        }
    }
}

/// The fields of the form of a family, then of the common options; the errors of `check`.
fn sections(form: &Form, common: &Common, check: &Check) -> Vec<PreferenceSection> {
    let (title, mut fields) = family_fields(form);
    fields.insert(
        0,
        choice(
            "action",
            tr("Action"),
            actions(),
            &gpp::ACTIONS,
            form.action(),
        ),
    );
    let mut remove = toggle(
        "remove",
        tr("Remove this item when it is no longer applied"),
        common.remove_when_not_applied,
    );
    remove.subtitle = tr("Requires the “Replace” action");
    let mut out = vec![
        PreferenceSection { title, fields },
        PreferenceSection {
            title: tr("Common options"),
            fields: vec![
                text("description", tr("Description"), &common.description),
                toggle(
                    "stop",
                    tr("Stop processing items in this extension if an error occurs"),
                    !common.ignore_errors,
                ),
                toggle(
                    "user_context",
                    tr("Run in logged-on user's security context"),
                    common.user_context,
                ),
                remove,
                toggle("disabled", tr("Disable this item"), common.disabled),
            ],
        },
    ];
    for section in &mut out {
        for field in &mut section.fields {
            field.error = match field.id.as_str() {
                "this_drive" | "all_drives" => check.in_error("affichage"),
                "remove" => check.in_error("retirer"),
                id => check.in_error(id),
            };
        }
    }
    out
}

/// A text typed in the field `id`.
fn set_text(form: &mut Form, common: &mut Common, id: &str, value: String) {
    if id == "description" {
        common.description = value;
        return;
    }
    match form {
        Form::Drive(f) => match id {
            "chemin" => f.path = value,
            "label" => f.label = value,
            _ => {}
        },
        Form::Printer(f) => match id {
            "chemin" => f.path = value,
            "location" => f.location = value,
            "comment" => f.comment = value,
            "port" => f.port = value,
            _ => {}
        },
        Form::Shortcut(f) => match id {
            "chemin" => f.path = value,
            "cible" => f.target = value,
            "arguments" => f.arguments = value,
            "start_in" => f.start_in = value,
            "comment" => f.comment = value,
            "icon" => f.icon = value,
            "indice_icone" => f.icon_index = value,
            _ => {}
        },
        Form::Registry(f) => match id {
            "cle" => f.key = value,
            "nom" => f.name = value,
            "donnees" => f.data = value,
            _ => {}
        },
    }
}

/// A switch of the field `id` moved.
fn set_on(form: &mut Form, common: &mut Common, id: &str, on: bool) {
    match id {
        "stop" => common.ignore_errors = !on,
        "user_context" => common.user_context = on,
        "remove" => common.remove_when_not_applied = on,
        "disabled" => common.disabled = on,
        _ => match form {
            Form::Drive(f) => match id {
                "first_free" => f.first_free = on,
                "reconnect" => f.reconnect = on,
                _ => {}
            },
            Form::Printer(f) => match id {
                "default" => f.default = on,
                "only_without_local" => f.only_without_local = on,
                "delete_all" => f.delete_all = on,
                "reconnect" => f.reconnect = on,
                "delete_port" => f.delete_port = on,
                _ => {}
            },
            Form::Shortcut(_) => {}
            Form::Registry(f) => match id {
                "default" => f.default = on,
                "decimal" => f.decimal = on,
                _ => {}
            },
        },
    }
}

/// A choice of the field `id`, at the rank `rank` of its list.
fn set_rank(form: &mut Form, id: &str, rank: usize) {
    let value = |values: &[&str]| pm::choice_value(values, rank);
    match (form, id) {
        (Form::Drive(f), "action") => f.action = value(&gpp::ACTIONS),
        (Form::Printer(f), "action") => f.action = value(&gpp::ACTIONS),
        (Form::Shortcut(f), "action") => f.action = value(&gpp::ACTIONS),
        (Form::Registry(f), "action") => f.action = value(&gpp::ACTIONS),
        (Form::Drive(f), "lettre") => f.letter = value(&pm::LETTERS),
        (Form::Drive(f), "this_drive") => f.this_drive = value(&pv::DISPLAY),
        (Form::Drive(f), "all_drives") => f.all_drives = value(&pv::DISPLAY),
        (Form::Shortcut(f), "genre") => f.kind = value(&pv::TARGET_KINDS),
        (Form::Shortcut(f), "fenetre") => f.window = value(&pv::WINDOWS),
        (Form::Registry(f), "ruche") => f.hive = value(&pv::HIVES),
        (Form::Registry(f), "type") => f.rtype = value(&pv::REGISTRY_TYPES),
        _ => {}
    }
}

fn dialog_title(family: Family) -> String {
    match family {
        Family::Drives => tr("Mapped Drive"),
        Family::Printers => tr("Shared Printer"),
        Family::Shortcuts => tr("Shortcut"),
        Family::Registry => tr("Registry Item"),
    }
}

impl PreferenceDialog {
    fn new(
        editor: ElementEditor,
        netbios: String,
        connection: Arc<Connection>,
        domain: String,
    ) -> Self {
        let form = editor.form();
        let common = editor.common();
        Self {
            state: Mutex::new(ItemState {
                editor,
                form,
                common,
            }),
            netbios,
            connection,
            domain,
        }
    }

    fn view_of(d: &ItemState) -> PreferenceDialogView {
        let check = d.editor.check(&d.form, &d.common);
        PreferenceDialogView {
            title: dialog_title(d.editor.family()),
            subtitle: d.editor.subtitle(),
            sections: sections(&d.form, &d.common, &check),
            targeting_title: tr("Targeting"),
            targeting_description: tr(
                "Without a filter, the item applies to everyone who receives the GPO.",
            ),
            targets: d
                .editor
                .targets()
                .into_iter()
                .enumerate()
                .map(|(i, t)| PreferenceTarget {
                    index: u32_of(i),
                    text: t.text,
                    note: t.note,
                    removable: t.removable,
                })
                .collect(),
            no_filter: pm::no_filter_text(),
            remove_filter: pm::remove_filter_text(),
            target_kinds: vec![
                tr("Security Group…"),
                tr("Organizational Unit…"),
                tr("Computer Name…"),
                tr("User…"),
            ],
            message: check.message(),
            can_continue: check.ok(),
        }
    }

    fn change(&self, f: impl FnOnce(&mut ItemState)) -> PreferenceDialogView {
        let mut d = lock(&self.state);
        f(&mut d);
        Self::view_of(&d)
    }
}

#[uniffi::export]
impl PreferenceDialog {
    pub fn view(&self) -> PreferenceDialogView {
        Self::view_of(&lock(&self.state))
    }

    pub fn set_text(&self, id: String, text: String) -> PreferenceDialogView {
        self.change(|d| set_text(&mut d.form, &mut d.common, &id, text))
    }

    pub fn set_on(&self, id: String, on: bool) -> PreferenceDialogView {
        self.change(|d| set_on(&mut d.form, &mut d.common, &id, on))
    }

    pub fn set_rank(&self, id: String, rank: u32) -> PreferenceDialogView {
        self.change(|d| {
            if let Ok(rank) = usize::try_from(rank) {
                set_rank(&mut d.form, &id, rank);
            }
        })
    }

    pub fn remove_filter(&self, index: u32) -> PreferenceDialogView {
        self.change(|d| {
            if let Ok(index) = usize::try_from(index) {
                d.editor.remove_filter(index);
            }
        })
    }

    /// The dialog of a new targeting filter of this kind.
    pub fn new_target(&self, kind: PreferenceTargetKind) -> Arc<TargetDialog> {
        let editor = lock(&self.state)
            .editor
            .new_target(kind.into(), self.netbios.clone());
        Arc::new(TargetDialog {
            state: Mutex::new(editor),
            connection: self.connection.clone(),
            domain: self.domain.clone(),
        })
    }

    /// « Continue » of the dialog of a filter: the filter added; None if it is not allowed.
    pub fn add_target(
        &self,
        target: Arc<TargetDialog>,
        input: TargetInputView,
    ) -> Option<PreferenceDialogView> {
        let filter = lock(&target.state).filter(&input.into())?;
        Some(self.change(|d| d.editor.add_filter(filter)))
    }
}

// --- The dialog of a targeting filter ------------------------------------------------------

/// What the controls of the dialog of a filter hold.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TargetInputView {
    pub computer: String,
    pub dns: bool,
    pub not: bool,
    pub or: bool,
    pub for_computer: bool,
    pub direct: bool,
}

impl From<TargetInputView> for TargetInput {
    fn from(i: TargetInputView) -> Self {
        Self {
            computer: i.computer,
            dns: i.dns,
            not: i.not,
            or: i.or,
            for_computer: i.for_computer,
            direct: i.direct,
        }
    }
}

/// What the dialog of a filter shows for its kind.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TargetDialogView {
    pub title: String,
    /// The name of a computer is typed: no search.
    pub typed: bool,
    pub for_computer_visible: bool,
    pub for_computer: bool,
    pub direct_visible: bool,
}

/// What a search of the directory gives: the text under the field, the names to choose.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TargetCandidates {
    pub count: String,
    pub rows: Vec<String>,
}

/// The dialog of a targeting filter (`preference_models::TargetEditor`).
#[derive(Debug, uniffi::Object)]
pub struct TargetDialog {
    state: Mutex<TargetEditor>,
    connection: Arc<Connection>,
    domain: String,
}

#[uniffi::export]
impl TargetDialog {
    pub fn view(&self) -> TargetDialogView {
        let e = lock(&self.state);
        let layout = e.layout();
        TargetDialogView {
            title: e.title(),
            typed: layout.typed,
            for_computer_visible: layout.for_computer,
            for_computer: layout.for_computer_set,
            direct_visible: layout.direct,
        }
    }

    /// The directory searched for `text`; None if another search started meanwhile.
    pub async fn search(&self, text: String) -> Option<TargetCandidates> {
        let Some(search) = lock(&self.state).begin_search(&text, true) else {
            return Some(TargetCandidates {
                count: String::new(),
                rows: Vec::new(),
            });
        };
        let connection = self.connection.clone();
        let generation = search.generation;
        let found = blocking("calinda gpo targeting", move || search.run(&connection)).await;
        let candidates = lock(&self.state).end_search(generation, found, &self.domain)?;
        Some(TargetCandidates {
            count: candidates.count,
            rows: candidates.rows.into_iter().map(|c| c.name).collect(),
        })
    }

    /// The result of rank `index` chosen: what the row « Chosen » says.
    pub fn choose(&self, index: u32) -> Option<String> {
        lock(&self.state).choose(usize::try_from(index).ok()?)
    }

    /// « Continue » is allowed.
    pub fn can_continue(&self, computer: String) -> bool {
        lock(&self.state).can_continue(&computer)
    }

    /// While the search runs (« Searching… »).
    pub fn searching_text(&self) -> String {
        TargetEditor::searching_text()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(part: Part, family: Family) -> ItemState {
        let editor = ElementEditor::new(part, family, None);
        ItemState {
            form: editor.form(),
            common: editor.common(),
            editor,
        }
    }

    fn field_of(v: &PreferenceDialogView, id: &str) -> Option<PreferenceField> {
        v.sections
            .iter()
            .flat_map(|s| s.fields.iter())
            .find(|f| f.id == id)
            .cloned()
    }

    #[test]
    fn a_drive_typed_field_by_field() {
        let mut d = item(Part::User, Family::Drives);
        let view = PreferenceDialog::view_of(&d);
        assert_eq!(view.sections.len(), 2);
        assert!(!view.can_continue, "an empty path is refused");
        assert!(field_of(&view, "chemin").is_some_and(|f| f.error));
        set_text(
            &mut d.form,
            &mut d.common,
            "chemin",
            "\\\\fs1\\partage".into(),
        );
        let view = PreferenceDialog::view_of(&d);
        assert!(view.can_continue, "{}", view.message);
        // The letter K, chosen by its rank.
        set_rank(&mut d.form, "lettre", 10);
        let view = PreferenceDialog::view_of(&d);
        assert!(matches!(
            field_of(&view, "lettre").map(|f| f.kind),
            Some(PreferenceFieldKind::Choice { rank: 10, .. })
        ));
        // « Remove when no longer applied » wants « Replace ».
        set_on(&mut d.form, &mut d.common, "remove", true);
        let view = PreferenceDialog::view_of(&d);
        assert!(!view.can_continue);
        assert!(field_of(&view, "remove").is_some_and(|f| f.error));
        set_rank(&mut d.form, "action", 1);
        assert!(PreferenceDialog::view_of(&d).can_continue);
    }

    #[test]
    fn a_registry_item_shows_what_its_type_wants() {
        let mut d = item(Part::Computer, Family::Registry);
        let ids = |d: &ItemState| -> Vec<String> {
            PreferenceDialog::view_of(d).sections[0]
                .fields
                .iter()
                .map(|f| f.id.clone())
                .collect()
        };
        assert!(ids(&d).contains(&"nom".to_owned()));
        assert!(!ids(&d).contains(&"decimal".to_owned()));
        // REG_DWORD: the switch « decimal »; the default value: no name.
        set_rank(&mut d.form, "type", 3);
        assert!(ids(&d).contains(&"decimal".to_owned()));
        set_on(&mut d.form, &mut d.common, "default", true);
        assert!(!ids(&d).contains(&"nom".to_owned()));
    }
}
