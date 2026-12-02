// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The « Attributes » tab of the sheet (`annuaire_views::attribute_editor`): every attribute
//! of the object decoded by its syntax, the values of one attribute changed in a dialog, the
//! auxiliary classes ticked. A change confirmed goes into the draft of the sheet, beside the
//! inputs of the other tabs, and is applied with « Apply… » after the preview: the tab
//! writes nothing itself.
//!
//! [`AttributeTab`] holds the `Editor` of one sheet, the values being changed
//! ([`ValueDraft`]) and the classes being ticked ([`ClassesDraft`]). The interface asks
//! [`AttributeTab::refresh`] when the tab is shown or the draft changed: it reads the object
//! and the schema once per reading of the sheet, then redoes the rows from the draft.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use annuaire_core::cache::Source;
use annuaire_views::attribute_editor::{
    self as ae, ClassesDraft, Editor, Received, TabStep, ValueDraft,
};
use annuaire_views::attribute_views::AttributeLine;

use crate::blocking::{blocking, lock};
use crate::sheet::{Sheet, SheetBar};

// --- Records -------------------------------------------------------------------------------

/// A row of the table of the attributes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttributeRow {
    pub name: String,
    /// The first values, or « <not set> ».
    pub summary: String,
    /// Syntax, « multi-valued ».
    pub kind: String,
    /// « modified », « read-only » or empty.
    pub state: String,
    /// Why it cannot be changed here; None: it can.
    pub reason: Option<String>,
    pub modified: bool,
    pub filled: bool,
}

fn row_of(line: &AttributeLine) -> AttributeRow {
    AttributeRow {
        name: line.name.clone(),
        summary: line.summary(),
        kind: line.kind(),
        state: line.state(),
        reason: line.reason.clone(),
        modified: line.modified(),
        filled: line.filled(),
    }
}

/// The rows after the filter.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttributeRows {
    pub rows: Vec<AttributeRow>,
    /// « 12 attributes out of 240 ».
    pub count: String,
    /// Position of the row selected before, if it is still shown.
    pub selected: Option<u32>,
    /// « Auxiliary Classes… » can be used.
    pub classes_editable: bool,
}

/// What [`AttributeTab::refresh`] comes to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AttributeListing {
    Rows {
        rows: AttributeRows,
    },
    /// The error page: its message (under « Cannot read »).
    Failed {
        message: String,
    },
    /// Nothing changed, or a newer reading overtook this one: keep what is shown.
    Unchanged,
}

/// The filter of the table, as the controls hold it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttributeFilter {
    pub search: String,
    /// « Set »: only the attributes that have a value.
    pub filled: bool,
    /// « Editable »: only those this account can change here.
    pub editable: bool,
    /// The name of the row selected.
    pub chosen: Option<String>,
}

/// A value of the list of a multi-valued attribute.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttributeValueRow {
    pub text: String,
    /// Not read on the object: « to add ».
    pub to_add: bool,
    /// Accessible name of its remove button; None if it cannot be removed.
    pub remove_label: Option<String>,
}

/// The values of the dialog and what they allow.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttributeValues {
    pub rows: Vec<AttributeValueRow>,
    /// « 3 values, 1 to remove ».
    pub count: String,
}

/// The dialog of the values of one attribute, at its opening.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AttributeDialog {
    pub title: String,
    /// Syntax, number of values, bounds.
    pub description: String,
    /// Why it cannot be changed; None if it can.
    pub reason: Option<String>,
    /// « Confirm » is shown; otherwise the dialog only closes.
    pub editable: bool,
    /// One field for the only value; otherwise the list.
    pub single: bool,
    /// The field that adds a value is shown.
    pub addable: bool,
    /// Help of the input, under the fields.
    pub help: String,
    /// Text of the only value, as it is typed.
    pub initial: String,
    pub values: AttributeValues,
}

/// The answer to « Add » in the dialog of the values.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ValueAdded {
    /// The input refused, under the field; None: added (the field is emptied).
    pub problem: Option<String>,
    pub values: AttributeValues,
}

/// What « Confirm » of a dialog comes to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AttributeKept {
    /// In the draft of the sheet: the dialog closes, the bar is this one.
    Kept { bar: SheetBar },
    /// Refused by the draft (changed in another tab, invalid value): the message, in the
    /// dialog.
    Refused { message: String },
}

/// An auxiliary class offered.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuxiliaryClassRow {
    pub name: String,
    /// What it brings, its mandatory attributes, why it cannot be changed: one per line.
    pub details: String,
    pub ticked: bool,
    pub changeable: bool,
}

/// The dialog of the auxiliary classes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuxiliaryClasses {
    pub rows: Vec<AuxiliaryClassRow>,
    /// The only row of an empty list.
    pub empty: String,
}

/// What the dialog says of the classes ticked.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ClassesChange {
    pub confirmable: bool,
    /// « To add: …; To remove: … ».
    pub message: String,
}

// --- The tab -------------------------------------------------------------------------------

/// The « Attributes » tab of one sheet.
#[derive(uniffi::Object)]
pub struct AttributeTab {
    sheet: Arc<Sheet>,
    editor: Mutex<Editor>,
    value: Mutex<Option<ValueDraft>>,
    classes: Mutex<Option<ClassesDraft>>,
}

impl std::fmt::Debug for AttributeTab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttributeTab").finish_non_exhaustive()
    }
}

impl AttributeTab {
    fn rows_now(&self, editor: &Editor, filter: &AttributeFilter) -> AttributeRows {
        let shown = editor.shown_lines(
            &filter.search,
            filter.filled,
            filter.editable,
            filter.chosen.as_deref(),
        );
        AttributeRows {
            rows: shown.lines.iter().map(|l| row_of(l)).collect(),
            count: shown.count,
            selected: shown.selected.and_then(|p| u32::try_from(p).ok()),
            classes_editable: editor.classes_editable(),
        }
    }

    /// Redoes the rows from the draft of the sheet.
    fn fill(&self, editor: &mut Editor) -> bool {
        let edits = lock(&self.sheet.model).draft.edits.clone();
        editor.fill(&edits)
    }

    fn values_of(draft: &ValueDraft) -> AttributeValues {
        AttributeValues {
            rows: draft
                .rows()
                .into_iter()
                .map(|row| AttributeValueRow {
                    text: row.text,
                    to_add: row.to_add,
                    remove_label: row.remove_label,
                })
                .collect(),
            count: draft.count_text(),
        }
    }

    /// Puts the change of `line` into the draft of the sheet; the rows are then stale.
    fn keep(&self, line: &AttributeLine, wanted: Vec<Vec<u8>>) -> AttributeKept {
        let edit = ae::edit_of(line, wanted);
        let mut model = lock(&self.sheet.model);
        match model.draft.edit(edit) {
            Ok(()) => {
                let bar = model.bar().into();
                drop(model);
                lock(&self.editor).draft_changed(false);
                AttributeKept::Kept { bar }
            }
            Err(error) => AttributeKept::Refused {
                message: error.message(),
            },
        }
    }
}

#[uniffi::export]
impl Sheet {
    /// The « Attributes » tab of this sheet; nothing is read before
    /// [`AttributeTab::refresh`].
    pub fn attribute_tab(self: Arc<Self>) -> Arc<AttributeTab> {
        let read_only = lock(&self.model).read_only;
        Arc::new(AttributeTab {
            sheet: self,
            editor: Mutex::new(Editor::new(read_only)),
            value: Mutex::new(None),
            classes: Mutex::new(None),
        })
    }
}

#[uniffi::export]
impl AttributeTab {
    /// The tab is shown, or the draft changed while it is: reads the object and the schema
    /// if nothing was read for this reading of the sheet, then redoes the rows.
    pub async fn refresh(&self, filter: AttributeFilter) -> AttributeListing {
        let step = lock(&self.editor).shown();
        match step {
            TabStep::Nothing => return AttributeListing::Unchanged,
            TabStep::Fill => {
                let mut editor = lock(&self.editor);
                self.fill(&mut editor);
                return AttributeListing::Rows {
                    rows: self.rows_now(&editor, &filter),
                };
            }
            TabStep::Read => {}
        }
        let Some(number) = lock(&self.editor).start_reading() else {
            return AttributeListing::Unchanged;
        };
        let source: Arc<dyn Source> = self.sheet.source.clone();
        let dn = self.sheet.dn();
        let read = blocking("calinda attributes", move || ae::read(&source, &dn)).await;
        let mut editor = lock(&self.editor);
        match editor.received(number, Some(read), &self.sheet.domain) {
            Received::Ignored => AttributeListing::Unchanged,
            Received::Failed(message) => AttributeListing::Failed { message },
            Received::Read => {
                self.fill(&mut editor);
                AttributeListing::Rows {
                    rows: self.rows_now(&editor, &filter),
                }
            }
        }
    }

    /// The filter changed: the rows already read, filtered again.
    pub fn filter(&self, filter: AttributeFilter) -> AttributeRows {
        self.rows_now(&lock(&self.editor), &filter)
    }

    /// The draft of the sheet changed elsewhere (an input, « Discard »): the rows are redone
    /// at the next [`AttributeTab::refresh`].
    pub fn draft_changed(&self) {
        lock(&self.editor).draft_changed(false);
    }

    /// The sheet was read again: what was read here is forgotten.
    pub fn invalidate(&self) {
        lock(&self.editor).invalidate(false);
        *lock(&self.value) = None;
        *lock(&self.classes) = None;
    }

    // --- Values of one attribute -----------------------------------------------------------

    /// Opens the dialog of the values of `name`; None if the row is no longer there.
    pub fn open_values(&self, name: String) -> Option<AttributeDialog> {
        let draft = ValueDraft::new(lock(&self.editor).line(&name)?);
        let form = draft.form();
        let values = Self::values_of(&draft);
        *lock(&self.value) = Some(draft);
        Some(AttributeDialog {
            title: form.title,
            description: form.description,
            reason: form.reason,
            editable: form.editable,
            single: form.single,
            addable: form.addable,
            help: form.help,
            initial: form.initial,
            values,
        })
    }

    /// The text of the only value typed: the message if it is refused (an empty field is
    /// accepted: it clears the attribute).
    pub fn check_value(&self, text: String) -> Option<String> {
        lock(&self.value).as_mut()?.check(&text)
    }

    /// « Confirm » can be pressed, given the field of the only value and the one that adds.
    pub fn values_confirmable(&self, value: String, addition: String) -> bool {
        lock(&self.value)
            .as_ref()
            .is_some_and(|d| d.confirmable(&value, &addition))
    }

    /// « Add »: the value typed added to the list.
    pub fn add_value(&self, text: String) -> Option<ValueAdded> {
        let mut value = lock(&self.value);
        let draft = value.as_mut()?;
        let problem = draft.add(&text).err();
        Some(ValueAdded {
            problem,
            values: Self::values_of(draft),
        })
    }

    /// The value at `index` of the list removed.
    pub fn remove_value(&self, index: u32) -> Option<AttributeValues> {
        let mut value = lock(&self.value);
        let draft = value.as_mut()?;
        let removed = draft.rows().get(index as usize)?.value.clone();
        draft.remove(&removed);
        Some(Self::values_of(draft))
    }

    /// « Confirm »: the values given to the draft of the sheet. `value` is the field of the
    /// only value (ignored for a list).
    pub fn confirm_values(&self, value: String) -> Option<AttributeKept> {
        let (line, wanted) = {
            let guard = lock(&self.value);
            let draft = guard.as_ref()?;
            (draft.line().clone(), draft.confirmed(&value)?)
        };
        let kept = self.keep(&line, wanted);
        if matches!(kept, AttributeKept::Kept { .. }) {
            *lock(&self.value) = None;
        }
        Some(kept)
    }

    /// The dialog of the values closed without « Confirm ».
    pub fn close_values(&self) {
        *lock(&self.value) = None;
    }

    // --- Auxiliary classes -----------------------------------------------------------------

    /// « Auxiliary Classes… »: those the schema offers for the object; None before the
    /// reading.
    pub fn open_classes(&self) -> Option<AuxiliaryClasses> {
        let draft = lock(&self.editor).classes()?;
        let rows = draft
            .rows()
            .into_iter()
            .map(|row| AuxiliaryClassRow {
                name: row.name,
                details: row.details,
                ticked: row.ticked,
                changeable: row.changeable,
            })
            .collect();
        *lock(&self.classes) = Some(draft);
        Some(AuxiliaryClasses {
            rows,
            empty: ClassesDraft::empty_text(),
        })
    }

    /// The classes ticked now, by name: what changes.
    pub fn classes_change(&self, chosen: Vec<String>) -> Option<ClassesChange> {
        let chosen: HashSet<String> = chosen.into_iter().collect();
        let summary = lock(&self.classes).as_ref()?.summary(&chosen);
        Some(ClassesChange {
            confirmable: summary.confirmable,
            message: summary.message,
        })
    }

    /// « Confirm »: `objectClass` changed in the draft of the sheet.
    pub fn confirm_classes(&self, chosen: Vec<String>) -> Option<AttributeKept> {
        let chosen: HashSet<String> = chosen.into_iter().collect();
        let (line, wanted) = {
            let guard = lock(&self.classes);
            let draft = guard.as_ref()?;
            (draft.line().clone(), draft.edit(&chosen).wanted)
        };
        let kept = self.keep(&line, wanted);
        if matches!(kept, AttributeKept::Kept { .. }) {
            *lock(&self.classes) = None;
        }
        Some(kept)
    }

    pub fn close_classes(&self) {
        *lock(&self.classes) = None;
    }

    /// Every row once read, as `name, type, state, reason, summary, values` (trials).
    pub fn trial_lines(&self) -> Vec<String> {
        lock(&self.editor).trial_lines().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_says_what_the_line_is() {
        let line = AttributeLine {
            name: "description".into(),
            description: None,
            values: vec![b"old".to_vec()],
            wanted: vec![b"new".to_vec()],
            texts: vec!["new".into()],
            reason: Some("computed".into()),
        };
        let row = row_of(&line);
        assert_eq!(row.summary, "new");
        assert!(row.modified);
        assert!(row.filled);
        assert_eq!(row.state, "modified");
        assert_eq!(row.kind, "Not in the schema");
        assert_eq!(row.reason.as_deref(), Some("computed"));
    }
}
