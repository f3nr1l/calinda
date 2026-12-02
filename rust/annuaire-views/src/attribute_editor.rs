// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! State of the attribute editor, without a toolkit (« Attributes » tab of the sheet, J4.4):
//! what is read and when ([`Editor`]), the values of one attribute being changed
//! ([`ValueDraft`]) and the auxiliary classes being ticked ([`ClassesDraft`]). The rows and
//! the texts come from `attribute_views`, the syntax of an input from `inputs`.
//!
//! The interface owns an [`Editor`] per sheet. It asks it what a gesture requires (read the
//! object, redo the rows, nothing), runs [`read`] off its main thread, and gives the answer
//! back with the number of the reading: an answer of an outdated reading is ignored. A change
//! confirmed in a dialog becomes an `AttributeEdit` ([`edit_of`]) that the interface puts in
//! the draft of the sheet.

use std::collections::HashSet;
use std::sync::Arc;

use annuaire_core::cache::Source;
use annuaire_core::connection::Failure;
use annuaire_core::schema::{Schema, SchemaError, edit_text};
use annuaire_core::source::Record;

use crate::attribute_views::{self as av, AttributeLine, AuxiliaryClass};
use crate::errors;
use crate::i18n::{fill, tr, tr_n};
use crate::inputs;
use crate::sheet_views::AttributeEdit;

fn schema_message(error: &SchemaError, domain: &str) -> String {
    match error {
        SchemaError::Failure(f) => errors::failure_problem(f, domain).message,
        SchemaError::Search(e) => errors::search_problem(e, domain).message,
    }
}

/// The object and the schema, as read by [`read`].
pub type Read = (
    Result<Option<Record>, Failure>,
    Result<Arc<Schema>, SchemaError>,
);

/// Reads the whole object (`EDITOR_ATTRIBUTES`) and the schema (once per source), in
/// parallel. Blocking: to run off the interface thread.
pub fn read(source: &Arc<dyn Source>, dn: &str) -> Read {
    std::thread::scope(|scope| {
        let schema = scope.spawn(|| source.schema());
        let record = source.record(dn, &av::EDITOR_ATTRIBUTES);
        match schema.join() {
            Ok(schema) => (record, schema),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    })
}

/// What the tab must do when it becomes visible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TabStep {
    /// Nothing was read: read the object ([`Editor::start_reading`]).
    Read,
    /// The rows no longer show the draft: redo them ([`Editor::fill`]).
    Fill,
    Nothing,
}

/// What became of an answer given to [`Editor::received`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// Answer of an outdated reading, or reading lost: nothing to show.
    Ignored,
    /// The object is kept: the rows are to fill ([`Editor::fill`]).
    Read,
    /// The message of the error page.
    Failed(String),
}

/// The rows shown after the filter.
#[derive(Debug)]
pub struct Shown<'a> {
    pub lines: Vec<&'a AttributeLine>,
    /// « 12 attributes out of 240 ».
    pub count: String,
    /// Position, among `lines`, of the row that was selected before; None if it is filtered
    /// out.
    pub selected: Option<usize>,
}

/// The attributes of an object and what the tab knows of their reading.
#[derive(Debug, Default)]
pub struct Editor {
    read_only: bool,
    read: Option<(Record, Arc<Schema>)>,
    all: Vec<AttributeLine>,
    /// The rows no longer show the draft (refreshed when shown).
    stale: bool,
    /// Number of the reading in progress: an answer of an outdated reading is ignored.
    reading: u64,
    busy: bool,
}

impl Editor {
    pub fn new(read_only: bool) -> Self {
        Self {
            read_only,
            ..Self::default()
        }
    }

    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    /// The object was read.
    pub fn is_read(&self) -> bool {
        self.read.is_some()
    }

    /// The tab becomes visible (`montrer`).
    pub fn shown(&self) -> TabStep {
        if self.read.is_none() {
            TabStep::Read
        } else if self.stale {
            TabStep::Fill
        } else {
            TabStep::Nothing
        }
    }

    /// The draft of the sheet changed: true if the rows are to redo at once, the tab being
    /// shown (`visible`); else they will be when it is shown (`rafraichir`).
    pub fn draft_changed(&mut self, visible: bool) -> bool {
        self.stale = true;
        visible && self.read.is_some()
    }

    /// The object was read again by the sheet: what was read here is forgotten. True if the
    /// tab, being shown (`visible`), must read at once (`invalider`).
    pub fn invalidate(&mut self, visible: bool) -> bool {
        self.read = None;
        self.reading += 1;
        self.busy = false;
        visible
    }

    /// Starts a reading: its number, to give back with the answer; None if one is already in
    /// progress.
    pub fn start_reading(&mut self) -> Option<u64> {
        if std::mem::replace(&mut self.busy, true) {
            return None;
        }
        self.reading += 1;
        Some(self.reading)
    }

    /// The answer of the reading `number` (None if it was lost); `domain` names the domain in
    /// the messages.
    pub fn received(&mut self, number: u64, read: Option<Read>, domain: &str) -> Received {
        if number != self.reading || !self.busy {
            return Received::Ignored; // outdated reading
        }
        self.busy = false;
        let Some((record, schema)) = read else {
            return Received::Ignored;
        };
        let schema = match schema {
            Ok(schema) => schema,
            Err(error) => return Received::Failed(schema_message(&error, domain)),
        };
        match record {
            Ok(Some(record)) => {
                self.read = Some((record, schema));
                Received::Read
            }
            Ok(None) => Received::Failed(tr("This object no longer exists.")),
            Err(failure) => Received::Failed(errors::failure_problem(&failure, domain).message),
        }
    }

    /// Every row from the object read and the changes waiting in the draft of the sheet; false
    /// if nothing was read (`_remplir`).
    pub fn fill(&mut self, edits: &[AttributeEdit]) -> bool {
        let Some((record, schema)) = self.read.as_ref() else {
            return false;
        };
        self.stale = false;
        self.all = av::lines(
            &record.entry.dn,
            &record.entry.attributes,
            schema,
            edits,
            self.read_only,
        );
        true
    }

    /// Every row, before the filter.
    pub fn lines(&self) -> &[AttributeLine] {
        &self.all
    }

    /// The row of the attribute `name`, without case.
    pub fn line(&self, name: &str) -> Option<&AttributeLine> {
        self.all.iter().find(|l| l.name.eq_ignore_ascii_case(name))
    }

    /// « Auxiliary Classes… » can be used. No objectClass in allowedAttributesEffective with
    /// Samba: the DC will decide.
    pub fn classes_editable(&self) -> bool {
        self.line("objectclass").is_some() && !self.read_only
    }

    /// The rows after the filter: search by name, « filled only », « editable only »;
    /// `chosen` is the name of the row selected before.
    pub fn shown_lines(
        &self,
        search: &str,
        filled: bool,
        editable: bool,
        chosen: Option<&str>,
    ) -> Shown<'_> {
        let lines = av::filter(&self.all, search, filled, editable);
        let count = av::describe_count(lines.len(), self.all.len());
        let selected = lines.iter().position(|x| chosen == Some(x.name.as_str()));
        Shown {
            lines,
            count,
            selected,
        }
    }

    /// The auxiliary classes offered for the object, with the row of `objectClass`; None
    /// before the reading or without that row (`edit_classes`).
    pub fn classes(&self) -> Option<ClassesDraft> {
        let (_, schema) = self.read.as_ref()?;
        let class = self.line("objectclass").cloned()?;
        let text = |v: &Vec<u8>| String::from_utf8_lossy(v).into_owned();
        let read_classes: Vec<String> = class.values.iter().map(text).collect();
        let wanted: Vec<String> = class.wanted.iter().map(text).collect();
        let filled: HashSet<String> = self
            .all
            .iter()
            .filter(|x| x.filled())
            .map(|x| x.name.to_lowercase())
            .collect();
        let offered = av::auxiliary_classes(&read_classes, schema, &wanted, &filled);
        Some(ClassesDraft::new(class, offered))
    }

    /// Every row once read, as `name, type, state, reason, summary, values` (trials).
    pub fn trial_lines(&self) -> Option<Vec<String>> {
        self.read.as_ref()?;
        Some(
            self.all
                .iter()
                .map(|l| {
                    let values: Vec<String> = l
                        .values
                        .iter()
                        .map(|v| av::show(l.description.as_ref(), &l.name, v, true))
                        .collect();
                    format!(
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        l.name,
                        l.kind(),
                        l.state(),
                        l.reason.clone().unwrap_or_default(),
                        l.summary(),
                        values.join(" | ")
                    )
                })
                .collect(),
        )
    }
}

/// The change of `line` to `wanted`, for the draft of the sheet (`_garder`).
pub fn edit_of(line: &AttributeLine, wanted: Vec<Vec<u8>>) -> AttributeEdit {
    AttributeEdit {
        attribute: line.name.clone(),
        single: line.single(),
        origin: line.values.clone(),
        wanted,
    }
}

// --- Values of an attribute ------------------------------------------------------------------

/// What the dialog of the values shows at its opening.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueForm {
    /// Name of the attribute.
    pub title: String,
    /// Syntax, number of values, bounds.
    pub description: String,
    /// Why the attribute cannot be changed; None if it can.
    pub reason: Option<String>,
    /// The values can be changed: « Confirm » is shown, else the dialog only closes.
    pub editable: bool,
    /// One field for the only value, else the list of the values.
    pub single: bool,
    /// The field that adds a value to the list is shown.
    pub addable: bool,
    /// Help of the input, under the fields; empty when nothing can be changed.
    pub help: String,
    /// Text of the only value, as it is typed.
    pub initial: String,
}

/// A value of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueRow {
    pub value: Vec<u8>,
    pub text: String,
    /// Not read on the object: « to add ».
    pub to_add: bool,
    /// Accessible name of its remove button; None if the value cannot be removed.
    pub remove_label: Option<String>,
}

/// The values of one attribute being changed in its dialog (`AnnuaireDialogueAttribut`).
#[derive(Debug, Clone)]
pub struct ValueDraft {
    line: AttributeLine,
    wanted: Vec<Vec<u8>>,
    /// The last input checked was refused.
    invalid: bool,
    initial: String,
}

impl ValueDraft {
    pub fn new(line: &AttributeLine) -> Self {
        let initial = match (&line.description, line.wanted.first()) {
            (Some(d), Some(v)) if line.editable() && line.single() => edit_text(d, v),
            _ => String::new(),
        };
        Self {
            line: line.clone(),
            wanted: line.wanted.clone(),
            invalid: false,
            initial,
        }
    }

    pub fn line(&self) -> &AttributeLine {
        &self.line
    }

    fn editable(&self) -> bool {
        self.line.editable() && self.line.description.is_some()
    }

    /// One field: an attribute of one value that can be changed.
    pub fn single(&self) -> bool {
        self.editable() && self.line.single()
    }

    pub fn form(&self) -> ValueForm {
        let line = &self.line;
        let editable = self.editable();
        ValueForm {
            title: line.name.clone(),
            description: av::attribute_description(line),
            reason: (!line.editable()).then(|| line.reason.clone().unwrap_or_default()),
            editable,
            single: self.single(),
            addable: editable && !line.single(),
            help: if editable {
                av::input_help(line)
            } else {
                String::new()
            },
            initial: self.initial.clone(),
        }
    }

    /// Help of the input: what the message shows when the input is not refused.
    pub fn help(&self) -> String {
        av::input_help(&self.line)
    }

    // --- Several values ----------------------------------------------------------------------

    /// The values wanted (`_montrer_valeurs`).
    pub fn rows(&self) -> Vec<ValueRow> {
        let line = &self.line;
        self.wanted
            .iter()
            .map(|value| {
                let text = av::show(line.description.as_ref(), &line.name, value, true);
                ValueRow {
                    value: value.clone(),
                    to_add: !line.values.contains(value),
                    remove_label: line
                        .editable()
                        .then(|| fill(&tr("Remove {valeur}"), &[("valeur", &text)])),
                    text,
                }
            })
            .collect()
    }

    /// « 3 values, 1 to remove ».
    pub fn count_text(&self) -> String {
        let removed = self
            .line
            .values
            .iter()
            .filter(|v| !self.wanted.contains(v))
            .count();
        let n = self.wanted.len();
        let text = fill(
            &tr_n("{n} value", "{n} values", n as u64),
            &[("n", &n.to_string())],
        );
        if removed > 0 {
            fill(
                &tr("{texte}, {r} to remove"),
                &[("texte", &text), ("r", &removed.to_string())],
            )
        } else {
            text
        }
    }

    /// Removes a value of the list (`_retirer`).
    pub fn remove(&mut self, value: &[u8]) {
        if let Some(i) = self.wanted.iter().position(|v| v == value) {
            self.wanted.remove(i);
        }
    }

    /// Adds the value typed to the list: true if it was added (the field is then emptied),
    /// false if the attribute is not in the schema, the message if the input is refused
    /// (`add`).
    pub fn add(&mut self, text: &str) -> Result<bool, String> {
        let Some(description) = self.line.description.as_ref() else {
            return Ok(false);
        };
        let value = match inputs::read_input(description, text) {
            Ok(value) => value,
            Err(problem) => {
                self.invalid = true;
                return Err(problem);
            }
        };
        if self.wanted.contains(&value) {
            self.invalid = true;
            return Err(tr("This value is already there."));
        }
        self.wanted.push(value);
        Ok(true)
    }

    // --- One value ---------------------------------------------------------------------------

    /// Checks an input as it is typed, an empty one being accepted: the message if it is
    /// refused (`_verifier`).
    pub fn check(&mut self, text: &str) -> Option<String> {
        let problem = match self.line.description.as_ref() {
            Some(description) if !text.trim().is_empty() => {
                inputs::read_input(description, text).err()
            }
            _ => None,
        };
        self.invalid = problem.is_some();
        problem
    }

    /// Wanted value of an attribute of one value, from the text of its field; None if the
    /// input is invalid (`_voulues_unique`).
    pub fn single_wanted(&self, text: &str) -> Option<Vec<Vec<u8>>> {
        let line = &self.line;
        let description = line.description.as_ref()?;
        if text.trim().is_empty() {
            return Some(Vec::new());
        }
        if text.trim() == self.initial.trim() && !line.wanted.is_empty() {
            return Some(line.wanted.clone()); // unchanged: the value read, byte for byte
        }
        inputs::read_input(description, text).ok().map(|v| vec![v])
    }

    /// « Confirm » can be used: something changed, and no refused input is waiting. `value`
    /// is the text of the field of the only value, `addition` the one of the field that adds
    /// (`_actualiser`).
    pub fn confirmable(&self, value: &str, addition: &str) -> bool {
        let line = &self.line;
        if line.single() {
            self.single_wanted(value)
                .is_some_and(|wanted| wanted != line.wanted)
        } else {
            self.wanted != line.wanted && !(self.invalid && !addition.trim().is_empty())
        }
    }

    /// The values to give to the draft of the sheet; None if the only value is invalid
    /// (`confirm`).
    pub fn confirmed(&self, value: &str) -> Option<Vec<Vec<u8>>> {
        if self.line.single() {
            self.single_wanted(value)
        } else {
            Some(self.wanted.clone())
        }
    }
}

// --- Auxiliary classes -----------------------------------------------------------------------

/// A class offered, as the dialog shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassRow {
    pub name: String,
    /// What the class brings, its mandatory attributes, why it cannot be changed: one per
    /// line.
    pub details: String,
    pub ticked: bool,
    /// False: the class cannot be ticked or unticked (the reason is in `details`).
    pub changeable: bool,
}

/// What the dialog says of the classes ticked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassesSummary {
    /// Something changes: « Confirm » can be used.
    pub confirmable: bool,
    /// « To add: …; To remove: … ».
    pub message: String,
}

/// The auxiliary classes of an object being ticked (`AnnuaireDialogueClasses`).
#[derive(Debug, Clone)]
pub struct ClassesDraft {
    line: AttributeLine,
    classes: Vec<AuxiliaryClass>,
}

impl ClassesDraft {
    /// `line`: the row of `objectClass`; `classes`: those the schema offers.
    pub fn new(line: AttributeLine, classes: Vec<AuxiliaryClass>) -> Self {
        Self { line, classes }
    }

    /// The row of `objectClass`.
    pub fn line(&self) -> &AttributeLine {
        &self.line
    }

    pub fn rows(&self) -> Vec<ClassRow> {
        self.classes
            .iter()
            .map(|class| {
                let mut details = vec![class.subtitle()];
                if !class.mandatory.is_empty() {
                    details.push(fill(
                        &tr("Mandatory: {liste}"),
                        &[("liste", &class.mandatory.join(", "))],
                    ));
                }
                if let Some(reason) = &class.reason {
                    details.push(reason.clone());
                }
                ClassRow {
                    name: class.name.clone(),
                    details: details.join("\n"),
                    ticked: class.wanted,
                    changeable: class.reason.is_none(),
                }
            })
            .collect()
    }

    /// The only row of an empty list.
    pub fn empty_text() -> String {
        tr("No auxiliary class offered for this object.")
    }

    /// The edit of `objectClass` for the classes ticked (`chosen`, their names).
    pub fn edit(&self, chosen: &HashSet<String>) -> AttributeEdit {
        av::classes_edit(&self.line.values, &self.classes, chosen)
    }

    /// `_change`.
    pub fn summary(&self, chosen: &HashSet<String>) -> ClassesSummary {
        let line = &self.line;
        let wanted = self.edit(chosen).wanted;
        let text = |v: &Vec<u8>| String::from_utf8_lossy(v).into_owned();
        let added: Vec<String> = wanted
            .iter()
            .filter(|v| !line.values.contains(v))
            .map(text)
            .collect();
        let removed: Vec<String> = line
            .values
            .iter()
            .filter(|v| !wanted.contains(v))
            .map(text)
            .collect();
        let mut pieces = Vec::new();
        if !added.is_empty() {
            pieces.push(fill(
                &tr("To add: {liste}"),
                &[("liste", &added.join(", "))],
            ));
        }
        if !removed.is_empty() {
            pieces.push(fill(
                &tr("To remove: {liste}"),
                &[("liste", &removed.join(", "))],
            ));
        }
        ClassesSummary {
            confirmable: wanted != line.wanted,
            message: pieces.join(&tr("; ")),
        }
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::schema::{AttributeDescription, Syntax};

    use super::*;

    fn description(name: &str, syntax: Syntax, single: bool) -> AttributeDescription {
        AttributeDescription {
            name: name.into(),
            syntax,
            single,
            lower: None,
            upper: None,
            system: false,
            constructed: false,
            link: None,
            guid: Vec::new(),
        }
    }

    fn line(name: &str, syntax: Syntax, single: bool, values: &[&str]) -> AttributeLine {
        let values: Vec<Vec<u8>> = values.iter().map(|v| v.as_bytes().to_vec()).collect();
        AttributeLine {
            name: name.into(),
            description: Some(description(name, syntax, single)),
            values: values.clone(),
            wanted: values,
            texts: Vec::new(),
            reason: None,
        }
    }

    #[test]
    fn tab_steps() {
        let mut editor = Editor::new(false);
        assert_eq!(editor.shown(), TabStep::Read);
        assert!(!editor.is_read());
        // Nothing read: the draft changing redoes nothing, even shown.
        assert!(!editor.draft_changed(true));
        assert!(!editor.fill(&[]));
        assert!(!editor.classes_editable());
        assert!(editor.classes().is_none());
        assert!(editor.trial_lines().is_none());
        // One reading at a time.
        assert_eq!(editor.start_reading(), Some(1));
        assert_eq!(editor.start_reading(), None);
        // A lost reading frees the tab.
        assert_eq!(editor.received(1, None, "lab.test"), Received::Ignored);
        assert_eq!(editor.start_reading(), Some(2));
        // The sheet read the object again meanwhile: the answer is outdated.
        assert!(editor.invalidate(true));
        assert!(!editor.invalidate(false));
        assert_eq!(editor.received(2, None, "lab.test"), Received::Ignored);
        assert_eq!(editor.start_reading(), Some(5));
        assert_eq!(editor.received(4, None, "lab.test"), Received::Ignored);
        // Still busy: the outdated answer did not free the reading in progress.
        assert_eq!(editor.start_reading(), None);
    }

    #[test]
    fn missing_object() {
        let mut editor = Editor::new(false);
        let number = editor.start_reading().unwrap();
        let read: Read = (Ok(None), Ok(Arc::new(Schema::default())));
        assert_eq!(
            editor.received(number, Some(read), "lab.test"),
            Received::Failed("This object no longer exists.".into())
        );
        assert_eq!(editor.shown(), TabStep::Read);
    }

    #[test]
    fn single_value() {
        let mut draft = ValueDraft::new(&line("description", Syntax::Unicode, true, &["old"]));
        let form = draft.form();
        assert!(form.editable && form.single && !form.addable);
        assert_eq!(form.initial, "old");
        assert_eq!(form.reason, None);
        // Unchanged: nothing to confirm.
        assert!(!draft.confirmable("old", ""));
        assert!(!draft.confirmable(" old ", ""));
        assert_eq!(draft.confirmed("old"), Some(vec![b"old".to_vec()]));
        // Changed, then emptied.
        assert_eq!(draft.check("new"), None);
        assert!(draft.confirmable("new", ""));
        assert_eq!(draft.confirmed("new"), Some(vec![b"new".to_vec()]));
        assert!(draft.confirmable("  ", ""));
        assert_eq!(draft.confirmed(""), Some(Vec::new()));
    }

    #[test]
    fn single_value_refused() {
        let mut draft = ValueDraft::new(&line("x", Syntax::Integer, true, &["3"]));
        assert!(draft.check("three").is_some());
        assert!(!draft.confirmable("three", ""));
        assert_eq!(draft.confirmed("three"), None);
        // An empty input is never an error while typing.
        assert_eq!(draft.check("  "), None);
        assert_eq!(draft.check("4"), None);
        assert!(draft.confirmable("4", ""));
    }

    #[test]
    fn several_values() {
        let mut draft = ValueDraft::new(&line("otherTelephone", Syntax::Unicode, false, &["1"]));
        let form = draft.form();
        assert!(form.editable && !form.single && form.addable);
        assert_eq!(form.initial, "");
        assert!(!draft.confirmable("", ""));
        assert_eq!(draft.add("2"), Ok(true));
        assert_eq!(
            draft.add("2"),
            Err("This value is already there.".to_owned())
        );
        // The refused input still waits in the field: no confirmation.
        assert!(!draft.confirmable("", "2"));
        // The field emptied, the check passes again.
        assert_eq!(draft.check(""), None);
        assert!(draft.confirmable("", ""));
        let rows = draft.rows();
        let [read, added] = rows.as_slice() else {
            panic!("two rows expected: {rows:?}");
        };
        assert!(!read.to_add && added.to_add);
        assert_eq!(added.remove_label.as_deref(), Some("Remove 2"));
        assert_eq!(draft.count_text(), "2 values");
        draft.remove(b"1");
        assert_eq!(draft.count_text(), "1 value, 1 to remove");
        assert_eq!(draft.confirmed(""), Some(vec![b"2".to_vec()]));
        // Back to what was read: nothing to confirm.
        draft.remove(b"2");
        assert_eq!(draft.add("1"), Ok(true));
        assert!(!draft.confirmable("", ""));
    }

    #[test]
    fn read_only_values() {
        let mut locked = line("objectGUID", Syntax::Octets, true, &["x"]);
        locked.reason = Some("System attribute.".into());
        // `editable()` of the row decides; a row without description cannot be typed either.
        let editable = locked.editable();
        let draft = ValueDraft::new(&locked);
        let form = draft.form();
        assert_eq!(form.editable, editable);
        if !editable {
            assert_eq!(form.reason.as_deref(), Some("System attribute."));
            assert_eq!(form.help, "");
            assert!(draft.rows().iter().all(|r| r.remove_label.is_none()));
        }
        let mut unknown = line("x", Syntax::Unicode, false, &["a"]);
        unknown.description = None;
        let mut draft = ValueDraft::new(&unknown);
        assert!(!draft.form().editable);
        assert_eq!(draft.add("b"), Ok(false));
        assert_eq!(draft.check("b"), None);
        assert_eq!(draft.single_wanted("b"), None);
    }

    #[test]
    fn edit_for_the_draft() {
        let l = line("otherTelephone", Syntax::Unicode, false, &["1"]);
        let edit = edit_of(&l, vec![b"2".to_vec()]);
        assert_eq!(edit.attribute, "otherTelephone");
        assert!(!edit.single);
        assert_eq!(edit.origin, vec![b"1".to_vec()]);
        assert_eq!(edit.wanted, vec![b"2".to_vec()]);
    }

    fn class(name: &str, read: bool, reason: Option<&str>) -> AuxiliaryClass {
        AuxiliaryClass {
            name: name.into(),
            read,
            wanted: read,
            attributes: Vec::new(),
            new: Vec::new(),
            mandatory: if name == "posixAccount" {
                vec!["uidNumber".into()]
            } else {
                Vec::new()
            },
            reason: reason.map(str::to_owned),
        }
    }

    #[test]
    fn classes_ticked() {
        let object_class = line(
            "objectClass",
            Syntax::Oid,
            false,
            &["top", "user", "shadowAccount"],
        );
        let draft = ClassesDraft::new(
            object_class,
            vec![
                class("posixAccount", false, None),
                class("shadowAccount", true, Some("Still used.")),
            ],
        );
        let rows = draft.rows();
        let [posix, shadow] = rows.as_slice() else {
            panic!("two rows expected: {rows:?}");
        };
        assert!(!posix.ticked && posix.changeable);
        assert!(posix.details.ends_with("Mandatory: uidNumber"));
        assert!(shadow.ticked && !shadow.changeable);
        assert!(shadow.details.ends_with("\nStill used."));
        let same: HashSet<String> = ["shadowAccount".to_owned()].into();
        assert_eq!(
            draft.summary(&same),
            ClassesSummary {
                confirmable: false,
                message: String::new()
            }
        );
        let both: HashSet<String> = ["shadowAccount".to_owned(), "posixAccount".to_owned()].into();
        let summary = draft.summary(&both);
        assert!(summary.confirmable);
        assert_eq!(summary.message, "To add: posixAccount");
        let swapped: HashSet<String> = ["posixAccount".to_owned()].into();
        assert_eq!(
            draft.summary(&swapped).message,
            "To add: posixAccount; To remove: shadowAccount"
        );
        assert_eq!(
            draft.edit(&swapped).wanted,
            vec![b"top".to_vec(), b"user".to_vec(), b"posixAccount".to_vec()]
        );
    }
}
