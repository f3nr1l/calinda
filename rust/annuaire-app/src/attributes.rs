// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Attribute editor, « Attributes » tab of the sheet (J4.4, `annuaire.ui.attributs`):
//! structure in `attributs.blp`, `dialogue-attribut.blp` and `dialogue-classes.blp`, logic in
//! `attribute_views` and `inputs`, state in `annuaire_views::attribute_editor` (what is read,
//! the values and the classes being changed): this file builds the widgets and runs the
//! readings. The tab reads, when it is opened, the whole object on the
//! source (`EDITOR_ATTRIBUTES`) and the schema (once per source), in parallel, without
//! delaying the sheet. Enter or a double click on a row opens its values; a change checked
//! against the syntax goes to the draft of the sheet, as the inputs of the other tabs, and is
//! applied with them.

use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::cache::Source;
use annuaire_views::attribute_editor::{
    self as editor, ClassesDraft, Received, TabStep, ValueDraft,
};
use gtk::{gio, glib};

use crate::attribute_views::AttributeLine;
use crate::i18n::tr;
use crate::sheet_views::AttributeEdit;

/// The changes waiting in the draft of the sheet (it changes at each reading).
pub type Edits = Rc<dyn Fn() -> Vec<AttributeEdit>>;
/// Puts a change in the draft; a message if it is refused (`_garder`).
pub type Keep = Rc<dyn Fn(AttributeEdit) -> Option<String>>;

// --- Row of the table --------------------------------------------------------------------

mod line {
    use std::cell::OnceCell;
    use std::sync::OnceLock;

    use gtk::glib;
    use gtk::glib::prelude::*;
    use gtk::glib::subclass::prelude::*;

    use crate::attribute_views::AttributeLine;

    /// Properties declared by hand: the derive of gtk-rs cannot name one `type`, which the
    /// Blueprint binds (`item as <$AnnuaireLigneAttribut>.type`).
    #[derive(Debug, Default)]
    pub struct Line {
        pub view: OnceCell<AttributeLine>,
    }

    impl Line {
        pub fn view(&self) -> &AttributeLine {
            self.view.get().expect("line built by Line::new")
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Line {
        const NAME: &'static str = "AnnuaireLigneAttribut";
        type Type = super::Line;
    }

    impl ObjectImpl for Line {
        fn properties() -> &'static [glib::ParamSpec] {
            static PROPERTIES: OnceLock<Vec<glib::ParamSpec>> = OnceLock::new();
            PROPERTIES.get_or_init(|| {
                ["nom", "resume", "type", "etat", "raison"]
                    .into_iter()
                    .map(|name| glib::ParamSpecString::builder(name).read_only().build())
                    .collect()
            })
        }

        fn property(&self, _id: usize, pspec: &glib::ParamSpec) -> glib::Value {
            let view = self.view();
            match pspec.name() {
                "nom" => view.name.to_value(),
                "resume" => view.summary().to_value(),
                "type" => view.kind().to_value(),
                "etat" => view.state().to_value(),
                _ => view.reason.clone().unwrap_or_default().to_value(),
            }
        }
    }
}

glib::wrapper! {
    /// A row of the table (`LigneAttributObjet`).
    pub struct Line(ObjectSubclass<line::Line>);
}

impl Line {
    pub fn new(view: AttributeLine) -> Self {
        let line: Self = glib::Object::new();
        let _ = line.imp().view.set(view);
        line
    }

    pub fn view(&self) -> &AttributeLine {
        self.imp().view()
    }
}

// --- Editor ------------------------------------------------------------------------------

mod imp {
    use std::cell::{Cell, OnceCell, RefCell};
    use std::sync::Arc;

    use annuaire_core::cache::Source;
    use annuaire_views::attribute_editor::Editor;
    use gtk::glib;
    use gtk::subclass::prelude::*;

    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/attributs.ui")]
    pub struct AttributesPage {
        #[template_child]
        pub search: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub filled_button: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub editable_button: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub classes_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub state: TemplateChild<gtk::Stack>,
        #[template_child]
        pub error: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub selection: TemplateChild<gtk::SingleSelection>,
        #[template_child]
        pub store: TemplateChild<gtk::gio::ListStore>,
        #[template_child]
        pub count: TemplateChild<gtk::Label>,
        pub source: OnceCell<Arc<dyn Source>>,
        pub dn: OnceCell<String>,
        pub read_only: Cell<bool>,
        pub edits: OnceCell<super::Edits>,
        pub keep: OnceCell<super::Keep>,
        /// What was read, the rows and the reading in progress.
        pub editor: RefCell<Editor>,
    }

    impl std::fmt::Debug for AttributesPage {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AttributesPage")
                .field("dn", &self.dn.get())
                .finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AttributesPage {
        const NAME: &'static str = "AnnuaireEditeurAttributs";
        type Type = super::AttributesPage;
        type ParentType = gtk::Box;

        fn class_init(klass: &mut Self::Class) {
            <super::Line as gtk::prelude::StaticTypeExt>::ensure_type();
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::AttributesPage>(&[
                ("filter_changed", |p, _| {
                    p.filter_changed();
                    None
                }),
                ("activated", |p, args| {
                    if let Some(position) = args.get(1).and_then(|v| v.get::<u32>().ok()) {
                        p.activated(position);
                    }
                    None
                }),
                ("edit_classes", |p, _| {
                    let _ = p.classes();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for AttributesPage {}
    impl WidgetImpl for AttributesPage {}
    impl BoxImpl for AttributesPage {}
}

glib::wrapper! {
    /// Table of every attribute of an object, filterable, opened on a value
    /// (`AnnuaireEditeurAttributs`).
    pub struct AttributesPage(ObjectSubclass<imp::AttributesPage>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl AttributesPage {
    /// `edits` gives those of the draft of the sheet; `keep` puts a change there
    /// (`configurer`).
    pub fn configure(
        &self,
        source: Arc<dyn Source>,
        dn: &str,
        read_only: bool,
        edits: Edits,
        keep: Keep,
    ) {
        let imp = self.imp();
        let _ = imp.source.set(source);
        let _ = imp.dn.set(dn.to_owned());
        imp.read_only.set(read_only);
        imp.editor.borrow_mut().set_read_only(read_only);
        let _ = imp.edits.set(edits);
        let _ = imp.keep.set(keep);
    }

    /// The tab becomes visible: read the object if it is not, else bring the rows up to date
    /// with the draft (`montrer`).
    pub fn show_tab(&self) {
        let step = self.imp().editor.borrow().shown();
        match step {
            TabStep::Read => self.load(),
            TabStep::Fill => self.fill(),
            TabStep::Nothing => {}
        }
    }

    /// The draft of the sheet changed: rows to redo, at once if shown (`rafraichir`).
    pub fn refresh(&self) {
        let now = self
            .imp()
            .editor
            .borrow_mut()
            .draft_changed(self.is_mapped());
        if now {
            self.fill();
        }
    }

    /// The object was read again (« Read again »): read at the next opening, at once if the
    /// tab is shown (`invalider`).
    pub fn invalidate(&self) {
        let now = self.imp().editor.borrow_mut().invalidate(self.is_mapped());
        if now {
            self.load();
        }
    }

    fn load(&self) {
        let imp = self.imp();
        let Some(source) = imp.source.get().cloned() else {
            return;
        };
        let Some(number) = imp.editor.borrow_mut().start_reading() else {
            return;
        };
        imp.state.set_visible_child_name("chargement");
        let dn = imp.dn.get().cloned().unwrap_or_default();
        let domain = source.profile().domain.clone();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            // The object and the schema in parallel.
            let read = gio::spawn_blocking(move || editor::read(&source, &dn)).await;
            let Some(page) = weak.upgrade() else { return };
            let imp = page.imp();
            let received = imp.editor.borrow_mut().received(number, read.ok(), &domain);
            match received {
                Received::Ignored => {} // outdated reading
                Received::Read => page.fill(),
                Received::Failed(message) => {
                    imp.error
                        .set_description(Some(&glib::markup_escape_text(&message)));
                    imp.state.set_visible_child_name("erreur");
                }
            }
        });
    }

    fn edits(&self) -> Vec<AttributeEdit> {
        self.imp().edits.get().map(|e| e()).unwrap_or_default()
    }

    /// Every row from the object read and the draft, then the filter (`_remplir`).
    fn fill(&self) {
        let imp = self.imp();
        let edits = self.edits();
        if !imp.editor.borrow_mut().fill(&edits) {
            return;
        }
        self.apply_filter();
        imp.classes_button
            .set_sensitive(imp.editor.borrow().classes_editable());
    }

    /// Puts the change in the draft; a message if it is refused (`_garder`).
    fn keep(&self, line: &AttributeLine, wanted: Vec<Vec<u8>>) -> Option<String> {
        let keep = self.imp().keep.get()?.clone();
        if let Some(problem) = keep(editor::edit_of(line, wanted)) {
            return Some(problem);
        }
        self.fill();
        None
    }

    fn give(&self) -> Give {
        let weak = self.downgrade();
        Rc::new(move |line, wanted| weak.upgrade().and_then(|page| page.keep(line, wanted)))
    }

    /// « Auxiliary Classes… » (`edit_classes`).
    fn classes(&self) -> Option<ClassesDialog> {
        let draft = self.imp().editor.borrow().classes()?;
        let dialog = ClassesDialog::new(draft, self.give());
        dialog.present(Some(self));
        Some(dialog)
    }

    fn filter_changed(&self) {
        if self.imp().editor.borrow().is_read() {
            self.apply_filter();
        }
    }

    fn apply_filter(&self) {
        let imp = self.imp();
        let chosen = imp
            .selection
            .selected_item()
            .and_downcast::<Line>()
            .map(|l| l.view().name.clone());
        let editor = imp.editor.borrow();
        let shown = editor.shown_lines(
            &imp.search.text(),
            imp.filled_button.is_active(),
            imp.editable_button.is_active(),
            chosen.as_deref(),
        );
        let objects: Vec<glib::Object> = shown
            .lines
            .iter()
            .map(|x| Line::new((*x).clone()).upcast())
            .collect();
        imp.store.splice(0, imp.store.n_items(), &objects);
        imp.count.set_label(&shown.count);
        imp.state.set_visible_child_name(if shown.lines.is_empty() {
            "vide"
        } else {
            "liste"
        });
        let position = shown.selected.and_then(|p| u32::try_from(p).ok());
        imp.selection
            .set_selected(position.unwrap_or(gtk::INVALID_LIST_POSITION));
    }

    /// Every row once read, as `name, type, state, reason, values` (trials).
    pub fn trial_lines(&self) -> Option<Vec<String>> {
        self.imp().editor.borrow().trial_lines()
    }

    /// Opens the values of `name`, types `text` and confirms; `classe:NAME` ticks or unticks
    /// an auxiliary class (`text`: 1 or 0) (trials).
    pub fn trial_edit(&self, name: &str, text: &str) {
        if let Some(class) = name.strip_prefix("classe:") {
            if let Some(dialog) = self.classes() {
                dialog.trial_tick(class, text == "1");
            }
            return;
        }
        let line = self.imp().editor.borrow().line(name).cloned();
        let Some(line) = line else {
            eprintln!("essai attribut : {name} absent");
            return;
        };
        let dialog = AttributeDialog::new(&line, self.give());
        dialog.present(Some(self));
        let confirmed = dialog.trial_confirm(text);
        eprintln!(
            "essai attribut {name} : {confirmed} ({})",
            dialog.imp().message.label()
        );
    }

    fn activated(&self, position: u32) {
        let imp = self.imp();
        let Some(line) = imp.store.item(position).and_downcast::<Line>() else {
            return;
        };
        imp.selection.set_selected(position);
        AttributeDialog::new(line.view(), self.give()).present(Some(self));
    }
}

/// What a dialog gives its change to: the editor, that puts it in the draft.
type Give = Rc<dyn Fn(&AttributeLine, Vec<Vec<u8>>) -> Option<String>>;

// --- Dialog of the values of an attribute ------------------------------------------------

mod dialog_imp {
    use std::cell::{OnceCell, RefCell};

    use adw::subclass::prelude::*;
    use annuaire_views::attribute_editor::ValueDraft;
    use gtk::glib;

    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-attribut.ui")]
    pub struct AttributeDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub cancel_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub confirm_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub syntax_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub reason_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub single_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub value_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub values_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub values_count: TemplateChild<gtk::Label>,
        #[template_child]
        pub values_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub add_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub add_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub message: TemplateChild<gtk::Label>,
        pub give: OnceCell<super::Give>,
        /// The values being changed; set by `new`.
        pub draft: RefCell<Option<ValueDraft>>,
    }

    impl std::fmt::Debug for AttributeDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AttributeDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AttributeDialog {
        const NAME: &'static str = "AnnuaireDialogueAttribut";
        type Type = super::AttributeDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::AttributeDialog>(&[
                ("cancel", |d, _| {
                    adw::prelude::AdwDialogExt::close(d);
                    None
                }),
                ("confirm", |d, _| {
                    d.confirm();
                    None
                }),
                ("entry_changed", |d, _| {
                    d.input_changed();
                    None
                }),
                ("addition_changed", |d, _| {
                    let entry = d.imp().add_entry.get();
                    d.check(&entry);
                    None
                }),
                ("add", |d, _| {
                    d.add();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for AttributeDialog {}
    impl WidgetImpl for AttributeDialog {}
    impl AdwDialogImpl for AttributeDialog {}
}

glib::wrapper! {
    /// Value(s) of an attribute: change checked according to the syntax, or reading
    /// (`AnnuaireDialogueAttribut`).
    pub struct AttributeDialog(ObjectSubclass<dialog_imp::AttributeDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl AttributeDialog {
    fn new(line: &AttributeLine, give: Give) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let draft = ValueDraft::new(line);
        let form = draft.form();
        *imp.draft.borrow_mut() = Some(draft);
        let _ = imp.give.set(give);
        dialog.set_title(&form.title);
        imp.title.set_title(&form.title);
        imp.title.set_subtitle(&form.description);
        imp.syntax_row.set_subtitle(&form.description);
        imp.reason_row.set_visible(form.reason.is_some());
        imp.reason_row.set_subtitle(&glib::markup_escape_text(
            form.reason.as_deref().unwrap_or(""),
        ));
        imp.single_group.set_visible(form.single);
        imp.values_group.set_visible(!form.single);
        imp.add_group.set_visible(form.addable);
        imp.confirm_button.set_visible(form.editable);
        if !form.editable {
            imp.cancel_button.set_label(&tr("Close"));
        }
        imp.message.set_label(&form.help);
        if form.single {
            imp.value_entry.set_text(&form.initial);
            dialog.set_focus(Some(&*imp.value_entry));
        } else {
            dialog.show_values();
            if form.editable {
                dialog.set_focus(Some(&*imp.add_entry));
            }
        }
        dialog
    }

    /// Reads the draft; it is there from `new` on.
    fn with_draft<T>(&self, read: impl FnOnce(&ValueDraft) -> T) -> T {
        read(self.imp().draft.borrow().as_ref().expect("set by new"))
    }

    /// Changes the draft. The borrow ends before any widget is touched: a field emptied
    /// calls back.
    fn change_draft<T>(&self, change: impl FnOnce(&mut ValueDraft) -> T) -> T {
        change(self.imp().draft.borrow_mut().as_mut().expect("set by new"))
    }

    // --- Several values -----------------------------------------------------------------

    /// `_montrer_valeurs`.
    fn show_values(&self) {
        let imp = self.imp();
        while let Some(child) = imp.values_list.first_child() {
            imp.values_list.remove(&child);
        }
        let (rows, count) = self.with_draft(|d| (d.rows(), d.count_text()));
        for value in &rows {
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&value.text).as_str())
                .title_selectable(true)
                .title_lines(6)
                .build();
            if value.to_add {
                row.set_subtitle(&tr("to add"));
            }
            if let Some(label) = &value.remove_label {
                let button = gtk::Button::builder()
                    .icon_name("list-remove-symbolic")
                    .valign(gtk::Align::Center)
                    .tooltip_text(tr("Remove this value"))
                    .build();
                button.add_css_class("flat");
                button.update_property(&[gtk::accessible::Property::Label(label)]);
                let (weak, value) = (self.downgrade(), value.value.clone());
                button.connect_clicked(move |_| {
                    if let Some(dialog) = weak.upgrade() {
                        dialog.remove(&value);
                    }
                });
                row.add_suffix(&button);
            }
            imp.values_list.append(&row);
        }
        imp.values_count.set_label(&count);
        if rows.is_empty() {
            let empty = adw::ActionRow::builder().title(tr("No value")).build();
            empty.add_css_class("dim-label");
            imp.values_list.append(&empty);
        }
        self.update();
    }

    /// `_retirer`.
    fn remove(&self, value: &[u8]) {
        self.change_draft(|d| d.remove(value));
        self.show_values();
        self.imp().add_entry.grab_focus();
    }

    /// `add`.
    fn add(&self) {
        let imp = self.imp();
        let text = imp.add_entry.text();
        match self.change_draft(|d| d.add(&text)) {
            Ok(false) => {}
            Ok(true) => {
                imp.add_entry.set_text("");
                self.show_values();
                imp.add_entry.grab_focus();
            }
            Err(problem) => self.signal(&imp.add_entry, Some(&problem)),
        }
    }

    // --- One value ----------------------------------------------------------------------

    /// `entry_changed`.
    fn input_changed(&self) {
        let entry = self.imp().value_entry.get();
        self.check(&entry);
        self.update();
    }

    /// Checks the input as it is typed; message and error mark if it is refused
    /// (`_verifier`).
    fn check(&self, entry: &adw::EntryRow) {
        let text = entry.text();
        let problem = self.change_draft(|d| d.check(&text));
        self.signal(entry, problem.as_deref());
    }

    /// `_signaler`.
    fn signal(&self, entry: &adw::EntryRow, problem: Option<&str>) {
        let imp = self.imp();
        match problem {
            None => {
                entry.remove_css_class("error");
                imp.message.set_label(&self.with_draft(ValueDraft::help));
            }
            Some(problem) => {
                entry.add_css_class("error");
                imp.message.set_label(problem);
            }
        }
        self.update();
    }

    /// `_actualiser`.
    fn update(&self) {
        let imp = self.imp();
        let (value, addition) = (imp.value_entry.text(), imp.add_entry.text());
        let possible = self.with_draft(|d| d.confirmable(&value, &addition));
        imp.confirm_button.set_sensitive(possible);
    }

    /// `confirm`.
    fn confirm(&self) {
        let imp = self.imp();
        if !imp.confirm_button.is_sensitive() {
            return;
        }
        let value = imp.value_entry.text();
        let (line, wanted) = self.with_draft(|d| (d.line().clone(), d.confirmed(&value)));
        let (Some(wanted), Some(give)) = (wanted, imp.give.get().cloned()) else {
            return;
        };
        if let Some(problem) = give(&line, wanted) {
            imp.message.set_label(&problem);
            return;
        }
        self.close();
    }

    /// Types `text` and confirms (trials).
    pub fn trial_confirm(&self, text: &str) -> bool {
        let imp = self.imp();
        if self.with_draft(|d| d.line().single()) {
            imp.value_entry.set_text(text);
        } else {
            imp.add_entry.set_text(text);
            self.add();
        }
        let sensitive = imp.confirm_button.is_sensitive();
        self.confirm();
        sensitive
    }
}

// --- Dialog of the auxiliary classes -----------------------------------------------------

mod classes_imp {
    use std::cell::{OnceCell, RefCell};

    use adw::subclass::prelude::*;
    use gtk::glib;

    use annuaire_views::attribute_editor::ClassesDraft;

    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-classes.ui")]
    pub struct ClassesDialog {
        #[template_child]
        pub confirm_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub message: TemplateChild<gtk::Label>,
        pub draft: OnceCell<ClassesDraft>,
        pub give: OnceCell<super::Give>,
        pub boxes: RefCell<Vec<(String, gtk::CheckButton)>>,
    }

    impl std::fmt::Debug for ClassesDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("ClassesDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for ClassesDialog {
        const NAME: &'static str = "AnnuaireDialogueClasses";
        type Type = super::ClassesDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::ClassesDialog>(&[
                ("cancel", |d, _| {
                    adw::prelude::AdwDialogExt::close(d);
                    None
                }),
                ("confirm", |d, _| {
                    d.confirm();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for ClassesDialog {}
    impl WidgetImpl for ClassesDialog {}
    impl AdwDialogImpl for ClassesDialog {}
}

glib::wrapper! {
    /// Auxiliary classes offered by the schema: tick to add, untick to remove
    /// (`AnnuaireDialogueClasses`).
    pub struct ClassesDialog(ObjectSubclass<classes_imp::ClassesDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl ClassesDialog {
    fn new(draft: ClassesDraft, give: Give) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let classes = draft.rows();
        for class in &classes {
            let check = gtk::CheckButton::builder()
                .active(class.ticked)
                .valign(gtk::Align::Center)
                .build();
            check.update_property(&[gtk::accessible::Property::Label(&class.name)]);
            if !class.changeable {
                check.set_sensitive(false);
            }
            let row = adw::ActionRow::builder()
                .title(&class.name)
                .subtitle(glib::markup_escape_text(&class.details).as_str())
                .activatable_widget(&check)
                .subtitle_lines(0)
                .build();
            row.add_prefix(&check);
            let weak = dialog.downgrade();
            check.connect_toggled(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.changed();
                }
            });
            imp.list.append(&row);
            imp.boxes.borrow_mut().push((class.name.clone(), check));
        }
        if classes.is_empty() {
            let empty = adw::ActionRow::builder()
                .title(ClassesDraft::empty_text())
                .build();
            imp.list.append(&empty);
        }
        let _ = imp.draft.set(draft);
        let _ = imp.give.set(give);
        dialog.changed();
        dialog
    }

    /// The names of the classes ticked.
    fn chosen(&self) -> HashSet<String> {
        self.imp()
            .boxes
            .borrow()
            .iter()
            .filter(|(_, c)| c.is_active())
            .map(|(n, _)| n.clone())
            .collect()
    }

    /// `_change`.
    fn changed(&self) {
        let imp = self.imp();
        let Some(draft) = imp.draft.get() else { return };
        let summary = draft.summary(&self.chosen());
        imp.confirm_button.set_sensitive(summary.confirmable);
        imp.message.set_label(&summary.message);
    }

    /// Ticks or unticks `name`, then confirms (trials).
    pub fn trial_tick(&self, name: &str, active: bool) {
        let check = self
            .imp()
            .boxes
            .borrow()
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, c)| c.clone());
        if let Some(check) = check {
            check.set_active(active);
        }
        eprintln!("essai classes : {}", self.imp().message.label());
        self.confirm();
    }

    /// `confirm`.
    fn confirm(&self) {
        let imp = self.imp();
        if !imp.confirm_button.is_sensitive() {
            return;
        }
        let (Some(draft), Some(give)) = (imp.draft.get(), imp.give.get().cloned()) else {
            return;
        };
        if let Some(problem) = give(draft.line(), draft.edit(&self.chosen()).wanted) {
            imp.message.set_label(&problem);
            return;
        }
        self.close();
    }
}
