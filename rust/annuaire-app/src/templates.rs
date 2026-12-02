// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Administrative Templates » section of the GPO editor (J7.3, `annuaire.ui.editeur_modeles`).
//!
//! Structure in `editeur-modeles.blp` (page), `dialogue-strategie.blp` (sheet of a policy) and
//! `dialogue-registre-brut.blp` (raw entry added or changed). The central store is read once
//! per editor (`admx_store::load`, local cache), at the same time as the `Registry.pol`; the
//! state of each policy comes from the file (`policies`), or from the draft if it is there. A
//! sheet « Apply » puts the setting in the draft; the editor writes it with those of the other
//! sections (Ctrl+S), replaying the draft on the `Registry.pol` read again just before the
//! preview. The entries the templates do not know stay in the file (« Extra Registry
//! Settings »). The raw registry is changed entry by entry too (add, change, remove), through
//! the same draft, replayed likewise on the file read again. An unreadable `Registry.pol`
//! blocks the writing of its part.
//!
//! What is read, the draft, what the page shows and the sheet of a policy are held by
//! `template_model`, without GTK; this module shows them and gives the gestures back.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashMap;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::Instant;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_codecs::registry_pol::{self as rp, Entry};
use annuaire_core::admx::Store;
use annuaire_core::gpo::Part;
use annuaire_core::policies::{Setting, State};
use gtk::{gio, glib};

use crate::gpo_editor::{GpoEditor, Section};
use crate::gpo_editor_views::{Anchor, ContentFile, EditorNode, Modification, NodeData};
use crate::i18n::tr;
use crate::scope::TemplateScope;
use crate::template_model::{
    self as tm, EntriesContent, FieldInput, FieldKind, ListContent, Opening, OptionField,
    OptionItem, PageContent, PolicyForm, StoreEffect, TemplatesModel,
};
use crate::template_views::{self as tv, RawForm, Row, TemplateView};
use crate::writes;

fn escape(text: &str) -> String {
    glib::markup_escape_text(text).to_string()
}

// --- A row of the list --------------------------------------------------------------------------

mod row {
    use std::cell::OnceCell;

    use gtk::glib;
    use gtk::glib::prelude::*;
    use gtk::glib::subclass::prelude::*;

    use crate::template_views::Row;

    #[derive(Debug, Default, glib::Properties)]
    #[properties(wrapper_type = super::RowObject)]
    pub struct RowObject {
        #[property(name = "titre", get = |r: &Self| r.view().title.clone(), type = String)]
        #[property(name = "sous-titre", get = |r: &Self| r.view().subtitle.clone(), type = String)]
        #[property(name = "a-sous-titre", get = |r: &Self| !r.view().subtitle.is_empty(), type = bool)]
        #[property(name = "icone", get = |r: &Self| r.view().icon.to_owned(), type = String)]
        #[property(name = "accessible", get = |r: &Self| r.view().accessible(), type = String)]
        #[property(name = "modifiee", get = |r: &Self| r.view().changed, type = bool)]
        pub view: OnceCell<Row>,
    }

    impl RowObject {
        pub fn view(&self) -> &Row {
            self.view.get().expect("row built by RowObject::new")
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for RowObject {
        const NAME: &'static str = "AnnuaireLigneModele";
        type Type = super::RowObject;
    }

    #[glib::derived_properties]
    impl ObjectImpl for RowObject {}
}

glib::wrapper! {
    /// A row of the list of policies (`LigneModeleObjet`).
    pub struct RowObject(ObjectSubclass<row::RowObject>);
}

impl RowObject {
    fn new(view: Row) -> Self {
        let object: Self = glib::Object::new();
        let _ = object.imp().view.set(view);
        object
    }
}

// --- The section --------------------------------------------------------------------------------

#[derive(Debug)]
struct Inner {
    editor: glib::WeakRef<GpoEditor>,
    /// What is read and the draft (`template_model`).
    model: TemplatesModel,
    page: Option<TemplatesPage>,
    /// Instant the store was ready (measures of the trials).
    ready_at: Option<Instant>,
}

/// Administrative templates: the `Registry.pol` of each part and the central store
/// (`SectionModeles`).
#[derive(Debug)]
pub struct TemplatesSection {
    me: Weak<TemplatesSection>,
    inner: RefCell<Inner>,
}

impl TemplatesSection {
    pub fn new() -> Rc<Self> {
        Rc::new_cyclic(|me| Self {
            me: me.clone(),
            inner: RefCell::new(Inner {
                editor: glib::WeakRef::new(),
                model: TemplatesModel::new(),
                page: None,
                ready_at: None,
            }),
        })
    }

    fn editor(&self) -> Option<GpoEditor> {
        self.inner.borrow().editor.upgrade()
    }

    /// The profile of the connection is read-only.
    fn read_only(&self) -> bool {
        self.editor()
            .and_then(|e| e.context())
            .is_some_and(|c| c.profile.read_only)
    }

    pub fn store(&self) -> Option<Arc<Store>> {
        self.inner.borrow().model.store()
    }

    /// Takes a removal of a raw entry of the Registry.pol (« Extra Registry Settings » and
    /// « Registry (raw) »), put in the draft. An entry typed and not written yet leaves the
    /// draft; the one of the file it changed is removed (`retirer`).
    pub fn remove(&self, part: Part, entry: &Entry) {
        self.inner.borrow_mut().model.remove(part, entry);
        self.modified();
    }

    /// Raw entry added (`old` `None`) or changed, put in the draft. An entry already typed is
    /// replaced in the draft, which keeps the entry of the file it changed (`poser`).
    pub fn put(&self, part: Part, old: Option<&Entry>, new: Entry) {
        self.inner.borrow_mut().model.put(part, old, new);
        self.modified();
    }

    fn modified(&self) {
        if let Some(editor) = self.editor() {
            editor.changed();
        }
        self.refresh_page();
    }

    fn refresh_page(&self) {
        let page = self.inner.borrow().page.clone();
        if let Some(page) = page {
            page.refresh();
        }
    }

    /// Puts a setting in the draft (or takes it out if it comes back to what is read)
    /// (`regler`).
    pub fn set(&self, part: Part, policy: &str, setting: Setting) {
        self.inner.borrow_mut().model.set(part, policy, setting);
        self.modified();
    }

    /// Reason to refuse a change of this part, else `None` (`modifiable`).
    pub fn refusal(&self, part: Part) -> Option<String> {
        let read_only = self.read_only();
        self.inner.borrow().model.refusal(part, read_only)
    }

    /// What the page shows for a node, with the text searched and the filter.
    fn page_content(&self, view: &TemplateView, search: &str, configured: bool) -> tm::Page {
        let read_only = self.read_only();
        self.inner
            .borrow()
            .model
            .page(view, search, configured, read_only)
    }

    /// What a row of the list opens.
    fn opening(&self, view: &TemplateView, row: &Row) -> Option<Opening> {
        let read_only = self.read_only();
        self.inner.borrow().model.open(view, row, read_only)
    }

    // --- Store and states ------------------------------------------------------------------

    fn read_store(&self) {
        let Some(editor) = self.editor() else { return };
        let Some(context) = editor.context() else {
            return;
        };
        self.inner.borrow_mut().model.store_reading();
        let connection = context.connection.clone();
        let domain = context.profile.domain.clone();
        let me = self.me.clone();
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || tm::read_store(&connection)).await;
            let Some(section) = me.upgrade() else { return };
            let Ok(read) = read else { return };
            let effect = {
                let mut inner = section.inner.borrow_mut();
                let effect = inner.model.store_read(read, &domain);
                if effect == StoreEffect::Rebuild {
                    inner.ready_at = Some(Instant::now());
                }
                effect
            };
            section.banner();
            match effect {
                StoreEffect::Rebuild => {
                    if let Some(editor) = section.editor() {
                        editor.rebuild();
                    }
                }
                StoreEffect::Refresh => section.refresh_page(),
            }
        });
    }

    fn banner(&self) {
        let Some(editor) = self.editor() else { return };
        let text = self.inner.borrow().model.banner();
        editor.show_banner(text.as_deref());
    }

    /// Instant the store was ready (trials).
    pub fn ready_at(&self) -> Option<Instant> {
        self.inner.borrow().ready_at
    }
}

impl Section for TemplatesSection {
    fn ident(&self) -> &'static str {
        tv::SECTION
    }

    fn files(&self) -> Vec<ContentFile> {
        self.inner.borrow().model.files()
    }

    fn load(&self, editor: &GpoEditor, contents: &HashMap<ContentFile, Option<Vec<u8>>>) {
        let read_store = {
            let mut inner = self.inner.borrow_mut();
            inner.editor.set(Some(editor));
            inner.model.load(contents)
        };
        if read_store {
            self.read_store();
        }
        self.banner();
        self.refresh_page();
    }

    fn nodes(&self, part: Part) -> Vec<(Anchor, Vec<EditorNode>)> {
        self.inner.borrow().model.nodes(part)
    }

    fn page(&self, _editor: &GpoEditor, node: &EditorNode) -> gtk::Widget {
        let page = {
            let mut inner = self.inner.borrow_mut();
            inner
                .page
                .get_or_insert_with(|| TemplatesPage::new(self.me.clone()))
                .clone()
        };
        if let NodeData::Templates(view) = &node.data {
            page.show_view(view.clone());
        }
        page.upcast()
    }

    fn modifications(&self) -> Vec<Modification> {
        self.inner.borrow().model.modifications()
    }

    fn discard(&self) {
        self.inner.borrow_mut().model.discard();
        self.refresh_page();
    }

    fn focus_search(&self, page: &gtk::Widget) -> bool {
        let Some(page) = page.downcast_ref::<TemplatesPage>() else {
            return false;
        };
        page.focus_search();
        true
    }
}

// --- The page -----------------------------------------------------------------------------------

mod page_imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/editeur-modeles.ui")]
    pub struct TemplatesPage {
        #[template_child]
        pub search: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub configured_only: TemplateChild<gtk::ToggleButton>,
        #[template_child]
        pub state: TemplateChild<gtk::Stack>,
        #[template_child]
        pub list: TemplateChild<gtk::ListView>,
        #[template_child]
        pub selection: TemplateChild<gtk::SingleSelection>,
        #[template_child]
        pub empty: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub loading_text: TemplateChild<gtk::Label>,
        #[template_child]
        pub entries_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub add_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub entries_list: TemplateChild<gtk::ListBox>,
        pub section: OnceCell<Weak<TemplatesSection>>,
        pub view: RefCell<Option<TemplateView>>,
        pub rows: RefCell<Vec<Row>>,
        /// Raw entries of the list, in the order of the rows.
        pub shown: RefCell<Vec<Entry>>,
        /// Measures: request of the last list, and list filled.
        pub searched_at: Cell<Option<Instant>>,
        pub shown_at: Cell<Option<Instant>>,
    }

    impl std::fmt::Debug for TemplatesPage {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TemplatesPage").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for TemplatesPage {
        const NAME: &'static str = "AnnuairePageModeles";
        type Type = super::TemplatesPage;
        type ParentType = adw::Bin;

        fn class_init(klass: &mut Self::Class) {
            RowObject::ensure_type();
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::TemplatesPage>(&[
                ("search_changed", |p, _| {
                    p.refresh();
                    None
                }),
                ("filter_toggled", |p, _| {
                    p.refresh();
                    None
                }),
                ("activate_first", |p, _| {
                    p.first();
                    None
                }),
                ("activated", |p, args| {
                    if let Some(position) = args.get(1).and_then(|v| v.get::<u32>().ok()) {
                        p.activated(position);
                    }
                    None
                }),
                ("add", |p, _| {
                    p.input(None);
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for TemplatesPage {}
    impl WidgetImpl for TemplatesPage {}
    impl BinImpl for TemplatesPage {}
}

glib::wrapper! {
    /// The « Administrative Templates » page (`AnnuairePageModeles`).
    pub struct TemplatesPage(ObjectSubclass<page_imp::TemplatesPage>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl TemplatesPage {
    fn new(section: Weak<TemplatesSection>) -> Self {
        let page: Self = glib::Object::new();
        let _ = page.imp().section.set(section);
        let shortcuts = gtk::ShortcutController::new();
        shortcuts.set_scope(gtk::ShortcutScope::Managed);
        type Handler = fn(&TemplatesPage) -> bool;
        let handlers: [(&str, Handler); 3] = [
            ("<Control><Shift>f", Self::toggle_filter),
            ("<Control>n", Self::shortcut_add),
            ("Delete", Self::shortcut_remove),
        ];
        for (trigger, handler) in handlers {
            let weak = page.downgrade();
            shortcuts.add_shortcut(gtk::Shortcut::new(
                gtk::ShortcutTrigger::parse_string(trigger),
                Some(gtk::CallbackAction::new(move |_, _| {
                    if weak.upgrade().is_some_and(|p| handler(&p)) {
                        glib::Propagation::Stop
                    } else {
                        glib::Propagation::Proceed
                    }
                })),
            ));
        }
        page.add_controller(shortcuts);
        let keys = gtk::EventControllerKey::new();
        let weak = page.downgrade();
        keys.connect_key_pressed(move |_, key, _, _| {
            // Down in the search: into the list.
            if key == gtk::gdk::Key::Down
                && let Some(page) = weak.upgrade()
                && page.imp().state.visible_child_name().as_deref() == Some("liste")
            {
                page.imp().list.grab_focus();
                return glib::Propagation::Stop;
            }
            glib::Propagation::Proceed
        });
        page.imp().search.add_controller(keys);
        page
    }

    fn section(&self) -> Option<Rc<TemplatesSection>> {
        self.imp().section.get().and_then(Weak::upgrade)
    }

    /// Ctrl+F of the editor.
    pub fn focus_search(&self) {
        let search = &self.imp().search;
        if search.parent().is_some_and(|p| p.is_visible()) {
            search.grab_focus();
        }
    }

    fn toggle_filter(&self) -> bool {
        let toggle = &self.imp().configured_only;
        toggle.set_active(!toggle.is_active());
        true
    }

    fn show_view(&self, view: TemplateView) {
        let imp = self.imp();
        let changed = imp.view.borrow().as_ref() != Some(&view);
        if changed {
            *imp.view.borrow_mut() = Some(view);
            if !imp.search.text().is_empty() {
                imp.search.set_text(""); // the search starts from the chosen node
            }
        }
        self.refresh();
    }

    pub fn refresh(&self) {
        let imp = self.imp();
        let (Some(view), Some(s)) = (imp.view.borrow().clone(), self.section()) else {
            return;
        };
        imp.searched_at.set(Some(Instant::now()));
        imp.shown_at.set(None);
        let page = s.page_content(&view, &imp.search.text(), imp.configured_only.is_active());
        if let Some(parent) = imp.search.parent() {
            parent.set_visible(page.search_visible);
        }
        match page.content {
            PageContent::Entries(content) => self.show_entries(view.part, &content),
            PageContent::Waiting => imp.state.set_visible_child_name("chargement"),
            PageContent::Absent => imp.state.set_visible_child_name("absent"),
            PageContent::List(list) => self.fill(list),
        }
    }

    fn fill(&self, list: ListContent) {
        let imp = self.imp();
        let old = usize::try_from(imp.selection.selected())
            .ok()
            .and_then(|i| imp.rows.borrow().get(i).and_then(|r| r.policy.clone()));
        let ListContent { rows, empty } = list;
        let store = gio::ListStore::new::<RowObject>();
        let objects: Vec<RowObject> = rows.iter().cloned().map(RowObject::new).collect();
        store.extend_from_slice(&objects);
        *imp.rows.borrow_mut() = rows.clone();
        imp.selection.set_model(Some(&store));
        if let Some(empty) = empty {
            imp.empty.set_title(&empty.title);
            imp.empty.set_description(Some(&escape(&empty.description)));
            imp.state.set_visible_child_name("vide");
        } else {
            imp.state.set_visible_child_name("liste");
            if let Some(rank) = tm::rank_of(&rows, old.as_deref())
                && let Ok(rank) = u32::try_from(rank)
            {
                imp.selection.set_selected(rank);
            }
        }
        imp.shown_at.set(Some(Instant::now()));
    }

    fn show_entries(&self, part: Part, content: &EntriesContent) {
        let imp = self.imp();
        let Some(s) = self.section() else {
            return;
        };
        imp.entries_group.set_title(&escape(&content.title));
        imp.entries_group
            .set_description(Some(&escape(&content.description)));
        while let Some(row) = imp.entries_list.row_at_index(0) {
            imp.entries_list.remove(&row);
        }
        imp.add_button.set_sensitive(content.writable);
        *imp.shown.borrow_mut() = content.rows.iter().map(|r| r.entry.clone()).collect();
        for shown in &content.rows {
            let row = adw::ActionRow::builder()
                .title(escape(&shown.name).as_str())
                .subtitle(escape(&shown.detail).as_str())
                .subtitle_lines(0)
                .build();
            row.add_css_class("property");
            if shown.editable {
                // Enter (or a click) opens the change of the entry.
                row.set_activatable(true);
                let (weak, e) = (self.downgrade(), shown.entry.clone());
                row.connect_activated(move |_| {
                    if let Some(page) = weak.upgrade() {
                        page.input(Some(e.clone()));
                    }
                });
            } else {
                row.set_subtitle_selectable(true);
            }
            if shown.typed {
                let mark = gtk::Image::from_icon_name("document-edit-symbolic");
                mark.add_css_class("accent");
                mark.set_tooltip_text(Some(&content.typed_tooltip));
                row.add_prefix(&mark);
                row.upcast_ref::<gtk::Widget>().update_property(&[
                    gtk::accessible::Property::Description(&content.typed_description),
                ]);
            }
            let remove = gtk::Button::builder()
                .icon_name("user-trash-symbolic")
                .valign(gtk::Align::Center)
                .tooltip_text(content.remove_tooltip.as_str())
                .sensitive(content.writable)
                .build();
            remove.add_css_class("flat");
            remove.update_property(&[gtk::accessible::Property::Label(&shown.remove_label)]);
            let (weak, e) = (Rc::downgrade(&s), shown.entry.clone());
            remove.connect_clicked(move |_| {
                if let Some(section) = weak.upgrade() {
                    section.remove(part, &e);
                }
            });
            row.add_suffix(&remove);
            imp.entries_list.append(&row);
        }
        if content.rows.is_empty() {
            imp.entries_list.append(
                &adw::ActionRow::builder()
                    .title(content.empty_title.as_str())
                    .subtitle(content.empty_subtitle.as_str())
                    .build(),
            );
        }
        imp.state.set_visible_child_name("entrees");
        imp.shown_at.set(Some(Instant::now()));
    }

    /// Ctrl+N in « Registry (raw) » or « Extra Registry Settings ».
    fn shortcut_add(&self) -> bool {
        let imp = self.imp();
        if imp.state.visible_child_name().as_deref() != Some("entrees")
            || !imp.add_button.is_sensitive()
        {
            return false;
        }
        self.input(None);
        true
    }

    /// Delete on a raw entry: removed in the draft, the focus on the next one.
    fn shortcut_remove(&self) -> bool {
        let imp = self.imp();
        let (Some(view), Some(s)) = (imp.view.borrow().clone(), self.section()) else {
            return false;
        };
        if imp.state.visible_child_name().as_deref() != Some("entrees")
            || s.refusal(view.part).is_some()
        {
            return false;
        }
        let Some(row) = imp
            .entries_list
            .focus_child()
            .and_downcast::<gtk::ListBoxRow>()
        else {
            return false;
        };
        let Some(rank) = usize::try_from(row.index()).ok() else {
            return false;
        };
        let Some(entry) = imp.shown.borrow().get(rank).cloned() else {
            return false;
        };
        let announce = tm::removed_text(view.part, &entry);
        s.remove(view.part, &entry);
        let n = imp.shown.borrow().len();
        let next = rank.min(n.saturating_sub(1));
        if let Some(row) = i32::try_from(next)
            .ok()
            .and_then(|i| imp.entries_list.row_at_index(i))
        {
            row.grab_focus();
        }
        writes::announce(self, &announce, None);
        true
    }

    /// Dialog of a raw entry: new (`entry` `None`) or to change (`_saisir`).
    fn input(&self, entry: Option<Entry>) {
        let (Some(view), Some(s)) = (self.imp().view.borrow().clone(), self.section()) else {
            return;
        };
        let (refuse, apply) = (Rc::downgrade(&s), Rc::downgrade(&s));
        let old = entry.clone();
        RawDialog::new(
            view.part,
            entry.as_ref(),
            Box::new(move |part| refuse.upgrade().and_then(|s| s.refusal(part))),
            Box::new(move |part, new| {
                if let Some(section) = apply.upgrade() {
                    section.put(part, old.as_ref(), new);
                }
            }),
        )
        .present(Some(self));
    }

    /// Enter in the search: the first policy found opens (`activate_first`).
    fn first(&self) {
        let imp = self.imp();
        if imp.state.visible_child_name().as_deref() != Some("liste") {
            return;
        }
        let first = imp.rows.borrow().first().cloned();
        if let Some(row) = first {
            imp.selection.set_selected(0);
            self.open(&row);
        }
    }

    fn activated(&self, position: u32) {
        let row = usize::try_from(position)
            .ok()
            .and_then(|i| self.imp().rows.borrow().get(i).cloned());
        if let Some(row) = row {
            self.open(&row);
        }
    }

    fn open(&self, row: &Row) {
        let (Some(view), Some(s)) = (self.imp().view.borrow().clone(), self.section()) else {
            return;
        };
        match s.opening(&view, row) {
            Some(Opening::Category(key)) => {
                if let Some(editor) = s.editor() {
                    editor.choose(&key);
                }
            }
            Some(Opening::Policy(form)) => {
                let Some(ident) = row.policy.clone() else {
                    return;
                };
                let part = view.part;
                let weak = Rc::downgrade(&s);
                PolicyDialog::new(
                    *form,
                    Box::new(move |setting| {
                        if let Some(section) = weak.upgrade() {
                            section.set(part, &ident, setting);
                        }
                    }),
                )
                .present(Some(self));
            }
            None => {}
        }
    }

    // --- Trials ---------------------------------------------------------------------------------

    /// What the list or the entries show (trials).
    pub fn trial_rows(&self) -> Vec<String> {
        let imp = self.imp();
        if imp.state.visible_child_name().as_deref() == Some("entrees") {
            let mut out = Vec::new();
            let mut i = 0;
            while let Some(row) = imp.entries_list.row_at_index(i) {
                if let Some(r) = row.downcast_ref::<adw::ActionRow>() {
                    out.push(format!(
                        "{} | {}",
                        r.title(),
                        r.subtitle().unwrap_or_default()
                    ));
                }
                i += 1;
            }
            return out;
        }
        imp.rows
            .borrow()
            .iter()
            .map(|r| format!("{} | {}", r.title, r.subtitle))
            .collect()
    }

    /// Opens the sheet of the policy `ident` of the list (trials).
    pub fn trial_open(&self, ident: &str) -> bool {
        let row = self
            .imp()
            .rows
            .borrow()
            .iter()
            .find(|r| r.policy.as_deref() == Some(ident))
            .cloned();
        match row {
            Some(row) => {
                self.open(&row);
                true
            }
            None => false,
        }
    }

    /// The dialog of a new raw entry (trials).
    pub fn trial_input(&self) {
        self.input(None);
    }

    /// Removes the raw entry of rank `rank` (trials).
    pub fn trial_remove(&self, rank: usize) {
        let entry = self.imp().shown.borrow().get(rank).cloned();
        let (Some(view), Some(s), Some(entry)) =
            (self.imp().view.borrow().clone(), self.section(), entry)
        else {
            return;
        };
        s.remove(view.part, &entry);
    }

    pub fn trial_search(&self, text: &str) {
        self.imp().search.set_text(text);
        self.refresh();
    }

    pub fn trial_times(&self) -> (Option<Instant>, Option<Instant>) {
        let imp = self.imp();
        (imp.searched_at.get(), imp.shown_at.get())
    }
}

// --- Sheet of a policy --------------------------------------------------------------------------

type ReadInput = Box<dyn Fn() -> FieldInput>;

/// An option in the sheet: its widget, what it holds, its error (`_Champ`).
pub struct Field {
    row: gtk::Widget,
    read: ReadInput,
}

impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Field").finish_non_exhaustive()
    }
}

impl Field {
    fn error(&self, text: Option<&str>) {
        if text.is_some() {
            self.row.add_css_class("error");
        } else {
            self.row.remove_css_class("error");
        }
        self.row.set_tooltip_text(text);
    }
}

/// What follows « Apply » in the sheet.
type ApplySetting = Box<dyn Fn(Setting)>;

mod policy_imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-strategie.ui")]
    pub struct PolicyDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub apply_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub state_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub not_configured: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub enabled: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub disabled: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub options_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub supported_on: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub registry: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub file: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub help: TemplateChild<gtk::Label>,
        /// The sheet as it opened: texts, options, refusal (`template_model`).
        pub form: OnceCell<PolicyForm>,
        pub fields: RefCell<Vec<Field>>,
        pub apply: RefCell<Option<ApplySetting>>,
        pub ready: Cell<bool>,
    }

    impl std::fmt::Debug for PolicyDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PolicyDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PolicyDialog {
        const NAME: &'static str = "AnnuaireDialogueStrategie";
        type Type = super::PolicyDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::PolicyDialog>(&[
                ("cancel", |d, _| {
                    d.close();
                    None
                }),
                ("apply", |d, _| {
                    d.apply();
                    None
                }),
                ("state_changed", |d, _| {
                    d.validate();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for PolicyDialog {}
    impl WidgetImpl for PolicyDialog {}
    impl AdwDialogImpl for PolicyDialog {}
}

glib::wrapper! {
    /// Sheet of a policy: state, options, information, help (`AnnuaireDialogueStrategie`).
    pub struct PolicyDialog(ObjectSubclass<policy_imp::PolicyDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl PolicyDialog {
    pub fn new(form: PolicyForm, apply: ApplySetting) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        *imp.apply.borrow_mut() = Some(apply);
        dialog.set_title(&form.title);
        imp.title.set_title(&form.title);
        imp.title.set_subtitle(&form.subtitle);
        imp.state_group
            .set_description(Some(&escape(&form.description)));
        imp.supported_on.set_subtitle(&escape(&form.supported));
        imp.registry.set_subtitle(&escape(&form.registry));
        imp.file.set_subtitle(&escape(&form.file));
        imp.help.set_label(&form.help);
        dialog.build_options(&form);
        let state = form.state;
        let _ = imp.form.set(form);
        let button: &gtk::CheckButton = match state {
            State::Enabled => &imp.enabled,
            State::Disabled => &imp.disabled,
            _ => &imp.not_configured,
        };
        button.set_active(true);
        // Starting focus on the current state (otherwise on the selectable explanation, which
        // would be shown all selected).
        dialog.set_focus(Some(button));
        if state == State::Undetermined {
            imp.not_configured.set_active(false);
            imp.enabled.set_active(false);
        }
        let shortcut = gtk::ShortcutController::new();
        let weak = dialog.downgrade();
        shortcut.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("<Control>Return"),
            Some(gtk::CallbackAction::new(move |_, _| {
                if let Some(d) = weak.upgrade() {
                    d.apply();
                }
                glib::Propagation::Stop
            })),
        ));
        dialog.add_controller(shortcut);
        imp.ready.set(true);
        dialog.validate();
        dialog
    }

    fn form(&self) -> &PolicyForm {
        self.imp().form.get().expect("set by new")
    }

    // --- Options ----------------------------------------------------------------------------

    fn build_options(&self, form: &PolicyForm) {
        for item in &form.items {
            match item {
                OptionItem::Static(text) => {
                    let label = gtk::Label::builder()
                        .label(text.as_str())
                        .xalign(0.0)
                        .wrap(true)
                        .build();
                    label.add_css_class("dim-label");
                    self.imp().options_group.add(&label);
                }
                OptionItem::Field(field) => self.add_field(field),
            }
        }
        if !form.has_options() {
            self.imp().options_group.set_visible(false);
        }
    }

    fn changed_callback(&self) -> impl Fn() + 'static {
        let weak = self.downgrade();
        move || {
            if let Some(d) = weak.upgrade() {
                d.validate();
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn add_field(&self, field: &OptionField) {
        let imp = self.imp();
        let title = escape(&field.title);
        let changed = self.changed_callback();
        let (row, read): (gtk::Widget, ReadInput) = match &field.kind {
            FieldKind::Switch { active } => {
                let check = adw::SwitchRow::builder()
                    .title(title.as_str())
                    .active(*active)
                    .build();
                check.connect_active_notify(move |_| changed());
                let c = check.clone();
                (
                    check.upcast(),
                    Box::new(move || FieldInput::Switch(c.is_active())),
                )
            }
            FieldKind::Number {
                minimum,
                maximum,
                step,
                value,
            } => {
                #[allow(clippy::cast_precision_loss)]
                let number =
                    adw::SpinRow::with_range(*minimum as f64, *maximum as f64, *step as f64);
                number.set_title(&title);
                number.set_digits(0);
                number.set_numeric(true);
                if let Some(n) = value {
                    #[allow(clippy::cast_precision_loss)]
                    number.set_value(*n as f64);
                }
                number.connect_value_notify(move |_| changed());
                let n = number.clone();
                #[allow(clippy::cast_possible_truncation)]
                let read: ReadInput = Box::new(move || FieldInput::Number(n.value() as i128));
                (number.upcast(), read)
            }
            FieldKind::Text { text, suggestions } => {
                let entry = adw::EntryRow::builder()
                    .title(title.as_str())
                    .text(text.as_str())
                    .build();
                entry.connect_changed(move |_| changed());
                if !suggestions.is_empty() {
                    let strings: Vec<&str> = suggestions.iter().map(String::as_str).collect();
                    let choice = gtk::DropDown::from_strings(&strings);
                    choice.set_valign(gtk::Align::Center);
                    choice.set_tooltip_text(Some(&tr("Suggestions")));
                    choice.update_property(&[gtk::accessible::Property::Label(&tr("Suggestions"))]);
                    choice.set_selected(gtk::INVALID_LIST_POSITION);
                    let target = entry.clone();
                    choice.connect_selected_item_notify(move |d| {
                        if let Some(item) = d.selected_item().and_downcast::<gtk::StringObject>() {
                            target.set_text(&item.string());
                        }
                    });
                    entry.add_suffix(&choice);
                }
                let t = entry.clone();
                (
                    entry.upcast(),
                    Box::new(move || FieldInput::Text(t.text().to_string())),
                )
            }
            FieldKind::Choice { labels, selected } => {
                let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
                let combo = adw::ComboRow::builder()
                    .title(title.as_str())
                    .model(&gtk::StringList::new(&labels))
                    .build();
                combo.set_selected(
                    selected
                        .and_then(|p| u32::try_from(p).ok())
                        .unwrap_or(gtk::INVALID_LIST_POSITION),
                );
                combo.connect_selected_notify(move |_| changed());
                let c = combo.clone();
                let read: ReadInput =
                    Box::new(move || FieldInput::Choice(usize::try_from(c.selected()).ok()));
                (combo.upcast(), read)
            }
            FieldKind::Lines { hint, text, .. } => {
                // One value per line.
                let header = adw::ActionRow::builder()
                    .title(title.as_str())
                    .subtitle(hint.as_str())
                    .build();
                let view = gtk::TextView::builder()
                    .top_margin(6)
                    .bottom_margin(6)
                    .left_margin(8)
                    .right_margin(8)
                    .accepts_tab(false)
                    .build();
                view.add_css_class("monospace");
                view.update_property(&[gtk::accessible::Property::Label(&field.title)]);
                view.buffer().set_text(text);
                view.buffer().connect_changed(move |_| changed());
                let frame = gtk::Frame::builder()
                    .child(
                        &gtk::ScrolledWindow::builder()
                            .child(&view)
                            .min_content_height(90)
                            .build(),
                    )
                    .build();
                let column = gtk::Box::new(gtk::Orientation::Vertical, 6);
                let list = gtk::ListBox::builder()
                    .selection_mode(gtk::SelectionMode::None)
                    .build();
                list.add_css_class("boxed-list");
                list.append(&header);
                column.append(&list);
                column.append(&frame);
                imp.options_group.add(&column);
                let read: ReadInput = Box::new(move || {
                    let buffer = view.buffer();
                    FieldInput::Lines(
                        buffer
                            .text(&buffer.start_iter(), &buffer.end_iter(), false)
                            .to_string(),
                    )
                });
                imp.fields.borrow_mut().push(Field {
                    row: frame.upcast(),
                    read,
                });
                return;
            }
        };
        imp.options_group.add(&row);
        imp.fields.borrow_mut().push(Field { row, read });
    }

    /// What the controls of the options hold, in the order of the sheet.
    fn inputs(&self) -> Vec<FieldInput> {
        self.imp()
            .fields
            .borrow()
            .iter()
            .map(|f| (f.read)())
            .collect()
    }

    fn state(&self) -> Option<State> {
        let imp = self.imp();
        if imp.enabled.is_active() {
            Some(State::Enabled)
        } else if imp.disabled.is_active() {
            Some(State::Disabled)
        } else if imp.not_configured.is_active() {
            Some(State::NotConfigured)
        } else {
            None
        }
    }

    // --- Validation -----------------------------------------------------------------------------

    fn validate(&self) -> bool {
        let imp = self.imp();
        if !imp.ready.get() {
            return false;
        }
        let check = self.form().check(self.state(), &self.inputs());
        imp.options_group.set_sensitive(check.options_sensitive);
        for (f, error) in imp.fields.borrow().iter().zip(&check.errors) {
            f.error(error.as_deref());
        }
        let description = check.description.as_deref().map(escape);
        imp.options_group.set_description(description.as_deref());
        imp.apply_button.set_sensitive(check.can_apply);
        check.valid
    }

    fn apply(&self) {
        let state = self.state();
        if state.is_none() || !self.validate() {
            return;
        }
        let Some(setting) = self.form().setting(state, &self.inputs()) else {
            return;
        };
        let apply = self.imp().apply.take();
        self.close();
        if let Some(apply) = apply {
            apply(setting);
        }
    }

    // --- Trials ---------------------------------------------------------------------------------

    /// Chooses a state and applies (trials).
    pub fn trial_apply(&self, state: State) {
        let imp = self.imp();
        match state {
            State::Enabled => imp.enabled.set_active(true),
            State::Disabled => imp.disabled.set_active(true),
            _ => imp.not_configured.set_active(true),
        }
        self.apply();
    }
}

// --- Raw entry ----------------------------------------------------------------------------------

/// Reason to refuse the part chosen in the dialog.
type Refuse = Box<dyn Fn(Part) -> Option<String>>;
/// What follows « Apply »: the part and the entry.
type ApplyEntry = Box<dyn Fn(Part, Entry)>;

mod raw_imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-registre-brut.ui")]
    pub struct RawDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub apply_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub part_combo: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub action_combo: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub key_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub name_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub type_combo: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub data_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub decimal_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub multiple_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub multi_text: TemplateChild<gtk::TextView>,
        #[template_child]
        pub message: TemplateChild<gtk::Label>,
        pub refuse: RefCell<Option<Refuse>>,
        pub apply: RefCell<Option<ApplyEntry>>,
        pub ready: Cell<bool>,
    }

    impl std::fmt::Debug for RawDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RawDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for RawDialog {
        const NAME: &'static str = "AnnuaireDialogueRegistreBrut";
        type Type = super::RawDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::RawDialog>(&[
                ("cancel", |d, _| {
                    d.close();
                    None
                }),
                ("apply", |d, _| {
                    d.apply();
                    None
                }),
                ("changed", |d, _| {
                    d.changed();
                    None
                }),
                ("base_changed", |d, _| {
                    d.base_changed();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for RawDialog {}
    impl WidgetImpl for RawDialog {}
    impl AdwDialogImpl for RawDialog {}
}

glib::wrapper! {
    /// Addition or change of an entry of the `Registry.pol`: part, action (set, delete the value,
    /// delete every value of the key), key, name, type and data checked as typed. « Apply » (or
    /// Ctrl+Enter) puts the entry in the draft (`AnnuaireDialogueRegistreBrut`).
    pub struct RawDialog(ObjectSubclass<raw_imp::RawDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

fn index_of<T: PartialEq>(list: &[T], value: &T) -> u32 {
    list.iter()
        .position(|x| x == value)
        .and_then(|i| u32::try_from(i).ok())
        .unwrap_or(0)
}

impl RawDialog {
    pub fn new(part: Part, entry: Option<&Entry>, refuse: Refuse, apply: ApplyEntry) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        *imp.refuse.borrow_mut() = Some(refuse);
        *imp.apply.borrow_mut() = Some(apply);
        let form = tv::raw_form(entry).unwrap_or_default();
        if entry.is_some() {
            dialog.set_title(&tr("Edit the registry entry"));
            imp.title.set_title(&tr("Edit the registry entry"));
        }
        imp.part_combo.set_selected(index_of(&tv::PARTS, &part));
        // An entry of the file stays in its part: changing it means removing it and adding
        // another.
        imp.part_combo.set_sensitive(entry.is_none());
        imp.action_combo
            .set_selected(index_of(&tv::RAW_ACTIONS, &form.action));
        imp.key_entry.set_text(&form.key);
        imp.name_entry.set_text(&form.name);
        imp.type_combo
            .set_selected(index_of(&tv::RAW_TYPES, &form.rtype));
        if form.rtype == rp::REG_MULTI_SZ {
            imp.multi_text.buffer().set_text(&form.data);
        } else {
            imp.data_entry.set_text(&form.data);
        }
        imp.decimal_switch.set_active(form.decimal);
        let weak = dialog.downgrade();
        imp.multi_text.buffer().connect_changed(move |_| {
            if let Some(d) = weak.upgrade() {
                d.changed();
            }
        });
        let shortcut = gtk::ShortcutController::new();
        let weak = dialog.downgrade();
        shortcut.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("<Control>Return"),
            Some(gtk::CallbackAction::new(move |_, _| {
                if let Some(d) = weak.upgrade() {
                    d.apply();
                }
                glib::Propagation::Stop
            })),
        ));
        dialog.add_controller(shortcut);
        dialog.set_focus(Some(&*imp.key_entry));
        imp.ready.set(true);
        dialog.changed();
        dialog
    }

    fn part(&self) -> Part {
        tv::part_at(usize::try_from(self.imp().part_combo.selected()).ok())
    }

    fn form(&self) -> RawForm {
        let imp = self.imp();
        let rtype = tv::raw_type_at(usize::try_from(imp.type_combo.selected()).ok());
        let data = if rtype == rp::REG_MULTI_SZ {
            let buffer = imp.multi_text.buffer();
            buffer
                .text(&buffer.start_iter(), &buffer.end_iter(), false)
                .to_string()
        } else {
            imp.data_entry.text().to_string()
        };
        RawForm {
            action: tv::raw_action_at(usize::try_from(imp.action_combo.selected()).ok()),
            key: imp.key_entry.text().to_string(),
            name: imp.name_entry.text().to_string(),
            rtype,
            data,
            decimal: imp.decimal_switch.is_active(),
        }
    }

    /// Reason to refuse the part chosen, else `None`.
    fn refusal(&self) -> Option<String> {
        self.imp()
            .refuse
            .borrow()
            .as_ref()
            .and_then(|r| r(self.part()))
    }

    fn changed(&self) {
        let imp = self.imp();
        if !imp.ready.get() {
            return;
        }
        let form = self.form();
        let layout = tv::raw_layout(&form);
        let multiple = form.rtype == rp::REG_MULTI_SZ;
        imp.name_entry.set_visible(layout.name);
        imp.type_combo.set_visible(layout.rtype);
        imp.data_entry.set_visible(layout.data);
        imp.multiple_group.set_visible(layout.multiple);
        imp.decimal_switch.set_visible(layout.decimal);
        let check = tv::check_raw(&form, self.refusal());
        let fields: [(&str, gtk::Widget); 4] = [
            ("partie", imp.part_combo.clone().upcast()),
            ("cle", imp.key_entry.clone().upcast()),
            ("nom", imp.name_entry.clone().upcast()),
            (
                "donnees",
                if multiple {
                    imp.multiple_group.clone().upcast()
                } else {
                    imp.data_entry.clone().upcast()
                },
            ),
        ];
        for (name, widget) in fields {
            if check.errors.contains_key(name) {
                widget.add_css_class("error");
            } else {
                widget.remove_css_class("error");
            }
        }
        imp.message.set_label(&check.message);
        imp.message.set_visible(!check.message.is_empty());
        imp.apply_button.set_sensitive(check.can_apply);
    }

    /// « Decimal » switched: the integer typed is written again in the other base.
    fn base_changed(&self) {
        let imp = self.imp();
        if imp.ready.get() {
            imp.ready.set(false);
            let text = tv::convert_integer(&imp.data_entry.text(), imp.decimal_switch.is_active());
            imp.data_entry.set_text(&text);
            imp.ready.set(true);
        }
        self.changed();
    }

    fn apply(&self) {
        let form = self.form();
        let refusal = self.refusal();
        if !tv::check_raw(&form, refusal.clone()).can_apply {
            return;
        }
        let Some(entry) = tv::checked_entry(&form, refusal.as_deref()) else {
            return;
        };
        let part = self.part();
        let apply = self.imp().apply.take();
        self.close();
        if let Some(apply) = apply {
            apply(part, entry);
        }
    }

    // --- Trials ---------------------------------------------------------------------------------

    /// Fills the dialog and applies (trials).
    pub fn trial_fill(&self, form: &RawForm, apply: bool) {
        let imp = self.imp();
        imp.action_combo
            .set_selected(index_of(&tv::RAW_ACTIONS, &form.action));
        imp.key_entry.set_text(&form.key);
        imp.name_entry.set_text(&form.name);
        imp.type_combo
            .set_selected(index_of(&tv::RAW_TYPES, &form.rtype));
        imp.decimal_switch.set_active(form.decimal);
        if form.rtype == rp::REG_MULTI_SZ {
            imp.multi_text.buffer().set_text(&form.data);
        } else {
            imp.data_entry.set_text(&form.data);
        }
        if apply {
            self.apply();
        }
    }
}
