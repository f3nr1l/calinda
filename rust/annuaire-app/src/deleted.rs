// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Deleted Objects » window (J9.1, ADR 0024) and dialog of a restoration. Structures in
//! `corbeille.blp` and `dialogue-restaurer.blp`; texts in `deleted_views`, reading and
//! changesets in `annuaire_core::recycle`. A window apart, as « Password Policies »: the
//! deleted objects belong to no OU of the tree, they all lie flat under `CN=Deleted Objects`.
//!
//! Read on the write connection of the main window (PDC emulator), whose versions guard the
//! restorations. The list goes from the most recent deletion, filtered by a text (name,
//! class, last known parent, values kept), a kind and a period, 500 rows at most; the object
//! selected shows what it kept. « Restore… » (or Enter on a row) asks where and under which
//! name, checks it on the DC, then goes through the common preview (journal, Ctrl+Z: the
//! inverse of a restoration is a deletion). Read-only profile: the list only.

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_codecs::Guid;
use annuaire_core::cache::Source;
use annuaire_core::changes::{Issue, Report};
use annuaire_core::recycle::{self, Bin, Filter};
use annuaire_core::source::Item;
use annuaire_views::deleted_model::{self as dm, RestoreStep};
use gtk::{gio, glib};

use crate::account_views as av;
use crate::deleted_views as dv;
use crate::feed::Feed;
use crate::writes::{self, Options};

fn empty(list: &gtk::ListBox) {
    while let Some(child) = list.row_at_index(0) {
        list.remove(&child);
    }
}

// --- The window -------------------------------------------------------------------------------

mod imp {
    use super::*;

    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/corbeille.ui")]
    pub struct DeletedWindow {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub restore_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub state_banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub state: TemplateChild<gtk::Stack>,
        #[template_child]
        pub error: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub search_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub kind_dropdown: TemplateChild<gtk::DropDown>,
        #[template_child]
        pub period_dropdown: TemplateChild<gtk::DropDown>,
        #[template_child]
        pub list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub count_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub detail_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub toasts: TemplateChild<adw::ToastOverlay>,
        pub source: OnceCell<Arc<dyn Source>>,
        pub bin: RefCell<Option<Bin>>,
        /// The GUID of each row, in its order.
        pub rows: RefCell<Vec<Guid>>,
        pub generation: Cell<u64>,
    }

    impl std::fmt::Debug for DeletedWindow {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("DeletedWindow").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for DeletedWindow {
        const NAME: &'static str = "AnnuaireCorbeille";
        type Type = super::DeletedWindow;
        type ParentType = adw::Window;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::DeletedWindow>(&[
                ("filter_changed", |w, _| {
                    w.show();
                    None
                }),
                ("selection_changed", |w, _| {
                    w.selection_changed();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for DeletedWindow {}
    impl WidgetImpl for DeletedWindow {}

    impl WindowImpl for DeletedWindow {
        fn close_request(&self) -> glib::Propagation {
            self.generation.set(self.generation.get() + 1);
            self.parent_close_request()
        }
    }

    impl AdwWindowImpl for DeletedWindow {}
}

glib::wrapper! {
    /// The objects under `CN=Deleted Objects`, from the most recent deletion
    /// (`AnnuaireCorbeille`).
    pub struct DeletedWindow(ObjectSubclass<imp::DeletedWindow>)
        @extends adw::Window, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl DeletedWindow {
    pub fn new(source: Arc<dyn Source>, parent: &crate::window::Window) -> Self {
        let window: Self = glib::Object::builder()
            .property("transient-for", parent)
            .build();
        let imp = window.imp();
        imp.title.set_subtitle(&source.profile().domain);
        let _ = imp.source.set(source);
        let kinds: Vec<String> = dv::KINDS.iter().map(|k| dv::kind_label(*k)).collect();
        let kinds: Vec<&str> = kinds.iter().map(String::as_str).collect();
        imp.kind_dropdown
            .set_model(Some(&gtk::StringList::new(&kinds)));
        let periods: Vec<String> = dv::PERIODS.iter().map(|p| dv::period_label(*p)).collect();
        let periods: Vec<&str> = periods.iter().map(String::as_str).collect();
        imp.period_dropdown
            .set_model(Some(&gtk::StringList::new(&periods)));
        imp.list.connect_row_activated({
            let weak = window.downgrade();
            move |_, _| {
                if let Some(window) = weak.upgrade() {
                    window.restore();
                }
            }
        });
        window.install_actions();
        window.reload();
        window
    }

    pub fn source(&self) -> &Arc<dyn Source> {
        self.imp().source.get().expect("set by new")
    }

    pub fn add_toast(&self, toast: adw::Toast) {
        self.imp().toasts.add_toast(toast);
    }

    fn read_only(&self) -> bool {
        self.source().profile().read_only
    }

    fn install_actions(&self) {
        let group = gio::SimpleActionGroup::new();
        type Handler = fn(&DeletedWindow);
        let plain: [(&str, Handler); 3] = [
            ("actualiser", Self::reload),
            ("restaurer", Self::restore),
            ("annuler-derniere", |w| crate::history::undo_last(w)),
        ];
        for (name, handler) in plain {
            let action = gio::SimpleAction::new(name, None);
            let weak = self.downgrade();
            action.connect_activate(move |_, _| {
                if let Some(window) = weak.upgrade().filter(|w| w.visible_dialog().is_none()) {
                    handler(&window);
                }
            });
            group.add_action(&action);
        }
        self.insert_action_group("corbeille", Some(&group));
        let shortcuts = gtk::ShortcutController::new();
        for (trigger, action) in [
            ("F5", "corbeille.actualiser"),
            ("<Control>r", "corbeille.actualiser"),
            ("<Control>z", "corbeille.annuler-derniere"),
        ] {
            shortcuts.add_shortcut(gtk::Shortcut::new(
                gtk::ShortcutTrigger::parse_string(trigger),
                Some(gtk::NamedAction::new(action)),
            ));
        }
        let weak = self.downgrade();
        shortcuts.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("Escape"),
            Some(gtk::CallbackAction::new(move |_, _| {
                if let Some(window) = weak.upgrade() {
                    window.close();
                }
                glib::Propagation::Stop
            })),
        ));
        self.add_controller(shortcuts);
        self.imp().restore_button.set_visible(!self.read_only());
    }

    // --- Reading ------------------------------------------------------------------------------

    pub fn reload(&self) {
        let imp = self.imp();
        let Some(context) = writes::context(self) else {
            imp.error.set_title(&dm::no_domain_title());
            imp.state.set_visible_child_name("erreur");
            return;
        };
        imp.generation.set(imp.generation.get() + 1);
        let generation = imp.generation.get();
        imp.state.set_visible_child_name("chargement");
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        let domain = context.profile.domain.clone();
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || recycle::read_bin(&connection)).await;
            let Some(window) = weak.upgrade() else { return };
            let imp = window.imp();
            if generation != imp.generation.get() {
                return;
            }
            match read {
                Ok(Ok(bin)) => {
                    imp.state_banner.set_title(&dv::state_text(&bin));
                    imp.state_banner.set_revealed(true);
                    *imp.bin.borrow_mut() = Some(bin);
                    window.show();
                    imp.state.set_visible_child_name("contenu");
                }
                Ok(Err(failure)) => {
                    let (title, description) = dm::bin_failed(&failure, &domain);
                    imp.error.set_title(&title);
                    imp.error
                        .set_description(Some(&glib::markup_escape_text(&description)));
                    imp.state.set_visible_child_name("erreur");
                }
                Err(_) => {}
            }
        });
    }

    fn filter(&self) -> Filter {
        let imp = self.imp();
        dm::filter(
            &imp.search_entry.text(),
            imp.kind_dropdown.selected() as usize,
            imp.period_dropdown.selected() as usize,
            dm::now(),
        )
    }

    /// The list, filtered.
    fn show(&self) {
        let imp = self.imp();
        let filter = self.filter();
        empty(&imp.list);
        let listing = {
            let guard = imp.bin.borrow();
            let Some(bin) = guard.as_ref() else { return };
            dm::listing(bin, &filter)
        };
        for row in &listing.rows {
            imp.list.append(&self.row(row));
        }
        imp.count_label.set_label(&listing.count);
        *imp.rows.borrow_mut() = listing.rows.iter().map(|r| r.guid).collect();
        self.selection_changed();
    }

    fn row(&self, shown: &dm::DeletedRow) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&shown.name).as_str())
            .subtitle(glib::markup_escape_text(&shown.subtitle).as_str())
            .subtitle_lines(2)
            .activatable(!self.read_only())
            .build();
        if let Some(why) = &shown.unrestorable {
            let label = gtk::Label::builder()
                .label(why.as_str())
                .wrap(true)
                .max_width_chars(28)
                .xalign(1.0)
                .build();
            label.add_css_class("dim-label");
            row.add_suffix(&label);
        }
        row
    }

    fn selected(&self) -> Vec<Guid> {
        let imp = self.imp();
        let rows = imp.rows.borrow();
        imp.list
            .selected_rows()
            .iter()
            .filter_map(|r| rows.get(usize::try_from(r.index()).ok()?).copied())
            .collect()
    }

    fn selection_changed(&self) {
        let imp = self.imp();
        let selected = self.selected();
        let selection = dm::selection(imp.bin.borrow().as_ref(), &selected);
        imp.detail_label.set_label(&selection.detail);
        imp.restore_button
            .set_sensitive(selection.restorable && !self.read_only());
    }

    // --- Restoration --------------------------------------------------------------------------

    fn restore(&self) {
        if self.read_only() || writes::context(self).is_none() {
            return;
        }
        let selected = self.selected();
        let Some(bin) = self.imp().bin.borrow().clone() else {
            return;
        };
        if selected.is_empty() {
            return;
        }
        let weak = self.downgrade();
        RestoreDialog::new(
            self.source().clone(),
            bin,
            selected,
            Rc::new(move |report: &Report| {
                if let (Some(window), Issue::Applied) = (weak.upgrade(), report.issue) {
                    window.reload();
                }
            }),
        )
        .present(Some(self));
    }

    /// Called by the common preview after a write (undo by the toast included)
    /// (`apres_ecriture`).
    pub fn after_write(&self, _report: &Report) {
        self.reload();
    }

    // --- Trials ------------------------------------------------------------------------------

    /// The list is shown (trials).
    pub fn trial_ready(&self) -> bool {
        self.imp().state.visible_child_name().as_deref() == Some("contenu")
    }

    /// The banner, then each row (trials).
    pub fn trial_rows(&self) -> Vec<String> {
        let imp = self.imp();
        let mut out = vec![imp.state_banner.title().to_string()];
        let mut i = 0;
        while let Some(row) = imp.list.row_at_index(i) {
            if let Some(r) = row.downcast_ref::<adw::ActionRow>() {
                out.push(format!(
                    "{} | {}",
                    r.title(),
                    r.subtitle().unwrap_or_default()
                ));
            }
            i += 1;
        }
        out
    }

    /// Filters by `text`, selects the rows named `names` and opens the dialog (trials). A name
    /// deleted several times (objects left by earlier trials) selects its most recent row
    /// only, the first of the list.
    pub fn trial_restore(&self, text: &str, names: &[&str]) -> bool {
        let imp = self.imp();
        imp.search_entry.set_text(text);
        self.show();
        let mut i = 0;
        let mut found: Vec<String> = Vec::new();
        while let Some(row) = imp.list.row_at_index(i) {
            let name = row
                .downcast_ref::<adw::ActionRow>()
                .map(|r| r.title().to_string())
                .unwrap_or_default();
            if names.contains(&name.as_str()) && !found.contains(&name) {
                imp.list.select_row(Some(&row));
                found.push(name);
            }
            i += 1;
        }
        if found.is_empty() {
            return false;
        }
        self.restore();
        true
    }
}

// --- The dialog of a restoration ------------------------------------------------------------

/// What follows a restoration applied.
type Restored = Rc<dyn Fn(&Report)>;

crate::accounts::dialog_type!(
    restore_imp, RestoreDialog, "AnnuaireDialogueRestaurer",
    "/io/github/f3nr1l/Calinda/ui/dialogue-restaurer.ui",
    {
        message: adw::Banner,
        confirm_button: gtk::Button,
        elsewhere_switch: adw::SwitchRow,
        search_entry: adw::EntryRow,
        destinations_group: adw::PreferencesGroup,
        list: gtk::ListBox,
        name_group: adw::PreferencesGroup,
        name_entry: adw::EntryRow,
        children_group: adw::PreferencesGroup,
        children_switch: adw::SwitchRow,
    },
    {
        source: RefCell<Option<std::sync::Arc<dyn annuaire_core::cache::Source>>>,
        form: RefCell<Option<annuaire_views::deleted_model::RestoreForm>>,
        results: OnceCell<gtk::gio::ListStore>,
        feed: RefCell<Option<std::rc::Rc<crate::feed::Feed>>>,
        restored: RefCell<Option<super::Restored>>,
    },
    [
        "elsewhere_changed" => |d, _| { d.elsewhere_changed(); None },
        "search_changed" => |d, _| { d.search_changed(); None },
        "selected" => |d, _| { d.chosen(); None },
        "confirm" => |d, _| { d.confirm(); None },
    ]
);

impl RestoreDialog {
    pub fn new(source: Arc<dyn Source>, bin: Bin, selected: Vec<Guid>, restored: Restored) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let results = gio::ListStore::new::<gtk::StringObject>();
        imp.list.bind_model(Some(&results), |item| {
            let dn = item
                .downcast_ref::<gtk::StringObject>()
                .map(|s| s.string().to_string())
                .unwrap_or_default();
            adw::ActionRow::builder()
                .title(glib::markup_escape_text(&av::parent_label(&dn)).as_str())
                .subtitle(glib::markup_escape_text(&dn).as_str())
                .subtitle_lines(1)
                .build()
                .upcast()
        });
        let _ = imp.results.set(results);
        let form = dm::RestoreForm::new(bin, selected);
        dialog.set_title(&form.title);
        match &form.name {
            Some(name) => imp.name_entry.set_text(name),
            None => imp.name_group.set_visible(false),
        }
        imp.children_group.set_visible(form.children_offered);
        *imp.source.borrow_mut() = Some(source);
        *imp.form.borrow_mut() = Some(form);
        *imp.restored.borrow_mut() = Some(restored);
        dialog
    }

    fn show_problem(&self, problem: Option<&str>) {
        let text = problem.unwrap_or("");
        let banner = &self.imp().message;
        banner.set_title(text);
        banner.set_revealed(!text.is_empty());
    }

    fn elsewhere_changed(&self) {
        let imp = self.imp();
        let elsewhere = imp.elsewhere_switch.is_active();
        imp.search_entry.set_visible(elsewhere);
        imp.destinations_group.set_visible(elsewhere);
        if elsewhere && imp.feed.borrow().is_none() {
            self.search("");
        }
    }

    /// Destinations searched by their name among the OUs and containers (reading by the
    /// source), as the dialog « Move ».
    fn search(&self, text: &str) {
        let imp = self.imp();
        if let Some(feed) = imp.feed.take() {
            feed.cancel();
        }
        let Some(source) = imp.source.borrow().clone() else {
            return;
        };
        let filter = dm::destinations_filter(text);
        let found: Rc<RefCell<Vec<String>>> = Rc::default();
        let (into, weak) = (found.clone(), self.downgrade());
        let feed = Feed::start(
            |notifier| source.search_under(filter, None, notifier).flux,
            move |items: Vec<Item>| {
                let Some(dialog) = weak.upgrade() else { return };
                let sorted = dm::destinations_received(&mut into.borrow_mut(), &items);
                if let Some(results) = dialog.imp().results.get() {
                    let objects: Vec<glib::Object> = sorted
                        .iter()
                        .map(|d| gtk::StringObject::new(d).upcast())
                        .collect();
                    results.splice(0, results.n_items(), &objects);
                }
            },
            |_| {},
        );
        *imp.feed.borrow_mut() = Some(feed);
    }

    fn search_changed(&self) {
        let text = self.imp().search_entry.text().trim().to_owned();
        self.search(&text);
    }

    fn chosen(&self) {
        self.show_problem(None);
    }

    /// The destination chosen, read back from the model (the subtitle is escaped markup).
    fn destination(&self) -> Option<String> {
        let imp = self.imp();
        let row = imp.list.selected_row()?;
        imp.results
            .get()?
            .item(u32::try_from(row.index()).ok()?)
            .and_downcast::<gtk::StringObject>()
            .map(|s| s.string().to_string())
    }

    fn confirm(&self) {
        let imp = self.imp();
        let Some(form) = imp.form.borrow().clone() else {
            return;
        };
        let elsewhere = imp.elsewhere_switch.is_active();
        let choice = form.choice(
            elsewhere,
            elsewhere.then(|| self.destination()).flatten(),
            &imp.name_entry.text(),
            imp.children_switch.is_active(),
        );
        let choice = match choice {
            Ok(choice) => choice,
            Err(problem) => {
                self.show_problem(Some(&problem));
                return;
            }
        };
        let bin = form.bin;
        let Some(context) = writes::context(self) else {
            return;
        };
        imp.confirm_button.set_sensitive(false);
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        let domain = context.profile.domain.clone();
        glib::spawn_future_local(async move {
            let prepared =
                gio::spawn_blocking(move || dm::prepare(&connection, &bin, &choice)).await;
            let Some(dialog) = weak.upgrade() else { return };
            dialog.imp().confirm_button.set_sensitive(true);
            let Ok(prepared) = prepared else { return };
            match dm::restore_step(prepared, &domain) {
                RestoreStep::Propose(changeset) => {
                    dialog.show_problem(None);
                    let restored = dialog.imp().restored.borrow().clone();
                    let weak = dialog.downgrade();
                    writes::propose(
                        &dialog,
                        changeset,
                        Options {
                            finished: Some(Box::new(move |report| {
                                if let Some(report) = report.filter(|r| r.issue == Issue::Applied) {
                                    if let Some(dialog) = weak.upgrade() {
                                        dialog.close();
                                    }
                                    if let Some(restored) = &restored {
                                        restored(report);
                                    }
                                }
                            })),
                            ..Options::default()
                        },
                    );
                }
                // What prevents the restoration; a free name proposed goes in the field
                // « Name ».
                RestoreStep::Refused { message, name } => {
                    dialog.show_problem(Some(&message));
                    let imp = dialog.imp();
                    if let (Some(name), true) = (name, imp.name_group.is_visible()) {
                        imp.name_entry.set_text(&name);
                    }
                }
                RestoreStep::Failed(message) => dialog.show_problem(Some(&message)),
            }
        });
    }

    // --- Trials ------------------------------------------------------------------------------

    /// Sets the destination (its DN, or None for the last parent), the name and the children,
    /// then « Continue » (trials).
    pub fn trial(&self, target: Option<&str>, name: Option<&str>, children: Option<bool>) {
        let imp = self.imp();
        if let Some(target) = target {
            imp.elsewhere_switch.set_active(true);
            if let Some(feed) = imp.feed.take() {
                feed.cancel();
            }
            if let Some(results) = imp.results.get() {
                results.splice(
                    0,
                    results.n_items(),
                    &[gtk::StringObject::new(target).upcast::<glib::Object>()],
                );
            }
            if let Some(row) = imp.list.row_at_index(0) {
                imp.list.select_row(Some(&row));
            }
        }
        if let Some(name) = name {
            imp.name_entry.set_text(name);
        }
        if let Some(children) = children {
            imp.children_switch.set_active(children);
        }
        self.confirm();
    }

    /// The text of the banner (trials).
    pub fn trial_message(&self) -> String {
        let banner = &self.imp().message;
        if banner.is_revealed() {
            banner.title().to_string()
        } else {
            String::new()
        }
    }
}
