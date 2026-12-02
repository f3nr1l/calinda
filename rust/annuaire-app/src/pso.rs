// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Password Policies » window (ADR 0014 § 6, `annuaire.ui.pso`) and dialog of a
//! fine-grained password policy. Structures in `pso.blp` and `dialogue-pso.blp`; texts,
//! state of the list and of the form in `pso_views` (`PsoList`, `PsoForm`), changesets in
//! `annuaire_core::pso`. A window apart, as « Group Policy » and « DNS »: a PSO is an object
//! of the whole domain, under `CN=System`, that belongs to no OU of the tree; the list of the
//! PSOs by precedence, beside the domain policy, says at a glance what wins.
//!
//! Read on the write connection of the main window (PDC emulator): the versions read guard
//! the modifications (ADR 0006). « New policy » (Ctrl+N) starts from the domain policy, as
//! `samba-tool domain passwordsettings pso create`; « Edit » reads the PSO again, « Delete »
//! too; everything goes through the common preview (journal, Ctrl+Z). Read-only profile: the
//! list only.

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::cache::Source;
use annuaire_core::changes::Report;
use annuaire_core::pso::PsoRead;
use annuaire_core::source::Item;
use gtk::{gio, glib};

use crate::delegation::candidate_row;
use crate::errors;
use crate::feed::Feed;
use crate::gpo_dialogs::count_text;
use crate::pso_views as pv;
use crate::scope::TemplateScope;
use crate::writes::{self, Options};

fn empty(list: &gtk::ListBox) {
    while let Some(child) = list.row_at_index(0) {
        list.remove(&child);
    }
}

/// What follows a write of the dialog (the window reads again).
type Finished = Rc<dyn Fn(Option<&Report>)>;

/// What follows a PSO read again.
type Then = Box<dyn FnOnce(&PsoWindow, PsoRead)>;

// --- The window -------------------------------------------------------------------------------

mod imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/pso.ui")]
    pub struct PsoWindow {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub new_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub state: TemplateChild<gtk::Stack>,
        #[template_child]
        pub error: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub domain_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub psos_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub none_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub toasts: TemplateChild<adw::ToastOverlay>,
        pub source: OnceCell<Arc<dyn Source>>,
        /// What was read and the generation of the readings (`pso_views`).
        pub model: RefCell<pv::PsoList>,
    }

    impl std::fmt::Debug for PsoWindow {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PsoWindow").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PsoWindow {
        const NAME: &'static str = "AnnuairePso";
        type Type = super::PsoWindow;
        type ParentType = adw::Window;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for PsoWindow {}
    impl WidgetImpl for PsoWindow {}

    impl WindowImpl for PsoWindow {
        fn close_request(&self) -> glib::Propagation {
            self.model.borrow_mut().close();
            self.parent_close_request()
        }
    }

    impl AdwWindowImpl for PsoWindow {}
}

glib::wrapper! {
    /// The domain policy and the fine-grained password policies, by precedence
    /// (`AnnuairePso`).
    pub struct PsoWindow(ObjectSubclass<imp::PsoWindow>)
        @extends adw::Window, gtk::Window, gtk::Widget,
        @implements gio::ActionGroup, gio::ActionMap, gtk::Accessible, gtk::Buildable,
            gtk::ConstraintTarget, gtk::Native, gtk::Root, gtk::ShortcutManager;
}

impl PsoWindow {
    pub fn new(source: Arc<dyn Source>, parent: &crate::window::Window) -> Self {
        let window: Self = glib::Object::builder()
            .property("transient-for", parent)
            .build();
        let imp = window.imp();
        imp.title.set_subtitle(&source.profile().domain);
        *imp.model.borrow_mut() = pv::PsoList::new(source.profile().read_only);
        let _ = imp.source.set(source);
        imp.psos_list.connect_row_activated({
            let weak = window.downgrade();
            move |_, row| {
                if let Some(window) = weak.upgrade() {
                    window.row_activated(row);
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
        self.imp().model.borrow().read_only()
    }

    fn install_actions(&self) {
        let group = gio::SimpleActionGroup::new();
        type Handler = fn(&PsoWindow);
        let plain: [(&str, Handler); 3] = [
            ("actualiser", Self::reload),
            ("nouvelle", Self::new_policy),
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
            if name == "nouvelle" {
                action.set_enabled(!self.read_only());
            }
            group.add_action(&action);
        }
        self.insert_action_group("pso", Some(&group));
        let shortcuts = gtk::ShortcutController::new();
        for (trigger, action) in [
            ("F5", "pso.actualiser"),
            ("<Control>r", "pso.actualiser"),
            ("<Control>n", "pso.nouvelle"),
            ("<Control>z", "pso.annuler-derniere"),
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
        self.imp().new_button.set_visible(!self.read_only());
    }

    // --- Reading ------------------------------------------------------------------------------

    pub fn reload(&self) {
        let imp = self.imp();
        let Some(context) = writes::context(self) else {
            self.show_view(&pv::PsoList::no_domain());
            return;
        };
        let generation = imp.model.borrow_mut().begin();
        self.show_view(&pv::ListView::Loading);
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        let domain = context.profile.domain.clone();
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || pv::read_listing(&connection)).await;
            let Some(window) = weak.upgrade() else { return };
            let Ok(read) = read else { return };
            let view = window
                .imp()
                .model
                .borrow_mut()
                .loaded(generation, read, &domain);
            if let Some(view) = view {
                window.show_view(&view);
            }
        });
    }

    fn show_view(&self, view: &pv::ListView) {
        let imp = self.imp();
        match view {
            pv::ListView::Loading => imp.state.set_visible_child_name("chargement"),
            pv::ListView::Content => self.show(),
            pv::ListView::Failed { title, detail } => {
                imp.error.set_title(title);
                if let Some(detail) = detail {
                    imp.error
                        .set_description(Some(&glib::markup_escape_text(detail)));
                }
                imp.state.set_visible_child_name("erreur");
            }
        }
    }

    fn show(&self) {
        let imp = self.imp();
        let (summary, rows, psos) = {
            let model = imp.model.borrow();
            (model.domain_summary(), model.rows(), model.psos().to_vec())
        };
        if let Some(summary) = summary {
            imp.domain_row
                .set_subtitle(&glib::markup_escape_text(&summary));
        }
        empty(&imp.psos_list);
        for (row, pso) in rows.iter().zip(&psos) {
            imp.psos_list.append(&self.row(row, pso));
        }
        imp.psos_list.set_visible(!psos.is_empty());
        imp.none_label.set_visible(psos.is_empty());
        imp.state.set_visible_child_name("contenu");
    }

    fn row(&self, shown: &pv::PsoRow, pso: &PsoRead) -> adw::ActionRow {
        let row = adw::ActionRow::builder()
            .title(glib::markup_escape_text(&shown.title).as_str())
            .subtitle(glib::markup_escape_text(&shown.subtitle).as_str())
            .activatable(!self.read_only())
            .subtitle_lines(0)
            .build();
        row.set_widget_name(&shown.index.to_string());
        if !self.read_only() {
            type Handler = fn(&PsoWindow, PsoRead);
            let actions: [(&str, &pv::RowAction, Handler); 2] = [
                ("document-edit-symbolic", &shown.edit, Self::edit),
                ("user-trash-symbolic", &shown.delete, Self::delete),
            ];
            for (icon, action, handler) in actions {
                let button = gtk::Button::builder()
                    .icon_name(icon)
                    .valign(gtk::Align::Center)
                    .tooltip_text(action.tooltip.as_str())
                    .build();
                button.add_css_class("flat");
                button.update_property(&[gtk::accessible::Property::Label(&action.label)]);
                let (weak, pso) = (self.downgrade(), pso.clone());
                button.connect_clicked(move |_| {
                    if let Some(window) = weak.upgrade() {
                        handler(&window, pso.clone());
                    }
                });
                row.add_suffix(&button);
            }
        }
        row
    }

    fn row_activated(&self, row: &gtk::ListBoxRow) {
        if self.read_only() {
            return;
        }
        let pso = row
            .widget_name()
            .parse::<usize>()
            .ok()
            .and_then(|i| self.imp().model.borrow().at(i).cloned());
        if let Some(pso) = pso {
            self.edit(pso);
        }
    }

    // --- Writes -----------------------------------------------------------------------------

    fn finished(&self) -> Finished {
        let weak = self.downgrade();
        Rc::new(move |report: Option<&Report>| {
            if let (Some(window), Some(_)) = (weak.upgrade(), report) {
                window.reload();
            }
        })
    }

    fn new_policy(&self) {
        if writes::context(self).is_none() || self.read_only() {
            return;
        }
        let form = self.imp().model.borrow().new_form();
        PsoDialog::new(self.source().clone(), form, self.finished()).present(Some(self));
    }

    /// The PSO read again just before a write (`reload`).
    fn read_again(&self, pso: PsoRead, then: Then) {
        let Some(context) = writes::context(self) else {
            return;
        };
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        let domain = context.profile.domain.clone();
        glib::spawn_future_local(async move {
            let dn = pso.dn.clone();
            let read = gio::spawn_blocking(move || pv::read_again(&connection, &dn)).await;
            let Some(window) = weak.upgrade() else { return };
            let Ok(read) = read else { return };
            match pv::reread_outcome(read, &domain) {
                pv::Reread::Found(again) => then(&window, again),
                pv::Reread::Gone(message) => {
                    writes::announce(&window, &message, None);
                    window.reload();
                }
                pv::Reread::Failed {
                    title,
                    message,
                    detail,
                } => writes::show_error(&window, &title, &message, &detail),
            }
        });
    }

    fn edit(&self, pso: PsoRead) {
        self.read_again(
            pso,
            Box::new(|window, again| {
                let form = window.imp().model.borrow().edit_form(again);
                PsoDialog::new(window.source().clone(), form, window.finished())
                    .present(Some(window));
            }),
        );
    }

    fn delete(&self, pso: PsoRead) {
        self.read_again(
            pso,
            Box::new(|window, again| {
                let changeset = match pv::deletion(&again) {
                    Ok(c) => c,
                    Err(refusal) => {
                        writes::show_error(window, &refusal.title, &refusal.message, "");
                        return;
                    }
                };
                let finished = window.finished();
                writes::propose(
                    window,
                    changeset,
                    Options {
                        finished: Some(Box::new(move |report| finished(report))),
                        ..Options::default()
                    },
                );
            }),
        );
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

    /// The texts shown: the domain policy, then each PSO (trials).
    pub fn trial_rows(&self) -> Vec<String> {
        let imp = self.imp();
        let mut out = vec![imp.domain_row.subtitle().unwrap_or_default().to_string()];
        let mut i = 0;
        while let Some(row) = imp.psos_list.row_at_index(i) {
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

    /// Opens the dialog of a new policy, or of the PSO named `name` (trials).
    pub fn trial_open(&self, name: Option<&str>) {
        match name {
            None => self.new_policy(),
            Some(name) => {
                let found = self.imp().model.borrow().named(name).cloned();
                if let Some(pso) = found {
                    self.edit(pso);
                }
            }
        }
    }

    /// Deletes the PSO named `name` (trials).
    pub fn trial_delete(&self, name: &str) {
        let found = self.imp().model.borrow().named(name).cloned();
        if let Some(pso) = found {
            self.delete(pso);
        }
    }
}

// --- The dialog of a policy -------------------------------------------------------------------

mod dialog_imp {
    use super::*;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-pso.ui")]
    pub struct PsoDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub name_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub description_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub precedence: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub minimum_length: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub history: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub complexity: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub reversible_encryption: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub minimum_age: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub maximum_age: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub lockout_threshold: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub lockout_duration: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub lockout_window: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub targets_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub target_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub candidates_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub candidates_count: TemplateChild<gtk::Label>,
        #[template_child]
        pub problems_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub problems: TemplateChild<gtk::Label>,
        #[template_child]
        pub continue_button: TemplateChild<gtk::Button>,
        pub source: OnceCell<Arc<dyn Source>>,
        pub finished: RefCell<Option<Finished>>,
        /// What the fields start from, the settings checked, the targets and the results of
        /// their search (`pso_views`).
        pub form: RefCell<pv::PsoForm>,
        pub search: RefCell<Option<Rc<Feed>>>,
        pub ready: Cell<bool>,
    }

    impl std::fmt::Debug for PsoDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PsoDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PsoDialog {
        const NAME: &'static str = "AnnuaireDialoguePso";
        type Type = super::PsoDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::PsoDialog>(&[
                ("changed", |d, _| {
                    d.changed();
                    None
                }),
                ("search", |d, _| {
                    d.search();
                    None
                }),
                ("cancel", |d, _| {
                    d.close();
                    None
                }),
                ("next", |d, _| {
                    d.proceed();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for PsoDialog {}
    impl WidgetImpl for PsoDialog {}

    impl AdwDialogImpl for PsoDialog {
        fn closed(&self) {
            self.obj().stop();
            self.parent_closed();
        }
    }
}

glib::wrapper! {
    /// A fine-grained password policy, new (`pso` None) or to modify (`AnnuaireDialoguePso`).
    pub struct PsoDialog(ObjectSubclass<dialog_imp::PsoDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl PsoDialog {
    fn new(source: Arc<dyn Source>, form: pv::PsoForm, finished: Finished) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let _ = imp.source.set(source);
        *imp.finished.borrow_mut() = Some(finished);
        let initial = form.initial().clone();
        dialog.fill(&initial);
        match form.name_tooltip() {
            Some(tooltip) => {
                imp.title
                    .set_subtitle(&glib::markup_escape_text(&form.subtitle()));
                imp.name_entry.set_text(&initial.name);
                imp.name_entry.set_editable(false);
                imp.name_entry.set_tooltip_text(Some(&tooltip));
                imp.description_entry.set_text(&initial.description);
                dialog.set_focus(Some(&*imp.precedence));
            }
            None => imp.title.set_subtitle(&form.subtitle()),
        }
        *imp.form.borrow_mut() = form;
        let weak = dialog.downgrade();
        imp.candidates_list.connect_row_activated(move |_, row| {
            if let Some(dialog) = weak.upgrade() {
                dialog.chosen(row);
            }
        });
        imp.ready.set(true);
        dialog.show_targets();
        dialog.changed();
        dialog
    }

    fn spin(&self, name: &str) -> &adw::SpinRow {
        let imp = self.imp();
        match name {
            "priorite" => &imp.precedence,
            "longueur_minimale" => &imp.minimum_length,
            "historique" => &imp.history,
            _ => &imp.lockout_threshold,
        }
    }

    fn duration_entry(&self, name: &str) -> &adw::EntryRow {
        let imp = self.imp();
        match name {
            "age_minimal" => &imp.minimum_age,
            "age_maximal" => &imp.maximum_age,
            "duree_verrouillage" => &imp.lockout_duration,
            _ => &imp.lockout_window,
        }
    }

    /// `_remplir`.
    fn fill(&self, initial: &pv::PsoInput) {
        let imp = self.imp();
        for (name, number) in pv::NUMBERS.iter().zip(initial.numbers) {
            self.spin(name).set_value(number as f64);
        }
        imp.complexity.set_active(initial.complexity);
        imp.reversible_encryption.set_active(initial.reversible);
        for (name, text) in pv::DURATIONS.iter().zip(&initial.durations) {
            self.duration_entry(name).set_text(text);
        }
    }

    /// What the fields hold (`_lire`).
    fn input(&self) -> pv::PsoInput {
        let imp = self.imp();
        pv::PsoInput {
            name: imp.name_entry.text().to_string(),
            description: imp.description_entry.text().to_string(),
            numbers: pv::NUMBERS.map(|name| self.spin(name).value() as i64),
            complexity: imp.complexity.is_active(),
            reversible: imp.reversible_encryption.is_active(),
            durations: pv::DURATIONS.map(|name| self.duration_entry(name).text().to_string()),
        }
    }

    /// `changed`.
    fn changed(&self) {
        let imp = self.imp();
        if !imp.ready.get() {
            return;
        }
        let check = imp.form.borrow_mut().check(&self.input());
        for (name, unreadable) in pv::DURATIONS.iter().zip(check.unreadable) {
            let entry = self.duration_entry(name);
            if unreadable {
                entry.add_css_class("error");
            } else {
                entry.remove_css_class("error");
            }
        }
        imp.problems.set_label(&check.text());
        imp.problems_group.set_visible(!check.valid());
        imp.continue_button.set_sensitive(check.valid());
    }

    // --- Targets ----------------------------------------------------------------------------

    fn show_targets(&self) {
        let imp = self.imp();
        empty(&imp.targets_list);
        let targets = imp.form.borrow().targets();
        for target in &targets {
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&target.name).as_str())
                .subtitle(glib::markup_escape_text(&target.subtitle).as_str())
                .subtitle_lines(2)
                .build();
            let button = gtk::Button::builder()
                .icon_name("list-remove-symbolic")
                .valign(gtk::Align::Center)
                .tooltip_text(target.remove_tooltip.as_str())
                .build();
            button.add_css_class("flat");
            button.update_property(&[gtk::accessible::Property::Label(&target.remove_label)]);
            let (weak, dn) = (self.downgrade(), target.dn.clone());
            button.connect_clicked(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.imp().form.borrow_mut().remove_target(&dn);
                    dialog.show_targets();
                }
            });
            row.add_suffix(&button);
            imp.targets_list.append(&row);
        }
        imp.targets_list.set_visible(!targets.is_empty());
    }

    fn stop(&self) {
        if let Some(feed) = self.imp().search.take() {
            feed.cancel();
        }
    }

    /// `search`.
    fn search(&self) {
        self.stop();
        let imp = self.imp();
        empty(&imp.candidates_list);
        imp.candidates_list.set_visible(false);
        let filter = imp.form.borrow_mut().search(&imp.target_entry.text());
        let Some(filter) = filter else {
            imp.candidates_count.set_label("");
            return;
        };
        imp.candidates_count.set_label(&pv::searching_text());
        let source = imp.source.get().expect("set by new").clone();
        let domain = source.profile().domain.clone();
        let (deliver_to, finish_to) = (self.downgrade(), self.downgrade());
        let feed = Feed::start(
            |notifier| source.search_under(filter, None, notifier).flux,
            move |items: Vec<Item>| {
                let Some(dialog) = deliver_to.upgrade() else {
                    return;
                };
                let imp = dialog.imp();
                let (shown, n) = {
                    let mut form = imp.form.borrow_mut();
                    (form.deliver(&items), form.received())
                };
                for view in &shown {
                    imp.candidates_list
                        .append(&candidate_row(view, &pv::add_text()));
                }
                imp.candidates_list.set_visible(n != 0);
                imp.candidates_count.set_label(&count_text(n, false));
            },
            move |error| {
                let Some(dialog) = finish_to.upgrade() else {
                    return;
                };
                let imp = dialog.imp();
                imp.search.take();
                match error {
                    Some(error) => imp
                        .candidates_count
                        .set_label(&errors::search_problem(&error, &domain).message),
                    None => {
                        let n = imp.form.borrow().received();
                        imp.candidates_count.set_label(&count_text(n, true));
                    }
                }
            },
        );
        *imp.search.borrow_mut() = Some(feed);
    }

    /// `selected`.
    fn chosen(&self, row: &gtk::ListBoxRow) {
        let imp = self.imp();
        let dn = row.widget_name().to_string();
        let found = imp.form.borrow_mut().choose(&dn);
        if !found {
            return;
        }
        imp.target_entry.set_text("");
        self.show_targets();
    }

    // --- Writing ------------------------------------------------------------------------------

    /// `next`.
    fn proceed(&self) {
        self.changed();
        let imp = self.imp();
        if imp.form.borrow().settings().is_none() {
            return;
        }
        let Some(context) = writes::context(self) else {
            return;
        };
        let Some(state) = context.connection.state() else {
            return;
        };
        let built = imp
            .form
            .borrow()
            .changeset(&state.root_dse.default_naming_context, &self.input());
        let changeset = match built {
            Some(Ok(c)) => c,
            Some(Err(refusal)) => {
                writes::show_error(self, &refusal.title, &refusal.message, "");
                return;
            }
            None => return,
        };
        let weak = self.downgrade();
        writes::propose(
            self,
            changeset,
            Options {
                finished: Some(Box::new(move |report| {
                    if let Some(dialog) = weak.upgrade() {
                        dialog.written(report);
                    }
                })),
                ..Options::default()
            },
        );
    }

    /// `_ecrit`: the preview closed without writing leaves the dialog open.
    fn written(&self, report: Option<&Report>) {
        if report.is_none() {
            return;
        }
        let finished = self.imp().finished.take();
        self.close();
        if let Some(finished) = finished {
            finished(report);
        }
    }

    /// Fills the dialog and continues (trials): name, precedence, minimum length, a target
    /// searched by `target` (the first result).
    pub fn trial(&self, name: Option<&str>, precedence: Option<i64>, min_length: Option<i64>) {
        let imp = self.imp();
        if let Some(name) = name {
            imp.name_entry.set_text(name);
        }
        if let Some(n) = precedence {
            imp.precedence.set_value(n as f64);
        }
        if let Some(n) = min_length {
            imp.minimum_length.set_value(n as f64);
        }
        self.proceed();
    }

    /// The problems shown (trials).
    pub fn trial_problems(&self) -> String {
        self.imp().problems.label().to_string()
    }
}
