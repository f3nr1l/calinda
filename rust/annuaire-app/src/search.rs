// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Global search bar and saved queries (J2.3, `annuaire.ui.recherche` and
//! `annuaire.vue.recherche`), structure in `recherche.blp`. The filters come from
//! `annuaire_core::queries`; the results fill the central table as the contents of an OU
//! (`Window::show`), with the location column. The searches the user saves go to the
//! GSettings key `recherches`: text, kind and state of a search of the bar, or a ready query
//! with its parameters; the number of days of the inactive accounts is kept
//! (`jours-inactivite`). What a search shows, how it is read and what the bar remembers are in
//! `annuaire_views::search_model`; this module has the widgets, the settings and the link
//! with the table of the window.

use std::collections::BTreeMap;
use std::rc::Rc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::queries::{Kind, Query, State};
use annuaire_views::search_model::{self as sm, INACTIVE_DAYS, QueryStep, Relaunch, Saved, Shown};
use gtk::{gio, glib};

use crate::errors;
use crate::window::{Content, Window};

const KEY: &str = "recherches";
const DAYS_KEY: &str = "jours-inactivite";

mod imp {
    use std::cell::{OnceCell, RefCell};

    use adw::subclass::prelude::*;
    use gtk::{gio, glib};

    use crate::scope::TemplateScope;
    use crate::window::Content;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/recherche.ui")]
    pub struct Search {
        #[template_child]
        pub entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub type_combo: TemplateChild<gtk::DropDown>,
        #[template_child]
        pub state_dropdown: TemplateChild<gtk::DropDown>,
        #[template_child]
        pub queries_menu: TemplateChild<gio::Menu>,
        #[template_child]
        pub inactive_dialog: TemplateChild<adw::AlertDialog>,
        #[template_child]
        pub days: TemplateChild<adw::SpinRow>,
        #[template_child]
        pub save_dialog: TemplateChild<adw::AlertDialog>,
        #[template_child]
        pub search_name: TemplateChild<adw::EntryRow>,
        pub personal: OnceCell<gio::Menu>,
        /// The last content started from here: started again if the kind or state change.
        pub content: RefCell<Option<Content>>,
        /// What the bar remembers: the last search (what « Save » keeps), what a change of
        /// kind or state starts again, the policy of the domain.
        pub bar: RefCell<annuaire_views::search_model::SearchBar>,
        pub to_save: RefCell<Option<super::Saved>>,
    }

    impl std::fmt::Debug for Search {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Search")
                .field("content", &self.content)
                .field("bar", &self.bar)
                .finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Search {
        const NAME: &'static str = "AnnuaireRecherche";
        type Type = super::Search;
        type ParentType = gtk::Box;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::Search>(&[
                ("run", |s, _| {
                    s.launch();
                    None
                }),
                ("filters_changed", |s, _| {
                    s.filters_changed();
                    None
                }),
                ("inactive_answered", |s, values| {
                    let response = values.get(1).and_then(|v| v.get::<String>().ok());
                    s.days_answered(response.as_deref());
                    None
                }),
                ("save_answered", |s, values| {
                    let response = values.get(1).and_then(|v| v.get::<String>().ok());
                    s.save_answered(response.as_deref());
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for Search {
        fn constructed(&self) {
            self.parent_constructed();
            self.obj().setup();
        }
    }

    impl WidgetImpl for Search {}
    impl BoxImpl for Search {}
}

glib::wrapper! {
    pub struct Search(ObjectSubclass<imp::Search>)
        @extends gtk::Box, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::Orientable;
}

impl Search {
    fn setup(&self) {
        let imp = self.imp();
        let (kinds, states) = (sm::kind_labels(), sm::state_labels());
        fn refs(v: &[String]) -> Vec<&str> {
            v.iter().map(String::as_str).collect()
        }
        imp.type_combo
            .set_model(Some(&gtk::StringList::new(&refs(&kinds))));
        imp.state_dropdown
            .set_model(Some(&gtk::StringList::new(&refs(&states))));
        imp.days.set_value(180.0);
        let personal = gio::Menu::new();
        imp.queries_menu
            .append_section(Some(&sm::saved_section_title()), &personal);
        let _ = imp.personal.set(personal);

        type Handler = fn(&Search, Option<String>);
        let actions: [(&str, bool, Handler); 5] = [
            ("requete", true, |s, q| {
                if let Some(query) = q.as_deref().and_then(Query::from_name) {
                    s.run_query(query, INACTIVE_DAYS);
                }
            }),
            ("inactifs", false, |s, _| s.ask_days()),
            ("enregistrer", false, |s, _| s.ask_name()),
            ("perso", true, |s, name| {
                if let Some(name) = name {
                    s.run_saved(&name);
                }
            }),
            ("oublier", true, |s, name| {
                if let Some(name) = name {
                    s.forget(&name);
                }
            }),
        ];
        let group = gio::SimpleActionGroup::new();
        for (name, parameter, handler) in actions {
            let action = gio::SimpleAction::new(name, parameter.then_some(glib::VariantTy::STRING));
            let weak = self.downgrade();
            action.connect_activate(move |_, value| {
                if let Some(search) = weak.upgrade() {
                    handler(&search, value.and_then(|v| v.str().map(str::to_owned)));
                }
            });
            group.add_action(&action);
        }
        self.insert_action_group("recherche", Some(&group));
    }

    fn window(&self) -> Option<Window> {
        self.root().and_downcast::<Window>()
    }

    fn kind(&self) -> Kind {
        sm::kind_at(usize::try_from(self.imp().type_combo.selected()).unwrap_or(0))
    }

    fn state(&self) -> State {
        sm::state_at(usize::try_from(self.imp().state_dropdown.selected()).unwrap_or(0))
    }

    /// At the closing of the domain: the policy read is no longer the right one.
    pub fn forget_domain(&self) {
        let imp = self.imp();
        imp.bar.borrow_mut().forget_domain();
        imp.content.take();
    }

    /// Ctrl+F: the input takes the focus.
    pub fn focus_input(&self) {
        self.imp().entry.grab_focus();
    }

    /// The table of the window reads and shows the search (`Window::show`).
    fn show(&self, shown: Shown) {
        let Some(window) = self.window() else { return };
        if window.source().is_none() {
            return;
        }
        let finished: Option<crate::window::Finished> = shown.has_notices().then(|| {
            let told = shown.clone();
            let finished: crate::window::Finished = Rc::new(move |window: &Window| {
                for notice in told.notices() {
                    window.toast(&notice);
                }
            });
            finished
        });
        let keep_activity = shown.keep_activity();
        let Shown { title, reading } = shown;
        let content = Content {
            title,
            search: true,
            read: Rc::new(move |source, notifier| reading.open(source, notifier)),
            finished,
            container: None,
            keep_activity,
        };
        *self.imp().content.borrow_mut() = Some(content.clone());
        window.show(content);
        window.show_content();
    }

    fn shown(&self) -> bool {
        match (self.window(), self.imp().content.borrow().as_ref()) {
            (Some(window), Some(content)) => window.shows(content),
            _ => false,
        }
    }

    // --- Search by text ------------------------------------------------------------

    fn launch(&self) {
        let text = self.imp().entry.text().to_string();
        self.search(&text, self.kind(), self.state());
    }

    /// A search of the bar with these criteria (also used by the trials, `trial`).
    pub fn search(&self, text: &str, kind: Kind, state: State) {
        let shown = self.imp().bar.borrow_mut().search(text, kind, state);
        self.show(shown);
    }

    /// Kind or state changed: the last search started from here runs again, if it is still
    /// shown.
    fn filters_changed(&self) {
        let relaunch = self.imp().bar.borrow().relaunch();
        match (relaunch, self.shown()) {
            (Some(Relaunch::Bar), true) => self.launch(),
            (Some(Relaunch::Query(query, days)), true) => self.run_query(query, days),
            _ => {}
        }
    }

    // --- Ready queries ---------------------------------------------------------------

    fn settings(&self) -> Option<gio::Settings> {
        self.window().map(|w| w.app_settings())
    }

    fn ask_days(&self) {
        let imp = self.imp();
        if let Some(settings) = self.settings() {
            imp.days.set_value(f64::from(settings.int(DAYS_KEY)));
        }
        imp.inactive_dialog.present(self.root().as_ref());
    }

    fn days_answered(&self, response: Option<&str>) {
        if response != Some("rechercher") {
            return;
        }
        // A spin row of whole days, between 0 and 3650.
        #[allow(clippy::cast_possible_truncation)]
        let days = self.imp().days.value().round() as i32;
        if let Some(settings) = self.settings() {
            let _ = settings.set_int(DAYS_KEY, days);
        }
        self.run_query(Query::Inactive, i64::from(days));
    }

    pub fn run_query(&self, query: Query, days: i64) {
        let (kind, state) = (self.kind(), self.state());
        let step = self.imp().bar.borrow_mut().query(query, days, kind, state);
        match step {
            QueryStep::Nothing => {}
            QueryStep::Show { shown, notice } => {
                if let (Some(notice), Some(window)) = (notice, self.window()) {
                    window.toast(&notice);
                }
                self.show(shown);
            }
            // Locked out: the policy of the domain first (read once per domain).
            QueryStep::ReadPolicy(pending) => {
                let Some(window) = self.window() else { return };
                let Some(source) = window.source() else {
                    return;
                };
                let domain = source.profile().domain.clone();
                let weak = self.downgrade();
                glib::spawn_future_local(async move {
                    let read = gio::spawn_blocking(move || source.policy()).await;
                    let Some(search) = weak.upgrade() else { return };
                    match read {
                        Ok(Ok(policy)) => {
                            let shown = search.imp().bar.borrow_mut().policy_read(policy, &pending);
                            search.show(shown);
                        }
                        Ok(Err(failure)) => {
                            if let Some(window) = search.window() {
                                window.report(
                                    &errors::failure_problem(&failure, &domain),
                                    &sm::unreadable_policy_title(),
                                );
                            }
                        }
                        Err(_) => {}
                    }
                });
            }
        }
    }

    // --- Searches of the user ------------------------------------------------------

    fn saved(&self) -> Vec<Saved> {
        let Some(settings) = self.settings() else {
            return Vec::new();
        };
        settings
            .value(KEY)
            .iter()
            .filter_map(|dict| {
                let fields: BTreeMap<String, String> = dict
                    .iter()
                    .filter_map(|entry| {
                        Some((
                            entry.child_value(0).str()?.to_owned(),
                            entry.child_value(1).str()?.to_owned(),
                        ))
                    })
                    .collect();
                Saved::from_fields(&fields)
            })
            .collect()
    }

    fn write(&self, list: &[Saved]) {
        let Some(settings) = self.settings() else {
            return;
        };
        let maps: Vec<std::collections::HashMap<String, String>> = list
            .iter()
            .map(|s| {
                s.to_fields()
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect()
            })
            .collect();
        let _ = settings.set_value(KEY, &maps.to_variant());
        self.show_saved();
    }

    /// Menu « My searches »: an entry per search, and a submenu to forget them.
    pub fn show_saved(&self) {
        let Some(personal) = self.imp().personal.get() else {
            return;
        };
        personal.remove_all();
        let list = self.saved();
        let forget = gio::Menu::new();
        for saved in &list {
            let target = saved.name.to_variant();
            let item = gio::MenuItem::new(Some(&saved.name), None);
            item.set_action_and_target_value(Some("recherche.perso"), Some(&target));
            personal.append_item(&item);
            let item = gio::MenuItem::new(Some(&saved.name), None);
            item.set_action_and_target_value(Some("recherche.oublier"), Some(&target));
            forget.append_item(&item);
        }
        if !list.is_empty() {
            personal.append_submenu(Some(&sm::forget_title()), &forget);
        }
    }

    /// Saves what is shown if it was started from here (search or query with its
    /// parameters), otherwise the search the bar describes.
    fn ask_name(&self) {
        let imp = self.imp();
        let saved =
            imp.bar
                .borrow()
                .to_save(self.shown(), &imp.entry.text(), self.kind(), self.state());
        imp.search_name.set_text(&saved.proposed_name());
        *imp.to_save.borrow_mut() = Some(saved);
        imp.save_dialog.present(self.root().as_ref());
    }

    fn save_answered(&self, response: Option<&str>) {
        let imp = self.imp();
        let pending = imp.to_save.borrow().clone();
        let (Some("enregistrer"), Some(pending)) = (response, pending) else {
            return;
        };
        let Some(new) = sm::named(pending, &imp.search_name.text()) else {
            return;
        };
        let name = new.name.clone();
        self.write(&sm::with_saved(self.saved(), new));
        if let Some(window) = self.window() {
            window.toast(&sm::saved_notice(&name));
        }
    }

    fn run_saved(&self, name: &str) {
        let Some(saved) = self.saved().into_iter().find(|s| s.name == name) else {
            return;
        };
        let imp = self.imp();
        // Changing the lists must not start the old search again.
        imp.bar.borrow_mut().stop_relaunch();
        let index = |i: usize| u32::try_from(i).unwrap_or(0);
        imp.type_combo
            .set_selected(index(sm::kind_index(saved.kind)));
        imp.state_dropdown
            .set_selected(index(sm::state_index(saved.state)));
        if let Some(query) = saved.query {
            self.run_query(query, saved.days);
            return;
        }
        imp.entry.set_text(&saved.text);
        self.search(&saved.text, saved.kind, saved.state);
    }

    fn forget(&self, name: &str) {
        self.write(&sm::without_saved(self.saved(), name));
    }
}
