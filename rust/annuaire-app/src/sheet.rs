// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Sheet of an object (J2.4 user, J2.5 group and computer, `annuaire.ui.fiche`): structure in
//! `fiche.blp` and `dialogue-membres.blp`, texts and draft in `sheet_views`. A named row of the
//! Blueprint is bound to the LDAP attribute of the same name: an `Adw.EntryRow` is changed in
//! place, an `Adw.ActionRow` shows the value. The changes pile up in a `Draft`; « Apply »
//! turns it into a changeset (object read again on the DC, through the write connection) and
//! gives it to `writes::propose` (preview, confirmation). After a write, the sheet reads the
//! object again. A read-only profile shows value rows and greyed-out switches.
//!
//! The opening reads the object only (one round trip); the last activity (every DC), the
//! groups and the members come next, without delaying the display. The tabs « Attributes »
//! (`attributes`), « Security » (`security`) and « Policy » (`policy`) read when they are
//! shown.

mod secrets;
mod tabs;

pub use secrets::recovery_group;

use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::cache::Source;
use annuaire_core::changes::Report;
use annuaire_core::model::Object;
use annuaire_core::source::{Item, Record};
use annuaire_views::sheet_model as sm;
use gtk::{gio, glib};

use crate::errors;
use crate::feed::Feed;
use crate::i18n::tr;
use crate::members::MembersDialog;
use crate::objects::Element;
use crate::sheet_views::{self as sv, ElementView};
use crate::writes::{self, Options};

/// `widget` and every widget under it (trials).
pub fn all_under(widget: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut all = vec![widget.clone()];
    all.extend(descendants(widget));
    all
}

fn descendants(widget: &gtk::Widget) -> Vec<gtk::Widget> {
    let mut all = Vec::new();
    let mut child = widget.first_child();
    while let Some(c) = child {
        all.push(c.clone());
        all.extend(descendants(&c));
        child = c.next_sibling();
    }
    all
}

/// A row of a list of groups (`_ligne_element`).
fn element_row(element: &glib::Object) -> gtk::Widget {
    let Some(element) = element.downcast_ref::<Element>() else {
        return gtk::Label::new(None).upcast();
    };
    let view = element.view();
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(&view.title).as_str())
        .subtitle(glib::markup_escape_text(&view.subtitle).as_str())
        .title_lines(1)
        .subtitle_lines(1)
        .activatable(true)
        .build();
    row.add_prefix(&gtk::Image::from_icon_name(&view.icon));
    row.add_suffix(&gtk::Image::from_icon_name("go-next-symbolic"));
    row.set_widget_name(&view.dn);
    row.upcast()
}

mod imp {
    use std::cell::{Cell, OnceCell, RefCell};
    use std::rc::Rc;
    use std::sync::Arc;

    use adw::subclass::prelude::*;
    use annuaire_core::cache::Source;
    use gtk::glib;
    use gtk::prelude::*;

    use crate::feed::Feed;
    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/fiche.ui")]
    pub struct Sheet {
        #[template_child]
        pub toasts: TemplateChild<adw::ToastOverlay>,
        #[template_child]
        pub sheet_title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub state: TemplateChild<gtk::Stack>,
        #[template_child]
        pub error: TemplateChild<adw::StatusPage>,
        #[template_child]
        pub pages: TemplateChild<adw::ViewStack>,
        #[template_child]
        pub header: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub identity_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub contact_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub country_row: TemplateChild<adw::ComboRow>,
        #[template_child]
        pub organization_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub manager_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub group_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub category_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub scope_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub computer_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub directory_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub location_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub dn_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub created_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub modified_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub account_page: TemplateChild<adw::ViewStackPage>,
        #[template_child]
        pub logon_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub sid_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub state_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub state_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub pso_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub password_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub activity_row: TemplateChild<adw::ExpanderRow>,
        #[template_child]
        pub activity_spinner: TemplateChild<gtk::Spinner>,
        #[template_child]
        pub options_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub change_password_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub expiration_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub expiration_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub expiration_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub profile_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub members_page: TemplateChild<adw::ViewStackPage>,
        #[template_child]
        pub members_count: TemplateChild<gtk::Label>,
        #[template_child]
        pub remove_members_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub add_member_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub members_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub members_selection: TemplateChild<gtk::MultiSelection>,
        #[template_child]
        pub members_store: TemplateChild<gtk::gio::ListStore>,
        #[template_child]
        pub groups_page: TemplateChild<adw::ViewStackPage>,
        #[template_child]
        pub principal_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub primary_group_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub direct_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub recursive_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub policy_page: TemplateChild<adw::ViewStackPage>,
        #[template_child]
        pub laps_page: TemplateChild<adw::ViewStackPage>,
        #[template_child]
        pub laps_content: TemplateChild<adw::PreferencesPage>,
        #[template_child]
        pub bitlocker_page: TemplateChild<adw::ViewStackPage>,
        #[template_child]
        pub bitlocker_content: TemplateChild<adw::PreferencesPage>,
        #[template_child]
        pub attribute_editor: TemplateChild<crate::attributes::AttributesPage>,
        #[template_child]
        pub security_page: TemplateChild<crate::security::SecurityPage>,
        #[template_child]
        pub policy_view: TemplateChild<crate::policy::PolicyPage>,
        #[template_child]
        pub changes_bar: TemplateChild<gtk::ActionBar>,
        #[template_child]
        pub changes_summary: TemplateChild<gtk::Label>,
        #[template_child]
        pub apply_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub protection_switch: TemplateChild<adw::SwitchRow>,
        #[template_child]
        pub restrictions_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub logon_hours_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub logon_hours_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub delegation_page: TemplateChild<adw::ViewStackPage>,
        #[template_child]
        pub delegation_none: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub delegation_any: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub delegation_services: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub protocol_kerberos: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub protocol_any: TemplateChild<gtk::CheckButton>,
        #[template_child]
        pub add_services_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub services_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub rbcd_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub add_rbcd_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub rbcd_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub spn_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub spn_add_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub spn_entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub home_folder_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub home_folder_button: TemplateChild<gtk::Button>,
        pub source: OnceCell<Arc<dyn Source>>,
        pub dn: OnceCell<String>,
        /// What the sheet keeps and decides, without widgets (`sheet_model`).
        pub model: RefCell<annuaire_views::sheet_model::SheetModel>,
        /// The groups the secret tabs show (J9.4).
        pub secret_widgets: RefCell<super::secrets::SecretWidgets>,
        /// Value row of the last valid day, in place of the entry (`_expiration_lecture`).
        pub expiration: OnceCell<adw::ActionRow>,
        pub activity_rows: RefCell<Vec<adw::ActionRow>>,
        pub members: RefCell<Option<Rc<Feed>>>,
        pub directs: OnceCell<gtk::gio::ListStore>,
        pub recursive: OnceCell<gtk::gio::ListStore>,
        /// The sheet is being filled: the signals of the rows are not inputs.
        pub filling: Cell<bool>,
        pub entries: RefCell<Vec<adw::EntryRow>>,
        pub options: RefCell<Vec<(u32, adw::SwitchRow)>>,
        /// Last row changed: the focus goes back there when the sheet is read again (J2.9).
        pub last_row: glib::WeakRef<gtk::Widget>,
        pub refocus: Cell<bool>,
        /// Preview of the last « Apply » (trials).
        pub preview: glib::WeakRef<crate::writes::PreviewDialog>,
    }

    impl std::fmt::Debug for Sheet {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Sheet")
                .field("dn", &self.dn.get())
                .finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Sheet {
        const NAME: &'static str = "AnnuaireFiche";
        type Type = super::Sheet;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            crate::objects::ensure_types();
            crate::attributes::AttributesPage::ensure_type();
            crate::security::SecurityPage::ensure_type();
            crate::policy::PolicyPage::ensure_type();
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::Sheet>(&[
                ("reload", |s, _| {
                    s.load();
                    None
                }),
                ("member_activated", |s, args| {
                    let position = args.get(1).and_then(|v| v.get::<u32>().ok());
                    if let Some(position) = position {
                        s.member_activated(position);
                    }
                    None
                }),
                ("page_changed", |s, _| {
                    s.page_changed();
                    None
                }),
                ("country_changed", |s, _| {
                    s.country_changed();
                    None
                }),
                ("change_required", |s, _| {
                    s.change_required();
                    None
                }),
                ("expiration_changed", |s, _| {
                    s.expiration_changed();
                    None
                }),
                ("remove_members", |s, _| {
                    s.remove_members();
                    None
                }),
                ("add_members", |s, _| {
                    let _ = s.add_members();
                    None
                }),
                ("members_selection_changed", |s, _| {
                    s.selection_changed();
                    None
                }),
                ("abandon", |s, _| {
                    s.discard();
                    None
                }),
                ("apply", |s, _| {
                    s.apply();
                    None
                }),
                ("create_home_folder", |s, _| {
                    s.create_home_folder();
                    None
                }),
                ("protection_changed", |s, _| {
                    s.protection_changed();
                    None
                }),
                ("edit_logon_hours", |s, _| {
                    let _ = s.edit_logon_hours();
                    None
                }),
                ("delegation_changed", |s, _| {
                    s.delegation_changed();
                    None
                }),
                ("add_services", |s, _| {
                    let _ = s.add_services();
                    None
                }),
                ("add_rbcd", |s, _| {
                    let _ = s.add_rbcd();
                    None
                }),
                ("add_spn", |s, _| {
                    s.add_spn();
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for Sheet {}
    impl WidgetImpl for Sheet {}

    impl AdwDialogImpl for Sheet {
        fn close_attempt(&self) {
            self.obj().close_attempt();
        }

        fn closed(&self) {
            self.obj().stop();
            // The secrets read leave memory with the sheet (J9.4).
            self.obj().secrets_forget();
            self.parent_closed();
        }
    }
}

glib::wrapper! {
    /// Sheet of a user, a group or a computer; the other objects only show the common pages.
    pub struct Sheet(ObjectSubclass<imp::Sheet>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl Sheet {
    pub fn new(source: Arc<dyn Source>, dn: &str) -> Self {
        let sheet: Self = glib::Object::new();
        let imp = sheet.imp();
        let read_only = source.profile().read_only;
        *imp.model.borrow_mut() = sm::SheetModel::new(dn, read_only);
        let _ = imp.source.set(source);
        let _ = imp.dn.set(dn.to_owned());
        sheet.setup(read_only);
        sheet.read_policy();
        sheet.load();
        sheet
    }

    fn source(&self) -> Arc<dyn Source> {
        self.imp().source.get().expect("source set by new").clone()
    }

    fn dn(&self) -> String {
        self.imp().dn.get().cloned().unwrap_or_default()
    }

    fn setup(&self, read_only: bool) {
        let imp = self.imp();
        // Escape in the capture phase: a toast shown would take it otherwise, and it would
        // take two Escape to close the sheet (seen in J3.5).
        let escape = gtk::ShortcutController::new();
        escape.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = self.downgrade();
        escape.add_shortcut(gtk::Shortcut::new(
            gtk::ShortcutTrigger::parse_string("Escape"),
            Some(gtk::CallbackAction::new(move |_, _| {
                if let Some(sheet) = weak.upgrade() {
                    sheet.close();
                }
                glib::Propagation::Stop
            })),
        ));
        self.add_controller(escape);
        let directs = gio::ListStore::new::<Element>();
        let recursive = gio::ListStore::new::<Element>();
        imp.direct_list.bind_model(Some(&directs), element_row);
        imp.recursive_list.bind_model(Some(&recursive), element_row);
        for list in [&*imp.direct_list, &*imp.recursive_list] {
            let weak = self.downgrade();
            list.connect_row_activated(move |_, row| {
                if let Some(sheet) = weak.upgrade() {
                    sheet.open(&row.widget_name());
                }
            });
        }
        let _ = imp.directs.set(directs);
        let _ = imp.recursive.set(recursive);
        let (for_edits, for_keep) = (self.downgrade(), self.downgrade());
        imp.attribute_editor.configure(
            self.source(),
            &self.dn(),
            read_only,
            Rc::new(move || {
                for_edits
                    .upgrade()
                    .map(|s| s.imp().model.borrow().draft.edits.clone())
                    .unwrap_or_default()
            }),
            Rc::new(move |edit| {
                let sheet = for_keep.upgrade()?;
                let kept = sheet.imp().model.borrow_mut().draft.edit(edit);
                match kept {
                    Ok(()) => {
                        sheet.update_bar();
                        None
                    }
                    Err(error) => Some(error.message()),
                }
            }),
        );
        imp.security_page.configure(self.source(), &self.dn());
        self.bind_rows();
        if read_only {
            imp.banner.set_title(&sm::read_only_banner());
            imp.banner.set_revealed(true);
        }
    }

    /// The rows named after an attribute, once (`_relier_lignes`). Read-only profile: the
    /// entry rows become value rows (without the pencil of an `Adw.EntryRow`), the switches
    /// are greyed out.
    fn bind_rows(&self) {
        let imp = self.imp();
        let read_only = imp.model.borrow().read_only;
        for widget in descendants(imp.pages.upcast_ref()) {
            let name = widget.widget_name().to_string();
            if let Some(entry) = widget.downcast_ref::<adw::EntryRow>()
                && sv::editable(&name)
            {
                if read_only {
                    to_value_row(widget.upcast_ref(), &name);
                    continue;
                }
                let weak = self.downgrade();
                entry.connect_changed(move |entry| {
                    if let Some(sheet) = weak.upgrade() {
                        sheet.input_changed(entry);
                    }
                });
                entry.set_show_apply_button(false);
            } else if let Some(row) = widget.downcast_ref::<adw::SwitchRow>() {
                if let Some((_, flag)) = sv::OPTIONS.iter().find(|(n, _)| *n == name) {
                    imp.options.borrow_mut().push((*flag, row.clone()));
                    let (weak, flag) = (self.downgrade(), *flag);
                    row.connect_active_notify(move |row| {
                        if let Some(sheet) = weak.upgrade() {
                            sheet.option_changed(row, flag);
                        }
                    });
                }
                if read_only {
                    row.set_sensitive(false);
                }
            } else if let Some(row) = widget.downcast_ref::<adw::ActionRow>()
                && !widget.is::<adw::ComboRow>()
            {
                // A long value without a space (DN, SID) is cut instead of widening the sheet.
                row.set_subtitle_lines(2);
            }
        }
        if read_only {
            to_value_row(imp.country_row.upcast_ref(), "co");
            imp.expiration_switch.set_visible(false);
            let expiration = to_value_row(imp.expiration_entry.upcast_ref(), "");
            expiration.set_title(&tr("Last valid day"));
            let _ = imp.expiration.set(expiration);
            imp.add_member_button.set_visible(false);
            imp.remove_members_button.set_visible(false);
        } else {
            imp.country_row.set_model(Some(&gtk::StringList::new(&[])));
        }
    }

    fn read_policy(&self) {
        let source = self.source();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let read = gio::spawn_blocking(move || source.policy()).await;
            let (Some(sheet), Ok(Ok(policy))) = (weak.upgrade(), read) else {
                return; // the state « locked out » will not be shown
            };
            let state = sheet.imp().model.borrow_mut().policy_read(policy);
            if let Some(state) = state {
                sheet.imp().state_row.set_subtitle(&state);
            }
        });
    }

    fn object(&self) -> Option<Object> {
        self.imp().model.borrow().object()
    }

    /// Reads the object from the source and shows it; the rest follows (`charger`).
    pub fn load(&self) {
        self.stop();
        let imp = self.imp();
        // Read again (after a write, « Read again »): the page disappears during the reading
        // and the focus with it; `show_record` gives it back.
        imp.refocus
            .set(imp.state.visible_child_name().as_deref() == Some("fiche"));
        let generation = imp.model.borrow_mut().begin_load();
        imp.state.set_visible_child_name("chargement");
        let (source, dn, weak) = (self.source(), self.dn(), self.downgrade());
        glib::spawn_future_local(async move {
            let asked = dn.clone();
            let read = gio::spawn_blocking(move || sm::read_record(source.as_ref(), &asked)).await;
            let Some(sheet) = weak.upgrade() else { return };
            if !sheet.imp().model.borrow().is_current(generation) {
                return;
            }
            let Ok(read) = read else { return };
            let domain = sheet.source().profile().domain.clone();
            match sm::loaded(read, &domain, &dn) {
                sm::Loaded::Record(record) => sheet.show_record(*record),
                sm::Loaded::Failed { title, detail } => sheet.failed(&title, &detail),
            }
        });
    }

    fn stop(&self) {
        if let Some(feed) = self.imp().members.take() {
            feed.cancel();
        }
    }

    fn failed(&self, title: &str, detail: &str) {
        let imp = self.imp();
        imp.error.set_title(title);
        imp.error.set_description(Some(detail));
        imp.state.set_visible_child_name("erreur");
    }

    /// Groups of rows shown for the type of the object (`_groupes_visibles`).
    fn visible_groups(&self, sections: &sm::Sections) -> Vec<gtk::Widget> {
        let imp = self.imp();
        let groups: [(&adw::PreferencesGroup, bool); 11] = [
            (&imp.restrictions_group, sections.restrictions),
            (&imp.identity_group, sections.identity),
            (&imp.contact_group, sections.contact),
            (&imp.organization_group, sections.organization),
            (&imp.group_group, sections.group),
            (&imp.computer_group, sections.computer),
            (&imp.profile_group, sections.profile),
            (&imp.logon_group, sections.logon),
            (&imp.state_group, sections.state),
            (&imp.options_group, sections.options),
            (&imp.expiration_group, sections.expiration),
        ];
        for (widget, visible) in groups {
            widget.set_visible(visible);
        }
        imp.account_page.set_visible(sections.account_tab);
        imp.change_password_switch
            .set_visible(sections.change_password);
        imp.members_page.set_visible(sections.members_tab);
        imp.groups_page.set_visible(sections.groups_tab);
        imp.policy_page.set_visible(sections.policy_tab);
        imp.laps_page.set_visible(sections.laps_tab);
        imp.bitlocker_page.set_visible(sections.bitlocker_tab);
        imp.principal_group.set_visible(sections.principal);
        let mut visible: Vec<gtk::Widget> = vec![
            imp.header.clone().upcast(),
            imp.directory_group.clone().upcast(),
        ];
        visible.extend(
            groups
                .iter()
                .filter(|(_, v)| *v)
                .map(|(w, _)| (*w).clone().upcast()),
        );
        visible
    }

    /// Shows the object read, then reads what follows (`_fiche_lue`).
    fn show_record(&self, record: Record) {
        let object = match &record.item {
            Item::Object(object) => Some((**object).clone()),
            Item::Unreadable { .. } => None,
        };
        self.show(record);
        if let Some(object) = object {
            // Object read again: the editor will read it again.
            self.imp().attribute_editor.invalidate();
            self.follow_up(&object);
        }
    }

    /// Fills the sheet and starts from an empty draft, without reading the directory again
    /// (`afficher`).
    fn show(&self, record: Record) {
        let imp = self.imp();
        let Item::Object(object) = &record.item else {
            let (dn, error) = match &record.item {
                Item::Unreadable { dn, error, .. } => (dn.clone(), error.clone()),
                Item::Object(_) => unreachable!(),
            };
            self.failed(&error, &dn);
            return;
        };
        let object = (**object).clone();
        imp.filling.set(true);
        imp.entries.borrow_mut().clear();
        // The rows of the groups shown, in their order: the entries are the inputs of the
        // draft, the others show a value.
        let mut rows: Vec<adw::ActionRow> = Vec::new();
        for group in self.visible_groups(&sm::Sections::of(&object)) {
            for widget in descendants(&group) {
                let name = widget.widget_name();
                if let Some(entry) = widget.downcast_ref::<adw::EntryRow>()
                    && sv::editable(&name)
                {
                    imp.entries.borrow_mut().push(entry.clone());
                    continue;
                }
                let Some(row) = widget.downcast_ref::<adw::ActionRow>() else {
                    continue;
                };
                if widget.is::<adw::ComboRow>() || name.is_empty() || name.starts_with("uac:") {
                    continue;
                }
                rows.push(row.clone());
            }
        }
        let fields: Vec<String> = imp
            .entries
            .borrow()
            .iter()
            .map(|e| e.widget_name().to_string())
            .collect();
        let shown = imp.model.borrow_mut().show(record.clone(), &fields);
        let Ok(shown) = shown else {
            return; // an object: `SheetModel::show` only refuses an unreadable entry
        };
        self.set_title(&shown.title);
        let entries = imp.entries.borrow().clone();
        for entry in &entries {
            entry.set_text(&record.text(&entry.widget_name()));
            entry.remove_css_class("error");
            entry.set_tooltip_text(None);
        }
        for row in rows {
            let text = record.text(&row.widget_name());
            row.set_subtitle(&glib::markup_escape_text(&sm::value_or_dash(&text)));
        }
        imp.location_row.set_subtitle(&shown.location);
        imp.dn_row
            .set_subtitle(&glib::markup_escape_text(&shown.dn));
        imp.created_row.set_subtitle(&shown.created);
        imp.modified_row.set_subtitle(&shown.modified);
        imp.sheet_title.set_title(&shown.heading);
        imp.sheet_title.set_subtitle(&shown.kind);
        imp.manager_row
            .set_subtitle(&glib::markup_escape_text(&shown.manager));
        if let Some((category, scope)) = &shown.group {
            imp.category_row.set_subtitle(category);
            imp.scope_row.set_subtitle(scope);
        }
        if let Some(choices) = &shown.countries {
            self.show_countries(choices);
        }
        imp.pso_row.set_visible(shown.resultant_policy.is_some());
        if let Some(policy) = &shown.resultant_policy {
            imp.pso_row.set_subtitle(&glib::markup_escape_text(policy));
        }
        if let Some(account) = &shown.account {
            self.show_account(account);
        }
        self.tabs_show(&shown);
        imp.filling.set(false);
        self.update_bar();
        imp.state.set_visible_child_name("fiche");
        if imp.refocus.replace(false) {
            let row = imp.last_row.upgrade();
            if !row.is_some_and(|r| r.is_mapped() && r.grab_focus()) {
                imp.pages.child_focus(gtk::DirectionType::TabForward);
            }
        }
        imp.security_page.invalidate();
        if imp.pages.visible_child_name().as_deref() == Some("securite") {
            imp.security_page.load();
        }
        imp.policy_view.invalidate();
        if imp.pages.visible_child_name().as_deref() == Some("strategie") {
            imp.policy_view.load(&shown.dn);
        }
        // Read again: the secrets read before are forgotten (J9.4).
        self.secrets_forget();
        match imp.pages.visible_child_name().as_deref() {
            Some("laps") => self.laps_load(false),
            Some("bitlocker") => self.bitlocker_load(),
            _ => {}
        }
    }

    fn show_account(&self, account: &sm::AccountView) {
        let imp = self.imp();
        imp.sid_row.set_subtitle(&account.sid);
        imp.state_row.set_subtitle(&account.state);
        imp.password_row.set_subtitle(&account.password);
        for (flag, row) in imp.options.borrow().iter() {
            row.set_active(account.option(*flag));
        }
        imp.change_password_switch.set_active(account.must_change);
        self.update_change_required(&account.change);
        imp.expiration_switch.set_active(account.expires);
        imp.expiration_entry.set_text(&account.expiration_day);
        imp.expiration_entry.remove_css_class("error");
        if let Some(row) = imp.expiration.get() {
            row.set_subtitle(&account.expiration_shown);
        }
    }

    /// What is read after the display: activity, groups, members (`_lancer_suites`).
    fn follow_up(&self, object: &Object) {
        let imp = self.imp();
        let dn = object.common().dn.clone();
        let generation = imp.model.borrow().generation();
        let follow = sm::FollowUp::of(object);
        if follow.activity {
            for row in imp.activity_rows.take() {
                imp.activity_row.remove(&row);
            }
            imp.activity_row.set_subtitle(&sm::activity_checking());
            imp.activity_spinner.set_visible(true);
            let (source, asked, weak) = (self.source(), dn.clone(), self.downgrade());
            glib::spawn_future_local(async move {
                let read = gio::spawn_blocking(move || source.activity(&asked, &|| false)).await;
                let Some(sheet) = weak.upgrade() else { return };
                if sheet.imp().model.borrow().is_current(generation)
                    && let Ok(read) = read
                {
                    sheet.activity_read(read);
                }
            });
        }
        if follow.groups {
            if let Some(store) = imp.directs.get() {
                store.remove_all();
            }
            if let Some(store) = imp.recursive.get() {
                store.remove_all();
            }
            imp.primary_group_row.set_title(&sm::reading_text());
            imp.primary_group_row.set_subtitle("");
            let (source, asked, weak) = (self.source(), dn.clone(), self.downgrade());
            glib::spawn_future_local(async move {
                let read = gio::spawn_blocking(move || source.groups(&asked)).await;
                let Some(sheet) = weak.upgrade() else { return };
                if sheet.imp().model.borrow().is_current(generation)
                    && let Ok(read) = read
                {
                    sheet.groups_read(read);
                }
            });
        }
        if follow.members {
            self.read_members(&dn);
        }
        if follow.home_folder {
            self.check_home_folder(generation);
        }
        self.tabs_read(generation, object);
    }

    /// The home folder written in the sheet is looked for on its share; « Create Home Folder »
    /// is offered only when it is missing (ADR 0027).
    fn check_home_folder(&self, generation: u64) {
        let imp = self.imp();
        imp.home_folder_row.set_visible(false);
        let Some(directory) = imp.model.borrow().home_folder_to_check() else {
            return;
        };
        let Some(context) = writes::context(self) else {
            return;
        };
        let (connection, dn, weak) = (context.connection.clone(), self.dn(), self.downgrade());
        glib::spawn_future_local(async move {
            let planned =
                gio::spawn_blocking(move || sv::plan_home_folder(&connection, &dn, &directory))
                    .await;
            let Some(sheet) = weak.upgrade() else { return };
            let imp = sheet.imp();
            if !imp.model.borrow().is_current(generation) {
                return;
            }
            let Ok(planned) = planned else { return };
            if let Some(unc) = sm::home_folder_missing(&planned) {
                imp.home_folder_row.set_subtitle(&unc);
                imp.home_folder_row.set_visible(true);
                imp.home_folder_button.set_sensitive(true);
            }
        });
    }

    /// « Create Home Folder »: the folder planned again, then proposed alone, with the
    /// permissions of ADUC.
    fn create_home_folder(&self) {
        let imp = self.imp();
        let Some(context) = writes::context(self) else {
            return;
        };
        imp.home_folder_button.set_sensitive(false);
        let directory = imp.model.borrow().draft.value("homeDirectory");
        let (connection, dn, weak) = (context.connection.clone(), self.dn(), self.downgrade());
        let domain = context.profile.domain.clone();
        glib::spawn_future_local(async move {
            let planned =
                gio::spawn_blocking(move || sv::plan_home_folder(&connection, &dn, &directory))
                    .await;
            let Some(sheet) = weak.upgrade() else { return };
            let Ok(planned) = planned else { return };
            let imp = sheet.imp();
            match sm::home_folder_step(planned, &domain) {
                sm::HomeFolderStep::Propose(changeset) => {
                    let weak = sheet.downgrade();
                    let preview = writes::propose(
                        &sheet,
                        changeset,
                        Options {
                            finished: Some(Box::new(move |report: Option<&Report>| {
                                if let Some(sheet) = weak.upgrade() {
                                    let generation = sheet.imp().model.borrow().generation();
                                    if report.is_some() {
                                        sheet.check_home_folder(generation);
                                    } else {
                                        sheet.imp().home_folder_button.set_sensitive(true);
                                    }
                                }
                            })),
                            ..Options::default()
                        },
                    );
                    imp.preview.set(preview.as_ref());
                }
                sm::HomeFolderStep::Exists(notice) => {
                    imp.home_folder_row.set_visible(false);
                    imp.toasts.add_toast(adw::Toast::new(&notice));
                }
                sm::HomeFolderStep::Nothing => imp.home_folder_row.set_visible(false),
                sm::HomeFolderStep::Failed { title, message } => {
                    imp.home_folder_button.set_sensitive(true);
                    let alert = adw::AlertDialog::new(Some(&title), Some(&message));
                    alert.add_response("fermer", &sm::close_label());
                    alert.present(Some(&sheet));
                }
            }
        });
    }

    fn activity_read(
        &self,
        read: Result<annuaire_core::source::Survey, annuaire_core::source::SurveyError>,
    ) {
        let imp = self.imp();
        imp.activity_spinner.set_visible(false);
        let Some(object) = self.object() else { return };
        let domain = self.source().profile().domain.clone();
        let failed = read.is_err();
        let view = sm::activity_view(read, &object, &domain);
        // The message of a failure is shown as is, the summary of a reading as markup.
        if failed {
            imp.activity_row.set_subtitle(&view.summary);
        } else {
            imp.activity_row
                .set_subtitle(&glib::markup_escape_text(&view.summary));
        }
        for line in view.lines {
            let row = adw::ActionRow::builder()
                .title(glib::markup_escape_text(&line.title).as_str())
                .subtitle(&line.text)
                .build();
            row.add_css_class("property");
            if line.chosen {
                let mark = gtk::Image::from_icon_name("object-select-symbolic");
                mark.set_tooltip_text(Some(&sm::most_recent_tooltip()));
                row.add_suffix(&mark);
            }
            imp.activity_row.add_row(&row);
            imp.activity_rows.borrow_mut().push(row);
        }
    }

    fn groups_read(
        &self,
        read: Result<
            annuaire_core::membership::Membership,
            annuaire_core::membership::MembershipError,
        >,
    ) {
        let imp = self.imp();
        let domain = self.source().profile().domain.clone();
        let view = match sm::groups_view(read, &domain) {
            Ok(view) => view,
            Err(message) => {
                imp.primary_group_row.set_title(&message);
                return;
            }
        };
        imp.primary_group_row
            .set_title(&glib::markup_escape_text(&view.primary_title));
        imp.primary_group_row
            .set_subtitle(&glib::markup_escape_text(&view.primary_subtitle));
        let elements = |views: Vec<ElementView>| -> Vec<glib::Object> {
            views
                .into_iter()
                .map(|v| Element::new(v).upcast())
                .collect()
        };
        if let Some(store) = imp.directs.get() {
            store.splice(0, 0, &elements(view.direct));
        }
        if let Some(store) = imp.recursive.get() {
            store.splice(0, 0, &elements(view.recursive));
        }
    }

    // --- Members of a group -----------------------------------------------------------

    /// An element of the store for a row of the model.
    fn member_element(row: &sm::MemberRow) -> glib::Object {
        let element = Element::new(row.view.clone());
        element.set_etat(row.state.text());
        element.upcast()
    }

    fn read_members(&self, dn: &str) {
        let imp = self.imp();
        imp.model.borrow_mut().members.begin();
        imp.members_store.remove_all();
        imp.members_stack.set_visible_child_name("chargement");
        imp.members_count.set_label(&sm::MemberList::reading_text());
        let source = self.source();
        let domain = source.profile().domain.clone();
        let (deliver_to, finish_to) = (self.downgrade(), self.downgrade());
        let feed = Feed::start(
            |notifier| source.members(dn, notifier).flux,
            move |items: Vec<Item>| {
                let Some(sheet) = deliver_to.upgrade() else {
                    return;
                };
                let rows = sheet.imp().model.borrow_mut().members.receive(&items);
                let store = &sheet.imp().members_store;
                let elements: Vec<glib::Object> = rows.iter().map(Self::member_element).collect();
                store.splice(store.n_items(), 0, &elements);
                sheet.imp().members_stack.set_visible_child_name("liste");
            },
            move |error| {
                let Some(sheet) = finish_to.upgrade() else {
                    return;
                };
                let imp = sheet.imp();
                imp.members.take();
                if let Some(error) = error {
                    imp.toasts.add_toast(adw::Toast::new(
                        &errors::search_problem(&error, &domain).message,
                    ));
                }
                // Shown in the order of `member` as they arrive, then by name.
                let sorted: Vec<glib::Object> = imp
                    .model
                    .borrow_mut()
                    .members
                    .finish()
                    .iter()
                    .map(Self::member_element)
                    .collect();
                let store = &imp.members_store;
                store.splice(0, store.n_items(), &sorted);
                sheet.count_members();
            },
        );
        *imp.members.borrow_mut() = Some(feed);
    }

    fn count_members(&self) {
        let imp = self.imp();
        let (empty, text) = {
            let model = imp.model.borrow();
            (model.members.is_empty(), model.members.count_text())
        };
        imp.members_stack
            .set_visible_child_name(if empty { "vide" } else { "liste" });
        imp.members_count.set_label(&text);
    }

    fn member_activated(&self, position: u32) {
        let element = self
            .imp()
            .members_store
            .item(position)
            .and_downcast::<Element>();
        if let Some(element) = element {
            self.open(&element.view().dn.clone());
        }
    }

    /// List of the countries: none, the value read if the ISO list does not know it, the list
    /// (`_afficher_pays`).
    fn show_countries(&self, choices: &sm::CountryChoices) {
        let imp = self.imp();
        if let Some(model) = imp.country_row.model().and_downcast::<gtk::StringList>() {
            let labels: Vec<&str> = choices.labels.iter().map(String::as_str).collect();
            model.splice(0, model.n_items(), &labels);
        }
        imp.country_row
            .set_selected(u32::try_from(choices.selected).unwrap_or(0));
    }

    // --- Changes in place ---------------------------------------------------------------

    /// Input that cannot be applied: marked (« Apply » waits, `SheetModel`).
    fn mark_invalid(row: &impl IsA<gtk::Widget>, problem: Option<&str>) {
        match problem {
            None => {
                row.remove_css_class("error");
                row.set_tooltip_text(None);
            }
            Some(problem) => {
                row.add_css_class("error");
                row.set_tooltip_text(Some(problem));
            }
        }
    }

    /// `entry_changed`.
    fn input_changed(&self, entry: &adw::EntryRow) {
        let imp = self.imp();
        if imp.filling.get() {
            return;
        }
        imp.last_row.set(Some(entry.upcast_ref()));
        let (attribute, text) = (entry.widget_name().to_string(), entry.text().to_string());
        let problem = imp.model.borrow_mut().input(&attribute, &text);
        Self::mark_invalid(entry, problem.as_deref());
        self.update_bar();
    }

    /// `_option_changee`.
    fn option_changed(&self, row: &adw::SwitchRow, flag: u32) {
        let imp = self.imp();
        if imp.filling.get() {
            return;
        }
        imp.last_row.set(Some(row.upcast_ref()));
        let change = imp.model.borrow_mut().set_option(flag, row.is_active());
        self.update_change_required(&change);
        self.update_bar();
    }

    /// « Must change the password »: not possible if the password never expires
    /// (`_actualiser_changement_exige`).
    fn update_change_required(&self, change: &sm::ChangeRequired) {
        let imp = self.imp();
        let switch = &imp.change_password_switch;
        if !change.possible && switch.is_active() && !imp.filling.get() {
            switch.set_active(false);
        }
        let read_only = imp.model.borrow().read_only;
        switch.set_sensitive(change.possible && !read_only);
        switch.set_subtitle(&change.subtitle);
    }

    /// `change_required`.
    fn change_required(&self) {
        let imp = self.imp();
        if imp.filling.get() || imp.model.borrow().record.is_none() {
            return;
        }
        imp.last_row
            .set(Some(imp.change_password_switch.upcast_ref()));
        let required = imp.change_password_switch.is_active();
        imp.model.borrow_mut().set_change_required(required);
        self.update_bar();
    }

    /// `country_changed`.
    fn country_changed(&self) {
        let imp = self.imp();
        if imp.filling.get() || !imp.model.borrow().has_countries() {
            return;
        }
        imp.last_row.set(Some(imp.country_row.upcast_ref()));
        let index = imp.country_row.selected() as usize;
        if imp.model.borrow_mut().set_country(index) {
            self.update_bar();
        }
    }

    /// `expiration_changed`.
    fn expiration_changed(&self) {
        let imp = self.imp();
        if imp.filling.get() {
            return;
        }
        let (expires, day) = (
            imp.expiration_switch.is_active(),
            imp.expiration_entry.text().to_string(),
        );
        let set = imp.model.borrow_mut().set_expiration(expires, &day);
        match set {
            Ok(false) => return,
            Ok(true) => Self::mark_invalid(&*imp.expiration_entry, None),
            Err(problem) => Self::mark_invalid(&*imp.expiration_entry, Some(&problem)),
        }
        self.update_bar();
    }

    /// `_actualiser_barre`.
    pub(super) fn update_bar(&self) {
        let imp = self.imp();
        let bar = imp.model.borrow().bar();
        imp.changes_bar.set_revealed(bar.revealed);
        imp.changes_summary.set_label(&bar.summary);
        imp.apply_button.set_sensitive(bar.can_apply);
        self.set_can_close(bar.can_close);
        imp.attribute_editor.refresh();
    }

    /// `abandon`.
    fn discard(&self) {
        let discarded = self.imp().model.borrow().discard();
        if let Some((record, group)) = discarded {
            self.show(record);
            if group {
                self.read_members(&self.dn());
            }
        }
    }

    /// Closing refused while changes remain: proposes to discard them (`do_close_attempt`).
    fn close_attempt(&self) {
        let question = sm::discard_question();
        let alert = adw::AlertDialog::new(Some(&question.heading), Some(&question.body));
        alert.add_response("garder", &question.keep);
        alert.add_response("abandonner", &question.discard);
        alert.set_response_appearance("abandonner", adw::ResponseAppearance::Destructive);
        let weak = self.downgrade();
        alert.connect_response(None, move |_, response| {
            if response != "abandonner" {
                return;
            }
            if let Some(sheet) = weak.upgrade() {
                sheet.imp().model.borrow_mut().draft.clear();
                sheet.set_can_close(true);
                sheet.close();
            }
        });
        alert.present(Some(self));
    }

    /// `apply`.
    fn apply(&self) {
        let imp = self.imp();
        let Some(context) = writes::context(self) else {
            return;
        };
        if imp.model.borrow().draft.count() == 0 {
            return;
        }
        imp.apply_button.set_sensitive(false);
        let (draft, dn, weak) = (
            imp.model.borrow().draft.clone(),
            self.dn(),
            self.downgrade(),
        );
        let domain = context.profile.domain.clone();
        let connection = context.connection.clone();
        glib::spawn_future_local(async move {
            let prepared =
                gio::spawn_blocking(move || sv::prepare_changeset(&connection, &dn, &draft)).await;
            let Some(sheet) = weak.upgrade() else { return };
            sheet.update_bar();
            let Ok(prepared) = prepared else { return };
            match sm::apply_step(prepared, &domain) {
                sm::ApplyStep::Failed { title, message } => {
                    let alert = adw::AlertDialog::new(Some(&title), Some(&message));
                    alert.add_response("fermer", &sm::close_label());
                    alert.present(Some(&sheet));
                }
                sm::ApplyStep::AlreadyThere(notice) => {
                    sheet.imp().toasts.add_toast(adw::Toast::new(&notice));
                    sheet.imp().model.borrow_mut().draft.clear();
                    sheet.load();
                }
                sm::ApplyStep::Propose(changeset) => {
                    let weak = sheet.downgrade();
                    let preview = writes::propose(
                        &sheet,
                        changeset,
                        Options {
                            finished: Some(Box::new(move |report: Option<&Report>| {
                                if let Some(sheet) = weak.upgrade() {
                                    sheet.write_finished(report);
                                }
                            })),
                            ..Options::default()
                        },
                    );
                    sheet.imp().preview.set(preview.as_ref());
                }
            }
        });
    }

    /// `_ecriture_finie`: the preview closed without writing keeps the draft.
    fn write_finished(&self, report: Option<&Report>) {
        let written = self
            .imp()
            .model
            .borrow_mut()
            .write_finished(report.is_some());
        if !written {
            return;
        }
        self.update_bar();
        self.load();
    }

    // --- Members (changes) --------------------------------------------------------------

    /// Shows in the store what a gesture changed in the list of members.
    fn member_changed(&self, change: &sm::MemberChange) {
        let store = &self.imp().members_store;
        match change {
            sm::MemberChange::Appended(row) => store.append(&Self::member_element(row)),
            sm::MemberChange::Removed(position) => {
                store.remove(u32::try_from(*position).unwrap_or(u32::MAX));
            }
            sm::MemberChange::State(position, state) => {
                let element = store
                    .item(u32::try_from(*position).unwrap_or(u32::MAX))
                    .and_downcast::<Element>();
                if let Some(element) = element {
                    element.set_etat(state.text());
                }
            }
        }
    }

    /// Member to add (search dialog); without effect if it is already there
    /// (`ajouter_membre`).
    pub fn add_member(&self, view: ElementView) {
        let change = {
            let mut model = self.imp().model.borrow_mut();
            let model = &mut *model;
            model.members.add(&mut model.draft, view)
        };
        let Some(change) = change else { return };
        self.member_changed(&change);
        if matches!(change, sm::MemberChange::Appended(_)) {
            self.count_members();
        }
        self.update_bar();
    }

    /// `remove_members`.
    fn remove_members(&self) {
        let imp = self.imp();
        let chosen = imp.members_selection.selection();
        let positions: Vec<usize> = (0..chosen.size())
            .map(|i| chosen.nth(u32::try_from(i).unwrap_or(u32::MAX)) as usize)
            .collect();
        let changes = {
            let mut model = imp.model.borrow_mut();
            let model = &mut *model;
            model.members.remove(&mut model.draft, &positions)
        };
        for change in &changes {
            self.member_changed(change);
        }
        imp.members_selection.unselect_all();
        self.count_members();
        self.update_bar();
    }

    /// `members_selection_changed`.
    fn selection_changed(&self) {
        let imp = self.imp();
        let empty = imp.members_selection.selection().is_empty();
        let read_only = imp.model.borrow().read_only;
        imp.remove_members_button
            .set_sensitive(!empty && !read_only);
    }

    /// `add_members`.
    fn add_members(&self) -> MembersDialog {
        let weak = self.downgrade();
        let dialog = MembersDialog::new(
            self.source(),
            Box::new(move |view| {
                if let Some(sheet) = weak.upgrade() {
                    sheet.add_member(view);
                }
            }),
        );
        dialog.present(Some(self));
        dialog
    }

    /// Inputs of a trial, separated by `;;`: `attribute=text`, `uac:FLAG=0|1`, `changer=0|1`,
    /// `pays=CODE` (empty: none), `expiration=DD/MM/YYYY` (empty: never), `+DN` (member to
    /// add), `-DN` (member to remove); account tabs (J9.3): `heures=DAYS:HOURS` (local
    /// time, `1-5:8-18`), `delegation=aucune|toute|services|services-tout`, `service+=SPN`,
    /// `service-=SPN`, `spn+=SPN`, `spn-=SPN`, `rbcd+=DN`, `rbcd-=SID`, `protection=0|1`,
    /// `grille=1` (grid of the hours), `services=1` (« Add Services »); « Attributes »:
    /// `attr:NAME=TEXT`; « Security »: `deleguer=SEARCH|TEMPLATE,TEMPLATE`, `ace=SDDL`,
    /// `retirer=START` (`§` for `;`, and for `|` in `deleguer`) (trials).
    pub fn trial_input(&self, spec: &str) {
        let imp = self.imp();
        for piece in spec.split(";;").filter(|p| !p.is_empty()) {
            if let Some(dn) = piece.strip_prefix('+') {
                self.add_member(sv::element_from_dn(dn));
                continue;
            }
            if let Some(dn) = piece.strip_prefix('-') {
                let position = imp.model.borrow().members.position(dn);
                if let Some(position) = position.and_then(|p| u32::try_from(p).ok()) {
                    imp.members_selection.select_item(position, true);
                    self.remove_members();
                }
                continue;
            }
            let Some((name, value)) = piece.split_once('=') else {
                continue;
            };
            if let Some(attribute) = name.strip_prefix("attr:") {
                imp.attribute_editor.trial_edit(attribute, value);
                continue;
            }
            if self.tabs_trial(name, value) {
                continue;
            }
            match name {
                // `§` also stands for `|`, which separates the gestures of a scenario.
                "deleguer" => imp
                    .security_page
                    .trial(Some(&value.replace('§', "|")), None, None),
                // `§` stands for `;` (the inputs are separated by `;;`), here and in `retirer`.
                "ace" => imp
                    .security_page
                    .trial(None, Some(&value.replace('§', ";")), None),
                "retirer" => imp
                    .security_page
                    .trial(None, None, Some(&value.replace('§', ";"))),
                "chercher" => {
                    let dialog = self.add_members();
                    dialog.trial_search(value);
                }
                "changer" => imp.change_password_switch.set_active(value == "1"),
                // « Create Home Folder » (ADR 0027).
                "dossier-personnel" => self.create_home_folder(),
                "pays" => {
                    let position = imp.model.borrow().country_position(value);
                    if let Some(position) = position {
                        imp.country_row
                            .set_selected(u32::try_from(position).unwrap_or(0));
                    }
                }
                "expiration" => {
                    imp.expiration_switch.set_active(!value.is_empty());
                    if !value.is_empty() {
                        imp.expiration_entry.set_text(value);
                    }
                }
                _ => {
                    if let Some((_, row)) =
                        imp.options.borrow().iter().find(|(flag, _)| {
                            sv::OPTIONS.iter().any(|(n, f)| *n == name && f == flag)
                        })
                    {
                        row.set_active(value == "1");
                        continue;
                    }
                    let entry = imp
                        .entries
                        .borrow()
                        .iter()
                        .find(|e| e.widget_name() == name)
                        .cloned();
                    if let Some(entry) = entry {
                        entry.set_text(value);
                    }
                }
            }
        }
        eprintln!(
            "essai saisies : {} modification(s), {}",
            imp.model.borrow().draft.count(),
            imp.changes_summary.label()
        );
    }

    /// « Apply » (trials).
    pub fn trial_apply(&self) {
        self.apply();
    }

    /// The preview of the last « Apply », once shown (trials).
    pub fn trial_preview(&self) -> Option<crate::writes::PreviewDialog> {
        self.imp().preview.upgrade()
    }

    /// The object is shown, without the activity nor the groups (trials).
    pub fn trial_shown(&self) -> bool {
        self.imp().state.visible_child_name().as_deref() == Some("fiche")
    }

    /// Members once read (trials); None while they are read.
    pub fn trial_members(&self) -> Option<u32> {
        let imp = self.imp();
        (imp.members.borrow().is_none()
            && imp.members_stack.visible_child_name().as_deref() != Some("chargement"))
        .then(|| imp.members_store.n_items())
    }

    /// A tab shown: the editor reads the object the first time (`page_changed`).
    fn page_changed(&self) {
        let imp = self.imp();
        if imp.model.borrow().record.is_none() {
            return;
        }
        match imp.pages.visible_child_name().as_deref() {
            Some("attributs") => imp.attribute_editor.show_tab(),
            Some("securite") => imp.security_page.load(),
            Some("strategie") => imp.policy_view.load(&self.dn()),
            Some("laps") => self.laps_load(false),
            Some("bitlocker") => self.bitlocker_load(),
            _ => {}
        }
    }

    /// Rows of the attribute editor once read (trials).
    pub fn trial_attributes(&self) -> Option<Vec<String>> {
        self.imp().attribute_editor.trial_lines()
    }

    /// Sentences and ACEs of the « Security » tab once shown (trials).
    pub fn trial_security(&self) -> Option<Vec<String>> {
        self.imp().security_page.trial_lines()
    }

    /// The policy of the account on `computer` (trials).
    pub fn trial_loopback(&self, computer: &str) {
        self.imp().policy_view.trial_loopback(computer);
    }

    /// Rows of the « Policy » tab once shown (trials).
    pub fn trial_policy(&self) -> Option<Vec<String>> {
        self.imp().policy_view.trial_lines()
    }

    /// Shows a tab (trials).
    pub fn trial_page(&self, name: &str) {
        self.imp().pages.set_visible_child_name(name);
    }

    /// The sheet of another object, over this one.
    fn open(&self, dn: &str) {
        if !dn.is_empty() {
            Sheet::new(self.source(), dn).present(Some(self));
        }
    }
}

/// Replaces a row that can be changed by a value row, at the same place (`name`: the
/// attribute whose value `show_record` puts there) (`_en_lecture`).
fn to_value_row(row: &gtk::Widget, name: &str) -> adw::ActionRow {
    let title = row
        .downcast_ref::<adw::PreferencesRow>()
        .map(|r| r.title().to_string())
        .unwrap_or_default();
    let value = adw::ActionRow::builder()
        .title(&title)
        .name(name)
        .subtitle_selectable(true)
        .subtitle_lines(2)
        .build();
    value.add_css_class("property");
    if let Some(list) = row.parent().and_downcast::<gtk::ListBox>() {
        let index = row
            .downcast_ref::<gtk::ListBoxRow>()
            .map_or(-1, gtk::prelude::ListBoxRowExt::index);
        list.insert(&value, index);
        list.remove(row);
    }
    value
}
