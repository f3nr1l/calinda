// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Writes of the « Security » tab (J4.3, `annuaire.ui.delegation` and `AnnuaireDialogueAce`
//! of `annuaire.ui.securite`): the delegation wizard (to whom, which tasks, preview in clear
//! and in SDDL) and an entry typed in SDDL. Structures in `dialogue-delegation.blp` and
//! `dialogue-ace.blp`, texts in `security_views`, state of the two dialogs and preparation of
//! their writes in `annuaire_views::delegation_model`. « Continue » reads the descriptor of the
//! object on the write connection (version included), builds the changeset
//! (`actions::delegate`, `actions::add_aces`) and gives it to `writes::propose`: common
//! preview, journal, undo by the original descriptor.

use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::actions::{ActionError, ReadObject};
use annuaire_core::cache::Source;
use annuaire_core::changes::{Changeset, Report};
use annuaire_core::security::{Nomenclature, SecurityReading, Template};
use annuaire_core::source::Item;
use annuaire_views::delegation_model::{self as model, AceDraft, Addition, Wizard};
/// Results shown in the wizard (`RESULTATS_MAX`), and the SID of a result.
pub use annuaire_views::delegation_model::{MAX_RESULTS, object_sid};
use gtk::{gio, glib};

use crate::feed::Feed;
use crate::i18n::tr;
use crate::security_views as sv;
use crate::sheet_views as shv;
use crate::writes::{self, Options};

/// What follows a write (the tab reads again).
pub type Written = Rc<dyn Fn()>;

/// Name of the switch of a template in the Blueprint (`Modele.ident`).
pub fn template_ident(template: Template) -> &'static str {
    match template {
        Template::ResetPasswords => "reinitialiser-mots-de-passe",
        Template::GroupMembers => "membres-des-groupes",
        Template::JoinComputers => "joindre-des-ordinateurs",
        Template::ReadUsers => "lire-les-utilisateurs",
        Template::ManageUsers => "gerer-les-utilisateurs",
    }
}

fn no_hyphens(label: &gtk::Label) {
    // A SDDL cut at the end of a line gets no hyphen: it reads and copies as is.
    if let Ok(attributes) = gtk::pango::AttrList::from_string("0 -1 insert-hyphens false") {
        label.set_attributes(Some(&attributes));
    }
}

/// Reads the descriptor of `dn` on the write connection and builds the changeset with
/// `build`; the error dialog says what failed. `done` gets the changeset, or None after the
/// error.
pub fn prepare(
    widget: &impl IsA<gtk::Widget>,
    dn: &str,
    title: String,
    build: impl FnOnce(&ReadObject) -> Result<Changeset, ActionError> + Send + 'static,
    done: impl FnOnce(Option<Changeset>) + 'static,
) {
    let Some(context) = writes::context(widget) else {
        done(None);
        return;
    };
    let (connection, domain, asked) = (
        context.connection.clone(),
        context.profile.domain.clone(),
        dn.to_owned(),
    );
    let weak = widget.upcast_ref::<gtk::Widget>().downgrade();
    glib::spawn_future_local(async move {
        let built = gio::spawn_blocking(move || model::prepare(&connection, &asked, build)).await;
        let Some(widget) = weak.upgrade() else { return };
        match built {
            Ok(Ok(changeset)) => return done(Some(changeset)),
            Ok(Err(error)) => {
                let (message, detail) = model::prepared_problem(&error, &domain);
                writes::show_error(&widget, &title, &message, &detail);
            }
            Err(_) => {}
        }
        done(None);
    });
}

/// Proposes `changeset` with `remarks`; `written` follows a write (`proposer`).
pub fn propose(
    widget: &impl IsA<gtk::Widget>,
    changeset: Changeset,
    remarks: Vec<String>,
    written: Rc<dyn Fn(&Report)>,
) {
    writes::propose(
        widget,
        model::with_remarks(changeset, remarks),
        Options {
            finished: Some(Box::new(move |report| {
                if let Some(report) = report {
                    written(report);
                }
            })),
            ..Options::default()
        },
    );
}

// --- Delegation wizard -------------------------------------------------------------------

mod wizard_imp {
    use std::cell::{OnceCell, RefCell};
    use std::rc::Rc;
    use std::sync::Arc;

    use adw::subclass::prelude::*;
    use annuaire_core::cache::Source;
    use annuaire_core::security::Template;
    use annuaire_views::delegation_model::Wizard;
    use gtk::glib;

    use crate::feed::Feed;
    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-delegation.ui")]
    pub struct DelegationDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub delegate_row: TemplateChild<adw::ActionRow>,
        #[template_child]
        pub delegate_entry: TemplateChild<gtk::SearchEntry>,
        #[template_child]
        pub candidates_list: TemplateChild<gtk::ListBox>,
        #[template_child]
        pub candidates_count: TemplateChild<gtk::Label>,
        #[template_child]
        pub preview_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub plain_preview: TemplateChild<gtk::Label>,
        #[template_child]
        pub sddl_preview: TemplateChild<gtk::Label>,
        #[template_child]
        pub continue_button: TemplateChild<gtk::Button>,
        pub source: OnceCell<Arc<dyn Source>>,
        /// The results, the delegate and its SID; set by `new`.
        pub wizard: RefCell<Option<Wizard>>,
        pub written: RefCell<Option<super::Written>>,
        pub switches: RefCell<Vec<(Template, adw::SwitchRow)>>,
        pub search: RefCell<Option<Rc<Feed>>>,
    }

    impl std::fmt::Debug for DelegationDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("DelegationDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for DelegationDialog {
        const NAME: &'static str = "AnnuaireDialogueDelegation";
        type Type = super::DelegationDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::DelegationDialog>(&[
                ("cancel", |d, _| {
                    adw::prelude::AdwDialogExt::close(d);
                    None
                }),
                ("search", |d, _| {
                    d.search();
                    None
                }),
                ("tasks_changed", |d, _| {
                    d.update();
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

    impl ObjectImpl for DelegationDialog {}
    impl WidgetImpl for DelegationDialog {}

    impl AdwDialogImpl for DelegationDialog {
        fn closed(&self) {
            self.obj().stop();
            self.parent_closed();
        }
    }
}

glib::wrapper! {
    /// Delegation of tasks on an OU, a container or the domain (`AnnuaireDialogueDelegation`).
    pub struct DelegationDialog(ObjectSubclass<wizard_imp::DelegationDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

fn find_switch(root: &gtk::Widget, name: &str) -> Option<adw::SwitchRow> {
    let mut to_see = vec![root.clone()];
    while let Some(widget) = to_see.pop() {
        if widget.widget_name() == name
            && let Ok(row) = widget.clone().downcast::<adw::SwitchRow>()
        {
            return Some(row);
        }
        let mut child = widget.first_child();
        while let Some(c) = child {
            child = c.next_sibling();
            to_see.push(c);
        }
    }
    None
}

impl DelegationDialog {
    pub fn new(
        source: Arc<dyn Source>,
        reading: SecurityReading,
        nomenclature: Option<Arc<Nomenclature>>,
        written: Written,
    ) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let wizard = Wizard::new(reading, nomenclature);
        imp.title.set_subtitle(&wizard.subtitle());
        let _ = imp.source.set(source);
        *imp.wizard.borrow_mut() = Some(wizard);
        *imp.written.borrow_mut() = Some(written);
        if let Some(root) = dialog.child() {
            for template in Template::ALL {
                if let Some(switch) = find_switch(&root, template_ident(template)) {
                    switch.set_title(&sv::template_title(template));
                    switch.set_title_lines(0);
                    imp.switches.borrow_mut().push((template, switch));
                }
            }
        }
        no_hyphens(&imp.sddl_preview);
        let weak = dialog.downgrade();
        imp.candidates_list.connect_row_activated(move |_, row| {
            if let Some(dialog) = weak.upgrade() {
                dialog.chosen(row);
            }
        });
        imp.candidates_list.set_visible(false);
        dialog
    }

    fn stop(&self) {
        if let Some(feed) = self.imp().search.take() {
            feed.cancel();
        }
    }

    fn source(&self) -> Arc<dyn Source> {
        self.imp().source.get().expect("set by new").clone()
    }

    /// Reads the wizard; it is there from `new` on.
    fn with_wizard<T>(&self, read: impl FnOnce(&Wizard) -> T) -> T {
        read(self.imp().wizard.borrow().as_ref().expect("set by new"))
    }

    /// Changes the wizard; the borrow ends before any widget is touched.
    fn change_wizard<T>(&self, change: impl FnOnce(&mut Wizard) -> T) -> T {
        change(self.imp().wizard.borrow_mut().as_mut().expect("set by new"))
    }

    /// `search`.
    fn search(&self) {
        self.stop();
        let imp = self.imp();
        while let Some(row) = imp.candidates_list.row_at_index(0) {
            imp.candidates_list.remove(&row);
        }
        imp.candidates_list.set_visible(false);
        let text = imp.delegate_entry.text();
        let Some(filter) = self.change_wizard(|w| w.start_search(&text)) else {
            imp.candidates_count.set_label("");
            return;
        };
        imp.candidates_count.set_label(&tr("Searching…"));
        let source = self.source();
        let domain = source.profile().domain.clone();
        let (deliver_to, finish_to) = (self.downgrade(), self.downgrade());
        let feed = Feed::start(
            |notifier| source.search_under(filter, None, notifier).flux,
            move |items: Vec<Item>| {
                let Some(dialog) = deliver_to.upgrade() else {
                    return;
                };
                let imp = dialog.imp();
                for view in dialog.change_wizard(|w| w.receive(&items)) {
                    imp.candidates_list
                        .append(&candidate_row(&view, &tr("Delegate to this object")));
                }
                imp.candidates_list
                    .set_visible(dialog.with_wizard(Wizard::has_results));
                dialog.count(false);
            },
            move |error| {
                let Some(dialog) = finish_to.upgrade() else {
                    return;
                };
                dialog.imp().search.take();
                match error {
                    Some(error) => dialog
                        .imp()
                        .candidates_count
                        .set_label(&Wizard::search_failed(&error, &domain)),
                    None => dialog.count(true),
                }
            },
        );
        *imp.search.borrow_mut() = Some(feed);
    }

    /// `_compter`.
    fn count(&self, finished: bool) {
        self.imp()
            .candidates_count
            .set_label(&self.with_wizard(|w| w.count_text(finished)));
    }

    /// `_choisi`.
    fn chosen(&self, row: &gtk::ListBoxRow) {
        let imp = self.imp();
        let dn = row.widget_name().to_string();
        let Some(chosen) = self.change_wizard(|w| w.choose(&dn)) else {
            return;
        };
        imp.delegate_row
            .set_subtitle(&glib::markup_escape_text(&chosen.label));
        if let Some(dn) = chosen.sid_to_read {
            // The local copy may not carry the SID: it is read on the DC.
            let (source, weak) = (self.source(), self.downgrade());
            glib::spawn_future_local(async move {
                let read = gio::spawn_blocking(move || model::read_sid(&source, &dn)).await;
                let Some(dialog) = weak.upgrade() else { return };
                let sid = match read {
                    Ok(Ok(sid)) => sid,
                    Ok(Err(failure)) => {
                        let domain = dialog.source().profile().domain.clone();
                        let problem = crate::errors::failure_problem(&failure, &domain);
                        writes::show_error(
                            &dialog,
                            &model::unreadable_sid_title(),
                            &problem.message,
                            &problem.detail,
                        );
                        None
                    }
                    Err(_) => None,
                };
                dialog.change_wizard(|w| w.sid_read(sid));
                dialog.update();
            });
        }
        self.update();
        if let Some((_, first)) = imp.switches.borrow().first() {
            first.grab_focus();
        }
    }

    fn templates(&self) -> Vec<Template> {
        self.imp()
            .switches
            .borrow()
            .iter()
            .filter(|(_, s)| s.is_active())
            .map(|(t, _)| *t)
            .collect()
    }

    /// `_actualiser`.
    fn update(&self) {
        let imp = self.imp();
        let templates = self.templates();
        let preview = self.with_wizard(|w| w.preview(&templates));
        imp.continue_button.set_sensitive(preview.is_some());
        imp.preview_group.set_visible(preview.is_some());
        if let Some(preview) = preview {
            imp.plain_preview.set_label(&preview.plain);
            imp.sddl_preview.set_label(&preview.sddl);
        }
    }

    /// `next`.
    fn proceed(&self) {
        let imp = self.imp();
        let templates = self.templates();
        let Some(plan) = self.with_wizard(|w| w.plan(&templates)) else {
            return;
        };
        if writes::context(self).is_none() {
            return;
        }
        imp.continue_button.set_sensitive(false);
        let weak = self.downgrade();
        let (dn, title, remarks) = (
            plan.dn.clone(),
            plan.error_title.clone(),
            plan.remarks.clone(),
        );
        prepare(
            self,
            &dn,
            title,
            move |object| plan.build(object),
            move |changeset| {
                let Some(dialog) = weak.upgrade() else { return };
                dialog.update();
                let Some(changeset) = changeset else { return };
                let after = dialog.downgrade();
                propose(
                    &dialog,
                    changeset,
                    remarks,
                    Rc::new(move |_| {
                        if let Some(dialog) = after.upgrade() {
                            dialog.written();
                        }
                    }),
                );
            },
        );
    }

    /// `_ecrit`: the preview closed without writing keeps the wizard open.
    fn written(&self) {
        let written = self.imp().written.take();
        self.close();
        if let Some(written) = written {
            written();
        }
    }

    /// Types `search`, chooses the first result, ticks `templates` and continues (trials).
    pub fn trial(&self, search: &str, templates: &[String]) {
        let imp = self.imp();
        imp.delegate_entry.set_text(search);
        self.search();
        let (weak, templates) = (self.downgrade(), templates.to_vec());
        glib::timeout_add_local(std::time::Duration::from_millis(50), move || {
            let Some(dialog) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let imp = dialog.imp();
            if imp.search.borrow().is_some() {
                return glib::ControlFlow::Continue;
            }
            if !dialog.with_wizard(Wizard::has_delegate) {
                if let Some(row) = imp.candidates_list.row_at_index(0) {
                    dialog.chosen(&row);
                }
                for (template, switch) in imp.switches.borrow().iter() {
                    switch.set_active(templates.iter().any(|t| t == template_ident(*template)));
                }
                return glib::ControlFlow::Continue;
            }
            if !dialog.with_wizard(Wizard::has_sid) {
                return glib::ControlFlow::Continue;
            }
            eprintln!(
                "essai délégation : {} | {}",
                imp.plain_preview.label().replace('\n', " / "),
                imp.sddl_preview.label().replace('\n', " ")
            );
            dialog.proceed();
            glib::ControlFlow::Break
        });
    }
}

/// A row of the results of a search of groups and accounts (`_Candidat`); its name is the DN.
pub fn candidate_row(view: &shv::ElementView, tooltip: &str) -> gtk::ListBoxRow {
    let row = adw::ActionRow::builder()
        .title(glib::markup_escape_text(&view.title).as_str())
        .subtitle(glib::markup_escape_text(&view.subtitle).as_str())
        .activatable(true)
        .tooltip_text(tooltip)
        .build();
    row.add_prefix(&gtk::Image::from_icon_name(&view.icon));
    let wrapper = gtk::ListBoxRow::builder().child(&row).build();
    wrapper.set_widget_name(&view.dn);
    wrapper.update_property(&[gtk::accessible::Property::Label(&format!(
        "{}, {}",
        view.title, view.subtitle
    ))]);
    wrapper
}

// --- Entry typed in SDDL -----------------------------------------------------------------

mod ace_imp {
    use std::cell::RefCell;

    use adw::subclass::prelude::*;
    use annuaire_views::delegation_model::AceDraft;
    use gtk::glib;

    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/dialogue-ace.ui")]
    pub struct AceDialog {
        #[template_child]
        pub title: TemplateChild<adw::WindowTitle>,
        #[template_child]
        pub entry: TemplateChild<adw::EntryRow>,
        #[template_child]
        pub preview_group: TemplateChild<adw::PreferencesGroup>,
        #[template_child]
        pub plain_preview: TemplateChild<gtk::Label>,
        #[template_child]
        pub sddl_preview: TemplateChild<gtk::Label>,
        #[template_child]
        pub preview_remarks: TemplateChild<gtk::Label>,
        #[template_child]
        pub continue_button: TemplateChild<gtk::Button>,
        /// The entry read, the names known and the SIDs already looked for; set by `new`.
        pub draft: RefCell<Option<AceDraft>>,
        pub written: RefCell<Option<super::Written>>,
    }

    impl std::fmt::Debug for AceDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("AceDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for AceDialog {
        const NAME: &'static str = "AnnuaireDialogueAce";
        type Type = super::AceDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::AceDialog>(&[
                ("cancel", |d, _| {
                    adw::prelude::AdwDialogExt::close(d);
                    None
                }),
                ("entry_changed", |d, _| {
                    d.input_changed();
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

    impl ObjectImpl for AceDialog {}
    impl WidgetImpl for AceDialog {}
    impl AdwDialogImpl for AceDialog {}
}

glib::wrapper! {
    /// An entry typed in SDDL, added to the DACL by the common preview (`AnnuaireDialogueAce`).
    pub struct AceDialog(ObjectSubclass<ace_imp::AceDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl AceDialog {
    pub fn new(
        reading: SecurityReading,
        nomenclature: Option<Arc<Nomenclature>>,
        written: Written,
    ) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let draft = AceDraft::new(reading, nomenclature);
        imp.title
            .set_subtitle(&glib::markup_escape_text(draft.subtitle()));
        *imp.draft.borrow_mut() = Some(draft);
        *imp.written.borrow_mut() = Some(written);
        no_hyphens(&imp.sddl_preview);
        dialog.input_changed();
        dialog
    }

    /// Changes the draft; the borrow ends before any widget is touched.
    fn change_draft<T>(&self, change: impl FnOnce(&mut AceDraft) -> T) -> T {
        change(self.imp().draft.borrow_mut().as_mut().expect("set by new"))
    }

    /// `entry_changed`.
    fn input_changed(&self) {
        let imp = self.imp();
        let text = imp.entry.text();
        let shown = self.change_draft(|d| d.input_changed(&text));
        if shown.refused {
            imp.entry.add_css_class("error");
        } else {
            imp.entry.remove_css_class("error");
        }
        imp.plain_preview.set_label(&shown.plain);
        imp.sddl_preview.set_label(&shown.sddl);
        if shown.ready {
            imp.preview_remarks.set_label(&shown.remarks);
        }
        imp.preview_remarks.set_visible(!shown.remarks.is_empty());
        imp.continue_button.set_sensitive(shown.ready);
        if shown.ready {
            self.name();
        }
    }

    /// Looks for the name of the SIDs of the entry (holder, condition), then says the
    /// sentence again (`_nommer`).
    fn name(&self) {
        let Some(context) = writes::context(self) else {
            return;
        };
        let unknown = self.change_draft(AceDraft::sids_to_name);
        if unknown.is_empty() {
            return;
        }
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        glib::spawn_future_local(async move {
            let named = gio::spawn_blocking(move || {
                annuaire_core::security::name_sids(&connection, unknown)
            })
            .await;
            let Some(dialog) = weak.upgrade() else { return };
            // On failure, the SIDs stay as they are.
            if let Ok(Ok(names)) = named {
                dialog.change_draft(|d| d.named(names));
                dialog.input_changed();
            }
        });
    }

    /// `next`.
    fn proceed(&self) {
        let imp = self.imp();
        let addition = imp.draft.borrow().as_ref().and_then(AceDraft::addition);
        let Some(addition) = addition else {
            return;
        };
        if writes::context(self).is_none() {
            return;
        }
        imp.continue_button.set_sensitive(false);
        let weak = self.downgrade();
        let (dn, title, remarks) = (
            addition.dn.clone(),
            addition.error_title.clone(),
            addition.remarks.clone(),
        );
        prepare(
            self,
            &dn,
            title,
            move |object| addition.build(object),
            move |changeset| {
                let Some(dialog) = weak.upgrade() else { return };
                dialog.imp().continue_button.set_sensitive(true);
                let Some(changeset) = changeset else { return };
                if changeset.operations.is_empty() {
                    let (title, message) = Addition::already_present();
                    writes::show_error(&dialog, &title, &message, "");
                    return;
                }
                let after = dialog.downgrade();
                propose(
                    &dialog,
                    changeset,
                    remarks,
                    Rc::new(move |_| {
                        if let Some(dialog) = after.upgrade() {
                            let written = dialog.imp().written.take();
                            dialog.close();
                            if let Some(written) = written {
                                written();
                            }
                        }
                    }),
                );
            },
        );
    }

    /// Types `text` and continues (trials).
    pub fn trial(&self, text: &str) {
        self.imp().entry.set_text(text);
        eprintln!(
            "essai ACE : {} | {}",
            self.imp().plain_preview.label(),
            self.imp().sddl_preview.label()
        );
        self.proceed();
    }
}
