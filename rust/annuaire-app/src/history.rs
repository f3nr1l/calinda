// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! History of the changes, Ctrl+Z and resuming at the start (J2.7, J2.9,
//! `annuaire.ui.historique`, `annuer_derniere` of `annuaire.ui.clavier`).
//!
//! The history reads the local journal (`writer::read_journal`) and lists the applications of
//! the open domain, from the most recent to the oldest; « Undo this change » proposes the
//! inverse of what stays applied (`changes::inverse`) through the common preview, with
//! `resumes`: the application undone is then marked resumed and no longer offered. Structure
//! in `historique.blp`. Ctrl+Z proposes the inverse of the last change that can be undone.
//!
//! When a domain opens, `propose_resume` looks for the applications interrupted by an abrupt
//! stop or left incomplete (`to_resume`), reads the directory to settle the doubtful
//! operations (`ascertain`), then proposes to undo (`inverse`) or to complete
//! (`completion`: a propagation cut by the stop starts again, then the operations not done);
//! each choice goes through the preview. « Ignore », when the change was finished or undone
//! outside Calinda, settles the application in the journal only (`writer::ignore`).
//!
//! The undo of a deletion restores the objects still under `Deleted Objects` instead of
//! recreating them (`recycle::undo`, ADR 0024): the button of the history then reads
//! « Restore from Deleted Objects », once the DC said they are there.
//!
//! What is listed, what can be undone and how, what is proposed at the start and the backups
//! to purge are decided without widgets in `annuaire_views::history_views`; this module
//! builds the dialogs, asks the questions and runs the blocking steps outside the main loop.

use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::changes::Report;
use annuaire_views::history_views::{self as hv, Choice, LastUndo, Settlement, UndoPlan};
use gtk::{gio, glib};

use crate::preview_views::{self as pv, HistoryEntry};
use crate::writes::{self, Options, WriteContext};

// --- Entry of the list ---------------------------------------------------------------------

mod entry {
    use std::cell::OnceCell;

    use gtk::glib;
    use gtk::glib::prelude::*;
    use gtk::glib::subclass::prelude::*;

    use crate::preview_views::HistoryEntry;

    #[derive(Debug, Default, glib::Properties)]
    #[properties(wrapper_type = super::Entry)]
    pub struct Entry {
        #[property(name = "titre", get = |e: &Self| e.view().title.clone(), type = String)]
        #[property(name = "sous-titre", get = |e: &Self| e.view().subtitle.clone(), type = String)]
        pub view: OnceCell<HistoryEntry>,
    }

    impl Entry {
        pub fn view(&self) -> &HistoryEntry {
            self.view.get().expect("entry built by Entry::new")
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Entry {
        const NAME: &'static str = "AnnuaireEntreeHistorique";
        type Type = super::Entry;
    }

    #[glib::derived_properties]
    impl ObjectImpl for Entry {}
}

glib::wrapper! {
    /// An application of the journal (`EntreeHistoriqueObjet`).
    pub struct Entry(ObjectSubclass<entry::Entry>);
}

impl Entry {
    pub fn new(view: HistoryEntry) -> Self {
        let entry: Self = glib::Object::new();
        let _ = entry.imp().view.set(view);
        entry
    }

    pub fn view(&self) -> &HistoryEntry {
        self.imp().view()
    }
}

// --- Dialog --------------------------------------------------------------------------------

mod imp {
    use std::cell::{OnceCell, RefCell};
    use std::sync::Arc;

    use adw::subclass::prelude::*;
    use annuaire_views::history_views::History;
    use gtk::glib;

    use crate::scope::TemplateScope;
    use crate::writes::WriteContext;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/historique.ui")]
    pub struct HistoryDialog {
        #[template_child]
        pub undo_change_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub selection: TemplateChild<gtk::SingleSelection>,
        #[template_child]
        pub store: TemplateChild<gtk::gio::ListStore>,
        #[template_child]
        pub detail: TemplateChild<gtk::Label>,
        pub context: OnceCell<Arc<WriteContext>>,
        /// The journal as read last: its entries are the rows of the list.
        pub history: RefCell<History>,
    }

    impl std::fmt::Debug for HistoryDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("HistoryDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for HistoryDialog {
        const NAME: &'static str = "AnnuaireDialogueHistorique";
        type Type = super::HistoryDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            <super::Entry as gtk::prelude::StaticTypeExt>::ensure_type();
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::HistoryDialog>(&[
                ("reload", |d, _| {
                    d.read();
                    None
                }),
                ("selected", |d, _| {
                    d.chosen();
                    None
                }),
                ("undo_change", |d, _| {
                    d.undo();
                    None
                }),
                ("backups", |d, _| {
                    super::manage_backups(d);
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for HistoryDialog {}
    impl WidgetImpl for HistoryDialog {}
    impl AdwDialogImpl for HistoryDialog {}
}

glib::wrapper! {
    /// History of the changes of the open domain (`AnnuaireDialogueHistorique`).
    pub struct HistoryDialog(ObjectSubclass<imp::HistoryDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl HistoryDialog {
    pub fn new(context: Arc<WriteContext>) -> Self {
        let dialog: Self = glib::Object::new();
        let _ = dialog.imp().context.set(context);
        dialog.read();
        dialog
    }

    fn context(&self) -> &Arc<WriteContext> {
        self.imp().context.get().expect("set by new")
    }

    /// `reload`.
    fn read(&self) {
        let imp = self.imp();
        let history = hv::History::read(self.context());
        let objects: Vec<glib::Object> = history
            .entries()
            .iter()
            .cloned()
            .map(|e| Entry::new(e).upcast())
            .collect();
        *imp.history.borrow_mut() = history;
        imp.store.remove_all();
        imp.store.splice(0, 0, &objects);
        imp.stack
            .set_visible_child_name(if objects.is_empty() { "vide" } else { "liste" });
        self.chosen();
    }

    fn entry(&self) -> Option<HistoryEntry> {
        self.imp()
            .selection
            .selected_item()
            .and_downcast::<Entry>()
            .map(|e| e.view().clone())
    }

    /// `selected`. A deletion whose objects are still under `Deleted Objects` is undone by
    /// their restoration: the button says so once the DC answered.
    fn chosen(&self) {
        let imp = self.imp();
        let entry = self.entry();
        imp.detail
            .set_label(entry.as_ref().map_or("", |e| e.detail.as_str()));
        imp.undo_change_button.set_label(&hv::undo_label(false));
        imp.undo_change_button
            .set_sensitive(entry.as_ref().is_some_and(|e| e.undoable));
        let Some(entry) = entry else {
            return;
        };
        let guids = imp.history.borrow().deleted(&entry);
        if guids.is_empty() {
            return;
        }
        let (context, weak) = (self.context().clone(), self.downgrade());
        glib::spawn_future_local(async move {
            let found = gio::spawn_blocking(move || hv::restorable(&context, &guids)).await;
            let Some(dialog) = weak.upgrade() else { return };
            let still = dialog.entry().is_some_and(|e| e.id == entry.id);
            if still && matches!(found, Ok(true)) {
                dialog
                    .imp()
                    .undo_change_button
                    .set_label(&hv::undo_label(true));
            }
        });
    }

    /// `undo_change`.
    fn undo(&self) {
        let Some(entry) = self.entry() else { return };
        let (report, reports) = {
            let history = self.imp().history.borrow();
            (
                history.report(&entry.id).cloned(),
                history.reports().to_vec(),
            )
        };
        let Some(report) = report else {
            return;
        };
        let weak = self.downgrade();
        propose_inverse(
            self,
            self.context().clone(),
            report,
            reports,
            Box::new(move |_| {
                if let Some(dialog) = weak.upgrade() {
                    dialog.read();
                }
            }),
        );
    }

    /// « Backups of propagations » (trials).
    pub fn trial_backups(&self) {
        manage_backups(self);
    }

    /// Selects the first entry (trials).
    pub fn trial_select_first(&self) {
        self.imp().selection.set_selected(0);
        self.chosen();
    }

    /// The label of the button of the undo (trials).
    pub fn trial_button(&self) -> String {
        self.imp()
            .undo_change_button
            .label()
            .map(|l| l.to_string())
            .unwrap_or_default()
    }

    /// Selects the first entry and undoes it (trials).
    pub fn trial_undo_first(&self) -> bool {
        self.imp().selection.set_selected(0);
        let undoable = self.entry().is_some_and(|e| e.undoable);
        if undoable {
            self.undo();
        }
        undoable
    }
}

// --- Ctrl+Z ---------------------------------------------------------------------------------

/// Proposes the inverse of the last change of the open domain (`annuler_derniere`), from any
/// window of the domain (the main window, the DNS window, its health window).
pub fn undo_last(window: &impl IsA<gtk::Widget>) {
    let Some(context) = writes::context(window) else {
        return;
    };
    match hv::last_undo(&context) {
        LastUndo::Nothing(notice) => writes::announce(window, &notice, None),
        LastUndo::Undo {
            notice,
            report,
            reports,
        } => {
            writes::announce(window, &notice, None);
            // The whole journal: an object already brought back by a previous Ctrl+Z is
            // expected in the version this one left (ADR 0006 § 5.1).
            propose_inverse(window, context, *report, reports, Box::new(|_| {}));
        }
    }
}

/// Proposes the inverse of `report` as the resumption of it. The objects it deleted that are
/// still under `Deleted Objects` are restored rather than recreated (`recycle::undo`, read on
/// the DC first); otherwise, or if the DC cannot say, the inverse of the journal.
pub fn propose_inverse(
    widget: &impl IsA<gtk::Widget>,
    context: Arc<WriteContext>,
    report: Report,
    reports: Vec<Report>,
    finished: writes::Finished,
) {
    let options = |id: String, finished: writes::Finished| Options {
        resumes: Some(id),
        finished: Some(finished),
        ..Options::default()
    };
    match hv::undo_plan(&report, &reports) {
        // A batch of a change in bulk: the whole series is undone (ADR 0026).
        UndoPlan::Series(id) => {
            crate::bulk::propose_undo(widget, &id);
            finished(None);
        }
        UndoPlan::Propose { changeset, resumes } => {
            writes::propose(widget, changeset, options(resumes, finished));
        }
        UndoPlan::Nothing => {}
        UndoPlan::ReadDeleted => {
            let weak = widget.as_ref().downgrade();
            glib::spawn_future_local(async move {
                let (r, j) = (report.clone(), reports.clone());
                let restored =
                    gio::spawn_blocking(move || hv::undo_of_deletion(&context, &r, &j)).await;
                let Some(widget) = weak.upgrade() else { return };
                let inverse = restored.unwrap_or_else(|_| pv::inverse(&report, &reports));
                if let Some(inverse) = inverse {
                    writes::propose(&widget, inverse, options(report.id.clone(), finished));
                }
            });
        }
    }
}

// --- Backups of the propagations -----------------------------------------------------------

/// At the start, in a thread of its own: removes the backups of propagation the journal no
/// longer names and older than the retention of the settings (`jours-sauvegardes-propagation`,
/// 0: none removed). A failure is left for the next start.
pub fn purge_old_backups(settings: &gio::Settings) {
    let days = u64::try_from(settings.int("jours-sauvegardes-propagation")).unwrap_or(0);
    if days == 0 {
        return;
    }
    std::thread::spawn(move || hv::purge_old_backups(days));
}

/// « Backups of propagations »: what the folder holds, and the removal of the backups the
/// journal no longer names, whatever their age.
fn manage_backups(dialog: &HistoryDialog) {
    let context = dialog.context().clone();
    let weak = dialog.downgrade();
    glib::spawn_future_local(async move {
        let listed = gio::spawn_blocking(move || hv::Backups::read(&context)).await;
        let Some(dialog) = weak.upgrade() else { return };
        let backups = match listed {
            Ok(Ok(backups)) => backups,
            Ok(Err(error)) => {
                writes::show_message(&dialog, &error);
                return;
            }
            Err(_) => return,
        };
        let alert = adw::AlertDialog::new(Some(&backups.title), Some(&backups.text));
        alert.add_response("fermer", &backups.close_label);
        alert.set_close_response("fermer");
        if let Some(label) = &backups.remove_label {
            alert.add_response("retirer", label);
            alert.set_response_appearance("retirer", adw::ResponseAppearance::Destructive);
        }
        let weak = dialog.downgrade();
        alert.connect_response(None, move |_, response| {
            if response != "retirer" {
                return;
            }
            let Some(dialog) = weak.upgrade() else { return };
            match backups.remove() {
                Ok(notice) => writes::announce(&dialog, &notice, None),
                Err(error) => writes::show_message(&dialog, &error),
            }
        });
        alert.present(Some(&dialog));
    });
}

// --- Resuming at the start -----------------------------------------------------------------

/// Applications to settle (abrupt stop, incomplete rollback): undo or complete
/// (`proposer_reprise`).
pub fn propose_resume(window: &crate::window::Window) {
    let Some(context) = window.write_context() else {
        return;
    };
    let weak = window.downgrade();
    glib::spawn_future_local(async move {
        let settled = gio::spawn_blocking(move || hv::to_settle(&context)).await;
        let (Some(window), Ok(Some(settled))) = (weak.upgrade(), settled) else {
            return;
        };
        match settled {
            Ok(settlement) => ask(&window, settlement),
            Err(error) => writes::show_message(&window, &error),
        }
    });
}

/// `_demander`.
fn ask(window: &crate::window::Window, settlement: Settlement) {
    let alert = adw::AlertDialog::new(Some(&settlement.title), Some(&settlement.text));
    alert.add_response("plus-tard", &settlement.later_label);
    alert.add_response("ignorer", &settlement.ignore_label);
    alert.add_response("annuler", &settlement.undo_label);
    alert.set_response_appearance("annuler", adw::ResponseAppearance::Destructive);
    if let Some(label) = &settlement.complete_label {
        alert.add_response("terminer", label);
        alert.set_response_appearance("terminer", adw::ResponseAppearance::Suggested);
    }
    alert.set_close_response("plus-tard");
    let weak = window.downgrade();
    alert.connect_response(None, move |_, response| {
        let Some(window) = weak.upgrade() else { return };
        let choice = match response {
            "ignorer" => Choice::Ignore,
            "annuler" => Choice::Undo,
            "terminer" => Choice::Complete,
            _ => Choice::Later,
        };
        if choice == Choice::Ignore {
            confirm_ignore(&window, settlement.report());
            return;
        }
        if let Some(changeset) = settlement.changeset(choice) {
            writes::propose(
                &window,
                changeset,
                Options {
                    resumes: Some(settlement.report().id.clone()),
                    ..Options::default()
                },
            );
        }
    });
    alert.present(Some(window));
}

/// « Ignore »: after a confirmation, journals that the application is settled, without
/// writing anything in the directory or on the servers.
fn confirm_ignore(window: &crate::window::Window, report: &Report) {
    let Some(context) = window.write_context() else {
        return;
    };
    let question = hv::ignore_question();
    let alert = adw::AlertDialog::new(Some(&question.title), Some(&question.text));
    alert.add_response("retour", &question.cancel_label);
    alert.add_response("ignorer", &question.ignore_label);
    alert.set_response_appearance("ignorer", adw::ResponseAppearance::Destructive);
    alert.set_default_response(Some("retour"));
    alert.set_close_response("retour");
    let (weak, report) = (window.downgrade(), report.clone());
    alert.connect_response(None, move |_, response| {
        if response != "ignorer" {
            return;
        }
        let (weak, report, context) = (weak.clone(), report.clone(), context.clone());
        glib::spawn_future_local(async move {
            let written = gio::spawn_blocking(move || hv::ignore(&context, &report)).await;
            let Some(window) = weak.upgrade() else { return };
            match written {
                Ok(Ok(notice)) => writes::announce(&window, &notice, None),
                Ok(Err(error)) => writes::show_message(&window, &error),
                Err(_) => {}
            }
        });
    });
    alert.present(Some(window));
}
