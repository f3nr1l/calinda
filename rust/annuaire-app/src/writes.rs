// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The only door of the interface to the writes (J2.7, plan 0.1, `annuaire.ui.ecrire`):
//! preview, confirmation, report. `propose(widget, changeset)` checks the changeset (prior
//! verification, J1.10), shows the preview (table object / attribute / before / after,
//! problems found, read-only that blocks), applies it on confirmation, then announces the
//! result: a toast with « Undo » if everything is applied, an error dialog otherwise.
//! Structure of the dialog in `apercu.blp`.
//!
//! What is decided and worded lives without widgets in `annuaire_views::write_flow`: where a
//! changeset goes first, the preview and its state machine (`WriteFlow`), the announcement of
//! a result, the end of a propagation. This module shows it: it builds the dialog, runs the
//! jobs of the flow outside the main loop and carries out its effects.
//!
//! Where to write: the window of the open domain keeps a `WriteContext` (connection to the
//! PDC emulator, distinct from the source of the readings, and the local journal), found from
//! any widget of the window by its root. The operations of a changeset carry a `Read` (DC,
//! `uSNChanged`) that only compares on the same DC (ADR 0006, 2): the versions are read
//! through `WriteContext::connection`, not through the source.

use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::changes::{Changeset, Report};
use annuaire_core::writer;
pub use annuaire_views::write_flow::WriteContext;
use annuaire_views::write_flow::{
    self as wf, Announcement, Effect, ErrorMessage, Event, FlowOptions, PropagationEnd, Route,
    Undo, WriteFlow,
};
use gtk::{gio, glib};

use crate::preview_views::{self as pv, PreviewLine};

/// The write context of the window that holds `widget` (None without an open domain)
/// (`contexte`): the one of the main window, reached through the windows a window is
/// transient for (the DNS window, its health window).
pub fn context(widget: &impl IsA<gtk::Widget>) -> Option<Arc<WriteContext>> {
    let mut window = widget.root().and_downcast::<gtk::Window>();
    while let Some(w) = window {
        if let Some(main) = w.downcast_ref::<crate::window::Window>() {
            return main.write_context();
        }
        window = w.transient_for();
    }
    None
}

/// What reads again after a write: the window of `host` (`apres_ecriture` of the root).
fn after_write(host: &gtk::Widget, report: &Report) {
    let Some(root) = host.root() else { return };
    if let Some(w) = root.downcast_ref::<crate::window::Window>() {
        w.after_write(report);
    } else if let Some(w) = root.downcast_ref::<crate::dns::DnsWindow>() {
        w.after_write(report);
    } else if let Some(w) = root.downcast_ref::<crate::dns_health::HealthWindow>() {
        w.after_write(report);
    } else if let Some(w) = root.downcast_ref::<crate::gpo::GpoWindow>() {
        w.after_write(report);
    } else if let Some(w) = root.downcast_ref::<crate::pso::PsoWindow>() {
        w.after_write(report);
    } else if let Some(w) = root.downcast_ref::<crate::deleted::DeletedWindow>() {
        w.after_write(report);
    } else if let Some(w) = root.downcast_ref::<crate::shares::SharesWindow>() {
        w.after_write(report);
    } else if let Some(w) = root.downcast_ref::<crate::folders::FoldersWindow>() {
        w.after_write(report);
    } else if let Some(w) = root.downcast_ref::<crate::gpo_editor::GpoEditor>() {
        w.after_write(report);
    }
}

/// What follows the application: the report, or None if nothing was tried.
pub type Finished = Box<dyn FnOnce(Option<&Report>)>;

// --- Messages (J2.8) --------------------------------------------------------------------------

/// Error dialog: the clear sentence, and the technical detail folded (`montrer_erreur`).
pub fn show_error(parent: &impl IsA<gtk::Widget>, title: &str, text: &str, detail: &str) {
    let alert = adw::AlertDialog::new(Some(title), Some(text));
    if !detail.is_empty() {
        let view = gtk::Label::builder()
            .label(detail)
            .xalign(0.0)
            .wrap(true)
            .selectable(true)
            .build();
        view.add_css_class("monospace");
        let expander = gtk::Expander::builder()
            .label(wf::details_label())
            .child(&view)
            .build();
        alert.set_extra_child(Some(&expander));
    }
    alert.add_response("fermer", &wf::close_label());
    alert.present(Some(parent.as_ref()));
}

/// [`show_error`] of a message of the flows.
pub fn show_message(parent: &impl IsA<gtk::Widget>, error: &ErrorMessage) {
    show_error(parent, &error.title, &error.text, &error.detail);
}

/// Toast of the window; with an « Undo » button if `undo` is given (`annoncer`).
pub fn announce(parent: &impl IsA<gtk::Widget>, text: &str, undo: Option<Box<dyn Fn()>>) {
    let Some(root) = parent.root() else { return };
    let toast = adw::Toast::new(text);
    toast.set_timeout(if undo.is_some() { 8 } else { 4 });
    if let Some(undo) = undo {
        toast.set_button_label(Some(&wf::undo_label()));
        toast.connect_button_clicked(move |_| undo());
    }
    if let Some(w) = root.downcast_ref::<crate::window::Window>() {
        w.add_toast(toast);
    } else if let Some(w) = root.downcast_ref::<crate::dns::DnsWindow>() {
        w.add_toast(toast);
    } else if let Some(w) = root.downcast_ref::<crate::dns_health::HealthWindow>() {
        w.add_toast(toast);
    } else if let Some(w) = root.downcast_ref::<crate::gpo::GpoWindow>() {
        w.add_toast(toast);
    } else if let Some(w) = root.downcast_ref::<crate::pso::PsoWindow>() {
        w.add_toast(toast);
    } else if let Some(w) = root.downcast_ref::<crate::deleted::DeletedWindow>() {
        w.add_toast(toast);
    } else if let Some(w) = root.downcast_ref::<crate::shares::SharesWindow>() {
        w.add_toast(toast);
    } else if let Some(w) = root.downcast_ref::<crate::folders::FoldersWindow>() {
        w.add_toast(toast);
    } else if let Some(w) = root.downcast_ref::<crate::gpo_editor::GpoEditor>() {
        w.add_toast(toast);
    }
}

/// Toast if everything is applied (with « Undo »), error dialog otherwise
/// (`signaler_bilan`).
fn tell(parent: &gtk::Widget, announcement: Announcement) {
    let (text, undo) = match announcement {
        Announcement::Failed(error) => {
            show_message(parent, &error);
            return;
        }
        Announcement::Applied { text, undo } => (text, undo),
    };
    let weak = parent.downgrade();
    announce(
        parent,
        &text,
        undo.map(|undo| -> Box<dyn Fn()> {
            Box::new(move || {
                let Some(parent) = weak.upgrade() else { return };
                match &undo {
                    // A deletion: its objects restored rather than recreated, once the DC
                    // is read.
                    Undo::Deletion(report) => {
                        if let Some(context) = context(&parent) {
                            crate::history::propose_inverse(
                                &parent,
                                context,
                                (**report).clone(),
                                Vec::new(),
                                Box::new(|_| {}),
                            );
                        }
                    }
                    Undo::Inverse { changeset, resumes } => {
                        propose(
                            &parent,
                            changeset.clone(),
                            Options {
                                resumes: Some(resumes.clone()),
                                ..Options::default()
                            },
                        );
                    }
                }
            })
        }),
    );
}

// --- Preview ----------------------------------------------------------------------------------

mod line {
    use std::cell::OnceCell;

    use gtk::glib;
    use gtk::glib::prelude::*;
    use gtk::glib::subclass::prelude::*;

    use crate::preview_views::PreviewLine;

    #[derive(Debug, Default, glib::Properties)]
    #[properties(wrapper_type = super::Line)]
    pub struct Line {
        #[property(name = "objet", get = |l: &Self| l.view().object.clone(), type = String)]
        #[property(name = "action", get = |l: &Self| l.view().action.clone(), type = String)]
        #[property(name = "attribut", get = |l: &Self| l.view().attribute.clone(), type = String)]
        #[property(name = "avant", get = |l: &Self| l.view().before.clone(), type = String)]
        #[property(name = "apres", get = |l: &Self| l.view().after.clone(), type = String)]
        pub view: OnceCell<PreviewLine>,
    }

    impl Line {
        pub fn view(&self) -> &PreviewLine {
            self.view.get().expect("line built by Line::new")
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for Line {
        const NAME: &'static str = "AnnuaireLigneApercu";
        type Type = super::Line;
    }

    #[glib::derived_properties]
    impl ObjectImpl for Line {}
}

glib::wrapper! {
    /// A row of the preview table (`LigneApercuObjet`).
    pub struct Line(ObjectSubclass<line::Line>);
}

impl Line {
    pub fn new(view: PreviewLine) -> Self {
        let line: Self = glib::Object::new();
        let _ = line.imp().view.set(view);
        line
    }
}

fn objects(lines: Vec<PreviewLine>) -> Vec<glib::Object> {
    lines.into_iter().map(|l| Line::new(l).upcast()).collect()
}

/// How a changeset is proposed.
#[derive(Default)]
pub struct Options {
    /// Identifier of the application of the journal this one undoes or finishes.
    pub resumes: Option<String>,
    pub title: Option<String>,
    pub label: Option<String>,
    pub destructive: bool,
    pub finished: Option<Finished>,
    /// New attempt after a conflict (DNS: the serial number of the SOA overtaken by another
    /// write). A DNS changeset proposed without it (undo, resume) gets its increment of the
    /// SOA read on the DC first: the inverse of an increment would lower the serial number.
    pub retry: Option<writer::Retry>,
}

mod imp {
    use std::cell::RefCell;

    use adw::subclass::prelude::*;
    use annuaire_views::write_flow::{Event, WriteFlow};
    use gtk::glib;

    use crate::scope::TemplateScope;

    #[derive(Default, gtk::CompositeTemplate)]
    #[template(resource = "/io/github/f3nr1l/Calinda/ui/apercu.ui")]
    pub struct PreviewDialog {
        #[template_child]
        pub cancel_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub apply_button: TemplateChild<gtk::Button>,
        #[template_child]
        pub button_stack: TemplateChild<gtk::Stack>,
        #[template_child]
        pub apply_label: TemplateChild<gtk::Label>,
        #[template_child]
        pub banner: TemplateChild<adw::Banner>,
        #[template_child]
        pub summary: TemplateChild<gtk::Label>,
        #[template_child]
        pub check_spinner: TemplateChild<gtk::Spinner>,
        #[template_child]
        pub check_state: TemplateChild<gtk::Label>,
        #[template_child]
        pub problems: TemplateChild<gtk::Label>,
        #[template_child]
        pub warnings: TemplateChild<gtk::Label>,
        #[template_child]
        pub store: TemplateChild<gtk::gio::ListStore>,
        #[template_child]
        pub progress_box: TemplateChild<gtk::Box>,
        #[template_child]
        pub progress_bar: TemplateChild<gtk::ProgressBar>,
        #[template_child]
        pub stop_button: TemplateChild<gtk::Button>,
        /// The preview without its widgets: what is checked, applied and announced.
        pub flow: RefCell<Option<WriteFlow>>,
        pub finished: RefCell<Option<super::Finished>>,
        /// Where the messages after go: the window (the parent may be a dialog closed since).
        pub host: RefCell<Option<gtk::Widget>>,
    }

    impl std::fmt::Debug for PreviewDialog {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("PreviewDialog").finish_non_exhaustive()
        }
    }

    #[glib::object_subclass]
    impl ObjectSubclass for PreviewDialog {
        const NAME: &'static str = "AnnuaireDialogueApercu";
        type Type = super::PreviewDialog;
        type ParentType = adw::Dialog;

        fn class_init(klass: &mut Self::Class) {
            <super::Line as gtk::prelude::StaticTypeExt>::ensure_type();
            klass.bind_template();
            klass.set_template_scope(&TemplateScope::new::<super::PreviewDialog>(&[
                ("cancel", |d, _| {
                    adw::prelude::AdwDialogExt::close(d);
                    None
                }),
                ("apply", |d, _| {
                    d.handle(Event::Apply);
                    None
                }),
                ("stop", |d, _| {
                    d.handle(Event::Stop);
                    None
                }),
            ]));
        }

        fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
            obj.init_template();
        }
    }

    impl ObjectImpl for PreviewDialog {}
    impl WidgetImpl for PreviewDialog {}

    impl AdwDialogImpl for PreviewDialog {
        fn closed(&self) {
            // Closed without applying: the caller learns it too.
            self.obj().handle(Event::Closed);
            self.parent_closed();
        }
    }
}

glib::wrapper! {
    /// Preview of a changeset, prior verification, confirmation and application
    /// (`AnnuaireDialogueApercu`).
    pub struct PreviewDialog(ObjectSubclass<imp::PreviewDialog>)
        @extends adw::Dialog, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
}

impl PreviewDialog {
    fn new(context: Arc<WriteContext>, changeset: Changeset, options: Options) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        if let Some(title) = &options.title {
            dialog.set_title(title);
        }
        if let Some(label) = &options.label {
            imp.apply_label.set_label(label);
        }
        if options.destructive {
            imp.apply_button.remove_css_class("suggested-action");
            imp.apply_button.add_css_class("destructive-action");
        }
        let mut flow = WriteFlow::new(
            context,
            changeset,
            FlowOptions {
                resumes: options.resumes,
                retry: options.retry,
            },
        );
        let preview = flow.preview();
        imp.store.splice(0, 0, &objects(preview.lines));
        imp.summary.set_label(&preview.summary);
        if let Some(warnings) = &preview.warnings {
            imp.warnings.set_label(warnings);
            imp.warnings.set_visible(true);
        }
        if let Some(banner) = &preview.banner {
            imp.banner.set_title(banner);
            imp.banner.set_revealed(true);
        }
        *imp.finished.borrow_mut() = options.finished;
        // The SIDs to name (J4.2) and the prior verification.
        let first = flow.start();
        *imp.flow.borrow_mut() = Some(flow);
        dialog.carry_out(first);
        dialog
    }

    /// Gives `event` to the flow and carries out what it asks.
    fn handle(&self, event: Event) {
        // The effects are carried out once the flow is released: closing the dialog comes
        // back here.
        let effects = self
            .imp()
            .flow
            .borrow_mut()
            .as_mut()
            .map(|flow| flow.handle(event))
            .unwrap_or_default();
        self.carry_out(effects);
    }

    fn host(&self) -> gtk::Widget {
        self.imp()
            .host
            .borrow()
            .clone()
            .unwrap_or_else(|| self.clone().upcast())
    }

    fn carry_out(&self, effects: Vec<Effect>) {
        let imp = self.imp();
        for effect in effects {
            match effect {
                Effect::Run(job) => {
                    let weak = self.downgrade();
                    let lost = job.lost();
                    glib::spawn_future_local(async move {
                        let ended = gio::spawn_blocking(move || job.run()).await;
                        let Some(dialog) = weak.upgrade() else { return };
                        match ended {
                            Ok(event) => dialog.ended(event),
                            Err(_) => {
                                if let Some(event) = lost {
                                    dialog.handle(event);
                                }
                            }
                        }
                    });
                }
                Effect::Lines(lines) => {
                    imp.store.splice(0, imp.store.n_items(), &objects(lines));
                }
                Effect::Checked {
                    state,
                    problems,
                    ready,
                } => {
                    imp.check_spinner.set_spinning(false);
                    imp.check_spinner.set_visible(false);
                    imp.check_state.set_label(&state);
                    if let Some(problems) = problems {
                        imp.problems.set_label(&problems);
                        imp.problems.set_visible(true);
                    }
                    if ready {
                        imp.apply_button.set_sensitive(true);
                        imp.apply_button.grab_focus();
                    }
                }
                Effect::Applying { progress } => {
                    imp.apply_button.set_sensitive(false);
                    imp.cancel_button.set_sensitive(false);
                    imp.button_stack.set_visible_child_name("attente");
                    self.set_can_close(false);
                    if let Some(text) = progress {
                        self.follow_propagations(&text);
                    }
                }
                Effect::Stopping(text) => {
                    imp.stop_button.set_sensitive(false);
                    imp.progress_bar.set_text(Some(&text));
                }
                Effect::Close => {
                    self.set_can_close(true);
                    self.close();
                }
                Effect::Announce(announcement) => tell(&self.host(), announcement),
                Effect::Propagation(end) => propagation_end(&self.host(), end),
                // The window reads again what may have changed (table, tree).
                Effect::Reread(report) => after_write(&self.host(), &report),
                Effect::Finished(report) => {
                    if let Some(finished) = imp.finished.take() {
                        finished(report.as_deref());
                    }
                }
            }
        }
    }

    /// The event a job returned.
    fn ended(&self, event: Event) {
        if let Event::Applied(result) = &event
            && let Ok(outcome) = result.as_ref()
            && (std::env::var_os("ANNUAIRE_ESSAI_ACTION").is_some()
                || std::env::var_os("ANNUAIRE_ESSAI_DNS").is_some()
                || std::env::var_os("ANNUAIRE_ESSAI_PARTAGES").is_some())
        {
            eprintln!(
                "essai bilan : {}",
                pv::describe(&outcome.report, &outcome.problems).replace('\n', " | ")
            );
        }
        self.handle(event);
    }

    /// Shows the dialog over `parent`; the messages after go to its window (`presenter`).
    pub fn show(&self, parent: &impl IsA<gtk::Widget>) {
        let host = parent
            .root()
            .and_then(|r| r.dynamic_cast::<gtk::Widget>().ok())
            .unwrap_or_else(|| parent.as_ref().clone());
        *self.imp().host.borrow_mut() = Some(host);
        self.present(Some(parent.as_ref()));
    }

    /// The propagations of the changeset (ADR 0023 § 5) are followed while it is written: a
    /// bar of progress, and « Stop », which ends them after the batch being written.
    fn follow_propagations(&self, starting: &str) {
        let imp = self.imp();
        imp.progress_box.set_visible(true);
        imp.progress_bar.set_text(Some(starting));
        let weak = self.downgrade();
        glib::timeout_add_local(std::time::Duration::from_millis(200), move || {
            let Some(dialog) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            let imp = dialog.imp();
            let progress = imp.flow.borrow().as_ref().and_then(WriteFlow::progress);
            let Some(progress) = progress else {
                return glib::ControlFlow::Break;
            };
            if let Some(fraction) = progress.fraction {
                imp.progress_bar.set_fraction(fraction);
            }
            imp.progress_bar.set_text(Some(&progress.text));
            if progress.finished {
                imp.stop_button.set_sensitive(false);
            }
            glib::ControlFlow::Continue
        });
    }

    /// Clicks « Apply » once the verification passed (trials).
    pub fn trial_apply(&self) -> bool {
        let imp = self.imp();
        if !imp.apply_button.is_sensitive() {
            return false;
        }
        self.handle(Event::Apply);
        true
    }

    /// The verification state and its problems (trials).
    pub fn trial_problems(&self) -> String {
        let imp = self.imp();
        format!("{} | {}", imp.check_state.label(), imp.problems.label())
    }

    /// The verification is over (trials).
    pub fn trial_verified(&self) -> bool {
        !self.imp().check_spinner.is_visible()
    }

    /// The text of the bar of progress of a propagation, if shown (trials).
    pub fn trial_progress(&self) -> Option<String> {
        let imp = self.imp();
        imp.progress_box.is_visible().then(|| {
            imp.progress_bar
                .text()
                .map(|t| t.to_string())
                .unwrap_or_default()
        })
    }

    /// « Stop » (trials).
    pub fn trial_stop(&self) {
        self.handle(Event::Stop);
    }
}

/// What a propagation of an applied changeset did: a toast when everything is written,
/// a dialog when elements were refused or the propagation was stopped (with « Resume », a new
/// propagation of the same folder, which goes on where the stop left it).
fn propagation_end(host: &gtk::Widget, end: PropagationEnd) {
    let alert_view = match end {
        PropagationEnd::Written(text) => {
            announce(host, &text, None);
            return;
        }
        PropagationEnd::Partial(alert) => alert,
    };
    let alert = adw::AlertDialog::new(Some(&alert_view.title), Some(&alert_view.text));
    if !alert_view.refused.is_empty() {
        let view = gtk::Label::builder()
            .label(alert_view.refused.join("\n"))
            .xalign(0.0)
            .wrap(true)
            .selectable(true)
            .build();
        let expander = gtk::Expander::builder()
            .label(&alert_view.refused_label)
            .child(&view)
            .build();
        alert.set_extra_child(Some(&expander));
    }
    alert.add_response("fermer", &alert_view.close_label);
    let Some((label, resumption)) = alert_view.resume else {
        alert.present(Some(host));
        return;
    };
    alert.add_response("reprendre", &label);
    alert.set_default_response(Some("reprendre"));
    let weak = host.downgrade();
    alert.connect_response(None, move |_, response| {
        let Some(host) = weak.upgrade() else { return };
        if response != "reprendre" {
            return;
        }
        propose(&host, resumption.changeset(), Options::default());
    });
    alert.present(Some(host));
}

/// Checks, shows the preview, applies on confirmation, announces the result (`proposer`).
/// `options.finished` gets the report, or None if nothing was tried.
pub fn propose(
    parent: &impl IsA<gtk::Widget>,
    changeset: Changeset,
    mut options: Options,
) -> Option<PreviewDialog> {
    let context = context(parent);
    let route = wf::route(context.is_some(), &changeset, options.retry.is_some());
    let nothing_tried = |options: &mut Options| {
        if let Some(finished) = options.finished.take() {
            finished(None);
        }
    };
    match (route, context) {
        (Route::NoDomain(error), _) => {
            show_message(parent, &error);
            nothing_tried(&mut options);
            None
        }
        (Route::NoChange(text), _) => {
            announce(parent, &text, None);
            nothing_tried(&mut options);
            None
        }
        // Not reached: without a context, the route is `NoDomain`.
        (_, None) => {
            nothing_tried(&mut options);
            None
        }
        (Route::RefreshSoa, Some(context)) => {
            propose_dns(parent, context, changeset, options);
            None
        }
        (Route::Preview, Some(context)) => {
            let dialog = PreviewDialog::new(context, changeset, options);
            dialog.show(parent);
            Some(dialog)
        }
    }
}

/// DNS changeset come from the journal (undo, resume): SOA read before the preview
/// (`_proposer_dns`).
fn propose_dns(
    parent: &impl IsA<gtk::Widget>,
    context: Arc<WriteContext>,
    changeset: Changeset,
    mut options: Options,
) {
    let weak = parent.as_ref().downgrade();
    glib::spawn_future_local(async move {
        let reading = context.clone();
        let refreshed = gio::spawn_blocking(move || wf::refresh_soa(&reading, changeset)).await;
        let Some(parent) = weak.upgrade() else { return };
        match refreshed {
            Ok(Ok((up_to_date, retry))) => {
                options.retry = Some(retry);
                PreviewDialog::new(context, up_to_date, options).show(&parent);
            }
            Ok(Err(error)) => {
                show_message(&parent, &error);
                if let Some(finished) = options.finished.take() {
                    finished(None);
                }
            }
            Err(_) => {}
        }
    });
}
