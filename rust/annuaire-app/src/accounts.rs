// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Dialogs of the actions on the accounts (J2.6, `annuaire.ui.comptes`): create a user, a
//! group, an OU, reset a password, rename, move. Each dialog only gathers the input and builds
//! the changeset (`annuaire_core::actions`); the write goes through `writes::propose`
//! (preview, confirmation). The dialog stays open during the preview and closes if the
//! report is complete: an input is not lost when the preview is cancelled. Structures in
//! `dialogue-*.blp`; the forms, their checks and their changesets in
//! `annuaire_views::account_actions`: a dialog reads its rows into a form and shows what the
//! form answers.
//!
//! Passwords: read from the `Adw.PasswordEntryRow` when the changeset is built, then the
//! fields are emptied. The password lives in memory in the changeset (value of `unicodePwd`)
//! until the end of the application, never in the journal nor on the screen.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use adw::prelude::*;
use adw::subclass::prelude::*;
use annuaire_core::actions::ReadObject;
use annuaire_core::cache::Source;
use annuaire_core::changes::{Changeset, Issue, Report};
use annuaire_core::source::Item;
use annuaire_views::account_actions::{
    self as aa, ComputerForm, ContactForm, Destinations, GroupForm, OuForm, PasswordForm,
    RenameForm, UserForm,
};
use gtk::{gio, glib};

use crate::account_views as av;
use crate::feed::Feed;
use crate::writes::{self, Options};

/// What follows a complete report (the protection of a new OU).
pub type After = Rc<dyn Fn(&Report)>;

/// Shows `problem` in the banner; true if there is one (`_erreur`).
fn show_problem(banner: &adw::Banner, problem: Option<&str>) -> bool {
    let text = problem.unwrap_or("");
    banner.set_title(text);
    banner.set_revealed(!text.is_empty());
    !text.is_empty()
}

/// Proposes the changeset built, or shows why it cannot be; the dialog closes once it is
/// entirely applied (`_proposer`).
fn propose_from(
    dialog: &adw::Dialog,
    banner: &adw::Banner,
    built: Result<Changeset, String>,
    after: Option<After>,
) {
    let changeset = match built {
        Ok(c) => c,
        Err(problem) => {
            show_problem(banner, Some(&problem));
            return;
        }
    };
    show_problem(banner, None);
    let weak = dialog.downgrade();
    writes::propose(
        dialog,
        changeset,
        Options {
            finished: Some(Box::new(move |report| {
                if let Some(report) = report.filter(|r| r.issue == Issue::Applied) {
                    if let Some(dialog) = weak.upgrade() {
                        dialog.close();
                    }
                    if let Some(after) = &after {
                        after(report);
                    }
                }
            })),
            ..Options::default()
        },
    );
}

macro_rules! dialog_type {
    ($module:ident, $type:ident, $name:literal, $resource:literal,
     { $($field:ident : $kind:ty),* $(,)? },
     { $($state:ident : $skind:ty),* $(,)? },
     [ $($callback:literal => $handler:expr),* $(,)? ]) => {
        mod $module {
            #[allow(unused_imports)]
            use std::cell::{OnceCell, RefCell};

            use adw::subclass::prelude::*;
            use gtk::glib;

            use crate::scope::TemplateScope;

            #[derive(Default, gtk::CompositeTemplate)]
            #[template(resource = $resource)]
            pub struct $type {
                $(#[template_child] pub $field: TemplateChild<$kind>,)*
                $(pub $state: $skind,)*
            }

            impl std::fmt::Debug for $type {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.debug_struct($name).finish_non_exhaustive()
                }
            }

            #[glib::object_subclass]
            impl ObjectSubclass for $type {
                const NAME: &'static str = $name;
                type Type = super::$type;
                type ParentType = adw::Dialog;

                fn class_init(klass: &mut Self::Class) {
                    klass.bind_template();
                    klass.set_template_scope(&TemplateScope::new::<super::$type>(&[
                        ("cancel", |d, _| {
                            adw::prelude::AdwDialogExt::close(d);
                            None
                        }),
                        $(($callback, $handler),)*
                    ]));
                }

                fn instance_init(obj: &glib::subclass::InitializingObject<Self>) {
                    obj.init_template();
                }
            }

            impl ObjectImpl for $type {}
            impl WidgetImpl for $type {}
            impl AdwDialogImpl for $type {}
        }

        glib::wrapper! {
            pub struct $type(ObjectSubclass<$module::$type>)
                @extends adw::Dialog, gtk::Widget,
                @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget, gtk::ShortcutManager;
        }
    };
}

pub(crate) use dialog_type;

// --- New user ----------------------------------------------------------------------------------

dialog_type!(
    user_imp, UserDialog, "AnnuaireDialogueUtilisateur",
    "/io/github/f3nr1l/Calinda/ui/dialogue-utilisateur.ui",
    {
        message: adw::Banner,
        given_name_entry: adw::EntryRow,
        name_entry: adw::EntryRow,
        full_name_entry: adw::EntryRow,
        identifier_entry: adw::EntryRow,
        upn_entry: adw::EntryRow,
        location_row: adw::ActionRow,
        password_entry: adw::PasswordEntryRow,
        confirmation_entry: adw::PasswordEntryRow,
        change_switch: adw::SwitchRow,
        enable_switch: adw::SwitchRow,
        profile_entry: adw::EntryRow,
        drive_entry: adw::EntryRow,
        home_entry: adw::EntryRow,
    },
    {
        parent: RefCell<String>,
        domain: RefCell<String>,
        // Values proposed while the user did not change them by hand.
        proposed: RefCell<annuaire_views::account_actions::UserProposals>,
    },
    [
        "names_changed" => |d, _| { d.names_changed(); None },
        "identifier_changed" => |d, _| { d.identifier_changed(); None },
        "confirm" => |d, _| { d.confirm(); None },
    ]
);

impl UserDialog {
    pub fn new(parent: &str, domain: &str) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        *imp.parent.borrow_mut() = parent.to_owned();
        *imp.domain.borrow_mut() = domain.to_owned();
        imp.location_row.set_subtitle(&av::parent_label(parent));
        imp.location_row.set_tooltip_text(Some(parent));
        dialog
    }

    /// The rows, as typed.
    fn form(&self) -> UserForm {
        let imp = self.imp();
        let text = |e: &adw::EntryRow| e.text().to_string();
        UserForm {
            given_name: text(&imp.given_name_entry),
            surname: text(&imp.name_entry),
            full_name: text(&imp.full_name_entry),
            identifier: text(&imp.identifier_entry),
            upn: text(&imp.upn_entry),
            password: imp.password_entry.text().to_string(),
            confirmation: imp.confirmation_entry.text().to_string(),
            change_at_next_logon: imp.change_switch.is_active(),
            enable: imp.enable_switch.is_active(),
            profile_path: text(&imp.profile_entry),
            home_drive: text(&imp.drive_entry),
            home_directory: text(&imp.home_entry),
        }
    }

    fn names_changed(&self) {
        let imp = self.imp();
        // The borrow ends before a row is set: setting the logon name calls
        // `identifier_changed`.
        let (full_name, identifier) = imp.proposed.borrow_mut().names_changed(&self.form());
        if let Some(full_name) = full_name {
            imp.full_name_entry.set_text(&full_name);
        }
        if let Some(identifier) = identifier {
            imp.identifier_entry.set_text(&identifier);
        }
    }

    fn identifier_changed(&self) {
        let imp = self.imp();
        let upn = imp
            .proposed
            .borrow_mut()
            .identifier_changed(&self.form(), &imp.domain.borrow());
        if let Some(upn) = upn {
            imp.upn_entry.set_text(&upn);
        }
    }

    fn confirm(&self) {
        let imp = self.imp();
        let form = self.form();
        if show_problem(&imp.message, form.problem().as_deref()) {
            return;
        }
        imp.password_entry.set_text("");
        imp.confirmation_entry.set_text("");
        let creation = match form.creation(&imp.parent.borrow()) {
            Ok(creation) => creation,
            Err(problem) => {
                propose_from(self.upcast_ref(), &imp.message, Err(problem), None);
                return;
            }
        };
        let (Some(step), Some(context)) = (creation.home_folder, writes::context(self)) else {
            propose_from(
                self.upcast_ref(),
                &imp.message,
                Ok(creation.changeset),
                None,
            );
            return;
        };
        // A drive connected to a folder of a share (ADR 0027): the folder created with the
        // account, in the same changeset, if it does not exist.
        let changeset = creation.changeset;
        let connection = context.connection.clone();
        let domain = context.profile.domain.clone();
        let weak = self.downgrade();
        glib::spawn_future_local(async move {
            let planned =
                gio::spawn_blocking(move || step.plan(&connection, &domain, changeset)).await;
            let Some(dialog) = weak.upgrade() else { return };
            if let Ok(planned) = planned {
                propose_from(dialog.upcast_ref(), &dialog.imp().message, planned, None);
            }
        });
    }
}

impl UserDialog {
    /// Trials (ADR 0027): a disabled account named `name`, with its profile, then « Continue ».
    pub fn trial_create(&self, name: &str, drive: &str, home: &str, profile: &str) {
        let imp = self.imp();
        imp.full_name_entry.set_text(name);
        imp.identifier_entry.set_text(name);
        imp.drive_entry.set_text(drive);
        imp.home_entry.set_text(home);
        imp.profile_entry.set_text(profile);
        imp.enable_switch.set_active(false);
        self.confirm();
    }
}

// --- New group ---------------------------------------------------------------------------------

dialog_type!(
    group_imp, GroupDialog, "AnnuaireDialogueGroupe",
    "/io/github/f3nr1l/Calinda/ui/dialogue-groupe.ui",
    {
        message: adw::Banner,
        name_entry: adw::EntryRow,
        identifier_entry: adw::EntryRow,
        description_entry: adw::EntryRow,
        location_row: adw::ActionRow,
        scope_combo: adw::ComboRow,
        security_switch: adw::SwitchRow,
    },
    { parent: RefCell<String>, proposed: RefCell<annuaire_views::account_actions::Proposal> },
    [
        "name_changed" => |d, _| { d.name_changed(); None },
        "confirm" => |d, _| { d.confirm(); None },
    ]
);

impl GroupDialog {
    pub fn new(parent: &str) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        *imp.parent.borrow_mut() = parent.to_owned();
        imp.location_row.set_subtitle(&av::parent_label(parent));
        dialog
    }

    fn form(&self) -> GroupForm {
        let imp = self.imp();
        GroupForm {
            name: imp.name_entry.text().to_string(),
            identifier: imp.identifier_entry.text().to_string(),
            description: imp.description_entry.text().to_string(),
            scope: usize::try_from(imp.scope_combo.selected()).unwrap_or(0),
            security: imp.security_switch.is_active(),
        }
    }

    fn name_changed(&self) {
        let imp = self.imp();
        let proposed = self.form().name_changed(&mut imp.proposed.borrow_mut());
        if let Some(identifier) = proposed {
            imp.identifier_entry.set_text(&identifier);
        }
    }

    fn confirm(&self) {
        let imp = self.imp();
        let built = self.form().changeset(&imp.parent.borrow());
        propose_from(self.upcast_ref(), &imp.message, built, None);
    }
}

// --- New computer (J9.2) ------------------------------------------------------------------------

/// Called with the DN of the new computer and the SID of the joiner, once the computer exists.
pub type AllowJoin = Rc<dyn Fn(&str, annuaire_codecs::Sid)>;

dialog_type!(
    computer_imp, ComputerDialog, "AnnuaireDialogueOrdinateur",
    "/io/github/f3nr1l/Calinda/ui/dialogue-ordinateur.ui",
    {
        message: adw::Banner,
        name_entry: adw::EntryRow,
        identifier_entry: adw::EntryRow,
        description_entry: adw::EntryRow,
        location_row: adw::ActionRow,
        joiner_row: adw::ActionRow,
        pre_windows_switch: adw::SwitchRow,
    },
    {
        parent: RefCell<String>,
        proposed: RefCell<annuaire_views::account_actions::Proposal>,
        source: RefCell<Option<std::sync::Arc<dyn annuaire_core::cache::Source>>>,
        joiner: RefCell<Option<annuaire_views::account_actions::Joiner>>,
        allow_join: RefCell<Option<super::AllowJoin>>,
    },
    [
        "name_changed" => |d, _| { d.name_changed(); None },
        "choose_joiner" => |d, _| { d.choose_joiner(); None },
        "confirm" => |d, _| { d.confirm(); None },
    ]
);

impl ComputerDialog {
    pub fn new(parent: &str, source: Arc<dyn Source>, allow_join: AllowJoin) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        *imp.parent.borrow_mut() = parent.to_owned();
        *imp.source.borrow_mut() = Some(source);
        *imp.allow_join.borrow_mut() = Some(allow_join);
        imp.location_row.set_subtitle(&av::parent_label(parent));
        imp.location_row.set_tooltip_text(Some(parent));
        dialog
    }

    fn form(&self) -> ComputerForm {
        let imp = self.imp();
        ComputerForm {
            name: imp.name_entry.text().to_string(),
            identifier: imp.identifier_entry.text().to_string(),
            description: imp.description_entry.text().to_string(),
            pre_windows_2000: imp.pre_windows_switch.is_active(),
            joiner: imp.joiner.borrow().clone(),
        }
    }

    fn name_changed(&self) {
        let imp = self.imp();
        let proposed = self.form().name_changed(&mut imp.proposed.borrow_mut());
        if let Some(identifier) = proposed {
            imp.identifier_entry.set_text(&identifier);
        }
    }

    /// « Change… »: an account or a group chosen by the dialog of the members, its SID read.
    fn choose_joiner(&self) {
        let Some(source) = self.imp().source.borrow().clone() else {
            return;
        };
        let weak = self.downgrade();
        let reader = source.clone();
        let dialog = crate::members::MembersDialog::new(
            source,
            Box::new(move |view| {
                let (Some(dialog), source) = (weak.upgrade(), reader.clone()) else {
                    return;
                };
                let (dn, name, weak) = (view.dn.clone(), view.title.clone(), dialog.downgrade());
                glib::spawn_future_local(async move {
                    let read =
                        gio::spawn_blocking(move || aa::read_joiner_sid(source.as_ref(), &dn))
                            .await;
                    let Some(dialog) = weak.upgrade() else { return };
                    dialog.joiner_chosen(read.ok().flatten(), &name);
                });
            }),
        );
        dialog.present(Some(self));
    }

    fn joiner_chosen(&self, sid: Option<annuaire_codecs::Sid>, name: &str) {
        let imp = self.imp();
        match aa::joiner(sid, name) {
            Ok(joiner) => {
                show_problem(&imp.message, None);
                imp.joiner_row.set_subtitle(&glib::markup_escape_text(name));
                *imp.joiner.borrow_mut() = Some(joiner);
            }
            Err(problem) => {
                show_problem(&imp.message, Some(&problem));
            }
        }
    }

    fn confirm(&self) {
        let imp = self.imp();
        let form = self.form();
        if show_problem(&imp.message, form.problem().as_deref()) {
            return;
        }
        // What the DC accepts as a default password, read first (off the interface thread).
        let Some(context) = writes::context(self) else {
            return;
        };
        let (connection, weak) = (context.connection.clone(), self.downgrade());
        let domain = context.profile.domain.clone();
        glib::spawn_future_local(async move {
            let rule =
                gio::spawn_blocking(move || ComputerForm::read_rule(&connection, &domain)).await;
            let Some(dialog) = weak.upgrade() else { return };
            match rule {
                Ok(Ok(rule)) => dialog.propose_computer(&form, &rule),
                Ok(Err(problem)) => {
                    show_problem(&dialog.imp().message, Some(&problem));
                }
                Err(_) => {}
            }
        });
    }

    fn propose_computer(&self, form: &ComputerForm, rule: &annuaire_core::computers::PasswordRule) {
        let imp = self.imp();
        // The joiner as it is now, not as it was when the rule was asked.
        let form = ComputerForm {
            joiner: imp.joiner.borrow().clone(),
            ..form.clone()
        };
        let built = form.changeset(&imp.parent.borrow(), rule);
        // The ACEs of the joiner on the descriptor the DC gave the account (as the protection
        // of a new OU): a second preview.
        let after: Option<After> =
            form.joiner
                .zip(imp.allow_join.borrow().clone())
                .map(|(joiner, allow)| -> After {
                    Rc::new(move |report: &Report| {
                        if let Some(dn) = aa::created_dn(report) {
                            allow(dn, joiner.sid);
                        }
                    })
                });
        propose_from(self.upcast_ref(), &imp.message, built, after);
    }
}

impl ComputerDialog {
    /// Trials: the computer `name`, pre-Windows 2000 or not, then « Continue ».
    pub fn trial_create(&self, name: &str, pre_windows_2000: bool) {
        let imp = self.imp();
        imp.name_entry.set_text(name);
        imp.pre_windows_switch.set_active(pre_windows_2000);
        self.confirm();
    }
}

// --- New contact (J9.2) -------------------------------------------------------------------------

dialog_type!(
    contact_imp, ContactDialog, "AnnuaireDialogueContact",
    "/io/github/f3nr1l/Calinda/ui/dialogue-contact.ui",
    {
        message: adw::Banner,
        given_name_entry: adw::EntryRow,
        initials_entry: adw::EntryRow,
        name_entry: adw::EntryRow,
        full_name_entry: adw::EntryRow,
        display_entry: adw::EntryRow,
        location_row: adw::ActionRow,
        mail_entry: adw::EntryRow,
        telephone_entry: adw::EntryRow,
        street_entry: adw::EntryRow,
        postal_code_entry: adw::EntryRow,
        city_entry: adw::EntryRow,
        description_entry: adw::EntryRow,
    },
    {
        parent: RefCell<String>,
        // Values proposed while the user did not change them by hand.
        proposed_full: RefCell<annuaire_views::account_actions::Proposal>,
        proposed_display: RefCell<annuaire_views::account_actions::Proposal>,
    },
    [
        "names_changed" => |d, _| { d.names_changed(); None },
        "full_name_changed" => |d, _| { d.full_name_changed(); None },
        "confirm" => |d, _| { d.confirm(); None },
    ]
);

impl ContactDialog {
    pub fn new(parent: &str) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        *imp.parent.borrow_mut() = parent.to_owned();
        imp.location_row.set_subtitle(&av::parent_label(parent));
        imp.location_row.set_tooltip_text(Some(parent));
        dialog
    }

    fn form(&self) -> ContactForm {
        let imp = self.imp();
        let text = |e: &adw::EntryRow| e.text().to_string();
        ContactForm {
            given_name: text(&imp.given_name_entry),
            initials: text(&imp.initials_entry),
            surname: text(&imp.name_entry),
            full_name: text(&imp.full_name_entry),
            display_name: text(&imp.display_entry),
            mail: text(&imp.mail_entry),
            telephone: text(&imp.telephone_entry),
            street: text(&imp.street_entry),
            postal_code: text(&imp.postal_code_entry),
            city: text(&imp.city_entry),
            description: text(&imp.description_entry),
        }
    }

    fn names_changed(&self) {
        let imp = self.imp();
        // The borrow ends before the row is set: setting it calls `full_name_changed`.
        let full = self
            .form()
            .names_changed(&mut imp.proposed_full.borrow_mut());
        if let Some(full) = full {
            imp.full_name_entry.set_text(&full);
        }
    }

    fn full_name_changed(&self) {
        let imp = self.imp();
        let display = self
            .form()
            .full_name_changed(&mut imp.proposed_display.borrow_mut());
        if let Some(display) = display {
            imp.display_entry.set_text(&display);
        }
    }

    fn confirm(&self) {
        let imp = self.imp();
        let built = self.form().changeset(&imp.parent.borrow());
        propose_from(self.upcast_ref(), &imp.message, built, None);
    }
}

// --- New OU ------------------------------------------------------------------------------------

dialog_type!(
    ou_imp, OuDialog, "AnnuaireDialogueOU",
    "/io/github/f3nr1l/Calinda/ui/dialogue-ou.ui",
    {
        message: adw::Banner,
        name_entry: adw::EntryRow,
        description_entry: adw::EntryRow,
        location_row: adw::ActionRow,
        protect_switch: adw::SwitchRow,
    },
    { parent: RefCell<String>, protect: RefCell<Option<std::rc::Rc<dyn Fn(&str)>>> },
    [ "confirm" => |d, _| { d.confirm(); None } ]
);

impl OuDialog {
    /// `protect`: called with the DN of the new OU once created, if asked.
    pub fn new(parent: &str, protect: Rc<dyn Fn(&str)>) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        *imp.parent.borrow_mut() = parent.to_owned();
        *imp.protect.borrow_mut() = Some(protect);
        imp.location_row.set_subtitle(&av::parent_label(parent));
        dialog
    }

    fn confirm(&self) {
        let imp = self.imp();
        let form = OuForm {
            name: imp.name_entry.text().to_string(),
            description: imp.description_entry.text().to_string(),
            protect: imp.protect_switch.is_active(),
        };
        let built = form.changeset(&imp.parent.borrow());
        let after: Option<After> = form
            .protect
            .then(|| imp.protect.borrow().clone())
            .flatten()
            .map(|protect| -> After {
                Rc::new(move |report: &Report| {
                    if let Some(dn) = aa::created_dn(report) {
                        protect(dn);
                    }
                })
            });
        propose_from(self.upcast_ref(), &imp.message, built, after);
    }
}

// --- Password ----------------------------------------------------------------------------------

dialog_type!(
    password_imp, PasswordDialog, "AnnuaireDialogueMotDePasse",
    "/io/github/f3nr1l/Calinda/ui/dialogue-mot-de-passe.ui",
    {
        message: adw::Banner,
        group: adw::PreferencesGroup,
        password_entry: adw::PasswordEntryRow,
        confirmation_entry: adw::PasswordEntryRow,
        change_switch: adw::SwitchRow,
    },
    { object: RefCell<Option<annuaire_core::actions::ReadObject>> },
    [ "confirm" => |d, _| { d.confirm(); None } ]
);

impl PasswordDialog {
    pub fn new(object: ReadObject, name: &str) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        imp.group.set_title(name);
        *imp.object.borrow_mut() = Some(object);
        dialog
    }

    fn confirm(&self) {
        let imp = self.imp();
        let form = PasswordForm {
            password: imp.password_entry.text().to_string(),
            confirmation: imp.confirmation_entry.text().to_string(),
            change_at_next_logon: imp.change_switch.is_active(),
        };
        if show_problem(&imp.message, form.problem().as_deref()) {
            return;
        }
        imp.password_entry.set_text("");
        imp.confirmation_entry.set_text("");
        let Some(object) = imp.object.borrow().clone() else {
            return;
        };
        propose_from(
            self.upcast_ref(),
            &imp.message,
            form.changeset(&object),
            None,
        );
    }
}

// --- Rename ------------------------------------------------------------------------------------

dialog_type!(
    rename_imp, RenameDialog, "AnnuaireDialogueRenommer",
    "/io/github/f3nr1l/Calinda/ui/dialogue-renommer.ui",
    {
        message: adw::Banner,
        name_entry: adw::EntryRow,
        account_group: adw::PreferencesGroup,
        display_switch: adw::SwitchRow,
        display_entry: adw::EntryRow,
        identifier_switch: adw::SwitchRow,
        identifier_entry: adw::EntryRow,
    },
    { object: RefCell<Option<annuaire_core::actions::ReadObject>>, account: std::cell::Cell<bool> },
    [
        "name_changed" => |d, _| { d.name_changed(); None },
        "confirm" => |d, _| { d.confirm(); None },
    ]
);

impl RenameDialog {
    /// `account`: groups and accounts have a `sAMAccountName`; an OU has neither.
    pub fn new(object: ReadObject, account: bool) -> Self {
        let dialog: Self = glib::Object::new();
        let imp = dialog.imp();
        let form = RenameForm::of(&object, account);
        imp.name_entry.set_text(&form.name);
        imp.display_entry.set_text(&form.display_name);
        imp.identifier_entry.set_text(&form.identifier);
        imp.account_group.set_visible(account);
        imp.account.set(account);
        *imp.object.borrow_mut() = Some(object);
        dialog
    }

    fn form(&self) -> RenameForm {
        let imp = self.imp();
        RenameForm {
            name: imp.name_entry.text().to_string(),
            account: imp.account.get(),
            with_display_name: imp.display_switch.is_active(),
            display_name: imp.display_entry.text().to_string(),
            with_identifier: imp.identifier_switch.is_active(),
            identifier: imp.identifier_entry.text().to_string(),
        }
    }

    fn name_changed(&self) {
        if let Some(display) = self.form().name_changed() {
            self.imp().display_entry.set_text(&display);
        }
    }

    fn confirm(&self) {
        let imp = self.imp();
        let form = self.form();
        if show_problem(&imp.message, form.problem().as_deref()) {
            return;
        }
        let Some(object) = imp.object.borrow().clone() else {
            return;
        };
        propose_from(
            self.upcast_ref(),
            &imp.message,
            form.changeset(&object),
            None,
        );
    }
}

// --- Move --------------------------------------------------------------------------------------

dialog_type!(
    move_imp, MoveDialog, "AnnuaireDialogueDeplacer",
    "/io/github/f3nr1l/Calinda/ui/dialogue-deplacer.ui",
    {
        message: adw::Banner,
        confirm_button: gtk::Button,
        search_entry: adw::EntryRow,
        list: gtk::ListBox,
    },
    {
        source: RefCell<Option<std::sync::Arc<dyn annuaire_core::cache::Source>>>,
        objects: RefCell<Vec<annuaire_core::actions::ReadObject>>,
        results: OnceCell<gtk::gio::ListStore>,
        feed: RefCell<Option<std::rc::Rc<crate::feed::Feed>>>,
    },
    [
        "search_changed" => |d, _| { d.search_changed(); None },
        "selected" => |d, _| { d.chosen(); None },
        "confirm" => |d, _| { d.confirm(); None },
    ]
);

impl MoveDialog {
    /// Destination searched by its name among the OUs and containers (reading by the source).
    pub fn new(source: Arc<dyn Source>, objects: Vec<ReadObject>) -> Self {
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
        imp.confirm_button.set_sensitive(false);
        dialog.set_title(&aa::move_title(&objects));
        *imp.source.borrow_mut() = Some(source);
        *imp.objects.borrow_mut() = objects;
        dialog.search("");
        dialog
    }

    fn search(&self, text: &str) {
        let imp = self.imp();
        if let Some(feed) = imp.feed.take() {
            feed.cancel();
        }
        let Some(source) = imp.source.borrow().clone() else {
            return;
        };
        let filter = aa::destinations_filter(text);
        let found: Rc<RefCell<Destinations>> = Rc::default();
        let (into, weak) = (found.clone(), self.downgrade());
        let feed = Feed::start(
            |notifier| source.search_under(filter, None, notifier).flux,
            move |items: Vec<Item>| {
                let Some(dialog) = weak.upgrade() else { return };
                let sorted = into.borrow_mut().receive(&items);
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
        let imp = self.imp();
        imp.confirm_button
            .set_sensitive(imp.list.selected_row().is_some());
    }

    fn confirm(&self) {
        let imp = self.imp();
        let Some(row) = imp.list.selected_row().and_downcast::<adw::ActionRow>() else {
            return;
        };
        let target = row.subtitle().unwrap_or_default().to_string();
        // The subtitle is escaped markup: the DN is read back from the model instead.
        let position = usize::try_from(row.index()).unwrap_or(0);
        let target = imp
            .results
            .get()
            .and_then(|r| r.item(u32::try_from(position).unwrap_or(0)))
            .and_downcast::<gtk::StringObject>()
            .map_or(target, |s| s.string().to_string());
        let built = match aa::move_to(&imp.objects.borrow(), &target) {
            aa::Built::Changeset(changeset) => Ok(changeset),
            aa::Built::Refused(problem) => Err(problem),
            aa::Built::Nothing | aa::Built::NothingToDo(_) => return,
        };
        propose_from(self.upcast_ref(), &imp.message, built, None);
    }
}
