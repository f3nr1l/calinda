// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The actions on the accounts (`annuaire_views::account_actions`): the forms of creation
//! (user, group, computer, contact, OU), the reset of a password, the renaming, the move, and
//! the actions on a selection (enable, disable, unlock, reset a computer, delete, protect).
//!
//! A form follows the shape of the sheet (`sheet.rs`): an object holds the form of
//! `annuaire-views` and the values it proposes, behind a mutex; every keystroke is given to
//! [`AccountForm::edit`], which answers the other fields to show (the full name and the logon
//! name that follow the names while they are not typed by hand) and what refuses the input
//! now. The interface keeps no rule: it shows what it is told.
//!
//! Whatever is to be written ends as a [`Proposal`] for `Domain::propose`, the door of the
//! writes. What follows a creation (the protection of a new OU, the permissions of the
//! joiner of a new computer) is a [`FollowUp`], given to `Domain::follow` once the creation
//! is written.
//!
//! Passwords: they never stay in a form. They cross once, as bytes, in
//! [`AccountForm::submit`]; the copies of the bridge are overwritten as soon as the changeset
//! is built. The changeset itself holds the encoded password until it is applied, as in the
//! GTK application; the journal never does.

use std::sync::{Arc, Mutex};

use annuaire_core::actions::ReadObject;
use annuaire_core::cache::Source;
use annuaire_core::changes::Changeset;
use annuaire_core::computers;
use annuaire_core::connection::Failure;
use annuaire_core::source::{DirectSource, Item};
use annuaire_views::account_actions::{
    self as aa, Built, ComputerForm, ContactForm, DeleteConfirmation, Destinations, GroupForm,
    Joiner, OuForm, PasswordForm, RenameForm, SelectionActions, UserForm, UserProposals,
};
use annuaire_views::account_views as av;
use annuaire_views::errors;
use annuaire_views::i18n::tr;
use annuaire_views::member_picker::{Picker, PickerEnd};
use annuaire_views::write_flow::WriteContext;

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::sheet::{Candidates, Element};
use crate::writes::{Proposal, WriteMessage};

// --- Records -------------------------------------------------------------------------------

/// What the selection of the table (or the node of the tree) allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct AllowedActions {
    /// Enable and disable: users and computers.
    pub enable: bool,
    /// Unlock: users.
    pub unlock: bool,
    /// Reset the password: one user or computer.
    pub password: bool,
    /// Reset Account: computers.
    pub reset_computers: bool,
    /// Move and delete: anything.
    pub any: bool,
    /// Rename: one object.
    pub rename: bool,
    /// Protect and unprotect: one OU.
    pub protect: bool,
}

impl From<SelectionActions> for AllowedActions {
    fn from(actions: SelectionActions) -> Self {
        Self {
            enable: actions.enable,
            unlock: actions.unlock,
            password: actions.password,
            reset_computers: actions.reset_computers,
            any: actions.any,
            rename: actions.rename,
            protect: actions.protect,
        }
    }
}

/// The objects « File > New » creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum NewObject {
    User,
    Group,
    Computer,
    Contact,
    Ou,
}

/// A text field of a form. Each form uses some of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum FormField {
    GivenName,
    Initials,
    Surname,
    FullName,
    DisplayName,
    /// The `sAMAccountName` (a computer: its pre-Windows 2000 name).
    Identifier,
    Upn,
    /// The name of a group, a computer, an OU; the new name of a renamed object.
    Name,
    DescriptionText,
    Mail,
    Telephone,
    Street,
    PostalCode,
    City,
    ProfilePath,
    HomeDrive,
    HomeDirectory,
}

/// A switch of a form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum FormToggle {
    ChangeAtNextLogon,
    Enable,
    Security,
    PreWindows2000,
    Protect,
    WithDisplayName,
    WithIdentifier,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FieldText {
    pub field: FormField,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ToggleState {
    pub toggle: FormToggle,
    pub on: bool,
}

/// The forms, each with its layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FormKind {
    User,
    Group,
    Computer,
    Contact,
    Ou,
    Password,
    /// The display name and the logon name are shown for an account or a group only: then
    /// `FormShown::texts` has them.
    Rename,
}

/// What a form shows when it opens.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FormShown {
    pub kind: FormKind,
    pub title: String,
    /// The readable location of a creation (« Paris ‹ Labo »), the object of a reset of
    /// password; empty otherwise.
    pub subject: String,
    /// The DN under the location, for a help tag.
    pub subject_dn: String,
    pub texts: Vec<FieldText>,
    pub toggles: Vec<ToggleState>,
    /// The scopes of a new group, in the order of the choice, and the one chosen.
    pub scopes: Vec<String>,
    pub scope: u32,
    /// Who may join a new computer to the domain.
    pub joiner: String,
}

/// What a keystroke or a switch changes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FormAnswer {
    /// The other fields to show with these texts (values proposed).
    pub changed: Vec<FieldText>,
    /// What refuses the input now (the passwords apart).
    pub problem: Option<String>,
}

/// What « Continue » comes to.
#[derive(Debug, uniffi::Enum)]
pub enum FormOutcome {
    /// Nothing is proposed: this text in the banner of the form.
    Problem { text: String },
    /// For `Domain::propose`; once written, the form closes and `follow_up` (if any) goes to
    /// `Domain::follow`.
    Propose {
        proposal: Arc<Proposal>,
        follow_up: Option<Arc<FollowUp>>,
    },
    /// Nothing to propose, nothing to say.
    Nothing,
}

/// A form that needs its object read first, or the alert of the reading.
#[derive(Debug, uniffi::Enum)]
pub enum FormOpened {
    Form {
        form: Arc<AccountForm>,
    },
    Failed {
        message: WriteMessage,
    },
    /// The object is gone: nothing to show.
    Nothing,
}

/// What an action on a selection comes to.
#[derive(Debug, uniffi::Enum)]
pub enum ActionOutcome {
    Propose {
        proposal: Arc<Proposal>,
    },
    /// « Nothing to do », « Action not possible », a reading that failed.
    Alert {
        message: WriteMessage,
    },
    Nothing,
}

/// The actions on a selection that need no form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AccountAction {
    Enable,
    Disable,
    Unlock,
    /// « Reset Account » of the computers.
    ResetComputers,
    /// Once confirmed ([`DeletionQuestion`]).
    Delete,
    /// The first object of the selection, an OU.
    Protect,
    Unprotect,
}

/// The chosen joiner, or why it cannot be.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinerAnswer {
    /// The new text of the row of the joiner.
    pub joiner: Option<String>,
    pub problem: Option<String>,
}

/// A destination of a move.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Destination {
    pub dn: String,
    /// Its readable location.
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DestinationsFound {
    pub destinations: Vec<Destination>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeletionTexts {
    pub title: String,
    pub body: String,
}

// --- Passwords -----------------------------------------------------------------------------

/// The text of password bytes; the bytes are overwritten if they are no UTF-8.
fn secret_text(bytes: Option<Vec<u8>>) -> String {
    match String::from_utf8(bytes.unwrap_or_default()) {
        Ok(text) => text,
        Err(error) => {
            let mut bytes = error.into_bytes();
            bytes.fill(0);
            std::hint::black_box(&bytes);
            String::new()
        }
    }
}

/// Overwrites a password and leaves the string empty.
fn erase(text: &mut String) {
    let mut bytes = std::mem::take(text).into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

// --- Messages ------------------------------------------------------------------------------

fn alert(title: String, text: String, detail: String) -> WriteMessage {
    WriteMessage {
        title,
        text,
        detail,
    }
}

fn failure_message(failure: &Failure, domain: &str) -> WriteMessage {
    let problem = errors::failure_problem(failure, domain);
    alert(aa::not_possible_title(), problem.message, problem.detail)
}

fn outcome(built: Built) -> ActionOutcome {
    match built {
        Built::Nothing => ActionOutcome::Nothing,
        Built::NothingToDo(text) => ActionOutcome::Alert {
            message: alert(aa::nothing_to_do_title(), text, String::new()),
        },
        Built::Changeset(changeset) => ActionOutcome::Propose {
            proposal: Proposal::changeset(changeset),
        },
        Built::Refused(text) => ActionOutcome::Alert {
            message: alert(aa::not_possible_title(), text, String::new()),
        },
    }
}

fn proposed(built: Result<Changeset, String>, follow: Option<Follow>) -> FormOutcome {
    match built {
        Ok(changeset) => FormOutcome::Propose {
            proposal: Proposal::changeset(changeset),
            follow_up: follow.map(|follow| Arc::new(FollowUp { follow })),
        },
        Err(text) => FormOutcome::Problem { text },
    }
}

// --- Follow-ups ----------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Follow {
    /// The protection of the new OU.
    Protect(String),
    /// The permissions of the joiner on the new computer.
    AllowJoin { dn: String, joiner: Joiner },
}

/// What is proposed once a creation is written: a second preview.
#[derive(Debug, uniffi::Object)]
pub struct FollowUp {
    follow: Follow,
}

// --- Forms ---------------------------------------------------------------------------------

#[derive(Debug)]
enum State {
    User {
        form: UserForm,
        proposals: UserProposals,
        parent: String,
    },
    Group {
        form: GroupForm,
        proposal: aa::Proposal,
        parent: String,
    },
    Computer {
        form: ComputerForm,
        proposal: aa::Proposal,
        parent: String,
    },
    Contact {
        form: ContactForm,
        full: aa::Proposal,
        display: aa::Proposal,
        parent: String,
    },
    Ou {
        form: OuForm,
        parent: String,
    },
    Password {
        form: PasswordForm,
        object: ReadObject,
        name: String,
    },
    Rename {
        form: RenameForm,
        object: ReadObject,
    },
}

/// The search of the joiner of a new computer.
#[derive(Debug, Default)]
struct Searching {
    picker: Picker,
    generation: u64,
}

/// A form of the actions on the accounts. The passwords are not part of it: they cross at
/// « Continue » only.
#[derive(uniffi::Object)]
pub struct AccountForm {
    state: Mutex<State>,
    searching: Mutex<Searching>,
    domain: String,
    write: Arc<WriteContext>,
    source: Arc<DirectSource>,
}

impl std::fmt::Debug for AccountForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The state holds no password, but nothing typed is printed either.
        f.debug_struct("AccountForm")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

fn text(field: FormField, text: &str) -> FieldText {
    FieldText {
        field,
        text: text.to_owned(),
    }
}

fn toggle(toggle: FormToggle, on: bool) -> ToggleState {
    ToggleState { toggle, on }
}

impl State {
    /// A form of creation, with the switches as the dialogs of the GTK application open.
    fn creation(object: NewObject, parent: &str) -> Self {
        let parent = parent.to_owned();
        match object {
            NewObject::User => Self::User {
                form: UserForm {
                    change_at_next_logon: true,
                    enable: true,
                    ..UserForm::default()
                },
                proposals: UserProposals::default(),
                parent,
            },
            NewObject::Group => Self::Group {
                form: GroupForm {
                    security: true,
                    ..GroupForm::default()
                },
                proposal: aa::Proposal::default(),
                parent,
            },
            NewObject::Computer => Self::Computer {
                form: ComputerForm::default(),
                proposal: aa::Proposal::default(),
                parent,
            },
            NewObject::Contact => Self::Contact {
                form: ContactForm::default(),
                full: aa::Proposal::default(),
                display: aa::Proposal::default(),
                parent,
            },
            NewObject::Ou => Self::Ou {
                form: OuForm {
                    protect: true,
                    ..OuForm::default()
                },
                parent,
            },
        }
    }

    fn shown(&self) -> FormShown {
        let location = |parent: &str| (av::parent_label(parent), parent.to_owned());
        let mut shown = FormShown {
            kind: self.kind(),
            title: String::new(),
            subject: String::new(),
            subject_dn: String::new(),
            texts: Vec::new(),
            toggles: Vec::new(),
            scopes: Vec::new(),
            scope: 0,
            joiner: String::new(),
        };
        match self {
            Self::User { form, parent, .. } => {
                shown.title = tr("New User");
                (shown.subject, shown.subject_dn) = location(parent);
                shown.toggles = vec![
                    toggle(FormToggle::ChangeAtNextLogon, form.change_at_next_logon),
                    toggle(FormToggle::Enable, form.enable),
                ];
            }
            Self::Group { form, parent, .. } => {
                shown.title = tr("New Group");
                (shown.subject, shown.subject_dn) = location(parent);
                shown.toggles = vec![toggle(FormToggle::Security, form.security)];
                shown.scopes = aa::scope_labels();
                shown.scope = u32::try_from(form.scope).unwrap_or(0);
            }
            Self::Computer { form, parent, .. } => {
                shown.title = tr("New Computer");
                (shown.subject, shown.subject_dn) = location(parent);
                shown.toggles = vec![toggle(FormToggle::PreWindows2000, form.pre_windows_2000)];
                shown.joiner = form
                    .joiner
                    .as_ref()
                    .map_or_else(|| tr("Domain Admins (default)"), |j| j.name.clone());
            }
            Self::Contact { parent, .. } => {
                shown.title = tr("New Contact");
                (shown.subject, shown.subject_dn) = location(parent);
            }
            Self::Ou { form, parent } => {
                shown.title = tr("New Organizational Unit");
                (shown.subject, shown.subject_dn) = location(parent);
                shown.toggles = vec![toggle(FormToggle::Protect, form.protect)];
            }
            Self::Password { form, name, object } => {
                shown.title = tr("Reset Password");
                shown.subject = name.clone();
                shown.subject_dn = object.dn.clone();
                shown.toggles = vec![toggle(
                    FormToggle::ChangeAtNextLogon,
                    form.change_at_next_logon,
                )];
            }
            Self::Rename { form, object } => {
                shown.title = tr("Rename");
                shown.subject_dn = object.dn.clone();
                shown.texts = vec![text(FormField::Name, &form.name)];
                if form.account {
                    shown
                        .texts
                        .push(text(FormField::DisplayName, &form.display_name));
                    shown
                        .texts
                        .push(text(FormField::Identifier, &form.identifier));
                    shown.toggles = vec![
                        toggle(FormToggle::WithDisplayName, form.with_display_name),
                        toggle(FormToggle::WithIdentifier, form.with_identifier),
                    ];
                }
            }
        }
        shown
    }

    fn kind(&self) -> FormKind {
        match self {
            Self::User { .. } => FormKind::User,
            Self::Group { .. } => FormKind::Group,
            Self::Computer { .. } => FormKind::Computer,
            Self::Contact { .. } => FormKind::Contact,
            Self::Ou { .. } => FormKind::Ou,
            Self::Password { .. } => FormKind::Password,
            Self::Rename { .. } => FormKind::Rename,
        }
    }

    /// What refuses the input, the passwords apart.
    fn problem(&self) -> Option<String> {
        match self {
            Self::User { form, .. } => form.input_problem(),
            Self::Group { form, .. } => form.problem(),
            Self::Computer { form, .. } => form.problem(),
            Self::Contact { form, .. } => form.problem(),
            Self::Ou { form, .. } => form.problem(),
            Self::Password { .. } => None,
            Self::Rename { form, .. } => form.problem(),
        }
    }

    /// `field` now reads `value`: the fields that follow it, as the dialogs of the GTK
    /// application set them. Nothing here is called back by what it sets.
    fn edit(&mut self, field: FormField, value: String, domain: &str) -> Vec<FieldText> {
        let mut changed = Vec::new();
        match self {
            Self::User {
                form, proposals, ..
            } => {
                match field {
                    FormField::GivenName => form.given_name = value,
                    FormField::Surname => form.surname = value,
                    FormField::FullName => form.full_name = value,
                    FormField::Identifier => form.identifier = value,
                    FormField::Upn => form.upn = value,
                    FormField::ProfilePath => form.profile_path = value,
                    FormField::HomeDrive => form.home_drive = value,
                    FormField::HomeDirectory => form.home_directory = value,
                    _ => {}
                }
                let mut identifier_changed = field == FormField::Identifier;
                if matches!(field, FormField::GivenName | FormField::Surname) {
                    let (full_name, identifier) = proposals.names_changed(form);
                    if let Some(full_name) = full_name {
                        changed.push(text(FormField::FullName, &full_name));
                        form.full_name = full_name;
                    }
                    if let Some(identifier) = identifier {
                        changed.push(text(FormField::Identifier, &identifier));
                        form.identifier = identifier;
                        identifier_changed = true;
                    }
                }
                if identifier_changed && let Some(upn) = proposals.identifier_changed(form, domain)
                {
                    changed.push(text(FormField::Upn, &upn));
                    form.upn = upn;
                }
            }
            Self::Group { form, proposal, .. } => match field {
                FormField::Name => {
                    form.name = value;
                    if let Some(identifier) = form.name_changed(proposal) {
                        changed.push(text(FormField::Identifier, &identifier));
                        form.identifier = identifier;
                    }
                }
                FormField::Identifier => form.identifier = value,
                FormField::DescriptionText => form.description = value,
                _ => {}
            },
            Self::Computer { form, proposal, .. } => match field {
                FormField::Name => {
                    form.name = value;
                    if let Some(identifier) = form.name_changed(proposal) {
                        changed.push(text(FormField::Identifier, &identifier));
                        form.identifier = identifier;
                    }
                }
                FormField::Identifier => form.identifier = value,
                FormField::DescriptionText => form.description = value,
                _ => {}
            },
            Self::Contact {
                form,
                full,
                display,
                ..
            } => {
                match field {
                    FormField::GivenName => form.given_name = value,
                    FormField::Initials => form.initials = value,
                    FormField::Surname => form.surname = value,
                    FormField::FullName => form.full_name = value,
                    FormField::DisplayName => form.display_name = value,
                    FormField::Mail => form.mail = value,
                    FormField::Telephone => form.telephone = value,
                    FormField::Street => form.street = value,
                    FormField::PostalCode => form.postal_code = value,
                    FormField::City => form.city = value,
                    FormField::DescriptionText => form.description = value,
                    _ => {}
                }
                let mut full_name_changed = field == FormField::FullName;
                if matches!(field, FormField::GivenName | FormField::Surname)
                    && let Some(full_name) = form.names_changed(full)
                {
                    changed.push(text(FormField::FullName, &full_name));
                    form.full_name = full_name;
                    full_name_changed = true;
                }
                if full_name_changed && let Some(shown) = form.full_name_changed(display) {
                    changed.push(text(FormField::DisplayName, &shown));
                    form.display_name = shown;
                }
            }
            Self::Ou { form, .. } => match field {
                FormField::Name => form.name = value,
                FormField::DescriptionText => form.description = value,
                _ => {}
            },
            Self::Password { .. } => {}
            Self::Rename { form, .. } => match field {
                FormField::Name => {
                    form.name = value;
                    if let Some(shown) = form.name_changed() {
                        changed.push(text(FormField::DisplayName, &shown));
                        form.display_name = shown;
                    }
                }
                FormField::DisplayName => form.display_name = value,
                FormField::Identifier => form.identifier = value,
                _ => {}
            },
        }
        changed
    }

    fn set_toggle(&mut self, which: FormToggle, on: bool) {
        match (self, which) {
            (Self::User { form, .. }, FormToggle::ChangeAtNextLogon) => {
                form.change_at_next_logon = on;
            }
            (Self::User { form, .. }, FormToggle::Enable) => form.enable = on,
            (Self::Password { form, .. }, FormToggle::ChangeAtNextLogon) => {
                form.change_at_next_logon = on;
            }
            (Self::Group { form, .. }, FormToggle::Security) => form.security = on,
            (Self::Computer { form, .. }, FormToggle::PreWindows2000) => {
                form.pre_windows_2000 = on;
            }
            (Self::Ou { form, .. }, FormToggle::Protect) => form.protect = on,
            (Self::Rename { form, .. }, FormToggle::WithDisplayName) => {
                form.with_display_name = on;
            }
            (Self::Rename { form, .. }, FormToggle::WithIdentifier) => form.with_identifier = on,
            _ => {}
        }
    }
}

impl AccountForm {
    fn new(state: State, domain: &Domain) -> Arc<Self> {
        Self::with(
            state,
            &domain.profile.domain,
            domain.write.clone(),
            domain.source.clone(),
        )
    }

    fn with(
        state: State,
        domain: &str,
        write: Arc<WriteContext>,
        source: Arc<DirectSource>,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(state),
            searching: Mutex::new(Searching::default()),
            domain: domain.to_owned(),
            write,
            source,
        })
    }

    /// « Continue » of a new user: the passwords checked, the changeset built, the copies of
    /// the passwords overwritten; then the home folder planned on the DC if a drive is
    /// connected to a folder of a share (ADR 0027).
    async fn submit_user(
        &self,
        mut form: UserForm,
        parent: String,
        password: String,
        confirmation: String,
    ) -> FormOutcome {
        form.password = password;
        form.confirmation = confirmation;
        let problem = form.problem();
        let creation = problem.is_none().then(|| form.creation(&parent));
        erase(&mut form.password);
        erase(&mut form.confirmation);
        if let Some(text) = problem {
            return FormOutcome::Problem { text };
        }
        let creation = match creation {
            Some(Ok(creation)) => creation,
            Some(Err(text)) => return FormOutcome::Problem { text },
            None => return FormOutcome::Nothing,
        };
        let Some(step) = creation.home_folder else {
            return proposed(Ok(creation.changeset), None);
        };
        let connection = self.write.connection.clone();
        let domain = self.domain.clone();
        let changeset = creation.changeset;
        let planned = blocking("calinda home folder", move || {
            step.plan(&connection, &domain, changeset)
        })
        .await;
        proposed(planned, None)
    }

    /// « Continue » of a new computer: what the DC accepts as a default password is read
    /// first.
    async fn submit_computer(&self, form: ComputerForm, parent: String) -> FormOutcome {
        if let Some(text) = form.problem() {
            return FormOutcome::Problem { text };
        }
        let connection = self.write.connection.clone();
        let domain = self.domain.clone();
        let rule = blocking("calinda password rule", move || {
            ComputerForm::read_rule(&connection, &domain)
        })
        .await;
        let rule = match rule {
            Ok(rule) => rule,
            Err(text) => return FormOutcome::Problem { text },
        };
        // The joiner as it is now, not as it was when the rule was asked.
        let joiner = match &*lock(&self.state) {
            State::Computer { form, .. } => form.joiner.clone(),
            _ => None,
        };
        let form = ComputerForm { joiner, ..form };
        let built = form.changeset(&parent, &rule);
        let follow = match (&built, form.joiner) {
            (Ok(changeset), Some(joiner)) => {
                aa::created_dn_in(changeset).map(|dn| Follow::AllowJoin {
                    dn: dn.to_owned(),
                    joiner,
                })
            }
            _ => None,
        };
        proposed(built, follow)
    }
}

#[uniffi::export]
impl AccountForm {
    /// What the form shows when it opens.
    pub fn shown(&self) -> FormShown {
        lock(&self.state).shown()
    }

    /// What refuses the input now, the passwords apart.
    pub fn problem(&self) -> Option<String> {
        lock(&self.state).problem()
    }

    /// The field `field` was typed: the fields that follow it.
    pub fn edit(&self, field: FormField, text: String) -> FormAnswer {
        let mut state = lock(&self.state);
        let changed = state.edit(field, text, &self.domain);
        FormAnswer {
            changed,
            problem: state.problem(),
        }
    }

    pub fn set_toggle(&self, toggle: FormToggle, on: bool) -> FormAnswer {
        let mut state = lock(&self.state);
        state.set_toggle(toggle, on);
        FormAnswer {
            changed: Vec::new(),
            problem: state.problem(),
        }
    }

    /// The scope of a new group, by its rank in `FormShown::scopes`.
    pub fn set_scope(&self, index: u32) {
        if let State::Group { form, .. } = &mut *lock(&self.state) {
            form.scope = usize::try_from(index).unwrap_or(0);
        }
    }

    /// « Continue ». `password` and `confirmation` (UTF-8), for a new user and a reset of
    /// password, cross here only; the interface empties its fields and overwrites its bytes
    /// once the call is made, whatever it answers. The DC may be read first (the rule of the
    /// passwords of a computer, the home folder of a user).
    pub async fn submit(
        &self,
        password: Option<Vec<u8>>,
        confirmation: Option<Vec<u8>>,
    ) -> FormOutcome {
        let mut password = secret_text(password);
        let mut confirmation = secret_text(confirmation);
        let state = lock(&self.state).clone_without_secrets();
        let outcome = match state {
            State::User { form, parent, .. } => {
                let (password, confirmation) = (
                    std::mem::take(&mut password),
                    std::mem::take(&mut confirmation),
                );
                return self.submit_user(form, parent, password, confirmation).await;
            }
            State::Password {
                mut form, object, ..
            } => {
                form.password = std::mem::take(&mut password);
                form.confirmation = std::mem::take(&mut confirmation);
                let built = match form.problem() {
                    Some(text) => Err(text),
                    None => form.changeset(&object),
                };
                erase(&mut form.password);
                erase(&mut form.confirmation);
                proposed(built, None)
            }
            State::Computer { form, parent, .. } => {
                return self.submit_computer(form, parent).await;
            }
            State::Group { form, parent, .. } => proposed(form.changeset(&parent), None),
            State::Contact { form, parent, .. } => proposed(form.changeset(&parent), None),
            State::Ou { form, parent } => {
                let built = form.changeset(&parent);
                let follow = match &built {
                    Ok(changeset) if form.protect => {
                        aa::created_dn_in(changeset).map(|dn| Follow::Protect(dn.to_owned()))
                    }
                    _ => None,
                };
                proposed(built, follow)
            }
            State::Rename { form, object } => match form.problem() {
                Some(text) => FormOutcome::Problem { text },
                None => proposed(form.changeset(&object), None),
            },
        };
        erase(&mut password);
        erase(&mut confirmation);
        outcome
    }

    /// Searches the accounts and groups that may join a new computer; None if another
    /// search started meanwhile.
    pub async fn find_joiners(&self, text: String) -> Option<Candidates> {
        let (filter, generation) = {
            let mut searching = lock(&self.searching);
            searching.generation += 1;
            (searching.picker.begin(&text), searching.generation)
        };
        let Some(filter) = filter else {
            return Some(Candidates {
                results: Vec::new(),
                empty: None,
                count: String::new(),
                error: None,
            });
        };
        let source = self.source.clone();
        let domain = self.domain.clone();
        let (items, error) = blocking("calinda joiners", move || {
            read_all(&source, filter, &domain, usize::MAX)
        })
        .await;
        let mut searching = lock(&self.searching);
        if searching.generation != generation {
            return None;
        }
        let results = searching
            .picker
            .receive(&items)
            .iter()
            .map(Element::from)
            .collect();
        let (empty, error) = match searching.picker.finish(error) {
            PickerEnd::Empty(title) => (Some(title), None),
            PickerEnd::Failed(message) => (None, Some(message)),
            PickerEnd::Done => (None, None),
        };
        Some(Candidates {
            results,
            empty,
            count: searching.picker.count().text,
            error,
        })
    }

    /// A result of the last search chosen as the joiner of the new computer: its SID is read.
    pub async fn choose_joiner(&self, dn: String) -> JoinerAnswer {
        let Some(view) = lock(&self.searching).picker.choose(&dn) else {
            return JoinerAnswer {
                joiner: None,
                problem: None,
            };
        };
        let source = self.source.clone();
        let sid = blocking("calinda joiner", move || {
            aa::read_joiner_sid(&*source as &dyn Source, &dn)
        })
        .await;
        match aa::joiner(sid, &view.title) {
            Ok(joiner) => {
                let name = joiner.name.clone();
                if let State::Computer { form, .. } = &mut *lock(&self.state) {
                    form.joiner = Some(joiner);
                }
                JoinerAnswer {
                    joiner: Some(name),
                    problem: None,
                }
            }
            Err(problem) => JoinerAnswer {
                joiner: None,
                problem: Some(problem),
            },
        }
    }

    /// The form closes: the search of a joiner stops.
    pub fn close(&self) {
        lock(&self.searching).picker.stop();
    }
}

impl State {
    /// A copy to build from without holding the lock. No form holds a password: the copy
    /// holds none either.
    fn clone_without_secrets(&self) -> Self {
        match self {
            Self::User {
                form,
                proposals,
                parent,
            } => Self::User {
                form: form.clone(),
                proposals: proposals.clone(),
                parent: parent.clone(),
            },
            Self::Group {
                form,
                proposal,
                parent,
            } => Self::Group {
                form: form.clone(),
                proposal: proposal.clone(),
                parent: parent.clone(),
            },
            Self::Computer {
                form,
                proposal,
                parent,
            } => Self::Computer {
                form: form.clone(),
                proposal: proposal.clone(),
                parent: parent.clone(),
            },
            Self::Contact {
                form,
                full,
                display,
                parent,
            } => Self::Contact {
                form: form.clone(),
                full: full.clone(),
                display: display.clone(),
                parent: parent.clone(),
            },
            Self::Ou { form, parent } => Self::Ou {
                form: form.clone(),
                parent: parent.clone(),
            },
            Self::Password { form, object, name } => Self::Password {
                form: form.clone(),
                object: object.clone(),
                name: name.clone(),
            },
            Self::Rename { form, object } => Self::Rename {
                form: form.clone(),
                object: object.clone(),
            },
        }
    }
}

/// Every page of a search, `limit` objects at most; the message of the error that ended it.
fn read_all(
    source: &DirectSource,
    filter: String,
    domain: &str,
    limit: usize,
) -> (Vec<Item>, Option<String>) {
    let flux = source.search_under(filter, None, Box::new(|| {}));
    let mut items: Vec<Item> = Vec::new();
    while let Some(page) = flux.next_page() {
        match page {
            Ok(page) => items.extend(page),
            Err(error) => return (items, Some(errors::search_problem(&error, domain).message)),
        }
        if items.len() >= limit {
            break;
        }
    }
    (items, None)
}

// --- Move ----------------------------------------------------------------------------------

/// The dialog « Move »: the objects read, the destination searched by its name.
#[derive(Debug, uniffi::Object)]
pub struct MoveDialog {
    objects: Vec<ReadObject>,
    /// Counts the searches: an answer overtaken by a newer search is dropped.
    generation: Mutex<u64>,
    domain: String,
    source: Arc<DirectSource>,
}

#[derive(Debug, uniffi::Enum)]
pub enum MoveOpened {
    Dialog { dialog: Arc<MoveDialog> },
    Failed { message: WriteMessage },
    Nothing,
}

#[uniffi::export]
impl MoveDialog {
    pub fn title(&self) -> String {
        aa::move_title(&self.objects)
    }

    /// The OUs, and with a text the OUs and containers whose name starts with it, sorted by
    /// their location; None if another search started meanwhile.
    pub async fn search(&self, text: String) -> Option<DestinationsFound> {
        let generation = {
            let mut generation = lock(&self.generation);
            *generation += 1;
            *generation
        };
        let filter = aa::destinations_filter(text.trim());
        let source = self.source.clone();
        let domain = self.domain.clone();
        let (items, error) = blocking("calinda destinations", move || {
            read_all(&source, filter, &domain, aa::MOVE_RESULTS)
        })
        .await;
        if *lock(&self.generation) != generation {
            return None;
        }
        let destinations = Destinations::default()
            .receive(&items)
            .into_iter()
            .map(|dn| Destination {
                label: av::parent_label(&dn),
                dn,
            })
            .collect();
        Some(DestinationsFound {
            destinations,
            error,
        })
    }

    /// « Continue » with the destination `target`.
    pub fn choose(&self, target: String) -> FormOutcome {
        match aa::move_to(&self.objects, &target) {
            Built::Changeset(changeset) => proposed(Ok(changeset), None),
            Built::Refused(text) => FormOutcome::Problem { text },
            Built::Nothing | Built::NothingToDo(_) => FormOutcome::Nothing,
        }
    }
}

// --- Deletion ------------------------------------------------------------------------------

/// The reinforced confirmation of a deletion: « Delete » is enabled once the name (or the
/// number of objects) is typed.
#[derive(Debug, uniffi::Object)]
pub struct DeletionQuestion {
    confirmation: DeleteConfirmation,
}

#[uniffi::export]
impl DeletionQuestion {
    pub fn texts(&self) -> DeletionTexts {
        DeletionTexts {
            title: self.confirmation.title.clone(),
            body: self.confirmation.body.clone(),
        }
    }

    pub fn confirmed(&self, typed: String) -> bool {
        self.confirmation.confirmed(&typed)
    }
}

/// The question to ask before deleting the objects of these names, in the order of the
/// selection.
#[uniffi::export]
pub fn deletion_question(names: Vec<String>) -> Arc<DeletionQuestion> {
    Arc::new(DeletionQuestion {
        confirmation: DeleteConfirmation::of(&names),
    })
}

// --- On the domain -------------------------------------------------------------------------

/// The objects of an action, read on the write connection, or the alert of the reading
/// (blocking).
fn read(
    context: &WriteContext,
    dns: &[String],
    descriptors: bool,
) -> Result<Vec<ReadObject>, WriteMessage> {
    aa::read_for_action(&context.connection, dns, descriptors)
        .map_err(|failure| failure_message(&failure, &context.profile.domain))
}

/// An action on a selection, from the reading to what it builds (blocking).
fn act(context: &WriteContext, action: AccountAction, dns: Vec<String>) -> ActionOutcome {
    let first = || dns.first().cloned().into_iter().collect::<Vec<_>>();
    let (dns, descriptors) = match action {
        AccountAction::Protect => match dns.first() {
            Some(dn) => (aa::protect_targets(dn), true),
            None => (Vec::new(), true),
        },
        AccountAction::Unprotect => (first(), true),
        _ => (dns.clone(), false),
    };
    if dns.is_empty() {
        return ActionOutcome::Nothing;
    }
    let rule = if action == AccountAction::ResetComputers {
        match computers::read_rule(&context.connection) {
            Ok(rule) => Some(rule),
            Err(failure) => {
                return ActionOutcome::Alert {
                    message: failure_message(&failure, &context.profile.domain),
                };
            }
        }
    } else {
        None
    };
    let objects = match read(context, &dns, descriptors) {
        Ok(objects) => objects,
        Err(message) => return ActionOutcome::Alert { message },
    };
    let proposed = outcome(match (action, rule) {
        (AccountAction::Enable, _) => aa::enable(&objects, true),
        (AccountAction::Disable, _) => aa::enable(&objects, false),
        (AccountAction::Unlock, _) => aa::unlock(&objects),
        (AccountAction::ResetComputers, Some(rule)) => aa::reset_computers(&objects, &rule),
        (AccountAction::ResetComputers, None) => Built::Nothing,
        (AccountAction::Delete, _) => aa::delete(&objects),
        (AccountAction::Protect, _) => aa::protect(&objects),
        (AccountAction::Unprotect, _) => aa::unprotect(&objects),
    });
    // A deletion: its preview says so.
    match proposed {
        ActionOutcome::Propose { proposal } if action == AccountAction::Delete => {
            ActionOutcome::Propose {
                proposal: proposal.as_destructive(),
            }
        }
        other => other,
    }
}

#[uniffi::export]
impl Domain {
    /// What a selection allows, from the kinds of its rows (`Row::kind_name`,
    /// `Node::kind_name`).
    pub fn allowed_actions(&self, kinds: Vec<String>) -> AllowedActions {
        SelectionActions::of(&kinds, true).into()
    }

    /// The form of « File > New » for an object under `parent`.
    pub fn new_form(&self, object: NewObject, parent: String) -> Arc<AccountForm> {
        AccountForm::new(State::creation(object, &parent), self)
    }

    /// « Reset Password » of the account `dn`, named `name` in the form: the account is read
    /// first.
    pub async fn password_form(&self, dn: String, name: String) -> FormOpened {
        let context = self.write.clone();
        let read = blocking("calinda read", move || read(&context, &[dn], false)).await;
        match read.map(|objects| objects.into_iter().next()) {
            Ok(Some(object)) => FormOpened::Form {
                form: AccountForm::new(
                    State::Password {
                        form: PasswordForm {
                            change_at_next_logon: true,
                            ..PasswordForm::default()
                        },
                        object,
                        name,
                    },
                    self,
                ),
            },
            Ok(None) => FormOpened::Nothing,
            Err(message) => FormOpened::Failed { message },
        }
    }

    /// « Rename » of the object `dn` of the kind `kind_name`: the object is read first.
    pub async fn rename_form(&self, dn: String, kind_name: String) -> FormOpened {
        let context = self.write.clone();
        let read = blocking("calinda read", move || read(&context, &[dn], false)).await;
        match read.map(|objects| objects.into_iter().next()) {
            Ok(Some(object)) => {
                let mut form = RenameForm::of(&object, aa::renamed_as_account(&kind_name));
                // As the dialog of the GTK application opens: the display name follows.
                form.with_display_name = true;
                FormOpened::Form {
                    form: AccountForm::new(State::Rename { form, object }, self),
                }
            }
            Ok(None) => FormOpened::Nothing,
            Err(message) => FormOpened::Failed { message },
        }
    }

    /// « Move » of the objects `dns`: they are read first.
    pub async fn move_dialog(&self, dns: Vec<String>) -> MoveOpened {
        let context = self.write.clone();
        let read = blocking("calinda read", move || read(&context, &dns, false)).await;
        match read {
            Ok(objects) if objects.is_empty() => MoveOpened::Nothing,
            Ok(objects) => MoveOpened::Dialog {
                dialog: Arc::new(MoveDialog {
                    objects,
                    generation: Mutex::new(0),
                    domain: self.profile.domain.clone(),
                    source: self.source.clone(),
                }),
            },
            Err(message) => MoveOpened::Failed { message },
        }
    }

    /// An action on the objects `dns`: they are read on the write DC (their descriptors for
    /// the protection), then the changeset is built.
    pub async fn act(&self, action: AccountAction, dns: Vec<String>) -> ActionOutcome {
        let context = self.write.clone();
        blocking("calinda action", move || act(&context, action, dns)).await
    }

    /// What follows a creation written: the protection of the new OU, the permissions of the
    /// joiner on the new computer.
    pub async fn follow(&self, follow_up: Arc<FollowUp>) -> ActionOutcome {
        let context = self.write.clone();
        let follow = follow_up.follow.clone();
        blocking("calinda follow-up", move || match follow {
            Follow::Protect(dn) => act(&context, AccountAction::Protect, vec![dn]),
            Follow::AllowJoin { dn, joiner } => match read(&context, &[dn], true) {
                Ok(objects) => outcome(aa::allow_join(&objects, &joiner.sid)),
                Err(message) => ActionOutcome::Alert { message },
            },
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::journal::Journal;
    use annuaire_core::model::Kind;
    use annuaire_core::profile::Profile;

    use super::*;
    use crate::blocking::tests::wait;

    fn form(object: NewObject, parent: &str) -> Arc<AccountForm> {
        let mut profile = Profile::new("lab.test");
        profile.read_only = false;
        // Nothing here opens the connection nor writes the journal.
        let write = Arc::new(WriteContext {
            connection: Arc::new(annuaire_core::source::pdc_connection(&profile)),
            journal: Arc::new(Journal::new(
                Some(std::env::temp_dir().join("calinda-bridge-never-written.jsonl")),
                annuaire_core::journal::MAX_SIZE,
                annuaire_core::journal::ARCHIVES,
            )),
            profile: profile.clone(),
        });
        let source = Arc::new(DirectSource::new(profile));
        AccountForm::with(State::creation(object, parent), "lab.test", write, source)
    }

    fn changed(answer: &FormAnswer) -> Vec<(FormField, &str)> {
        answer
            .changed
            .iter()
            .map(|c| (c.field, c.text.as_str()))
            .collect()
    }

    #[test]
    fn a_new_user_proposes_until_typed_by_hand() {
        let user = form(NewObject::User, "OU=Paris,OU=Labo,DC=lab,DC=test");
        let shown = user.shown();
        assert_eq!(shown.title, "New User");
        assert_eq!(shown.subject, "Paris ‹ Labo");
        assert!(shown.toggles.iter().all(|t| t.on));
        let answer = user.edit(FormField::GivenName, "Léa".into());
        assert_eq!(
            changed(&answer),
            [
                (FormField::FullName, "Léa"),
                (FormField::Identifier, "lea"),
                (FormField::Upn, "lea@lab.test"),
            ]
        );
        assert_eq!(answer.problem, None);
        // The full name typed by hand stays; the logon name still follows.
        user.edit(FormField::FullName, "Léa H.".into());
        let answer = user.edit(FormField::Surname, "Hervé".into());
        assert_eq!(
            changed(&answer),
            [
                (FormField::Identifier, "lea.herve"),
                (FormField::Upn, "lea.herve@lab.test"),
            ]
        );
        let answer = user.edit(FormField::Identifier, String::new());
        assert_eq!(changed(&answer), [(FormField::Upn, "")]);
        assert_eq!(
            answer.problem.as_deref(),
            Some("The logon name is required.")
        );
    }

    #[test]
    fn the_passwords_of_a_new_user() {
        let user = form(NewObject::User, "DC=lab,DC=test");
        user.edit(FormField::GivenName, "Léa".into());
        let outcome = wait(user.submit(None, None));
        assert!(matches!(
            outcome,
            FormOutcome::Problem { text } if text == "An enabled account requires an initial password."
        ));
        let outcome = wait(user.submit(Some(b"Secret-1".to_vec()), Some(b"Secret-2".to_vec())));
        assert!(matches!(
            outcome,
            FormOutcome::Problem { text } if text == "The two passwords differ."
        ));
        let outcome = wait(user.submit(Some(b"Secret-1".to_vec()), Some(b"Secret-1".to_vec())));
        assert!(matches!(
            outcome,
            FormOutcome::Propose {
                follow_up: None,
                ..
            }
        ));
        // A disabled account needs none.
        user.set_toggle(FormToggle::Enable, false);
        assert!(matches!(
            wait(user.submit(None, None)),
            FormOutcome::Propose { .. }
        ));
    }

    #[test]
    fn group_contact_and_ou() {
        let group = form(NewObject::Group, "DC=lab,DC=test");
        assert_eq!(
            group.shown().scopes,
            ["Global", "Domain local", "Universal"]
        );
        let answer = group.edit(FormField::Name, " Compta ".into());
        assert_eq!(changed(&answer), [(FormField::Identifier, "Compta")]);
        group.set_scope(2);
        assert!(matches!(
            wait(group.submit(None, None)),
            FormOutcome::Propose { .. }
        ));
        group.edit(FormField::Identifier, "Compta/Paris".into());
        assert!(group.problem().is_some());

        let contact = form(NewObject::Contact, "DC=lab,DC=test");
        contact.edit(FormField::GivenName, "Léa".into());
        let answer = contact.edit(FormField::Surname, "Hervé".into());
        assert_eq!(
            changed(&answer),
            [
                (FormField::FullName, "Léa Hervé"),
                (FormField::DisplayName, "Léa Hervé"),
            ]
        );

        let ou = form(NewObject::Ou, "DC=lab,DC=test");
        assert_eq!(ou.problem().as_deref(), Some("The name is required."));
        ou.edit(FormField::Name, "Paris".into());
        let FormOutcome::Propose {
            follow_up: Some(follow_up),
            ..
        } = wait(ou.submit(None, None))
        else {
            panic!("a proposal with its protection expected");
        };
        assert!(
            matches!(&follow_up.follow, Follow::Protect(dn) if dn == "OU=Paris,DC=lab,DC=test")
        );
        ou.set_toggle(FormToggle::Protect, false);
        assert!(matches!(
            wait(ou.submit(None, None)),
            FormOutcome::Propose {
                follow_up: None,
                ..
            }
        ));
    }

    #[test]
    fn a_new_computer() {
        let computer = form(NewObject::Computer, "DC=lab,DC=test");
        assert_eq!(computer.shown().joiner, "Domain Admins (default)");
        let answer = computer.edit(FormField::Name, "poste-compta-01".into());
        assert_eq!(answer.changed.len(), 1);
        assert_eq!(answer.problem, None);
        computer.edit(FormField::Identifier, "a b".into());
        // Refused before the DC is read.
        assert!(matches!(
            wait(computer.submit(None, None)),
            FormOutcome::Problem { .. }
        ));
    }

    #[test]
    fn selection_and_deletion() {
        let kinds = |k: &[Kind]| k.iter().map(|k| k.name().to_owned()).collect::<Vec<_>>();
        let user: AllowedActions = SelectionActions::of(&kinds(&[Kind::User]), true).into();
        assert!(user.enable && user.unlock && user.password && user.rename);
        let ou: AllowedActions = SelectionActions::of(&kinds(&[Kind::Ou]), true).into();
        assert!(ou.protect && !ou.enable);
        let question = deletion_question(vec!["Léa".into()]);
        assert_eq!(question.texts().title, "Delete “Léa”?");
        assert!(!question.confirmed("lea".into()));
        assert!(question.confirmed(" Léa ".into()));
    }

    #[test]
    fn passwords_are_overwritten() {
        let mut text = secret_text(Some(b"Secret-1".to_vec()));
        assert_eq!(text, "Secret-1");
        erase(&mut text);
        assert!(text.is_empty());
        assert!(secret_text(Some(vec![0xff, 0xfe])).is_empty());
    }
}
