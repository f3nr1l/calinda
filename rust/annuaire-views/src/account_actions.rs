// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The actions on the accounts (J2.6, J9.2), from the input to the changeset, without a
//! toolkit: what a dialog gathers is a form (a plain record), checked and turned into a
//! changeset here; what the window does to a selection is built from the objects read on the
//! write DC. The interface shows the forms, runs the blocking steps off its main thread and
//! gives each changeset to its write gate (preview, confirmation).
//!
//! A problem (an input refused, an action that cannot be built, a failed reading) is always
//! the text to show: in the banner of the dialog for a form, in a message for a selection.
//!
//! Passwords: a form holds them only from « Continue » to the changeset; the interface
//! empties its fields as soon as the check passed ([`UserForm::problem`],
//! [`PasswordForm::problem`]).

use annuaire_codecs::Sid;
use annuaire_codecs::uac::Scope as GroupScope;
use annuaire_core::Connection;
use annuaire_core::actions::{self, ActionError, NewUser, ReadObject};
use annuaire_core::cache::Source;
use annuaire_core::changes::{Changeset, Report, parent_dn};
use annuaire_core::computers::{self, NewComputer, NewContact, PasswordRule};
use annuaire_core::connection::Failure;
use annuaire_core::home_folder;
use annuaire_core::model::Kind;
use annuaire_core::source::Item;

use crate::account_views as av;
use crate::errors;
use crate::i18n::{fill, tr};
use crate::sheet_views as sv;

/// A value proposed in a field while the user did not change it by hand (the full name from
/// the given name and the surname, the logon name from the name…).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proposal(String);

impl Proposal {
    /// The proposal becomes `value`. `shown` is what the field shows: if it is still the
    /// previous proposal, the new text of the field is returned.
    pub fn follow(&mut self, shown: &str, value: String) -> Option<String> {
        let follows = shown == self.0;
        self.0 = value;
        follows.then(|| self.0.clone())
    }

    pub fn value(&self) -> &str {
        &self.0
    }
}

/// The text of the banner for a changeset that cannot be built.
fn built(result: Result<Changeset, ActionError>) -> Result<Changeset, String> {
    result.map_err(|e| av::action_error(&e))
}

/// The DN of the object a report created (its first operation): what the protection of a new
/// OU and the permissions of the joiner of a new computer are then proposed on.
pub fn created_dn(report: &Report) -> Option<&str> {
    created_dn_in(&report.changeset)
}

/// The DN of the object a changeset of creation creates (its first operation): known before
/// the application, for an interface that only learns whether the changeset was written.
pub fn created_dn_in(changeset: &Changeset) -> Option<&str> {
    changeset.operations.first().map(|op| op.dn())
}

// --- New user ----------------------------------------------------------------------------------

/// The dialog « New User », as typed.
#[derive(Debug, Clone, Default)]
pub struct UserForm {
    pub given_name: String,
    pub surname: String,
    pub full_name: String,
    pub identifier: String,
    pub upn: String,
    pub password: String,
    pub confirmation: String,
    pub change_at_next_logon: bool,
    pub enable: bool,
    pub profile_path: String,
    pub home_drive: String,
    pub home_directory: String,
}

/// The values the dialog « New User » proposes: the full name and the logon name follow the
/// names, the UPN follows the logon name.
#[derive(Debug, Clone, Default)]
pub struct UserProposals {
    pub full_name: Proposal,
    pub identifier: Proposal,
    pub upn: Proposal,
}

/// The home folder of a new account to plan before the preview (ADR 0027): a drive connected
/// to a folder of a share, created with the account, in the same changeset, if it does not
/// exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeFolderStep {
    /// DN of the account the changeset creates.
    pub dn: String,
    pub identifier: String,
    /// The home folder, `%username%` expanded.
    pub directory: String,
}

/// What « Continue » of the dialog « New User » comes to.
#[derive(Debug, Clone)]
pub struct UserCreation {
    pub changeset: Changeset,
    /// To run first when there is a write connection ([`HomeFolderStep::plan`]); without one,
    /// the changeset is proposed as it is.
    pub home_folder: Option<HomeFolderStep>,
}

impl UserForm {
    fn identifier(&self) -> String {
        self.identifier.trim().to_owned()
    }

    /// What refuses the input, before anything is built. Once it passed, the interface
    /// empties its password fields.
    pub fn problem(&self) -> Option<String> {
        self.input_problem()
            .or_else(|| av::password_problem(&self.password, &self.confirmation, self.enable))
    }

    /// What refuses the input apart from the passwords: what an interface can tell while the
    /// user types, the passwords being read only at « Continue ».
    pub fn input_problem(&self) -> Option<String> {
        av::name_problem(&self.full_name).or_else(|| av::identifier_problem(&self.identifier()))
    }

    fn new_user(&self) -> NewUser {
        NewUser {
            full_name: self.full_name.clone(),
            identifier: self.identifier(),
            upn: self.upn.clone(),
            given_name: self.given_name.clone(),
            surname: self.surname.clone(),
            password: (!self.password.is_empty()).then(|| self.password.clone()),
            change_at_next_logon: self.change_at_next_logon,
            enable: self.enable,
            profile_path: self.profile_path.clone(),
            home_drive: self.home_drive.trim().to_owned(),
            home_directory: self.home_directory.clone(),
        }
    }

    /// The creation of the account under `parent` (the input passed [`Self::problem`]).
    pub fn creation(&self, parent: &str) -> Result<UserCreation, String> {
        let user = self.new_user();
        let changeset = built(actions::create_user(parent, &user))?;
        let directory =
            home_folder::expand_username(user.home_directory.trim(), user.identifier.trim());
        let home_folder =
            if user.home_drive.is_empty() || home_folder::Unc::parse(&directory).is_none() {
                None
            } else {
                Some(HomeFolderStep {
                    dn: changeset
                        .operations
                        .first()
                        .map(|o| o.dn().to_owned())
                        .unwrap_or_default(),
                    identifier: user.identifier.clone(),
                    directory,
                })
            };
        Ok(UserCreation {
            changeset,
            home_folder,
        })
    }
}

impl UserProposals {
    /// The given name or the surname changed: the new texts of the full name and of the logon
    /// name, for those that still show their proposal. The logon name is to set after the
    /// full name; setting it changes it, hence [`Self::identifier_changed`].
    pub fn names_changed(&mut self, form: &UserForm) -> (Option<String>, Option<String>) {
        let full_name = self.full_name.follow(
            &form.full_name,
            av::full_name(&form.given_name, &form.surname),
        );
        let identifier = self.identifier.follow(
            &form.identifier,
            av::proposed_identifier(&form.given_name, &form.surname),
        );
        (full_name, identifier)
    }

    /// The logon name changed: the new text of the UPN, if it still shows its proposal.
    pub fn identifier_changed(&mut self, form: &UserForm, domain: &str) -> Option<String> {
        self.upn
            .follow(&form.upn, av::proposed_upn(form.identifier.trim(), domain))
    }
}

impl HomeFolderStep {
    /// The changeset with the folder to create, or the remark that it exists (blocking: one
    /// LDAP search and one SMB session). The error is the text of the banner.
    pub fn plan(
        &self,
        connection: &Connection,
        domain: &str,
        mut changeset: Changeset,
    ) -> Result<Changeset, String> {
        let plan = home_folder::plan_new(connection, &self.dn, &self.identifier, &self.directory)
            .map_err(|error| errors::home_folder_message(&error, domain))?;
        match plan {
            Some(home_folder::Plan::Create(op)) => changeset.operations.push(*op),
            Some(home_folder::Plan::Exists { unc }) => {
                changeset.remarks.push(sv::folder_exists_remark(&unc));
            }
            None => {}
        }
        Ok(changeset)
    }
}

// --- New group ---------------------------------------------------------------------------------

/// The scopes of the dialog « New Group », in the order of its list.
pub const SCOPES: [GroupScope; 3] = [
    GroupScope::Global,
    GroupScope::DomainLocal,
    GroupScope::Universal,
];

/// The labels of [`SCOPES`], in their order.
pub fn scope_labels() -> Vec<String> {
    SCOPES
        .iter()
        .map(|scope| match scope {
            GroupScope::DomainLocal => tr("Domain local"),
            GroupScope::Universal => tr("Universal"),
            _ => tr("Global"),
        })
        .collect()
}

/// The dialog « New Group », as typed; `scope` is the rank chosen in [`SCOPES`].
#[derive(Debug, Clone, Default)]
pub struct GroupForm {
    pub name: String,
    pub identifier: String,
    pub description: String,
    pub scope: usize,
    pub security: bool,
}

impl GroupForm {
    /// The name changed: the new text of the pre-Windows 2000 name, if it still shows its
    /// proposal.
    pub fn name_changed(&self, proposal: &mut Proposal) -> Option<String> {
        proposal.follow(&self.identifier, self.name.trim().to_owned())
    }

    /// What refuses the input: the name, and the pre-Windows 2000 name if one is typed
    /// (spaces allowed).
    pub fn problem(&self) -> Option<String> {
        let identifier = self.identifier.trim();
        av::name_problem(&self.name).or_else(|| {
            (!identifier.is_empty())
                .then(|| av::identifier_problem(&identifier.replace(' ', "")))
                .flatten()
        })
    }

    pub fn changeset(&self, parent: &str) -> Result<Changeset, String> {
        let identifier = self.identifier.trim().to_owned();
        if let Some(problem) = self.problem() {
            return Err(problem);
        }
        let scope = SCOPES
            .get(self.scope)
            .copied()
            .unwrap_or(GroupScope::Global);
        built(actions::create_group(
            parent,
            &self.name,
            &identifier,
            scope,
            self.security,
            &self.description,
        ))
    }
}

// --- New computer (J9.2) ------------------------------------------------------------------------

/// The account or the group allowed to join a new computer to the domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joiner {
    pub sid: Sid,
    pub name: String,
}

/// The dialog « New Computer », as typed.
#[derive(Debug, Clone, Default)]
pub struct ComputerForm {
    pub name: String,
    pub identifier: String,
    pub description: String,
    pub pre_windows_2000: bool,
    pub joiner: Option<Joiner>,
}

/// The SID of the object chosen to join a computer (blocking: its record is read); None if it
/// has none or cannot be read.
pub fn read_joiner_sid(source: &dyn Source, dn: &str) -> Option<Sid> {
    match source.record(dn, &["objectSid"]) {
        Ok(Some(record)) => record
            .entry
            .values("objectSid")
            .first()
            .and_then(|v| Sid::decode(v).ok()),
        _ => None,
    }
}

/// The object chosen as joiner, with the SID read ([`read_joiner_sid`]); the error is the text
/// of the banner.
pub fn joiner(sid: Option<Sid>, name: &str) -> Result<Joiner, String> {
    match sid {
        Some(sid) => Ok(Joiner {
            sid,
            name: name.to_owned(),
        }),
        None => Err(fill(
            &tr("“{nom}” has no security identifier: it cannot be allowed to join."),
            &[("nom", name)],
        )),
    }
}

impl ComputerForm {
    /// The name changed: the new text of the pre-Windows 2000 name, if it still shows its
    /// proposal.
    pub fn name_changed(&self, proposal: &mut Proposal) -> Option<String> {
        proposal.follow(&self.identifier, computers::proposed_identifier(&self.name))
    }

    /// What refuses the input, before the password rule of the DC is read.
    pub fn problem(&self) -> Option<String> {
        av::name_problem(&self.name)
            .or_else(|| av::computer_identifier_problem(self.identifier.trim()))
    }

    /// What the DC accepts as a default password (blocking); the error is the text of the
    /// banner.
    pub fn read_rule(connection: &Connection, domain: &str) -> Result<PasswordRule, String> {
        computers::read_rule(connection)
            .map_err(|failure| errors::failure_problem(&failure, domain).message)
    }

    /// The creation of the account under `parent`. With a joiner, the preview says that its
    /// permissions come next: once the account exists, [`allow_join`] on its DN
    /// ([`created_dn`]), in a second preview.
    pub fn changeset(&self, parent: &str, rule: &PasswordRule) -> Result<Changeset, String> {
        let computer = NewComputer {
            name: self.name.clone(),
            identifier: self.identifier.trim().to_owned(),
            description: self.description.clone(),
            pre_windows_2000: self.pre_windows_2000,
            joiner: self.joiner.as_ref().map(|j| j.sid),
        };
        let mut changeset = built(computers::create_computer(parent, &computer, rule))?;
        if let Some(joiner) = &self.joiner {
            changeset.remarks.push(fill(
                &tr("“{nom}” will be allowed to join this computer to the domain: its permissions are proposed once the account is created."),
                &[("nom", &joiner.name)],
            ));
        }
        Ok(changeset)
    }
}

// --- New contact (J9.2) -------------------------------------------------------------------------

/// The dialog « New Contact », as typed.
#[derive(Debug, Clone, Default)]
pub struct ContactForm {
    pub given_name: String,
    pub initials: String,
    pub surname: String,
    pub full_name: String,
    pub display_name: String,
    pub mail: String,
    pub telephone: String,
    pub street: String,
    pub postal_code: String,
    pub city: String,
    pub description: String,
}

impl ContactForm {
    /// The given name or the surname changed: the new text of the full name, if it still
    /// shows its proposal.
    pub fn names_changed(&self, proposal: &mut Proposal) -> Option<String> {
        proposal.follow(
            &self.full_name,
            av::full_name(&self.given_name, &self.surname),
        )
    }

    /// The full name changed: the new text of the display name, if it still shows its
    /// proposal.
    pub fn full_name_changed(&self, proposal: &mut Proposal) -> Option<String> {
        proposal.follow(&self.display_name, self.full_name.trim().to_owned())
    }

    /// What refuses the input.
    pub fn problem(&self) -> Option<String> {
        av::name_problem(&self.full_name)
    }

    pub fn changeset(&self, parent: &str) -> Result<Changeset, String> {
        if let Some(problem) = self.problem() {
            return Err(problem);
        }
        let contact = NewContact {
            full_name: self.full_name.clone(),
            given_name: self.given_name.clone(),
            initials: self.initials.clone(),
            surname: self.surname.clone(),
            display_name: self.display_name.clone(),
            mail: self.mail.clone(),
            telephone: self.telephone.clone(),
            street: self.street.clone(),
            postal_code: self.postal_code.clone(),
            city: self.city.clone(),
            description: self.description.clone(),
        };
        built(computers::create_contact(parent, &contact))
    }
}

// --- New OU ------------------------------------------------------------------------------------

/// The dialog « New Organizational Unit », as typed. `protect`: once the OU exists, its
/// protection is proposed ([`protect_targets`], [`protect`]) on its DN ([`created_dn`]).
#[derive(Debug, Clone, Default)]
pub struct OuForm {
    pub name: String,
    pub description: String,
    pub protect: bool,
}

impl OuForm {
    /// What refuses the input.
    pub fn problem(&self) -> Option<String> {
        av::name_problem(&self.name)
    }

    pub fn changeset(&self, parent: &str) -> Result<Changeset, String> {
        if let Some(problem) = self.problem() {
            return Err(problem);
        }
        built(actions::create_ou(parent, &self.name, &self.description))
    }
}

// --- Password ----------------------------------------------------------------------------------

/// The dialog « Reset Password », as typed.
#[derive(Debug, Clone, Default)]
pub struct PasswordForm {
    pub password: String,
    pub confirmation: String,
    pub change_at_next_logon: bool,
}

impl PasswordForm {
    /// What refuses the input. Once it passed, the interface empties its password fields.
    pub fn problem(&self) -> Option<String> {
        av::password_problem(&self.password, &self.confirmation, true)
    }

    pub fn changeset(&self, object: &ReadObject) -> Result<Changeset, String> {
        built(actions::reset_password(
            object,
            &self.password,
            self.change_at_next_logon,
        ))
    }
}

// --- Rename ------------------------------------------------------------------------------------

/// The dialog « Rename », as typed. For an account or a group (`account`), the display name
/// and the logon name are written when their switch is on.
#[derive(Debug, Clone, Default)]
pub struct RenameForm {
    pub name: String,
    pub account: bool,
    pub with_display_name: bool,
    pub display_name: String,
    pub with_identifier: bool,
    pub identifier: String,
}

impl RenameForm {
    /// The form as the dialog opens on `object`. `account`: groups and accounts have a
    /// `sAMAccountName`; an OU has neither.
    pub fn of(object: &ReadObject, account: bool) -> Self {
        let cn = object.text("cn");
        Self {
            name: if cn.is_empty() {
                object.text("name")
            } else {
                cn
            },
            account,
            with_display_name: false,
            display_name: object.text("displayName"),
            with_identifier: false,
            identifier: object.text("sAMAccountName"),
        }
    }

    /// The name changed: the new text of the display name (accounts and groups).
    pub fn name_changed(&self) -> Option<String> {
        self.account.then(|| self.name.trim().to_owned())
    }

    fn display(&self) -> Option<String> {
        (self.account && self.with_display_name).then(|| self.display_name.clone())
    }

    fn logon_name(&self) -> Option<String> {
        (self.account && self.with_identifier).then(|| self.identifier.trim().to_owned())
    }

    /// What refuses the input.
    pub fn problem(&self) -> Option<String> {
        av::name_problem(&self.name).or_else(|| {
            self.logon_name()
                .as_deref()
                .and_then(av::identifier_problem)
        })
    }

    /// The renaming of `object` (the input passed [`Self::problem`]).
    pub fn changeset(&self, object: &ReadObject) -> Result<Changeset, String> {
        built(actions::rename(
            object,
            &self.name,
            self.display().as_deref(),
            self.logon_name().as_deref(),
        ))
    }
}

/// Whether the dialog « Rename » of an object of this kind shows the display name and the
/// logon name.
pub fn renamed_as_account(kind: &str) -> bool {
    [Kind::User.name(), Kind::Computer.name(), Kind::Group.name()].contains(&kind)
}

// --- Move --------------------------------------------------------------------------------------

/// Destinations shown at most.
pub const MOVE_RESULTS: usize = 200;

/// Title of the dialog « Move ».
pub fn move_title(objects: &[ReadObject]) -> String {
    if objects.len() > 1 {
        fill(
            &tr("Move {n} object(s)"),
            &[("n", &objects.len().to_string())],
        )
    } else {
        let first = objects.first();
        let name = first.map(|o| o.text("name")).unwrap_or_default();
        let name = if name.is_empty() {
            first.map(|o| o.dn.clone()).unwrap_or_default()
        } else {
            name
        };
        fill(&tr("Move “{nom}”"), &[("nom", &name)])
    }
}

/// The LDAP filter of the destinations for the text typed: the OUs, and with a text the OUs
/// and the containers whose name starts with it.
pub fn destinations_filter(text: &str) -> String {
    if text.is_empty() {
        return "(objectClass=organizationalUnit)".to_owned();
    }
    let start = annuaire_core::search::starts_with("name", text).unwrap_or_default();
    format!("(&(|(objectClass=organizationalUnit)(objectClass=container)){start})")
}

/// The destinations found by one search of the dialog « Move », as its pages arrive.
#[derive(Debug, Clone, Default)]
pub struct Destinations {
    found: Vec<String>,
}

impl Destinations {
    /// A chunk of the search: the DNs to show now, sorted by their readable location
    /// ([`av::parent_label`]); [`MOVE_RESULTS`] at most are kept, the first that arrived.
    pub fn receive(&mut self, items: &[Item]) -> Vec<String> {
        for item in items {
            if let Item::Object(object) = item
                && self.found.len() < MOVE_RESULTS
            {
                self.found.push(object.common().dn.clone());
            }
        }
        let mut sorted = self.found.clone();
        sorted.sort_by_cached_key(|d| av::parent_label(d));
        sorted
    }
}

// --- Actions on a selection ----------------------------------------------------------------------

/// The actions the selection of the table allows (`actualiser_etat`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SelectionActions {
    /// Enable and disable: users and computers.
    pub enable: bool,
    /// Unlock: users.
    pub unlock: bool,
    /// Reset the password: one user or computer.
    pub password: bool,
    /// Reset Account: computers.
    pub reset_computers: bool,
    /// Move, delete, change in bulk: anything.
    pub any: bool,
    /// Rename: one object.
    pub rename: bool,
    /// Protect and unprotect: one OU.
    pub protect: bool,
}

impl SelectionActions {
    /// From the kinds of the rows selected (`RowView::kind`); nothing is allowed without an
    /// open domain (`writable`).
    pub fn of(kinds: &[String], writable: bool) -> Self {
        if !writable {
            return Self::default();
        }
        let accounts = av::accounts_only(kinds);
        Self {
            enable: accounts,
            unlock: !kinds.is_empty() && kinds.iter().all(|k| k == Kind::User.name()),
            password: kinds.len() == 1 && accounts,
            reset_computers: av::computers_only(kinds),
            any: !kinds.is_empty(),
            rename: kinds.len() == 1,
            protect: av::can_protect(kinds),
        }
    }
}

/// The group whose members a change in bulk can list: the selection is that one group.
pub fn bulk_group(rows: &[(String, String)]) -> Option<String> {
    match rows {
        [(dn, kind)] if kind == Kind::Group.name() => Some(dn.clone()),
        _ => None,
    }
}

/// What an action on a selection comes to, once its objects are read.
#[derive(Debug, Clone)]
pub enum Built {
    /// Nothing to propose, nothing to say.
    Nothing,
    /// The directory is already in the state asked: the text of the message « Nothing to do ».
    NothingToDo(String),
    /// To give to the write gate.
    Changeset(Changeset),
    /// The text of the message « Action not possible ».
    Refused(String),
}

impl Built {
    fn of(result: Result<Changeset, ActionError>) -> Self {
        match result {
            Ok(changeset) => Self::Changeset(changeset),
            Err(error) => Self::Refused(av::action_error(&error)),
        }
    }

    /// As [`Self::of`], with `already` when the changeset has no operation.
    fn unless_done(
        result: Result<Changeset, ActionError>,
        already: impl FnOnce() -> String,
    ) -> Self {
        if result.as_ref().is_ok_and(|c| c.operations.is_empty()) {
            Self::NothingToDo(already())
        } else {
            Self::of(result)
        }
    }
}

/// Title of the message of an action refused or whose reading failed.
pub fn not_possible_title() -> String {
    tr("Action not possible")
}

/// Title of the message of an action with nothing to change.
pub fn nothing_to_do_title() -> String {
    tr("Nothing to do")
}

/// Export of an empty table.
pub fn empty_list() -> String {
    tr("The list is empty.")
}

/// The objects of an action, read on the write connection (blocking): their state, or their
/// security descriptor for the protection of an OU and the permissions of a joiner.
pub fn read_for_action(
    connection: &Connection,
    dns: &[String],
    descriptors: bool,
) -> Result<Vec<ReadObject>, Failure> {
    if descriptors {
        actions::read_descriptors(connection, dns)
    } else {
        actions::read_objects(connection, dns, &actions::STATE_ATTRIBUTES)
    }
}

pub fn enable(objects: &[ReadObject], active: bool) -> Built {
    Built::unless_done(actions::enable(objects, active), || {
        if active {
            tr("The selected accounts are already enabled.")
        } else {
            tr("The selected accounts are already disabled.")
        }
    })
}

pub fn unlock(objects: &[ReadObject]) -> Built {
    Built::unless_done(actions::unlock(objects), || {
        tr("None of the selected accounts is locked out.")
    })
}

pub fn move_to(objects: &[ReadObject], target: &str) -> Built {
    Built::of(actions::move_to(objects, target))
}

pub fn delete(objects: &[ReadObject]) -> Built {
    Built::of(actions::delete(objects))
}

/// The DNs to read (with their descriptors) to protect the OU `dn`: itself and its parent.
pub fn protect_targets(dn: &str) -> Vec<String> {
    vec![dn.to_owned(), parent_dn(dn).unwrap_or_default()]
}

/// The protection of an OU against an accidental deletion, from what [`protect_targets`] read.
pub fn protect(objects: &[ReadObject]) -> Built {
    let [ou, parent] = objects else {
        return Built::Refused(av::action_error(&ActionError::Change(tr(
            "The OU or its parent cannot be found.",
        ))));
    };
    Built::unless_done(actions::protect(ou, parent), || {
        tr("The OU is already protected.")
    })
}

pub fn unprotect(objects: &[ReadObject]) -> Built {
    let Some(ou) = objects.first() else {
        return Built::Nothing;
    };
    Built::unless_done(actions::unprotect(ou), || tr("The OU is not protected."))
}

/// The permissions of the joiner `sid` on the computer just created (read with its
/// descriptor).
pub fn allow_join(objects: &[ReadObject], sid: &Sid) -> Built {
    match objects.first() {
        Some(object) => Built::of(computers::allow_join(object, sid)),
        None => Built::Nothing,
    }
}

/// « Reset Account » of ADUC: the default password of each computer chosen, in one changeset;
/// a random one when the DC would refuse it (its policy), said by the preview.
pub fn reset_computers(objects: &[ReadObject], rule: &PasswordRule) -> Built {
    let mut operations = Vec::new();
    let mut random = false;
    for object in objects {
        match computers::reset_computer(object, rule) {
            Ok((c, default)) => {
                random |= !default;
                operations.extend(c.operations);
            }
            Err(e) => return Built::Refused(av::action_error(&e)),
        }
    }
    let mut remarks = vec![tr(
        "Each computer loses its secure channel with the domain until it is joined again.",
    )];
    if random {
        remarks.push(tr(
            "The domain controller would refuse the default password (the name in lower case): its password policy applies to computer accounts. A random password is set instead; the computer must be joined again with an account allowed to join it.",
        ));
    }
    Built::Changeset(Changeset {
        operations,
        remarks,
    })
}

/// The reinforced confirmation of a deletion: what the user must type before « Delete » is
/// enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteConfirmation {
    pub title: String,
    pub body: String,
    expected: String,
}

impl DeleteConfirmation {
    /// For the objects of these names, in the order of the selection.
    pub fn of(names: &[String]) -> Self {
        let (title, body, expected) = av::delete_confirmation(names);
        Self {
            title,
            body,
            expected,
        }
    }

    /// Whether what is typed confirms.
    pub fn confirmed(&self, typed: &str) -> bool {
        typed.trim() == self.expected
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::changes::Operation;

    use super::*;

    fn kinds(names: &[Kind]) -> Vec<String> {
        names.iter().map(|k| k.name().to_owned()).collect()
    }

    #[test]
    fn a_proposal_follows_until_the_field_is_changed_by_hand() {
        let mut proposal = Proposal::default();
        assert_eq!(proposal.follow("", "lea".into()), Some("lea".into()));
        assert_eq!(
            proposal.follow("lea", "lea.herve".into()),
            Some("lea.herve".into())
        );
        // Typed over: the field is left alone, the proposal still moves.
        assert_eq!(proposal.follow("lherve", "lea.h".into()), None);
        assert_eq!(proposal.value(), "lea.h");
        // Typed back to the proposal: it follows again.
        assert_eq!(proposal.follow("lea.h", "x".into()), Some("x".into()));
    }

    #[test]
    fn user_proposals() {
        let mut proposals = UserProposals::default();
        let mut form = UserForm {
            given_name: "Léa".into(),
            ..UserForm::default()
        };
        let (full, identifier) = proposals.names_changed(&form);
        assert_eq!(full.as_deref(), Some("Léa"));
        assert_eq!(identifier.as_deref(), Some("lea"));
        form.full_name = "Léa".into();
        form.identifier = "lea".into();
        assert_eq!(
            proposals.identifier_changed(&form, "lab.test").as_deref(),
            Some("lea@lab.test")
        );
        form.upn = "lea@lab.test".into();
        form.surname = "Hervé".into();
        form.full_name = "Léa H.".into(); // by hand
        let (full, identifier) = proposals.names_changed(&form);
        assert_eq!(full, None);
        assert_eq!(identifier.as_deref(), Some("lea.herve"));
    }

    #[test]
    fn user_checks_then_creation() {
        let mut form = UserForm {
            full_name: "Léa Hervé".into(),
            identifier: " lea.herve ".into(),
            enable: true,
            ..UserForm::default()
        };
        assert_eq!(
            form.problem().as_deref(),
            Some("An enabled account requires an initial password.")
        );
        form.password = "Secret-1234".into();
        form.confirmation = "Secret-1235".into();
        assert_eq!(form.problem().as_deref(), Some("The two passwords differ."));
        form.confirmation = "Secret-1234".into();
        assert_eq!(form.problem(), None);
        let creation = form.creation("OU=Paris,DC=lab,DC=test").expect("creation");
        assert_eq!(creation.home_folder, None);
        assert_eq!(
            created_dn_of(&creation.changeset),
            "CN=Léa Hervé,OU=Paris,DC=lab,DC=test"
        );
        form.identifier = String::new();
        assert_eq!(
            form.problem().as_deref(),
            Some("The logon name is required.")
        );
        // Without the passwords, what the input lacks is told as it is typed.
        form.password = String::new();
        assert_eq!(
            form.input_problem().as_deref(),
            Some("The logon name is required.")
        );
        form.identifier = "lea".into();
        assert_eq!(form.input_problem(), None);
        assert!(form.problem().is_some());
        form.identifier = String::new();
        form.full_name = "  ".into();
        assert_eq!(form.problem().as_deref(), Some("The name is required."));
    }

    fn created_dn_of(changeset: &Changeset) -> String {
        changeset
            .operations
            .first()
            .map(|o| o.dn().to_owned())
            .unwrap_or_default()
    }

    #[test]
    fn home_folder_step_only_for_a_drive_on_a_share() {
        let mut form = UserForm {
            full_name: "Léa".into(),
            identifier: "lea".into(),
            home_directory: r"\\fs1\homes\%username%".into(),
            ..UserForm::default()
        };
        // No drive: the path is written, nothing is created.
        let creation = form.creation("DC=lab,DC=test").expect("creation");
        assert_eq!(creation.home_folder, None);
        form.home_drive = " H: ".into();
        let creation = form.creation("DC=lab,DC=test").expect("creation");
        assert_eq!(
            creation.home_folder,
            Some(HomeFolderStep {
                dn: "CN=Léa,DC=lab,DC=test".into(),
                identifier: "lea".into(),
                directory: r"\\fs1\homes\lea".into(),
            })
        );
        // A local path is no folder of a share.
        form.home_directory = r"C:\Users\lea".into();
        let creation = form.creation("DC=lab,DC=test").expect("creation");
        assert_eq!(creation.home_folder, None);
    }

    #[test]
    fn group_form() {
        let mut proposal = Proposal::default();
        let mut form = GroupForm {
            name: " Compta ".into(),
            ..GroupForm::default()
        };
        assert_eq!(form.name_changed(&mut proposal).as_deref(), Some("Compta"));
        form.identifier = "Compta".into();
        let changeset = form.changeset("DC=lab,DC=test").expect("group");
        assert!(matches!(
            changeset.operations.as_slice(),
            [Operation::Add { .. }]
        ));
        // Spaces are allowed in the name of a group, not the other forbidden characters.
        form.identifier = "Compta Paris".into();
        assert!(form.changeset("DC=lab,DC=test").is_ok());
        form.identifier = "Compta/Paris".into();
        assert!(form.changeset("DC=lab,DC=test").is_err());
        assert!(form.problem().is_some());
        form.name = String::new();
        assert_eq!(
            form.changeset("DC=lab,DC=test").err().as_deref(),
            Some("The name is required.")
        );
        assert_eq!(form.problem().as_deref(), Some("The name is required."));
        assert_eq!(scope_labels(), ["Global", "Domain local", "Universal"]);
    }

    #[test]
    fn computer_form() {
        let mut proposal = Proposal::default();
        let mut form = ComputerForm {
            name: "poste-compta-01".into(),
            ..ComputerForm::default()
        };
        let proposed = form.name_changed(&mut proposal).expect("proposed");
        assert_eq!(proposed, computers::proposed_identifier("poste-compta-01"));
        assert_eq!(
            form.problem().as_deref(),
            Some("The pre-Windows 2000 name is required.")
        );
        form.identifier = proposed;
        assert_eq!(form.problem(), None);
        form.identifier = "a b".into();
        assert!(form.problem().is_some());
        assert!(joiner(None, "Jean").is_err());
    }

    #[test]
    fn contact_and_ou_forms() {
        let mut full = Proposal::default();
        let mut display = Proposal::default();
        let mut form = ContactForm {
            given_name: "Léa".into(),
            surname: "Hervé".into(),
            ..ContactForm::default()
        };
        assert_eq!(form.names_changed(&mut full).as_deref(), Some("Léa Hervé"));
        form.full_name = "Léa Hervé".into();
        assert_eq!(
            form.full_name_changed(&mut display).as_deref(),
            Some("Léa Hervé")
        );
        assert!(form.changeset("DC=lab,DC=test").is_ok());
        assert_eq!(form.problem(), None);
        form.full_name = " ".into();
        assert!(form.changeset("DC=lab,DC=test").is_err());
        assert!(form.problem().is_some());

        let ou = OuForm {
            name: "Paris".into(),
            ..OuForm::default()
        };
        let changeset = ou.changeset("DC=lab,DC=test").expect("ou");
        assert_eq!(created_dn_of(&changeset), "OU=Paris,DC=lab,DC=test");
        assert_eq!(created_dn_in(&changeset), Some("OU=Paris,DC=lab,DC=test"));
        assert_eq!(ou.problem(), None);
        assert!(OuForm::default().changeset("DC=lab,DC=test").is_err());
        assert!(OuForm::default().problem().is_some());
    }

    #[test]
    fn password_form() {
        let form = PasswordForm::default();
        assert!(form.problem().is_some());
        let form = PasswordForm {
            password: "a".into(),
            confirmation: "a".into(),
            change_at_next_logon: true,
        };
        assert_eq!(form.problem(), None);
    }

    #[test]
    fn selection() {
        let none = SelectionActions::of(&[], true);
        assert_eq!(none, SelectionActions::default());
        let user = SelectionActions::of(&kinds(&[Kind::User]), true);
        assert!(user.enable && user.unlock && user.password && user.rename && user.any);
        assert!(!user.reset_computers && !user.protect);
        let mixed = SelectionActions::of(&kinds(&[Kind::User, Kind::Computer]), true);
        assert!(mixed.enable && !mixed.unlock && !mixed.password && !mixed.rename);
        let computers = SelectionActions::of(&kinds(&[Kind::Computer, Kind::Computer]), true);
        assert!(computers.reset_computers && computers.enable);
        let ou = SelectionActions::of(&kinds(&[Kind::Ou]), true);
        assert!(ou.protect && ou.rename && !ou.enable);
        let group = SelectionActions::of(&kinds(&[Kind::Group, Kind::User]), true);
        assert!(group.any && !group.enable);
        // Without an open domain, nothing.
        assert_eq!(
            SelectionActions::of(&kinds(&[Kind::User]), false),
            SelectionActions::default()
        );
        assert!(renamed_as_account(Kind::Group.name()));
        assert!(!renamed_as_account(Kind::Ou.name()));
        assert_eq!(
            bulk_group(&[("CN=g".into(), Kind::Group.name().into())]),
            Some("CN=g".into())
        );
        assert_eq!(
            bulk_group(&[("CN=u".into(), Kind::User.name().into())]),
            None
        );
    }

    #[test]
    fn actions_without_objects() {
        assert!(matches!(unprotect(&[]), Built::Nothing));
        assert!(matches!(protect(&[]), Built::Refused(_)));
        assert_eq!(
            protect_targets("OU=Paris,DC=lab,DC=test"),
            ["OU=Paris,DC=lab,DC=test", "DC=lab,DC=test"]
        );
    }

    #[test]
    fn move_dialog() {
        assert_eq!(destinations_filter(""), "(objectClass=organizationalUnit)");
        assert_eq!(
            destinations_filter("Par"),
            "(&(|(objectClass=organizationalUnit)(objectClass=container))(name=Par*))"
        );
        assert_eq!(move_title(&[]), "Move “”");
    }

    #[test]
    fn deletion_is_confirmed_by_typing() {
        let one = DeleteConfirmation::of(&["Léa".into()]);
        assert!(!one.confirmed("lea"));
        assert!(one.confirmed(" Léa "));
        let two = DeleteConfirmation::of(&["a".into(), "b".into()]);
        assert!(two.confirmed("2"));
        assert!(!two.confirmed("a"));
    }
}
