// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The sheet of an object as a model (J2.4 user, J2.5 group and computer), without a
//! toolkit: what an interface keeps while a sheet is open, and what each gesture changes.
//!
//! [`SheetModel`] holds the object read, the generation of the readings (a result that
//! comes back after a « Read again » is dropped), the [`Draft`] of the changes, the inputs
//! refused beforehand, the choices of the country, the account tabs ([`Tabs`]), the secrets
//! of a computer ([`Secrets`]) and the members of a group ([`MemberList`]). The interface
//! shows what the model answers: [`Sections`] (what the type of the object shows),
//! [`Shown`] (the object read), [`Bar`] (the bar of the pending changes).
//!
//! The readings are blocking functions the interface runs out of its main thread:
//! [`read_record`], `Source::policy`, `Source::activity`, `Source::groups`,
//! `Source::members` (a flux), `sheet_views::plan_home_folder`,
//! `sheet_views::prepare_changeset`, and those of the tabs (`sheet_tabs`,
//! `sheet_secrets`). Their results go back to the model or to a function of this module,
//! which says what to show ([`Loaded`], [`ActivityView`], [`GroupsView`], [`ApplyStep`],
//! [`HomeFolderStep`]). Writing goes through the preview of the application: the model only
//! builds the changeset.

use annuaire_codecs::uac::UserAccountControl;
use annuaire_core::cache::Source;
use annuaire_core::changes::Changeset;
use annuaire_core::connection::Failure;
use annuaire_core::home_folder::{Plan, Unc};
use annuaire_core::membership::{Membership, MembershipError};
use annuaire_core::model::{DomainPolicy, Object};
use annuaire_core::source::{Item, Record, Survey, SurveyError, name_from_dn};
use annuaire_core::store::now;
use annuaire_core::writer::PrepareError;

use crate::countries::{self, Country};
use crate::errors;
use crate::i18n::{fill, tr, tr_n};
use crate::sheet_secrets::Secrets;
use crate::sheet_tabs::{ProtectionView, Tabs};
use crate::sheet_views::{self as sv, ActivityLine, Draft, ElementView};
use crate::unicode::casefold;
use crate::views;

/// Read for the sheet besides the attributes of the model (`ATTRIBUTS_DETAIL`).
pub const DETAIL_ATTRIBUTES: [&str; 30] = [
    // identity and contact (user)
    "initials",
    "physicalDeliveryOfficeName",
    "telephoneNumber",
    "mobile",
    "wWWHomePage",
    "streetAddress",
    "postalCode",
    "l",
    "st",
    "c",
    "co",
    "countryCode",
    "title",
    "department",
    "company",
    "manager",
    // profile
    "profilePath",
    "scriptPath",
    "homeDirectory",
    "homeDrive",
    // group, computer
    "info",
    "managedBy",
    "location",
    "operatingSystemServicePack",
    // user: effective password policy (constructed attribute, ADR 0014 § 6)
    "msDS-ResultantPSO",
    // account tabs (J9.3)
    "logonHours",
    "userWorkstations",
    "servicePrincipalName",
    "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity",
];

/// Reads the object of the sheet from the source (one round trip). Blocking.
pub fn read_record(source: &dyn Source, dn: &str) -> Result<Option<Record>, Failure> {
    source.record(dn, &DETAIL_ATTRIBUTES)
}

/// What the reading of the object gives to show.
#[derive(Debug)]
pub enum Loaded {
    Record(Box<Record>),
    /// The error page, with its title and its detail.
    Failed {
        title: String,
        detail: String,
    },
}

/// Reads the answer of [`read_record`].
pub fn loaded(read: Result<Option<Record>, Failure>, domain: &str, dn: &str) -> Loaded {
    match read {
        Ok(Some(record)) => Loaded::Record(Box::new(record)),
        Ok(None) => Loaded::Failed {
            title: tr("This object no longer exists."),
            detail: dn.to_owned(),
        },
        Err(failure) => {
            let problem = errors::failure_problem(&failure, domain);
            Loaded::Failed {
                title: problem.message,
                detail: problem.detail,
            }
        }
    }
}

/// What the banner of a sheet says under a read-only profile.
pub fn read_only_banner() -> String {
    tr("Read-only profile: the properties cannot be modified.")
}

/// A value shown in a row: « — » when there is none.
pub fn value_or_dash(text: &str) -> String {
    if text.is_empty() {
        "—".to_owned()
    } else {
        text.to_owned()
    }
}

// --- What the type of the object shows ---------------------------------------------------

/// Groups of rows and tabs shown for the type of the object (`_groupes_visibles`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sections {
    /// Logon hours and workstations.
    pub restrictions: bool,
    pub identity: bool,
    pub contact: bool,
    pub organization: bool,
    pub group: bool,
    pub computer: bool,
    pub profile: bool,
    pub logon: bool,
    pub state: bool,
    pub options: bool,
    pub expiration: bool,
    /// SID and the like, in the first tab.
    pub principal: bool,
    /// « Must change the password at next logon ».
    pub change_password: bool,
    /// Effective password policy.
    pub resultant_policy: bool,
    pub account_tab: bool,
    pub members_tab: bool,
    pub groups_tab: bool,
    pub policy_tab: bool,
    pub delegation_tab: bool,
    pub laps_tab: bool,
    pub bitlocker_tab: bool,
}

impl Sections {
    pub fn of(object: &Object) -> Self {
        let user = matches!(object, Object::User { .. });
        let account = object.account().is_some();
        let group = matches!(object, Object::Group { .. });
        // A contact (J9.2) has the identity, the address and the organization of a user.
        let person = user || matches!(object, Object::Contact { .. });
        let computer = matches!(object, Object::Computer { .. });
        Self {
            restrictions: user,
            identity: person,
            contact: person,
            organization: person,
            group,
            computer,
            profile: user,
            logon: account,
            state: account,
            options: account,
            expiration: account,
            principal: account,
            change_password: user,
            resultant_policy: user,
            account_tab: account,
            members_tab: group,
            groups_tab: account || group,
            policy_tab: account,
            delegation_tab: account,
            laps_tab: computer,
            bitlocker_tab: computer,
        }
    }
}

/// What is read after the display (`_lancer_suites`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FollowUp {
    /// Last activity, on every DC (`Source::activity`).
    pub activity: bool,
    /// Groups of the object (`Source::groups`).
    pub groups: bool,
    /// Members of the group (`Source::members`).
    pub members: bool,
    /// The home folder on its share ([`SheetModel::home_folder_to_check`]).
    pub home_folder: bool,
}

impl FollowUp {
    pub fn of(object: &Object) -> Self {
        let account = object.account().is_some();
        let group = matches!(object, Object::Group { .. });
        Self {
            activity: account,
            groups: account || group,
            members: group,
            home_folder: account,
        }
    }
}

// --- What the object read shows ----------------------------------------------------------

/// « Must change the password »: not possible if the password never expires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeRequired {
    pub possible: bool,
    /// Why it is not possible; empty otherwise.
    pub subtitle: String,
}

/// `_actualiser_changement_exige`.
pub fn change_required(uac: u32) -> ChangeRequired {
    let possible = sv::change_possible(uac);
    ChangeRequired {
        possible,
        subtitle: if possible {
            String::new()
        } else {
            tr("Not applicable: the password never expires.")
        },
    }
}

/// The « Account » part of an object read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountView {
    pub sid: String,
    pub state: String,
    pub password: String,
    pub uac: u32,
    pub must_change: bool,
    pub change: ChangeRequired,
    /// The account has a last valid day.
    pub expires: bool,
    /// That day as typed (`31/12/2026`); empty without one.
    pub expiration_day: String,
    /// The same for a row that only shows it: « Never » without one.
    pub expiration_shown: String,
}

impl AccountView {
    /// The option `flag` of `userAccountControl` is set.
    pub fn option(&self, flag: u32) -> bool {
        UserAccountControl(self.uac).contains(flag)
    }
}

fn account_view(object: &Object, policy: Option<&DomainPolicy>) -> Option<AccountView> {
    let account = object.account()?;
    let end = sv::end_of_account(account.account_expires);
    let day = sv::day_text(end.as_ref());
    Some(AccountView {
        sid: account
            .sid
            .as_ref()
            .map_or_else(|| "—".to_owned(), ToString::to_string),
        state: sv::account_state(account, policy, now()),
        password: if account.must_change_password() {
            tr("Change required at next logon")
        } else {
            sv::nttime_text(account.pwd_last_set)
        },
        uac: account.uac,
        must_change: account.must_change_password(),
        change: change_required(account.uac),
        expires: end.is_some(),
        expiration_shown: if day.is_empty() {
            tr("Never")
        } else {
            day.clone()
        },
        expiration_day: day,
    })
}

/// The list of the countries: none, the value read if the ISO list does not know it, the
/// list (`_afficher_pays`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryChoices {
    pub labels: Vec<String>,
    pub selected: usize,
}

fn country_choices(origin: &[(String, String)]) -> (Vec<Option<Country>>, CountryChoices) {
    let value = |attribute: &str| {
        origin
            .iter()
            .find(|(a, _)| a == attribute)
            .map_or_else(String::new, |(_, v)| v.clone())
    };
    let (c, co, number) = (value("c"), value("co"), value("countryCode"));
    let mut present = countries::current(&c, &co);
    let mut choices: Vec<Option<Country>> = vec![None];
    if present.is_none() && !co.trim().is_empty() {
        let unknown = Country {
            code: c.clone(),
            number: number.trim().parse().unwrap_or(0),
            name: co.clone(),
        };
        choices.push(Some(unknown.clone()));
        present = Some(unknown);
    }
    choices.extend(countries::sorted().into_iter().map(Some));
    let labels: Vec<String> = choices
        .iter()
        .map(|p| match p {
            None => tr("None"),
            // The value read is shown as is (`co`), not translated.
            Some(p) if Some(p) == present.as_ref() && countries::by_code(&p.code).is_none() => {
                p.name.clone()
            }
            Some(p) => p.label(),
        })
        .collect();
    let selected = choices.iter().position(|p| *p == present).unwrap_or(0);
    (choices, CountryChoices { labels, selected })
}

/// What a sheet shows of the object read, besides the rows named after an attribute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// Title of the sheet: the name, else the DN.
    pub title: String,
    /// Name in the header: the name, else the one of the DN.
    pub heading: String,
    /// Type of the object, under the name.
    pub kind: String,
    pub location: String,
    pub dn: String,
    pub created: String,
    pub modified: String,
    /// Readable path of the manager, « — » without one.
    pub manager: String,
    /// Category and scope of a group.
    pub group: Option<(String, String)>,
    /// Effective password policy of a user.
    pub resultant_policy: Option<String>,
    pub sections: Sections,
    /// The country can be chosen (a person, in a profile that writes).
    pub countries: Option<CountryChoices>,
    pub account: Option<AccountView>,
    pub protection: ProtectionView,
    /// The choice of delegation of an account.
    pub delegation: Option<annuaire_core::account_tabs::Delegation>,
}

/// The bar of the pending changes (`_actualiser_barre`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bar {
    pub revealed: bool,
    pub summary: String,
    /// « Apply » can be pressed: changes pending, and no input refused.
    pub can_apply: bool,
    /// The sheet closes without a question: nothing pending.
    pub can_close: bool,
}

/// The question asked when a sheet with pending changes is closed (`do_close_attempt`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscardQuestion {
    pub heading: String,
    pub body: String,
    pub keep: String,
    pub discard: String,
}

pub fn discard_question() -> DiscardQuestion {
    DiscardQuestion {
        heading: tr("Discard the changes?"),
        body: tr("The changes in these properties have not been applied."),
        keep: tr("Keep Editing"),
        discard: tr("Discard"),
    }
}

// --- The model ---------------------------------------------------------------------------

/// What an interface keeps while the sheet of an object is open.
#[derive(Debug, Default)]
pub struct SheetModel {
    pub dn: String,
    pub read_only: bool,
    /// Readings started before a « Read again »: their results are dropped.
    generation: u64,
    pub record: Option<Record>,
    pub policy: Option<DomainPolicy>,
    pub draft: Draft,
    /// Attributes whose input is refused beforehand: « Apply » waits.
    invalid: Vec<String>,
    /// One entry per row of the list of countries: none, then the ISO list (preceded by the
    /// value read if it is not in it).
    countries: Vec<Option<Country>>,
    /// What the account tabs read (J9.3).
    pub tabs: Tabs,
    /// The secrets of a computer (J9.4): read on demand, kept while the sheet is open.
    pub secrets: Secrets,
    pub members: MemberList,
}

impl SheetModel {
    pub fn new(dn: &str, read_only: bool) -> Self {
        Self {
            dn: dn.to_owned(),
            read_only,
            ..Self::default()
        }
    }

    /// A reading of the object starts (opening, « Read again », after a write): the results
    /// of the readings before it will be dropped. Returns its generation.
    pub fn begin_load(&mut self) -> u64 {
        self.generation += 1;
        self.generation
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// A result of the reading `generation` is still wanted.
    pub fn is_current(&self, generation: u64) -> bool {
        self.generation == generation
    }

    /// The object read, if it could be.
    pub fn object(&self) -> Option<Object> {
        match self.record.as_ref().map(|r| &r.item) {
            Some(Item::Object(object)) => Some((**object).clone()),
            _ => None,
        }
    }

    /// Keeps the object read and starts from an empty draft (`afficher`). `fields`: the
    /// attributes the interface lets the user type in place for this object, in its order
    /// (those of [`sv::EDITABLE`] it shows as entries). The error is the title and the
    /// detail of the error page (an entry that could not be read as an object).
    pub fn show(&mut self, record: Record, fields: &[String]) -> Result<Shown, (String, String)> {
        let object = match &record.item {
            Item::Object(object) => (**object).clone(),
            Item::Unreadable { dn, error, .. } => return Err((error.clone(), dn.clone())),
        };
        let common = object.common();
        let dn = common.dn.clone();
        let mut origin: Vec<(String, String)> = fields
            .iter()
            .map(|name| (name.clone(), record.text(name)))
            .collect();
        let user = matches!(object, Object::User { .. });
        let person = user || matches!(object, Object::Contact { .. });
        let mut choices = None;
        if person && !self.read_only {
            for attribute in countries::ATTRIBUTES {
                origin.push((attribute.to_owned(), record.text(attribute)));
            }
            let (countries, shown) = country_choices(&origin);
            self.countries = countries;
            choices = Some(shown);
        }
        if let Some(account) = object.account() {
            origin.push((
                "userAccountControl".to_owned(),
                UserAccountControl(account.uac).encode().to_string(),
            ));
            origin.push(("accountExpires".to_owned(), record.text("accountExpires")));
            origin.push(("pwdLastSet".to_owned(), record.text("pwdLastSet")));
        }
        let manager = record.text("manager");
        let resultant = record.text("msDS-ResultantPSO");
        let shown = Shown {
            title: if common.name.is_empty() {
                dn.clone()
            } else {
                common.name.clone()
            },
            heading: if common.name.is_empty() {
                name_from_dn(&dn)
            } else {
                common.name.clone()
            },
            kind: views::row_from_item(&record.item).kind_label,
            location: sv::location(&dn),
            created: sv::date_text(common.created),
            modified: sv::date_text(common.modified),
            manager: if manager.is_empty() {
                "—".to_owned()
            } else {
                sv::readable_path(&manager)
            },
            group: match &object {
                Object::Group { group_type, .. } => Some((
                    sv::category_label(group_type.as_ref()),
                    sv::scope_label(group_type.as_ref()),
                )),
                _ => None,
            },
            resultant_policy: user.then(|| {
                sv::resultant_policy((!resultant.is_empty()).then_some(resultant.as_str()))
            }),
            sections: Sections::of(&object),
            countries: choices,
            account: account_view(&object, self.policy.as_ref()),
            protection: self.tabs.protection_shown(self.read_only),
            delegation: object.account().map(|a| {
                annuaire_core::account_tabs::Delegation::of(
                    a.uac,
                    record
                        .entry
                        .values(annuaire_core::account_tabs::DELEGATE_TO)
                        .len(),
                )
            }),
            dn,
        };
        self.draft = Draft::new(origin);
        self.tabs.show(&record);
        self.record = Some(record);
        self.invalid.clear();
        Ok(shown)
    }

    /// The policy of the domain, read once: the state of the account to show with it (the
    /// state « locked out » needs it), None for an object that is not an account.
    pub fn policy_read(&mut self, policy: DomainPolicy) -> Option<String> {
        self.policy = Some(policy);
        let object = self.object()?;
        let account = object.account()?;
        Some(sv::account_state(account, Some(&policy), now()))
    }

    // --- Changes in place ---------------------------------------------------------------

    /// An input is refused beforehand (`problem`: why) or accepted again: « Apply » waits
    /// while one is refused.
    fn mark(&mut self, attribute: &str, problem: Option<&str>) {
        self.invalid.retain(|a| a != attribute);
        if problem.is_some() {
            self.invalid.push(attribute.to_owned());
        }
    }

    /// Text typed in the row of `attribute` (`entry_changed`): the problem to show on the
    /// row, None if the input can be applied.
    pub fn input(&mut self, attribute: &str, text: &str) -> Option<String> {
        let problem = sv::check_input(attribute, text);
        self.mark(attribute, problem.as_deref());
        let _ = self.draft.input(attribute, text);
        problem
    }

    /// An option of the account switched (`_option_changee`); returns what « Must change the
    /// password » becomes with the new flags.
    pub fn set_option(&mut self, flag: u32, active: bool) -> ChangeRequired {
        let present = self
            .draft
            .value("userAccountControl")
            .trim()
            .parse::<i64>()
            .unwrap_or(0);
        let new = sv::uac_with(present, flag, active);
        let _ = self.draft.input("userAccountControl", &new.to_string());
        change_required((new & 0xFFFF_FFFF) as u32)
    }

    fn origin_of(&self, attribute: &str) -> String {
        self.draft
            .origin
            .iter()
            .find(|(a, _)| a == attribute)
            .map_or_else(String::new, |(_, v)| v.clone())
    }

    /// « Must change the password at next logon » switched (`change_required`); false
    /// before an object is read.
    pub fn set_change_required(&mut self, required: bool) -> bool {
        if self.record.is_none() {
            return false;
        }
        let value = sv::change_required_value(&self.origin_of("pwdLastSet"), required);
        let _ = self.draft.input("pwdLastSet", &value);
        true
    }

    /// An object is read and its country can be chosen.
    pub fn has_countries(&self) -> bool {
        self.record.is_some() && !self.countries.is_empty()
    }

    /// The row `index` of the list of countries chosen (`country_changed`); false if
    /// nothing changes (no object, no list, no such row).
    pub fn set_country(&mut self, index: usize) -> bool {
        if self.record.is_none() || self.countries.is_empty() {
            return false;
        }
        let Some(choice) = self.countries.get(index).cloned() else {
            return false;
        };
        self.draft.input_country(choice.as_ref());
        true
    }

    /// The row of the list of countries of this ISO code (empty: none).
    pub fn country_position(&self, code: &str) -> Option<usize> {
        self.countries.iter().position(|c| match c {
            None => code.is_empty(),
            Some(c) => c.code == code,
        })
    }

    /// The last valid day switched or typed (`expiration_changed`): `Ok(false)` before an
    /// object is read, the problem to show on the entry if the day cannot be read.
    pub fn set_expiration(&mut self, expires: bool, day: &str) -> Result<bool, String> {
        if self.record.is_none() {
            return Ok(false);
        }
        let mut end = None;
        if expires {
            match sv::parse_day(day) {
                Ok(day) => end = Some(day),
                Err(problem) => {
                    self.mark("accountExpires", Some(&problem));
                    return Err(problem);
                }
            }
        }
        self.mark("accountExpires", None);
        let value = sv::expiration_value(&self.origin_of("accountExpires"), end);
        let _ = self.draft.input("accountExpires", &value);
        Ok(true)
    }

    /// `_actualiser_barre`.
    pub fn bar(&self) -> Bar {
        let n = self.draft.count();
        Bar {
            revealed: n > 0 && !self.read_only,
            summary: fill(
                &tr_n("{n} pending change", "{n} pending changes", n as u64),
                &[("n", &n.to_string())],
            ),
            can_apply: n > 0 && self.invalid.is_empty(),
            can_close: n == 0,
        }
    }

    /// « Discard » (`abandon`): the object to show again as it was read, and whether its
    /// members must be read again (a group).
    pub fn discard(&self) -> Option<(Record, bool)> {
        let record = self.record.clone()?;
        let group = matches!(&record.item, Item::Object(o) if matches!(**o, Object::Group { .. }));
        Some((record, group))
    }

    /// `_ecriture_finie`: the preview closed without writing keeps the draft (false);
    /// otherwise the draft is emptied and the object must be read again (true).
    pub fn write_finished(&mut self, written: bool) -> bool {
        if written {
            self.draft.clear();
        }
        written
    }

    // --- Home folder (ADR 0027) ---------------------------------------------------------

    /// The home folder written in the sheet, to look for on its share
    /// (`sv::plan_home_folder`); None when there is nothing to check (read-only profile, no
    /// UNC path).
    pub fn home_folder_to_check(&self) -> Option<String> {
        let directory = self.draft.value("homeDirectory");
        (!self.read_only && Unc::parse(&directory).is_some()).then_some(directory)
    }
}

/// « Create Home Folder » is offered only when the folder is missing: its path then.
pub fn home_folder_missing(
    planned: &Result<Option<(String, Plan)>, PrepareError>,
) -> Option<String> {
    match planned {
        Ok(Some((unc, Plan::Create(_)))) => Some(unc.clone()),
        _ => None,
    }
}

/// What « Create Home Folder » comes to, once the folder is planned again.
#[derive(Debug)]
pub enum HomeFolderStep {
    /// The folder alone, for the preview, with the permissions of ADUC.
    Propose(Changeset),
    /// Created meanwhile: the row disappears, with this notice.
    Exists(String),
    /// No longer a folder to create: the row disappears.
    Nothing,
    /// The folder cannot be planned: an alert with this title and this message.
    Failed { title: String, message: String },
}

pub fn home_folder_step(
    planned: Result<Option<(String, Plan)>, PrepareError>,
    domain: &str,
) -> HomeFolderStep {
    match planned {
        Ok(Some((_, Plan::Create(op)))) => HomeFolderStep::Propose(Changeset {
            operations: vec![*op],
            remarks: Vec::new(),
        }),
        Ok(Some((unc, Plan::Exists { .. }))) => HomeFolderStep::Exists(fill(
            &tr("The home folder “{p}” already exists."),
            &[("p", &unc)],
        )),
        Ok(None) => HomeFolderStep::Nothing,
        Err(error) => HomeFolderStep::Failed {
            title: tr("Cannot prepare"),
            message: errors::prepare_message(&error, domain),
        },
    }
}

// --- « Apply » ---------------------------------------------------------------------------

/// What « Apply » comes to, once the draft is prepared (`sv::prepare_changeset`).
#[derive(Debug)]
pub enum ApplyStep {
    /// The changeset, for the preview.
    Propose(Changeset),
    /// The directory already has the values wanted (changed elsewhere meanwhile): this
    /// notice, the draft emptied, the object read again.
    AlreadyThere(String),
    /// The changes cannot be prepared: an alert with this title and this message.
    Failed { title: String, message: String },
}

pub fn apply_step(prepared: Result<Option<Changeset>, PrepareError>, domain: &str) -> ApplyStep {
    match prepared {
        Err(error) => ApplyStep::Failed {
            title: tr("Cannot prepare"),
            message: errors::prepare_message(&error, domain),
        },
        Ok(None) => ApplyStep::AlreadyThere(tr("The directory already has these values.")),
        Ok(Some(changeset)) => ApplyStep::Propose(changeset),
    }
}

/// The label of the button that closes an alert.
pub fn close_label() -> String {
    tr("Close")
}

// --- Last activity -----------------------------------------------------------------------

/// What the row of the last activity says while every DC is asked.
pub fn activity_checking() -> String {
    tr("Checking each controller…")
}

/// The tooltip of the mark of the most recent value.
pub fn most_recent_tooltip() -> String {
    tr("Most recent value")
}

/// The last activity read on every DC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivityView {
    pub summary: String,
    /// One line per source; empty when the reading failed.
    pub lines: Vec<ActivityLine>,
}

/// Reads the answer of `Source::activity` for `object`.
pub fn activity_view(
    read: Result<Survey, SurveyError>,
    object: &Object,
    domain: &str,
) -> ActivityView {
    let survey = match read {
        Ok(survey) => survey,
        Err(error) => {
            let message = match error {
                SurveyError::Failure(f) => errors::failure_problem(&f, domain).message,
                SurveyError::Search(e) => errors::search_problem(&e, domain).message,
                SurveyError::Cancelled => String::new(),
            };
            return ActivityView {
                summary: fill(
                    &tr("Check not possible: {message}"),
                    &[("message", &message)],
                ),
                lines: Vec::new(),
            };
        }
    };
    let mut summary = sv::activity_summary(&survey, &object.common().dn);
    if !survey.failures.is_empty() {
        summary = fill(
            &tr("{resume}, a controller did not respond"),
            &[("resume", &summary)],
        );
    }
    let message =
        |e: &annuaire_core::search::SearchError| errors::search_problem(e, domain).message;
    ActivityView {
        summary,
        lines: sv::activity_lines(&survey, object, &message),
    }
}

// --- Groups of the object ----------------------------------------------------------------

/// What the lists of groups say while they are read.
pub fn reading_text() -> String {
    tr("Reading…")
}

/// The groups of an object: the primary group, the direct ones, all of them by nesting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupsView {
    pub primary_title: String,
    pub primary_subtitle: String,
    pub direct: Vec<ElementView>,
    pub recursive: Vec<ElementView>,
}

/// Reads the answer of `Source::groups`; the error is shown in place of the primary group.
pub fn groups_view(
    read: Result<Membership, MembershipError>,
    domain: &str,
) -> Result<GroupsView, String> {
    let membership = read.map_err(|error| errors::membership_message(&error, domain))?;
    let (primary_title, primary_subtitle) = match &membership.primary {
        Some(primary) => (name_from_dn(primary), sv::location(primary)),
        None => ("—".to_owned(), String::new()),
    };
    let elements = |dns: &[String]| -> Vec<ElementView> {
        let mut views: Vec<ElementView> = dns.iter().map(|d| sv::element_from_dn(d)).collect();
        sv::sort_elements(&mut views);
        views
    };
    Ok(GroupsView {
        primary_title,
        primary_subtitle,
        direct: elements(&membership.direct),
        recursive: elements(membership.recursive.as_deref().unwrap_or_default()),
    })
}

// --- Members of a group ------------------------------------------------------------------

/// What the draft wants of a member shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemberState {
    #[default]
    Unchanged,
    ToAdd,
    ToRemove,
}

impl MemberState {
    /// What the row says: nothing, « to add », « to remove ».
    pub fn text(self) -> String {
        match self {
            Self::Unchanged => String::new(),
            Self::ToAdd => tr("to add"),
            Self::ToRemove => tr("to remove"),
        }
    }
}

/// A row of the list of members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    pub view: ElementView,
    pub state: MemberState,
}

/// What a gesture changes in the list of members shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemberChange {
    /// A row added at the end.
    Appended(MemberRow),
    /// The row at this position disappears.
    Removed(usize),
    /// The row at this position changes of state.
    State(usize, MemberState),
}

/// The members of a group as the sheet shows them: read by pages, in the order of `member`
/// as they arrive, then by name; the draft marks those to add and to remove.
#[derive(Debug, Default)]
pub struct MemberList {
    rows: Vec<MemberRow>,
}

impl MemberList {
    /// The members are read (again): the list is emptied.
    pub fn begin(&mut self) {
        self.rows.clear();
    }

    /// What the count says while the members are read.
    pub fn reading_text() -> String {
        tr("Reading members…")
    }

    pub fn rows(&self) -> &[MemberRow] {
        &self.rows
    }

    pub fn len(&self) -> usize {
        self.rows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// A page of the flux; returns the rows to show after those already shown.
    pub fn receive(&mut self, items: &[Item]) -> Vec<MemberRow> {
        let rows: Vec<MemberRow> = items
            .iter()
            .map(|i| MemberRow {
                view: sv::element_from_item(i),
                state: MemberState::Unchanged,
            })
            .collect();
        self.rows.extend(rows.iter().cloned());
        rows
    }

    /// The flux ended: the rows by name, to show in place of those shown.
    pub fn finish(&mut self) -> &[MemberRow] {
        self.rows
            .sort_by_cached_key(|r| (casefold(&r.view.title), casefold(&r.view.dn)));
        &self.rows
    }

    /// `{n} members`.
    pub fn count_text(&self) -> String {
        let n = self.rows.len() as u64;
        fill(
            &tr_n("{n} member", "{n} members", n),
            &[("n", &views::number(n))],
        )
    }

    /// The row of this DN (compared without case).
    pub fn position(&self, dn: &str) -> Option<usize> {
        self.rows
            .iter()
            .position(|r| r.view.dn.eq_ignore_ascii_case(dn))
    }

    /// Member to add (search dialog); without effect if it is already there, unless it was
    /// to remove (`ajouter_membre`).
    pub fn add(&mut self, draft: &mut Draft, view: ElementView) -> Option<MemberChange> {
        if let Some(position) = self.position(&view.dn) {
            let row = self.rows.get_mut(position)?;
            if row.state != MemberState::ToRemove {
                return None;
            }
            draft.add_member(row.view.clone());
            row.state = MemberState::Unchanged;
            return Some(MemberChange::State(position, MemberState::Unchanged));
        }
        draft.add_member(view.clone());
        let row = MemberRow {
            view,
            state: MemberState::ToAdd,
        };
        self.rows.push(row.clone());
        Some(MemberChange::Appended(row))
    }

    /// The rows chosen are removed (`remove_members`): a member that was to add disappears,
    /// another is marked. The changes are given from the last row to the first, so that the
    /// positions stay those of the list shown.
    pub fn remove(&mut self, draft: &mut Draft, positions: &[usize]) -> Vec<MemberChange> {
        let mut positions = positions.to_vec();
        positions.sort_unstable_by(|a, b| b.cmp(a));
        let mut changes = Vec::new();
        for position in positions {
            let Some(row) = self.rows.get_mut(position) else {
                continue;
            };
            draft.remove_member(row.view.clone());
            if row.state == MemberState::ToAdd {
                self.rows.remove(position);
                changes.push(MemberChange::Removed(position));
            } else {
                row.state = MemberState::ToRemove;
                changes.push(MemberChange::State(position, MemberState::ToRemove));
            }
        }
        changes
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use std::time::SystemTime;

    use annuaire_core::session::Entry;

    use super::*;

    fn text(value: &str) -> Vec<Vec<u8>> {
        vec![value.as_bytes().to_vec()]
    }

    fn record(dn: &str, classes: &[&str], extra: &[(&str, &str)]) -> Record {
        let mut attributes = vec![
            (
                "objectClass".to_owned(),
                classes.iter().map(|c| c.as_bytes().to_vec()).collect(),
            ),
            ("name".to_owned(), text(&name_from_dn(dn))),
        ];
        attributes.extend(extra.iter().map(|(a, v)| ((*a).to_owned(), text(v))));
        let entry = Entry {
            dn: dn.to_owned(),
            attributes,
        };
        Record {
            item: Item::from_entry(&entry),
            entry,
            date: SystemTime::now(),
        }
    }

    const USER: [&str; 4] = ["top", "person", "organizationalPerson", "user"];

    fn alice(extra: &[(&str, &str)]) -> Record {
        let mut all = vec![
            ("sAMAccountName", "alice"),
            ("userAccountControl", "512"),
            ("pwdLastSet", "134000000000000000"),
            ("description", "Comptable"),
        ];
        all.extend_from_slice(extra);
        record("CN=alice,OU=Labo,DC=lab,DC=test", &USER, &all)
    }

    fn group() -> Record {
        record(
            "CN=G1,OU=Labo,DC=lab,DC=test",
            &["top", "group"],
            &[("sAMAccountName", "G1"), ("groupType", "-2147483646")],
        )
    }

    fn fields(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn sections_by_type() {
        let Item::Object(user) = alice(&[]).item else {
            panic!("user not read")
        };
        let sections = Sections::of(&user);
        assert!(sections.identity && sections.profile && sections.account_tab);
        assert!(sections.change_password && sections.delegation_tab && sections.groups_tab);
        assert!(!sections.group && !sections.members_tab && !sections.laps_tab);
        assert_eq!(
            FollowUp::of(&user),
            FollowUp {
                activity: true,
                groups: true,
                members: false,
                home_folder: true
            }
        );
        let Item::Object(group) = group().item else {
            panic!("group not read")
        };
        let sections = Sections::of(&group);
        assert!(sections.group && sections.members_tab && sections.groups_tab);
        assert!(!sections.identity && !sections.account_tab && !sections.policy_tab);
        assert_eq!(
            FollowUp::of(&group),
            FollowUp {
                activity: false,
                groups: true,
                members: true,
                home_folder: false
            }
        );
        let Item::Object(computer) = record(
            "CN=PC1,OU=Labo,DC=lab,DC=test",
            &["top", "person", "organizationalPerson", "user", "computer"],
            &[("sAMAccountName", "PC1$"), ("userAccountControl", "4096")],
        )
        .item
        else {
            panic!("computer not read")
        };
        let sections = Sections::of(&computer);
        assert!(sections.computer && sections.laps_tab && sections.bitlocker_tab);
        assert!(sections.account_tab && !sections.identity && !sections.change_password);
    }

    #[test]
    fn generations_drop_late_results() {
        let mut model = SheetModel::new("CN=alice,OU=Labo,DC=lab,DC=test", false);
        let first = model.begin_load();
        assert!(model.is_current(first));
        let second = model.begin_load();
        assert!(!model.is_current(first) && model.is_current(second));
        assert_eq!(model.generation(), second);
    }

    #[test]
    fn loading_outcomes() {
        assert!(matches!(
            loaded(Ok(Some(alice(&[]))), "lab.test", "x"),
            Loaded::Record(_)
        ));
        let Loaded::Failed { title, detail } = loaded(Ok(None), "lab.test", "CN=gone,DC=lab")
        else {
            panic!("a missing object is a failure")
        };
        assert_eq!(title, "This object no longer exists.");
        assert_eq!(detail, "CN=gone,DC=lab");
    }

    #[test]
    fn shows_a_user_and_starts_an_empty_draft() {
        let mut model = SheetModel::new("CN=alice,OU=Labo,DC=lab,DC=test", false);
        model.begin_load();
        let shown = model
            .show(
                alice(&[("c", "FR"), ("co", "France"), ("countryCode", "250")]),
                &fields(&["description", "telephoneNumber"]),
            )
            .unwrap();
        assert_eq!(shown.title, "alice");
        assert_eq!(shown.heading, "alice");
        assert_eq!(shown.location, "lab.test/Labo");
        assert_eq!(shown.manager, "—");
        assert_eq!(shown.group, None);
        assert!(shown.resultant_policy.is_some());
        let account = shown.account.unwrap();
        assert!(account.change.possible && !account.must_change && !account.expires);
        assert_eq!(account.expiration_day, "");
        assert_eq!(account.expiration_shown, "Never");
        assert!(!account.option(UserAccountControl::ACCOUNTDISABLE));
        // The country read is chosen in the list; the first row is « None ».
        let countries = shown.countries.unwrap();
        assert_eq!(countries.labels[0], "None");
        assert_eq!(
            model.country_position("FR"),
            Some(countries.selected),
            "{:?}",
            countries.labels.get(countries.selected)
        );
        assert_eq!(model.country_position(""), Some(0));
        // The protection is read after the display.
        assert!(!shown.protection.sensitive);
        assert_eq!(
            shown.delegation,
            Some(annuaire_core::account_tabs::Delegation::None)
        );

        assert_eq!(model.draft.count(), 0);
        assert_eq!(model.draft.value("description"), "Comptable");
        assert_eq!(model.draft.value("userAccountControl"), "512");
        let bar = model.bar();
        assert!(!bar.revealed && !bar.can_apply && bar.can_close);
        assert_eq!(bar.summary, "0 pending changes");
    }

    #[test]
    fn a_read_only_profile_has_no_country_list() {
        let mut model = SheetModel::new("CN=alice,OU=Labo,DC=lab,DC=test", true);
        let shown = model.show(alice(&[]), &[]).unwrap();
        assert_eq!(shown.countries, None);
        assert!(!model.set_country(0));
        assert_eq!(model.home_folder_to_check(), None);
        assert_eq!(
            read_only_banner(),
            "Read-only profile: the properties cannot be modified."
        );
    }

    #[test]
    fn an_unreadable_entry_is_the_error_page() {
        let mut model = SheetModel::new("CN=x,DC=lab,DC=test", false);
        let unreadable = Record {
            item: Item::Unreadable {
                dn: "CN=x,DC=lab,DC=test".to_owned(),
                name: "x".to_owned(),
                error: "Unreadable".to_owned(),
            },
            entry: Entry {
                dn: "CN=x,DC=lab,DC=test".to_owned(),
                attributes: Vec::new(),
            },
            date: SystemTime::now(),
        };
        assert_eq!(
            model.show(unreadable, &[]),
            Err(("Unreadable".to_owned(), "CN=x,DC=lab,DC=test".to_owned()))
        );
        assert!(model.record.is_none());
    }

    #[test]
    fn inputs_and_the_bar() {
        let mut model = SheetModel::new("CN=alice,OU=Labo,DC=lab,DC=test", false);
        // Before an object is read, the switches change nothing.
        assert!(!model.set_change_required(true));
        assert_eq!(model.set_expiration(true, "31/12/2030"), Ok(false));
        model
            .show(alice(&[]), &fields(&["description", "userWorkstations"]))
            .unwrap();

        assert_eq!(model.input("description", "Chef comptable"), None);
        let bar = model.bar();
        assert!(bar.revealed && bar.can_apply && !bar.can_close);
        assert_eq!(bar.summary, "1 pending change");
        // Back to the value read: no longer a change.
        assert_eq!(model.input("description", "Comptable"), None);
        assert!(model.bar().can_close);

        // An input refused beforehand: « Apply » waits until it is put right.
        let refused = model.set_expiration(true, "pas une date");
        assert!(refused.is_err());
        model.input("description", "x");
        let bar = model.bar();
        assert!(bar.revealed && !bar.can_apply);
        assert_eq!(model.set_expiration(true, "31/12/2030"), Ok(true));
        let bar = model.bar();
        assert!(bar.can_apply);
        assert_eq!(bar.summary, "2 pending changes");
        // The switch off: never, as read, and the day typed no longer matters.
        assert_eq!(model.set_expiration(false, "pas une date"), Ok(true));
        assert_eq!(model.bar().summary, "1 pending change");

        // « Password never expires » makes « Must change the password » not applicable.
        let change = model.set_option(UserAccountControl::DONT_EXPIRE_PASSWD, true);
        assert!(!change.possible);
        assert_eq!(
            change.subtitle,
            "Not applicable: the password never expires."
        );
        assert_eq!(model.draft.value("userAccountControl"), "66048");
        let change = model.set_option(UserAccountControl::DONT_EXPIRE_PASSWD, false);
        assert!(change.possible && change.subtitle.is_empty());

        assert!(model.set_change_required(true));
        assert_eq!(model.draft.value("pwdLastSet"), "0");
        assert!(model.set_change_required(false));
        assert_eq!(model.draft.value("pwdLastSet"), "134000000000000000");

        // A read-only profile never shows the bar.
        model.read_only = true;
        assert!(!model.bar().revealed);
    }

    #[test]
    fn country_choice_counts_for_one_change() {
        let mut model = SheetModel::new("CN=alice,OU=Labo,DC=lab,DC=test", false);
        // As the directory has it without a country: no `c` nor `co`, `countryCode` 0.
        model.show(alice(&[("countryCode", "0")]), &[]).unwrap();
        let france = model.country_position("FR").unwrap();
        assert!(model.set_country(france));
        assert_eq!(model.draft.count(), 1);
        assert_eq!(model.draft.value("c"), "FR");
        assert!(model.set_country(0));
        assert_eq!(model.draft.count(), 0);
        assert!(!model.set_country(100_000));
    }

    #[test]
    fn a_country_out_of_the_list_is_kept_as_read() {
        let mut model = SheetModel::new("CN=alice,OU=Labo,DC=lab,DC=test", false);
        let shown = model
            .show(alice(&[("c", "ZZ"), ("co", "Syldavie")]), &[])
            .unwrap();
        let countries = shown.countries.unwrap();
        assert_eq!(countries.selected, 1);
        assert_eq!(countries.labels[1], "Syldavie");
        assert_eq!(model.country_position("ZZ"), Some(1));
    }

    #[test]
    fn discard_and_write() {
        let mut model = SheetModel::new("CN=G1,OU=Labo,DC=lab,DC=test", false);
        assert!(model.discard().is_none());
        let shown = model.show(group(), &fields(&["description"])).unwrap();
        assert_eq!(
            shown.group,
            Some(("Security".to_owned(), "Global".to_owned()))
        );
        assert_eq!(shown.account, None);
        assert_eq!(shown.delegation, None);
        // A group: its members are read again after « Discard ».
        assert!(model.discard().is_some_and(|(_, group)| group));
        model.input("description", "x");
        // The preview closed without writing keeps the draft.
        assert!(!model.write_finished(false));
        assert_eq!(model.draft.count(), 1);
        assert!(model.write_finished(true));
        assert_eq!(model.draft.count(), 0);
    }

    #[test]
    fn home_folder_checked_only_on_a_share() {
        let mut model = SheetModel::new("CN=alice,OU=Labo,DC=lab,DC=test", false);
        model.show(alice(&[]), &fields(&["homeDirectory"])).unwrap();
        assert_eq!(model.home_folder_to_check(), None);
        model.input("homeDirectory", r"\\fs1\homes\alice");
        assert_eq!(
            model.home_folder_to_check().as_deref(),
            Some(r"\\fs1\homes\alice")
        );
        assert_eq!(home_folder_missing(&Ok(None)), None);
        assert_eq!(
            home_folder_missing(&Ok(Some((
                r"\\fs1\homes\alice".to_owned(),
                Plan::Exists {
                    unc: r"\\fs1\homes\alice".to_owned()
                }
            )))),
            None
        );
        let HomeFolderStep::Exists(notice) = home_folder_step(
            Ok(Some((
                r"\\fs1\homes\alice".to_owned(),
                Plan::Exists {
                    unc: r"\\fs1\homes\alice".to_owned(),
                },
            ))),
            "lab.test",
        ) else {
            panic!("the folder exists")
        };
        assert_eq!(
            notice,
            r"The home folder “\\fs1\homes\alice” already exists."
        );
        assert!(matches!(
            home_folder_step(Ok(None), "lab.test"),
            HomeFolderStep::Nothing
        ));
        let HomeFolderStep::Failed { title, .. } = home_folder_step(
            Err(PrepareError::Missing("CN=alice".to_owned())),
            "lab.test",
        ) else {
            panic!("a missing object is a failure")
        };
        assert_eq!(title, "Cannot prepare");
    }

    #[test]
    fn apply_steps() {
        let ApplyStep::AlreadyThere(notice) = apply_step(Ok(None), "lab.test") else {
            panic!("nothing to write")
        };
        assert_eq!(notice, "The directory already has these values.");
        assert!(matches!(
            apply_step(Err(PrepareError::Missing("CN=x".to_owned())), "lab.test"),
            ApplyStep::Failed { .. }
        ));
        let changeset = Changeset {
            operations: Vec::new(),
            remarks: vec!["r".to_owned()],
        };
        assert!(matches!(
            apply_step(Ok(Some(changeset)), "lab.test"),
            ApplyStep::Propose(c) if c.remarks == ["r"]
        ));
        let question = discard_question();
        assert_eq!(question.heading, "Discard the changes?");
        assert_eq!(question.discard, "Discard");
        assert_eq!(close_label(), "Close");
    }

    #[test]
    fn groups_of_an_object() {
        let view = groups_view(
            Ok(Membership {
                direct: vec![
                    "CN=b,OU=Groupes,DC=lab,DC=test".to_owned(),
                    "CN=A,OU=Groupes,DC=lab,DC=test".to_owned(),
                ],
                primary: Some("CN=Domain Users,CN=Users,DC=lab,DC=test".to_owned()),
                recursive: None,
            }),
            "lab.test",
        )
        .unwrap();
        assert_eq!(view.primary_title, "Domain Users");
        assert_eq!(view.primary_subtitle, "lab.test/Users");
        assert_eq!(
            view.direct
                .iter()
                .map(|e| e.title.as_str())
                .collect::<Vec<_>>(),
            ["A", "b"]
        );
        assert!(view.recursive.is_empty());
        // An object that is not an account has no primary group.
        let view = groups_view(
            Ok(Membership {
                direct: Vec::new(),
                primary: None,
                recursive: Some(Vec::new()),
            }),
            "lab.test",
        )
        .unwrap();
        assert_eq!(
            (view.primary_title.as_str(), view.primary_subtitle.as_str()),
            ("—", "")
        );
    }

    #[test]
    fn a_failed_activity_says_why() {
        let Item::Object(user) = alice(&[]).item else {
            panic!("user not read")
        };
        let view = activity_view(Err(SurveyError::Cancelled), &user, "lab.test");
        assert_eq!(view.summary, "Check not possible: ");
        assert!(view.lines.is_empty());
        assert_eq!(activity_checking(), "Checking each controller…");
        assert_eq!(most_recent_tooltip(), "Most recent value");
        assert_eq!(value_or_dash(""), "—");
        assert_eq!(value_or_dash("x"), "x");
    }

    fn members(names: &[&str]) -> Vec<Item> {
        names
            .iter()
            .map(|n| Item::Unreadable {
                dn: format!("CN={n},OU=Labo,DC=lab,DC=test"),
                name: (*n).to_owned(),
                error: String::new(),
            })
            .collect()
    }

    fn element(name: &str) -> ElementView {
        sv::element_from_dn(&format!("CN={name},OU=Labo,DC=lab,DC=test"))
    }

    #[test]
    fn members_arrive_then_sort() {
        let mut list = MemberList::default();
        assert_eq!(MemberList::reading_text(), "Reading members…");
        assert_eq!(list.receive(&members(&["zoe", "Bob"])).len(), 2);
        assert_eq!(list.receive(&members(&["alice"])).len(), 1);
        // In the order of `member` as they arrive.
        assert_eq!(list.rows()[0].view.title, "zoe");
        let sorted: Vec<&str> = list
            .finish()
            .iter()
            .map(|r| r.view.title.as_str())
            .collect();
        assert_eq!(sorted, ["alice", "Bob", "zoe"]);
        assert_eq!(list.count_text(), "3 members");
        assert_eq!(list.position("cn=BOB,ou=labo,dc=lab,dc=test"), Some(1));
        list.begin();
        assert!(list.is_empty());
        assert_eq!(list.count_text(), "0 members");
    }

    #[test]
    fn members_added_and_removed_through_the_draft() {
        let mut list = MemberList::default();
        let mut draft = Draft::default();
        list.receive(&members(&["alice", "bob"]));
        list.finish();

        // Already a member: nothing.
        assert_eq!(list.add(&mut draft, element("alice")), None);
        assert_eq!(draft.count(), 0);

        let added = list.add(&mut draft, element("carol")).unwrap();
        assert!(matches!(
            &added,
            MemberChange::Appended(row) if row.state == MemberState::ToAdd
        ));
        assert_eq!((list.len(), draft.count()), (3, 1));
        assert_eq!(MemberState::ToAdd.text(), "to add");

        // Removed together: the member to add disappears, the other is marked; from the
        // last row to the first.
        let changes = list.remove(&mut draft, &[0, 2, 7]);
        assert_eq!(
            changes,
            [
                MemberChange::Removed(2),
                MemberChange::State(0, MemberState::ToRemove)
            ]
        );
        assert_eq!((list.len(), draft.count()), (2, 1));
        assert_eq!(draft.removals.len(), 1);
        assert_eq!(MemberState::ToRemove.text(), "to remove");
        assert_eq!(MemberState::Unchanged.text(), "");

        // Added again: back to what was read.
        assert_eq!(
            list.add(&mut draft, element("alice")),
            Some(MemberChange::State(0, MemberState::Unchanged))
        );
        assert_eq!(draft.count(), 0);
    }
}
