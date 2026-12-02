// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The sheet of an object (`annuaire_views::sheet_model`): the object read, the draft of the
//! changes typed in place, the bar of the pending changes, the groups, the members of a
//! group, the secrets of a computer. The model stays here, behind a mutex; every gesture
//! of the interface is a synchronous method that answers what to show, every reading an
//! `async` method that runs on a thread of the bridge.
//!
//! The layout (which rows, in which section, under which label) belongs to the interface:
//! it asks for the attributes it shows ([`Sheet::load`]) and shows a section when
//! [`SheetSections`] says so. The readings started before a « Read again » come back as
//! `None`: the model counts the generations.
//!
//! A secret (LAPS, BitLocker) never crosses in a record: a row carries the rank of the
//! secret, and the interface asks for its value ([`Sheet::reveal`]) when the user wants to
//! see or copy it. The secrets are forgotten when the sheet is read again or closed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use annuaire_core::cache::Source;
use annuaire_core::laps::{Schema, Secret};
use annuaire_core::source::{DirectSource, Item};
use annuaire_views::errors;
use annuaire_views::member_picker::{Picker, PickerEnd};
use annuaire_views::sheet_model::{self as sm, SheetModel};
use annuaire_views::sheet_secrets::{self as ss, SecretGroup, SecretLine};
use annuaire_views::sheet_views::{self as sv, ElementView};
use annuaire_views::write_flow::WriteContext;

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::listing::Icon;
use crate::sheet_account::{DelegationChoice, ProtectionRecord};
use crate::writes::Proposal;

// --- Records -------------------------------------------------------------------------------

/// Groups of rows and tabs shown for the type of the object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SheetSections {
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
    pub principal: bool,
    pub change_password: bool,
    pub resultant_policy: bool,
    /// The « Policy » tab (resultant policy of the GPOs) of a user or a computer.
    pub policy_tab: bool,
    pub account_tab: bool,
    pub members_tab: bool,
    pub groups_tab: bool,
    pub laps_tab: bool,
    pub bitlocker_tab: bool,
    /// Delegation, services and SPNs of an account.
    pub delegation_tab: bool,
}

impl From<sm::Sections> for SheetSections {
    fn from(s: sm::Sections) -> Self {
        Self {
            restrictions: s.restrictions,
            identity: s.identity,
            contact: s.contact,
            organization: s.organization,
            group: s.group,
            computer: s.computer,
            profile: s.profile,
            logon: s.logon,
            state: s.state,
            options: s.options,
            expiration: s.expiration,
            principal: s.principal,
            change_password: s.change_password,
            resultant_policy: s.resultant_policy,
            policy_tab: s.policy_tab,
            account_tab: s.account_tab,
            members_tab: s.members_tab,
            groups_tab: s.groups_tab,
            laps_tab: s.laps_tab,
            bitlocker_tab: s.bitlocker_tab,
            delegation_tab: s.delegation_tab,
        }
    }
}

/// The bar of the pending changes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetBar {
    pub revealed: bool,
    pub summary: String,
    /// « Apply » can be pressed: changes pending, and no input refused.
    pub can_apply: bool,
    /// The sheet closes without a question: nothing pending.
    pub can_close: bool,
}

impl From<sm::Bar> for SheetBar {
    fn from(bar: sm::Bar) -> Self {
        Self {
            revealed: bar.revealed,
            summary: bar.summary,
            can_apply: bar.can_apply,
            can_close: bar.can_close,
        }
    }
}

/// « Must change the password »: not possible if the password never expires.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChangeRequired {
    pub possible: bool,
    /// Why it is not possible; empty otherwise.
    pub subtitle: String,
}

impl From<sm::ChangeRequired> for ChangeRequired {
    fn from(change: sm::ChangeRequired) -> Self {
        Self {
            possible: change.possible,
            subtitle: change.subtitle,
        }
    }
}

/// A flag of `userAccountControl` shown as a switch, by its key (`uac:ACCOUNTDISABLE`…, the
/// names of the rows of `fiche.blp`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountOption {
    pub key: String,
    pub active: bool,
}

/// The « Account » part of an object read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AccountRecord {
    pub sid: String,
    pub state: String,
    pub password: String,
    pub must_change: bool,
    pub change: ChangeRequired,
    pub expires: bool,
    /// The last valid day as typed (`31/12/2026`); empty without one.
    pub expiration_day: String,
    /// The same for a row that only shows it: « Never » without one.
    pub expiration_shown: String,
    pub options: Vec<AccountOption>,
}

impl From<sm::AccountView> for AccountRecord {
    fn from(account: sm::AccountView) -> Self {
        Self {
            options: sv::OPTIONS
                .iter()
                .map(|(key, flag)| AccountOption {
                    key: (*key).to_owned(),
                    active: account.option(*flag),
                })
                .collect(),
            sid: account.sid,
            state: account.state,
            password: account.password,
            must_change: account.must_change,
            change: account.change.into(),
            expires: account.expires,
            expiration_day: account.expiration_day,
            expiration_shown: account.expiration_shown,
        }
    }
}

/// The list of the countries and the one chosen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CountryChoices {
    pub labels: Vec<String>,
    pub selected: u32,
}

/// What is read after the display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SheetFollowUp {
    pub activity: bool,
    pub groups: bool,
    pub members: bool,
}

/// What a sheet shows of the object read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetShown {
    /// Title of the window: the name, else the DN.
    pub title: String,
    /// Name in the header, and the type of the object under it.
    pub heading: String,
    pub kind: String,
    pub icon: Icon,
    pub location: String,
    pub dn: String,
    pub created: String,
    pub modified: String,
    /// Readable path of the manager, « — » without one.
    pub manager: String,
    /// Category and scope of a group.
    pub group_category: Option<String>,
    pub group_scope: Option<String>,
    /// Effective password policy of a user.
    pub resultant_policy: Option<String>,
    pub sections: SheetSections,
    pub follow_up: SheetFollowUp,
    /// The country can be chosen (a person, in a profile that writes).
    pub countries: Option<CountryChoices>,
    pub account: Option<AccountRecord>,
    /// The text of every attribute asked for, as read; empty when absent.
    pub values: HashMap<String, String>,
    /// The attributes asked for that can be typed in place; empty under a read-only profile.
    pub fields: Vec<String>,
    pub read_only: bool,
    pub bar: SheetBar,
    /// « Protect object from accidental deletion », as read before (« Reading… » until the
    /// protection is read after the display, `Sheet::read_tabs`).
    pub protection: ProtectionRecord,
    /// The choice of the « Delegation » tab of an account.
    pub delegation: Option<DelegationChoice>,
}

/// What the reading of a sheet gives.
// Lowered into a buffer at once: the size of the enum costs nothing, and uniffi does not
// take a boxed record.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SheetLoad {
    Shown {
        shown: SheetShown,
    },
    /// The error page: its title and its detail.
    Failed {
        title: String,
        detail: String,
    },
    /// Another reading started meanwhile: nothing to show.
    Stale,
}

/// The answer to an input: the problem to show on the row (None: it can be applied), and
/// the bar.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct InputAnswer {
    pub problem: Option<String>,
    pub bar: SheetBar,
}

/// The answer to an option switched: what « Must change the password » becomes, and the
/// bar.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OptionAnswer {
    pub change: ChangeRequired,
    pub bar: SheetBar,
}

/// What « Apply » of the sheet comes to, once the draft is read again on the DC.
#[derive(Debug, uniffi::Enum)]
pub enum Prepared {
    /// For `Domain::propose`.
    Propose { proposal: Arc<Proposal> },
    /// The directory already has these values: this notice; the draft is emptied, the
    /// sheet is to be read again.
    AlreadyThere { notice: String },
    /// The changes cannot be prepared: an alert.
    Failed { title: String, message: String },
}

/// An object named in a list of the sheet (groups, members, candidates).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Element {
    pub dn: String,
    pub title: String,
    pub subtitle: String,
    pub icon: Icon,
}

impl From<&ElementView> for Element {
    fn from(view: &ElementView) -> Self {
        Self {
            dn: view.dn.clone(),
            title: view.title.clone(),
            subtitle: view.subtitle.clone(),
            icon: Icon::of(&view.icon),
        }
    }
}

fn elements(views: &[ElementView]) -> Vec<Element> {
    views.iter().map(Element::from).collect()
}

/// A source of the last activity.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ActivitySource {
    pub title: String,
    pub text: String,
    /// The most recent value, the one that makes the last activity.
    pub chosen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ActivityRecord {
    pub summary: String,
    pub sources: Vec<ActivitySource>,
}

/// The groups of an object; `error` in place of the primary group when they cannot be read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GroupsRecord {
    pub primary_title: String,
    pub primary_subtitle: String,
    pub direct: Vec<Element>,
    pub recursive: Vec<Element>,
    pub error: Option<String>,
}

/// A member of a group, and what the draft wants of it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MemberRecord {
    pub element: Element,
    /// « to add », « to remove », or empty.
    pub state: String,
    pub pending: bool,
}

/// The members of a group as shown.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MembersRecord {
    pub rows: Vec<MemberRecord>,
    pub count: String,
    /// The reading failed (after the rows given, if any).
    pub error: Option<String>,
    pub bar: SheetBar,
}

/// The results of a search of members to add.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Candidates {
    pub results: Vec<Element>,
    /// Nothing to show: this title (« No results », the error); None while nothing searchable
    /// is typed.
    pub empty: Option<String>,
    pub count: String,
    pub error: Option<String>,
}

/// A row of a secret tab.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SecretRow {
    Value {
        title: String,
        value: String,
    },
    /// A secret, masked until shown: its value by `Sheet::reveal(id)`.
    Secret {
        title: String,
        id: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecretSection {
    pub title: Option<String>,
    pub description: Option<String>,
    pub rows: Vec<SecretRow>,
    /// « Expire Now… » is offered (LAPS, profile that writes): to give to
    /// [`Sheet::expire_laps`] with the rank of the section.
    pub expire: bool,
}

/// The label and the tooltip of « Expire Now… ».
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExpireButton {
    pub label: String,
    pub help: String,
}

/// « Expire Now… » of a LAPS password.
#[uniffi::export]
pub fn expire_button() -> ExpireButton {
    let (label, help) = ss::expire_button();
    ExpireButton { label, help }
}

/// What « Expire Now… » comes to.
#[derive(Debug, uniffi::Enum)]
pub enum Expiration {
    /// For `Domain::propose`; once written, the tab is read again (`Sheet::laps_again`).
    Propose { proposal: Arc<Proposal> },
    /// Nothing to propose: this text, in a notice.
    Failed { message: String },
}

/// What « Create Home Folder » comes to (ADR 0027).
#[derive(Debug, uniffi::Enum)]
pub enum HomeFolderOutcome {
    /// The folder alone, for `Domain::propose`, with the permissions of ADUC.
    Propose { proposal: Arc<Proposal> },
    /// Created meanwhile: the row goes, with this notice.
    Exists { notice: String },
    /// No longer a folder to create: the row goes.
    Nothing,
    /// The folder cannot be planned: an alert.
    Failed { title: String, message: String },
}

/// The fixed texts of a sheet, in the language of the interface.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SheetTexts {
    pub read_only_banner: String,
    pub discard_heading: String,
    pub discard_body: String,
    pub keep_editing: String,
    pub discard: String,
    pub activity_checking: String,
    pub most_recent: String,
    pub reading: String,
    pub reading_members: String,
    pub close: String,
    /// What a row shows in place of a secret.
    pub hidden: String,
    pub show: String,
    pub hide: String,
    pub copy: String,
    pub copied: String,
    /// The clipboard is emptied after so many seconds, if it still holds the secret.
    pub clipboard_seconds: u32,
    pub add_member: String,
    pub added: String,
}

#[uniffi::export]
pub fn sheet_texts() -> SheetTexts {
    let question = sm::discard_question();
    SheetTexts {
        read_only_banner: sm::read_only_banner(),
        discard_heading: question.heading,
        discard_body: question.body,
        keep_editing: question.keep,
        discard: question.discard,
        activity_checking: sm::activity_checking(),
        most_recent: sm::most_recent_tooltip(),
        reading: sm::reading_text(),
        reading_members: sm::MemberList::reading_text(),
        close: sm::close_label(),
        hidden: ss::HIDDEN.to_owned(),
        show: ss::show_label(false),
        hide: ss::show_label(true),
        copy: ss::copy_label(),
        copied: ss::copied_text(),
        clipboard_seconds: ss::CLIPBOARD_SECONDS,
        add_member: annuaire_views::member_picker::result_tooltip(),
        added: annuaire_views::member_picker::chosen_text(),
    }
}

// --- The sheet -----------------------------------------------------------------------------

struct Searching {
    picker: Picker,
    /// Counts the searches: a result of a search overtaken by another is dropped.
    generation: u64,
}

/// The sheet of one object, for as long as its window is open.
#[derive(uniffi::Object)]
pub struct Sheet {
    pub(crate) source: Arc<DirectSource>,
    write: Arc<WriteContext>,
    pub(crate) domain: String,
    pub(crate) model: Mutex<SheetModel>,
    /// The attributes the interface asked for at the last reading.
    asked: Mutex<Vec<String>>,
    searching: Mutex<Searching>,
    /// The secrets of the tabs shown, by rank; emptied when the sheet is read again.
    secrets: Mutex<Vec<Secret>>,
    /// The LAPS schema of each section of the tab whose password can be expired.
    expirable: Mutex<Vec<Option<Schema>>>,
}

impl std::fmt::Debug for Sheet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sheet")
            .field("dn", &lock(&self.model).dn)
            .finish_non_exhaustive()
    }
}

impl Sheet {
    pub(crate) fn bar_now(&self) -> SheetBar {
        lock(&self.model).bar().into()
    }

    /// The object read shown: the draft starts empty (`SheetModel::show`).
    fn show(&self, model: &mut SheetModel, record: annuaire_core::source::Record) -> SheetLoad {
        let asked = lock(&self.asked).clone();
        let fields: Vec<String> = if model.read_only {
            Vec::new()
        } else {
            asked.iter().filter(|a| sv::editable(a)).cloned().collect()
        };
        let values: HashMap<String, String> =
            asked.iter().map(|a| (a.clone(), record.text(a))).collect();
        let icon = Icon::of(&annuaire_views::views::row_from_item(&record.item).icon);
        let follow_up = match &record.item {
            Item::Object(object) => sm::FollowUp::of(object),
            Item::Unreadable { .. } => sm::FollowUp {
                activity: false,
                groups: false,
                members: false,
                home_folder: false,
            },
        };
        let shown = match model.show(record, &fields) {
            Ok(shown) => shown,
            Err((title, detail)) => return SheetLoad::Failed { title, detail },
        };
        lock(&self.secrets).clear();
        let (group_category, group_scope) = match shown.group {
            Some((category, scope)) => (Some(category), Some(scope)),
            None => (None, None),
        };
        SheetLoad::Shown {
            shown: SheetShown {
                title: shown.title,
                heading: shown.heading,
                kind: shown.kind,
                icon,
                location: shown.location,
                dn: shown.dn,
                created: shown.created,
                modified: shown.modified,
                manager: shown.manager,
                group_category,
                group_scope,
                resultant_policy: shown.resultant_policy,
                sections: shown.sections.into(),
                follow_up: SheetFollowUp {
                    activity: follow_up.activity,
                    groups: follow_up.groups,
                    members: follow_up.members,
                },
                countries: shown.countries.map(|c| CountryChoices {
                    labels: c.labels,
                    selected: u32::try_from(c.selected).unwrap_or(0),
                }),
                account: shown.account.map(AccountRecord::from),
                values,
                fields,
                read_only: model.read_only,
                bar: model.bar().into(),
                protection: shown.protection.into(),
                delegation: shown.delegation.map(DelegationChoice::from),
            },
        }
    }

    fn members_record(&self, model: &SheetModel, error: Option<String>) -> MembersRecord {
        MembersRecord {
            rows: model
                .members
                .rows()
                .iter()
                .map(|row| MemberRecord {
                    element: Element::from(&row.view),
                    state: row.state.text(),
                    pending: row.state != sm::MemberState::Unchanged,
                })
                .collect(),
            count: model.members.count_text(),
            error,
            bar: model.bar().into(),
        }
    }

    /// The groups of a tab, the secrets kept by rank.
    fn secret_sections(&self, groups: Vec<SecretGroup>) -> Vec<SecretSection> {
        let mut secrets = lock(&self.secrets);
        groups
            .into_iter()
            .map(|group| SecretSection {
                expire: group.expire.is_some(),
                title: group.title,
                description: group.description,
                rows: group
                    .lines
                    .into_iter()
                    .map(|line| match line {
                        SecretLine::Value { title, value } => SecretRow::Value { title, value },
                        SecretLine::Secret { title, secret } => {
                            secrets.push(secret);
                            SecretRow::Secret {
                                title,
                                id: u32::try_from(secrets.len() - 1).unwrap_or(u32::MAX),
                            }
                        }
                    })
                    .collect(),
            })
            .collect()
    }
}

#[uniffi::export]
impl Sheet {
    pub fn dn(&self) -> String {
        lock(&self.model).dn.clone()
    }

    /// Reads the object (one round trip) and shows it, with the text of each of
    /// `attributes`, the rows the interface shows; those it lets type are given back in
    /// `SheetShown::fields`. Also « Read again » and the reading after a write.
    pub async fn load(&self, attributes: Vec<String>) -> SheetLoad {
        *lock(&self.asked) = attributes;
        let (generation, dn) = {
            let mut model = lock(&self.model);
            (model.begin_load(), model.dn.clone())
        };
        let source = self.source.clone();
        let asked = dn.clone();
        let read = blocking("calinda sheet", move || {
            sm::read_record(&*source as &dyn Source, &asked)
        })
        .await;
        let mut model = lock(&self.model);
        if !model.is_current(generation) {
            return SheetLoad::Stale;
        }
        model.secrets.forget();
        match sm::loaded(read, &self.domain, &dn) {
            sm::Loaded::Record(record) => self.show(&mut model, *record),
            sm::Loaded::Failed { title, detail } => SheetLoad::Failed { title, detail },
        }
    }

    /// The state of the account with the policy of the domain (« locked out » needs it); None
    /// for an object that is not an account, or if the policy cannot be read.
    pub async fn policy_state(&self) -> Option<String> {
        let source = self.source.clone();
        let policy = blocking("calinda policy", move || source.policy())
            .await
            .ok()?;
        lock(&self.model).policy_read(policy)
    }

    // --- Changes in place ------------------------------------------------------------------

    /// Text typed in the row of `attribute`.
    pub fn input(&self, attribute: String, text: String) -> InputAnswer {
        let mut model = lock(&self.model);
        let problem = model.input(&attribute, &text);
        InputAnswer {
            problem,
            bar: model.bar().into(),
        }
    }

    /// An option of the account switched, by its key (`AccountOption::key`).
    pub fn set_option(&self, key: String, active: bool) -> Option<OptionAnswer> {
        let (_, flag) = sv::OPTIONS.iter().find(|(k, _)| *k == key)?;
        let mut model = lock(&self.model);
        let change = model.set_option(*flag, active);
        Some(OptionAnswer {
            change: change.into(),
            bar: model.bar().into(),
        })
    }

    /// « User must change password at next logon » switched.
    pub fn set_change_required(&self, required: bool) -> SheetBar {
        let mut model = lock(&self.model);
        model.set_change_required(required);
        model.bar().into()
    }

    /// The row `index` of the list of the countries chosen.
    pub fn set_country(&self, index: u32) -> SheetBar {
        let mut model = lock(&self.model);
        model.set_country(index as usize);
        model.bar().into()
    }

    /// « Account expires » switched, or the last valid day typed.
    pub fn set_expiration(&self, expires: bool, day: String) -> InputAnswer {
        let mut model = lock(&self.model);
        let problem = model.set_expiration(expires, &day).err();
        InputAnswer {
            problem,
            bar: model.bar().into(),
        }
    }

    pub fn bar(&self) -> SheetBar {
        self.bar_now()
    }

    /// « Discard »: the object shown again as it was read, without reading the directory;
    /// the members are to be read again for a group (`SheetShown::follow_up`).
    pub fn discard(&self) -> Option<SheetShown> {
        let mut model = lock(&self.model);
        let (record, _) = model.discard()?;
        match self.show(&mut model, record) {
            SheetLoad::Shown { shown } => Some(shown),
            _ => None,
        }
    }

    /// The sheet closes with its changes discarded (after the question).
    pub fn forget_changes(&self) {
        lock(&self.model).draft.clear();
    }

    /// « Apply »: the draft read again on the DC (the preview shows the real state).
    pub async fn prepare(&self) -> Prepared {
        let (draft, dn) = {
            let model = lock(&self.model);
            (model.draft.clone(), model.dn.clone())
        };
        let connection = self.write.connection.clone();
        let prepared = blocking("calinda prepare", move || {
            sv::prepare_changeset(&connection, &dn, &draft)
        })
        .await;
        match sm::apply_step(prepared, &self.domain) {
            sm::ApplyStep::Propose(changeset) => Prepared::Propose {
                proposal: Proposal::changeset(changeset),
            },
            sm::ApplyStep::AlreadyThere(notice) => {
                lock(&self.model).draft.clear();
                Prepared::AlreadyThere { notice }
            }
            sm::ApplyStep::Failed { title, message } => Prepared::Failed { title, message },
        }
    }

    /// The preview of « Apply » ended (`PreviewEffect::Finished`): true if the sheet is to be
    /// read again (something was written: the draft is emptied); false keeps the draft.
    pub fn write_finished(&self, written: bool) -> bool {
        lock(&self.model).write_finished(written)
    }

    // --- What follows the display ----------------------------------------------------------

    /// The last activity on every DC; None if the sheet was read again meanwhile or the
    /// object is not an account.
    pub async fn activity(&self) -> Option<ActivityRecord> {
        let (generation, dn) = {
            let model = lock(&self.model);
            (model.generation(), model.dn.clone())
        };
        let source = self.source.clone();
        let read = blocking("calinda activity", move || source.activity(&dn, &|| false)).await;
        let model = lock(&self.model);
        if !model.is_current(generation) {
            return None;
        }
        let object = model.object()?;
        let view = sm::activity_view(read, &object, &self.domain);
        Some(ActivityRecord {
            summary: view.summary,
            sources: view
                .lines
                .into_iter()
                .map(|line| ActivitySource {
                    title: line.title,
                    text: line.text,
                    chosen: line.chosen,
                })
                .collect(),
        })
    }

    /// The groups of the object: primary, direct, all by nesting.
    pub async fn groups(&self) -> Option<GroupsRecord> {
        let (generation, dn) = {
            let model = lock(&self.model);
            (model.generation(), model.dn.clone())
        };
        let source = self.source.clone();
        let read = blocking("calinda groups", move || source.groups(&dn)).await;
        if !lock(&self.model).is_current(generation) {
            return None;
        }
        Some(match sm::groups_view(read, &self.domain) {
            Ok(view) => GroupsRecord {
                primary_title: view.primary_title,
                primary_subtitle: view.primary_subtitle,
                direct: elements(&view.direct),
                recursive: elements(&view.recursive),
                error: None,
            },
            Err(message) => GroupsRecord {
                primary_title: String::new(),
                primary_subtitle: String::new(),
                direct: Vec::new(),
                recursive: Vec::new(),
                error: Some(message),
            },
        })
    }

    /// The direct members of the group, by name.
    pub async fn members(&self) -> Option<MembersRecord> {
        let (generation, dn) = {
            let mut model = lock(&self.model);
            model.members.begin();
            (model.generation(), model.dn.clone())
        };
        let source = self.source.clone();
        let domain = self.domain.clone();
        let (items, error) = blocking("calinda members", move || {
            let flux = source.members(&dn, Box::new(|| {}));
            let mut items: Vec<Item> = Vec::new();
            while let Some(page) = flux.next_page() {
                match page {
                    Ok(page) => items.extend(page),
                    Err(error) => {
                        return (items, Some(errors::search_problem(&error, &domain).message));
                    }
                }
            }
            (items, None)
        })
        .await;
        let mut model = lock(&self.model);
        if !model.is_current(generation) {
            return None;
        }
        model.members.receive(&items);
        model.members.finish();
        Some(self.members_record(&model, error))
    }

    /// The members `dns` removed: one to add disappears, another is marked.
    pub fn remove_members(&self, dns: Vec<String>) -> MembersRecord {
        let mut model = lock(&self.model);
        let positions: Vec<usize> = dns
            .iter()
            .filter_map(|dn| model.members.position(dn))
            .collect();
        let model_ref = &mut *model;
        model_ref.members.remove(&mut model_ref.draft, &positions);
        self.members_record(&model, None)
    }

    /// Searches the objects to add to the members; None if another search started meanwhile.
    pub async fn find_candidates(&self, text: String) -> Option<Candidates> {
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
        let (items, error) = blocking("calinda candidates", move || {
            let flux = source.search_under(filter, None, Box::new(|| {}));
            let mut items: Vec<Item> = Vec::new();
            while let Some(page) = flux.next_page() {
                match page {
                    Ok(page) => items.extend(page),
                    Err(error) => {
                        return (items, Some(errors::search_problem(&error, &domain).message));
                    }
                }
            }
            (items, None)
        })
        .await;
        let mut searching = lock(&self.searching);
        if searching.generation != generation {
            return None;
        }
        let results = elements(&searching.picker.receive(&items));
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

    /// A candidate of the last search added to the members; None if it changes nothing.
    pub fn add_member(&self, dn: String) -> Option<MembersRecord> {
        let view = lock(&self.searching).picker.choose(&dn)?;
        let mut model = lock(&self.model);
        let model_ref = &mut *model;
        model_ref.members.add(&mut model_ref.draft, view)?;
        Some(self.members_record(&model, None))
    }

    // --- Secrets of a computer -------------------------------------------------------------

    /// The « LAPS » tab, read on the DC once per reading of the sheet; None if already read
    /// for this reading, read again meanwhile, or nothing of LAPS to say.
    pub async fn laps(&self) -> Option<Vec<SecretSection>> {
        self.read_laps(false).await
    }

    /// The « LAPS » tab read again, after « Expire Now… » was written.
    pub async fn laps_again(&self) -> Option<Vec<SecretSection>> {
        self.read_laps(true).await
    }

    /// « Expire Now… » of the section `section` of the LAPS tab: the expiration date set to
    /// now, for the preview.
    pub fn expire_laps(&self, section: u32) -> Expiration {
        let schema = lock(&self.expirable)
            .get(section as usize)
            .copied()
            .flatten();
        let reading = lock(&self.model).secrets.reading.clone();
        let (Some(schema), Some(reading)) = (schema, reading) else {
            return Expiration::Failed {
                message: String::new(),
            };
        };
        match ss::expire_changeset(&reading, schema) {
            Ok(changeset) => Expiration::Propose {
                proposal: Proposal::changeset(changeset),
            },
            Err(message) => Expiration::Failed { message },
        }
    }

    /// The home folder written in the sheet, looked for on its share: its path when it is
    /// missing (« Create Home Folder » is then offered), None otherwise or under a
    /// read-only profile.
    pub async fn missing_home_folder(&self) -> Option<String> {
        let (generation, dn, directory) = {
            let model = lock(&self.model);
            (
                model.generation(),
                model.dn.clone(),
                model.home_folder_to_check()?,
            )
        };
        let write = self.write.clone();
        let planned = blocking("calinda home folder", move || {
            sv::plan_home_folder(&write.connection, &dn, &directory)
        })
        .await;
        if !lock(&self.model).is_current(generation) {
            return None;
        }
        sm::home_folder_missing(&planned)
    }

    /// « Create Home Folder »: the folder planned again, then proposed alone.
    pub async fn create_home_folder(&self) -> HomeFolderOutcome {
        let (dn, directory) = {
            let model = lock(&self.model);
            (model.dn.clone(), model.draft.value("homeDirectory"))
        };
        let write = self.write.clone();
        let planned = blocking("calinda home folder", move || {
            sv::plan_home_folder(&write.connection, &dn, &directory)
        })
        .await;
        match sm::home_folder_step(planned, &self.domain) {
            sm::HomeFolderStep::Propose(changeset) => HomeFolderOutcome::Propose {
                proposal: Proposal::changeset(changeset),
            },
            sm::HomeFolderStep::Exists(notice) => HomeFolderOutcome::Exists { notice },
            sm::HomeFolderStep::Nothing => HomeFolderOutcome::Nothing,
            sm::HomeFolderStep::Failed { title, message } => {
                HomeFolderOutcome::Failed { title, message }
            }
        }
    }
}

impl Sheet {
    async fn read_laps(&self, again: bool) -> Option<Vec<SecretSection>> {
        let (generation, dn) = {
            let mut model = lock(&self.model);
            let generation = model.generation();
            if !model.secrets.laps_due(generation, again) {
                return None;
            }
            (generation, model.dn.clone())
        };
        let source = self.source.clone();
        let read = blocking("calinda laps", move || {
            ss::read_laps(&*source as &dyn Source, &dn)
        })
        .await;
        let groups = {
            let mut model = lock(&self.model);
            if !model.is_current(generation) {
                return None;
            }
            let read_only = model.read_only;
            model.secrets.laps_read(read, &self.domain, read_only)?
        };
        *lock(&self.expirable) = groups.iter().map(|g| g.expire).collect();
        Some(self.secret_sections(groups))
    }
}

#[uniffi::export]
impl Sheet {
    /// The « BitLocker » tab: the recovery passwords under the computer.
    pub async fn bitlocker(&self) -> Option<Vec<SecretSection>> {
        let (generation, dn) = {
            let mut model = lock(&self.model);
            let generation = model.generation();
            if !model.secrets.bitlocker_due(generation) {
                return None;
            }
            (generation, model.dn.clone())
        };
        let source = self.source.clone();
        let read = blocking("calinda bitlocker", move || {
            ss::read_bitlocker(&*source as &dyn Source, &dn)
        })
        .await;
        if !lock(&self.model).is_current(generation) {
            return None;
        }
        Some(self.secret_sections(ss::bitlocker_groups(read, &self.domain)))
    }

    /// The value of the secret `id`, to show or copy at the request of the user; the caller
    /// keeps it no longer than shown.
    pub fn reveal(&self, id: u32) -> Option<String> {
        lock(&self.secrets)
            .get(id as usize)
            .map(|s| s.reveal().to_owned())
    }

    /// After `SheetTexts::clipboard_seconds`: whether the clipboard, which holds `text` now,
    /// still holds the secret `id` copied (it is then emptied).
    pub fn clipboard_still_holds(&self, id: u32, text: Option<String>) -> bool {
        lock(&self.secrets)
            .get(id as usize)
            .is_some_and(|s| ss::clipboard_still_holds(text.as_deref(), s))
    }

    /// The window of the sheet closes: the secrets read are forgotten.
    pub fn close(&self) {
        lock(&self.secrets).clear();
        lock(&self.model).secrets.forget();
        lock(&self.searching).picker.stop();
    }
}

#[uniffi::export]
impl Domain {
    /// The sheet of the object `dn`; nothing is read before `Sheet::load`.
    pub fn sheet(&self, dn: String) -> Arc<Sheet> {
        Arc::new(Sheet {
            source: self.source.clone(),
            write: self.write.clone(),
            domain: self.profile.domain.clone(),
            model: Mutex::new(SheetModel::new(&dn, self.profile.read_only)),
            asked: Mutex::new(Vec::new()),
            searching: Mutex::new(Searching {
                picker: Picker::default(),
                generation: 0,
            }),
            secrets: Mutex::new(Vec::new()),
            expirable: Mutex::new(Vec::new()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts() {
        let texts = sheet_texts();
        assert_eq!(
            texts.read_only_banner,
            "Read-only profile: the properties cannot be modified."
        );
        assert_eq!(texts.discard, "Discard");
        assert_eq!(texts.hidden, ss::HIDDEN);
        assert_eq!(texts.clipboard_seconds, 30);
    }

    #[test]
    fn options_of_an_account() {
        // The keys are those of the rows of `fiche.blp`, which the interface labels.
        let keys: Vec<&str> = sv::OPTIONS.iter().map(|(k, _)| *k).collect();
        assert_eq!(keys.first(), Some(&"uac:ACCOUNTDISABLE"));
        assert_eq!(keys.len(), 5);
    }
}
