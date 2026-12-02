// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Security settings of a GPO as an interface drives them (J7.5), without a toolkit: what was
//! read, the draft of the four pages, the dialog of the accounts and groups of a setting, and
//! the steps that talk to the DC.
//!
//! Three models, each owned by the interface and questioned by it:
//!
//! - [`SecuritySession`]: one GPO from its reading to its writing, for the section of the GPO
//!   editor (`load`, `nodes`, `modifications`, `discard`) as for the dialog of the « Group
//!   Policy » window (`open`, `save_step`). It is `Reading`, then `Ready` or `Unreadable`.
//! - [`SecurityModel`]: what a ready session holds: the content read, the names of the SIDs
//!   quoted and the [`Draft`] where each page puts its changes.
//! - [`Principals`]: the dialog that lists the accounts and groups of a setting, or chooses a
//!   group to restrict.
//!
//! The steps that reach the directory are blocking ([`ReadStep::run`], [`SaveStep::run`],
//! [`read_sid`]): they own what they need, so that each interface runs them out of its main
//! thread in its own way and gives the outcome back to the model.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use annuaire_codecs::Sid;
use annuaire_codecs::gpt_tmpl::{self as gt, Inf, RestrictedGroup};
use annuaire_core::Connection;
use annuaire_core::cache::Source;
use annuaire_core::changes::Changeset;
use annuaire_core::connection::Failure;
use annuaire_core::gpo::Part;
use annuaire_core::gpo_write::GpoError;
use annuaire_core::model::Object;
use annuaire_core::security::{self as s, SidName};
use annuaire_core::security_policy::{self as sp, Kind, SecurityRead, SettingDef};
use annuaire_core::source::Item;

use crate::catalog::AppCatalog;
use crate::gpo_editor_views::{Anchor, ContentFile, EditorNode, Modification, NodeData};
use crate::gpo_security_views::{self as gsv, Draft, GroupLists, SecurityPage};
use crate::i18n::{fill, tr, tr_n};
use crate::security_views as secv;
use crate::sheet_views as shv;

pub type Names = HashMap<Sid, SidName>;

/// « Words » → « Words », first letter in upper case and the rest in lower case, as Python's
/// `str.capitalize`.
fn capitalize(text: &str) -> String {
    let lower = text.to_lowercase();
    let mut chars = lower.chars();
    chars
        .next()
        .map_or_else(String::new, |c| c.to_uppercase().chain(chars).collect())
}

// --- Pages ----------------------------------------------------------------------------------------

/// Identifier of the section in the GPO editor.
pub const SECTION: &str = "secu";

/// Key of a page, in the nodes of the editor and in the list of the dialog.
pub fn page_key(page: SecurityPage) -> &'static str {
    match page {
        SecurityPage::Password => "mot-de-passe",
        SecurityPage::Lockout => "verrouillage",
        SecurityPage::Rights => "droits",
        SecurityPage::Groups => "groupes",
    }
}

pub fn page_of_key(key: &str) -> Option<SecurityPage> {
    SecurityPage::ALL.into_iter().find(|p| page_key(*p) == key)
}

/// The file of the security settings among the content files of a GPO.
pub fn inf_file() -> ContentFile {
    ContentFile::new(Part::Computer, &sp::PATH.replace('/', "\\"))
}

/// The content of the file as bytes read (`None` or empty: the file the GPMC would create).
fn inf_of(content: Option<&[u8]>) -> Result<Inf, GpoError> {
    match content {
        Some(bytes) if !bytes.is_empty() => {
            Inf::read(bytes).map_err(|e| GpoError::Invalid(e.to_string()))
        }
        _ => Ok(Inf::new_gpmc()),
    }
}

pub fn reading_text() -> String {
    tr("Reading the GPO on the PDC emulator…")
}

pub fn unreadable_title() -> String {
    tr("Security settings unreadable")
}

/// State line of the dialog when the reading failed; `message` is the error as the interface
/// formulates it.
pub fn cannot_read_text(message: &str) -> String {
    fill(&tr("Cannot read: {e}"), &[("e", message)])
}

pub fn not_saved_title() -> String {
    tr("Security settings not saved")
}

pub fn unreadable_sid_title() -> String {
    tr("Unreadable SID")
}

/// The confirmation asked when the dialog is closed with unsaved changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscardQuestion {
    pub heading: String,
    pub body: String,
    pub stay: String,
    pub discard: String,
}

pub fn discard_question() -> DiscardQuestion {
    DiscardQuestion {
        heading: tr("Discard the changes?"),
        body: tr("The changed settings have not been saved to the GPO."),
        stay: tr("Stay"),
        discard: tr("Discard"),
    }
}

// --- Account settings ---------------------------------------------------------------------------

/// What the controls of an account setting hold: the switch « Define », and the value as a
/// switch (boolean), a number, or a number with its « never » switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingForm {
    pub defined: bool,
    /// Value of a boolean setting.
    pub enabled: bool,
    /// « Never » switch of a setting that has a value for « no limit ».
    pub never: bool,
    pub number: i64,
}

impl SettingForm {
    /// The controls as a row read shows them: a setting not defined proposes the suggested
    /// value.
    pub fn of(row: &gsv::SettingRow) -> Self {
        let r = row.setting;
        let value = row.value.unwrap_or(r.suggested);
        let unlimited = r.never == Some(value);
        Self {
            defined: row.value.is_some(),
            enabled: value != 0,
            never: unlimited,
            number: if unlimited { r.suggested } else { value },
        }
    }

    /// The value the controls say (`None`: not defined).
    pub fn value(&self, r: &SettingDef) -> Option<i64> {
        if !self.defined {
            return None;
        }
        if r.kind == Kind::Boolean {
            return Some(i64::from(self.enabled));
        }
        if let Some(n) = r.never
            && self.never
        {
            return Some(n);
        }
        Some(self.number)
    }
}

/// Subtitle of the row of a setting: its value in the GPO and, when the domain object carries
/// the setting (`domain` not empty), the value applied.
pub fn setting_subtitle(r: &SettingDef, value: Option<i64>, domain: &str) -> String {
    let mut text = gsv::value_text(r, value);
    if !domain.is_empty() {
        text = fill(
            &tr("{gpo} · domain: {domaine}"),
            &[("gpo", &text), ("domaine", domain)],
        );
    }
    text
}

/// Title of the number of a setting: its unit, capitalized.
pub fn unit_title(key: &str) -> String {
    capitalize(&gsv::setting_unit(key))
}

pub fn enabled_label() -> String {
    tr("Enabled")
}

/// Accessible name of the row that explains a setting.
pub fn explanation_label() -> String {
    tr("Explanation")
}

// --- Rights -------------------------------------------------------------------------------------

/// Whether the row of the right `name` passes the filter typed (title or name of the constant,
/// case ignored).
pub fn right_visible(rows: &[gsv::RightRow], name: &str, filter: &str) -> bool {
    let text = filter.trim().to_lowercase();
    if text.is_empty() {
        return true;
    }
    rows.iter().any(|l| {
        l.name == name
            && (l.title.to_lowercase().contains(&text) || l.name.to_lowercase().contains(&text))
    })
}

pub fn sensitive_right_text() -> String {
    tr("Right that gives control of the machine")
}

// --- Restricted groups --------------------------------------------------------------------------

/// A restricted group as its row shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub group: RestrictedGroup,
    pub title: String,
    pub summary: String,
    /// The members imposed, in clear.
    pub members: String,
    /// The groups it is added to, in clear.
    pub member_of: String,
}

/// Fixed texts of the page of the restricted groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLabels {
    /// Row shown when the GPO restricts no group: title and subtitle.
    pub none_title: String,
    pub none_text: String,
    pub members: String,
    pub member_of: String,
    pub remove: String,
}

pub fn group_labels() -> GroupLabels {
    GroupLabels {
        none_title: tr("No restricted group"),
        none_text: tr("The GPO does not touch any group membership."),
        members: tr("Members of this group"),
        member_of: tr("This group is a member of"),
        remove: tr("Remove this restricted group"),
    }
}

/// The number of changes of a draft, in clear: « 3 changes », « No change ».
pub fn changes_text(n: usize) -> String {
    if n > 0 {
        fill(
            &tr_n(
                "{n} change",
                "{n} changes",
                u64::try_from(n).unwrap_or(u64::MAX),
            ),
            &[("n", &n.to_string())],
        )
    } else {
        tr("No change")
    }
}

// --- Model of the settings read -----------------------------------------------------------------

/// The security settings of a GPO once read: content, names of the SIDs quoted, and the draft
/// of the pages (`ContexteSecurite`, less the widgets).
#[derive(Debug, Clone)]
pub struct SecurityModel {
    pub security: SecurityRead,
    pub names: Names,
    pub draft: Draft,
    /// Restricted groups chosen in the page and not defined yet: shown, absent from the draft.
    added: Vec<String>,
}

impl SecurityModel {
    pub fn new(security: SecurityRead, names: Names) -> Self {
        Self {
            security,
            names,
            draft: Draft::default(),
            added: Vec::new(),
        }
    }

    /// Reads the security settings of the GPO and names the SIDs they quote. `contents`: the
    /// file as the editor read it (inner `None`: absent); `None`: the file read by this step.
    /// Blocking.
    pub fn read(
        connection: &Connection,
        dn: &str,
        contents: Option<Option<Vec<u8>>>,
    ) -> Result<Self, GpoError> {
        let mut security = sp::read_security(connection, dn)?;
        if let Some(content) = contents {
            // The content shown is the one the editor read (same batch as the other sections).
            security.inf = inf_of(content.as_deref())?;
            security.exists = content.is_some();
        }
        let sids: HashSet<Sid> = gsv::sids(&security.inf);
        let names = s::name_sids(connection, sids).unwrap_or_default();
        Ok(Self::new(security, names))
    }

    /// The content as the pages show it: read, plus the draft.
    pub fn inf(&self) -> Inf {
        self.draft
            .apply(&self.security.inf)
            .unwrap_or_else(|_| self.security.inf.clone())
    }

    /// Remembers the name of an entry chosen in a search (a SID the file did not quote).
    pub fn name(&mut self, entry: &str, name: &str) {
        if let Some(sid) = gsv::entry_sid(entry) {
            self.names.entry(sid).or_insert(SidName {
                sid,
                name: name.to_owned(),
                dn: String::new(),
                classes: Vec::new(),
            });
        }
    }

    /// Number of changes of the draft.
    pub fn changes(&self) -> usize {
        self.draft.len()
    }

    /// « 3 changes », « No change ».
    pub fn summary(&self) -> String {
        changes_text(self.changes())
    }

    /// State line of the dialog once the GPO is read.
    pub fn state_text(&self, read_only: bool) -> String {
        let mut state = if self.security.exists {
            tr("GptTmpl.inf file read on the PDC emulator.")
        } else {
            tr("This GPO has no security settings yet: the file will be created.")
        };
        if read_only {
            state.push(' ');
            state.push_str(&tr("Read-only profile: nothing will be written."));
        }
        state
    }

    /// What each page defines, draft included, for the list of the pages.
    pub fn page_summaries(&self) -> Vec<(SecurityPage, String)> {
        let inf = self.inf();
        SecurityPage::ALL
            .into_iter()
            .map(|page| (page, gsv::page_summary(page, &inf)))
            .collect()
    }

    pub fn names_list(&self, entries: Option<&[String]>) -> String {
        gsv::names_list(entries, Some(&self.names))
    }

    pub fn entry_name(&self, entry: &str) -> String {
        gsv::entry_name(entry, Some(&self.names))
    }

    // --- Account settings -------------------------------------------------------------------

    pub fn accounts_banner(&self) -> gsv::Banner {
        gsv::accounts_banner(&self.security)
    }

    /// Title and summary of the fine-grained policies, shown under the password policy only.
    pub fn pso_rows(&self, page: SecurityPage) -> Vec<(String, String)> {
        if page != SecurityPage::Password {
            return Vec::new();
        }
        self.security
            .psos
            .iter()
            .map(|pso| gsv::pso_text(pso, &HashMap::new()))
            .collect()
    }

    pub fn setting_rows(&self, page: sp::Page) -> Vec<gsv::SettingRow> {
        gsv::setting_rows(page, &self.inf(), Some(&self.security.domain))
    }

    /// The setting takes `value` (`None`: not defined); back to the value read, it leaves the
    /// draft.
    pub fn set_setting(&mut self, r: &SettingDef, value: Option<i64>) {
        let origin = sp::value(&self.security.inf, r);
        self.draft.set_setting(r.key, value, origin);
    }

    // --- Rights -----------------------------------------------------------------------------

    pub fn right_rows(&self) -> Vec<gsv::RightRow> {
        gsv::right_rows(&self.inf())
    }

    /// The dialog of the accounts and groups of a right.
    pub fn right_request(&self, row: &gsv::RightRow) -> PrincipalsRequest {
        PrincipalsRequest {
            title: row.title.clone(),
            subtitle: self.security.name.clone(),
            explanation: row.explanation.clone(),
            entries: row.entries.clone(),
            choose_group: false,
            definable: true,
        }
    }

    /// The right takes these entries (`None`: not defined); back to the list read, it leaves
    /// the draft.
    pub fn set_right(&mut self, name: &str, entries: Option<Vec<String>>) {
        let origin = self.security.inf.right(name);
        self.draft.set_right(name, entries, origin);
    }

    // --- Restricted groups ------------------------------------------------------------------

    fn origin_group(&self, group: &str) -> Option<RestrictedGroup> {
        self.security
            .inf
            .restricted_groups()
            .into_iter()
            .find(|x| x.group.eq_ignore_ascii_case(group))
    }

    /// The restricted groups of the content shown, then those chosen and not defined yet.
    pub fn groups(&self) -> Vec<RestrictedGroup> {
        let mut groups: Vec<RestrictedGroup> = self.inf().restricted_groups();
        for added in &self.added {
            if !groups.iter().any(|g| g.group.eq_ignore_ascii_case(added)) {
                groups.push(RestrictedGroup {
                    group: added.clone(),
                    members: None,
                    member_of: None,
                });
            }
        }
        groups
    }

    pub fn group_rows(&self) -> Vec<GroupRow> {
        let names = Some(&self.names);
        self.groups()
            .into_iter()
            .map(|x| {
                let members = gsv::members_text(x.members.as_deref(), names);
                let member_of = gsv::names_list(x.member_of.as_deref(), names);
                let summary = if x.members.is_none() && x.member_of.is_none() {
                    tr("To be defined: choose its members or the groups it is a member of.")
                } else {
                    fill(
                        &tr("Members: {m} · Member of: {d}"),
                        &[("m", &members), ("d", &member_of)],
                    )
                };
                GroupRow {
                    title: gsv::entry_name(&x.group, names),
                    summary,
                    members,
                    member_of,
                    group: x,
                }
            })
            .collect()
    }

    /// The group takes these lists (`None`: removed); back to the lists read, it leaves the
    /// draft.
    pub fn put_group(&mut self, group: &str, lists: Option<GroupLists>) {
        let before = self.origin_group(group).map(|o| {
            (
                o.members.unwrap_or_default(),
                o.member_of.unwrap_or_default(),
            )
        });
        self.draft.set_group(group, lists, before);
    }

    /// One list of the group replaced (`members`, or « member of »), the other kept.
    pub fn set_group_list(
        &mut self,
        group: &RestrictedGroup,
        members: bool,
        entries: Option<Vec<String>>,
    ) {
        let list = entries.unwrap_or_default();
        let lists = if members {
            (list, group.member_of.clone().unwrap_or_default())
        } else {
            (group.members.clone().unwrap_or_default(), list)
        };
        self.put_group(&group.group, Some(lists));
    }

    /// The group is no longer restricted: forgotten if the file did not have it, removed from
    /// the file otherwise.
    pub fn remove_group(&mut self, group: &str) {
        self.added.retain(|a| !a.eq_ignore_ascii_case(group));
        if self.origin_group(group).is_none() {
            self.draft.forget_group(group);
        } else {
            self.put_group(group, None);
        }
    }

    /// A group chosen to be restricted: shown, to be defined.
    pub fn add_group(&mut self, group: String) {
        let present = self
            .inf()
            .restricted_groups()
            .iter()
            .any(|x| x.group.eq_ignore_ascii_case(&group));
        if !present && !self.added.contains(&group) {
            self.added.push(group);
        }
    }

    /// The dialog of one list of a restricted group (`members`, or « member of »).
    pub fn group_request(&self, x: &RestrictedGroup, members: bool) -> PrincipalsRequest {
        let name = self.entry_name(&x.group);
        let (title, explanation) = if members {
            (
                fill(&tr("Members of {g}"), &[("g", &name)]),
                tr(
                    "The group's members on each computer will be exactly these: the others are removed each time the policy applies. An empty list empties the group (except a domain group, which computers do not change).",
                ),
            )
        } else {
            (
                fill(&tr("{g} is a member of"), &[("g", &name)]),
                tr(
                    "The group is added to these groups on each computer, without removing their other members.",
                ),
            )
        };
        let entries = if members {
            x.members.clone()
        } else {
            x.member_of.clone()
        };
        PrincipalsRequest {
            title,
            subtitle: self.security.name.clone(),
            explanation,
            entries,
            choose_group: false,
            definable: false,
        }
    }

    /// The dialog that chooses a group to restrict.
    pub fn add_group_request(&self) -> PrincipalsRequest {
        PrincipalsRequest {
            title: tr("Add a restricted group"),
            subtitle: self.security.name.clone(),
            explanation: tr("Choose the group whose membership the GPO will set on the computers."),
            entries: None,
            choose_group: true,
            definable: true,
        }
    }

    // --- Writing ----------------------------------------------------------------------------

    /// Empties the draft: the pages show what was read again.
    pub fn discard(&mut self) {
        self.draft = Draft::default();
        self.added.clear();
    }

    /// What the dialog needs to prepare the write; `None`: nothing to save, or a read-only
    /// profile.
    pub fn save_step(&self, read_only: bool) -> Option<SaveStep> {
        if self.draft.is_empty() || read_only {
            return None;
        }
        Some(SaveStep {
            draft: self.draft.clone(),
        })
    }

    /// What the section gives the editor to write: the draft replayed on the file read again,
    /// refused if the result breaks a rule of the account policy.
    pub fn modifications(&self) -> Vec<Modification> {
        if self.draft.is_empty() {
            return Vec::new();
        }
        let after = self.inf();
        let lines = gsv::preview_lines(&self.draft, &after, Some(&self.names));
        let empty = after.is_empty();
        let replay = self.draft.clone();
        vec![Modification {
            file: inf_file(),
            modify: Arc::new(move |current: Option<&[u8]>| {
                let read = inf_of(current)?;
                let inf = replay
                    .apply(&read)
                    .map_err(|p| GpoError::Security(vec![p]))?;
                let problems = sp::problems(&inf);
                if !problems.is_empty() {
                    return Err(GpoError::Security(problems));
                }
                if current.is_none() && inf.is_empty() {
                    return Ok(None);
                }
                inf.write()
                    .map(Some)
                    .map_err(|e| GpoError::Invalid(e.to_string()))
            }),
            extension: (!empty).then(sp::extension),
            lines,
            remove_extensions: if empty {
                vec![sp::extension()]
            } else {
                Vec::new()
            },
        }]
    }
}

/// The preparation of the write of the dialog: reads the file again on the DC, replays the
/// draft on it and returns one changeset for the common preview: file, version, extension and,
/// on Samba, domain object (ADR 0014).
#[derive(Debug, Clone)]
pub struct SaveStep {
    draft: Draft,
}

impl SaveStep {
    /// Blocking.
    pub fn run(self, connection: &Connection, dn: &str) -> Result<Changeset, GpoError> {
        let draft = self.draft;
        sp::prepare_security(
            connection,
            dn,
            Arc::new(move |inf: &Inf| draft.apply(inf)),
            true,
            Arc::new(AppCatalog),
        )
    }
}

// --- Session: from the reading to the writing ---------------------------------------------------

#[derive(Debug, Clone)]
pub enum SessionState {
    Reading,
    Ready(Box<SecurityModel>),
    /// The interface formulates the error.
    Unreadable(GpoError),
}

/// The security settings of one GPO, from their reading to their writing: the model of the
/// section « Security Settings » of the GPO editor (`SectionSecurite`, less the widgets) and of
/// the dialog of the « Group Policy » window.
#[derive(Debug)]
pub struct SecuritySession {
    state: SessionState,
    generation: u64,
}

impl Default for SecuritySession {
    fn default() -> Self {
        Self {
            state: SessionState::Reading,
            generation: 0,
        }
    }
}

/// A reading to run out of the main thread; its outcome goes back to
/// [`SecuritySession::loaded`].
#[derive(Debug)]
pub struct ReadStep {
    generation: u64,
    contents: Option<Option<Vec<u8>>>,
}

impl ReadStep {
    /// Blocking.
    pub fn run(self, connection: &Connection, dn: &str) -> ReadOutcome {
        ReadOutcome {
            generation: self.generation,
            result: SecurityModel::read(connection, dn, self.contents),
        }
    }
}

#[derive(Debug)]
pub struct ReadOutcome {
    generation: u64,
    result: Result<SecurityModel, GpoError>,
}

impl SecuritySession {
    pub fn new() -> Self {
        Self::default()
    }

    /// Files of the GPO the editor reads for this section.
    pub fn files() -> Vec<ContentFile> {
        vec![inf_file()]
    }

    fn start(&mut self, contents: Option<Option<Vec<u8>>>) -> ReadStep {
        self.state = SessionState::Reading;
        self.generation += 1;
        ReadStep {
            generation: self.generation,
            contents,
        }
    }

    /// The editor read the files (`None`: file absent): the draft is emptied, and the scope,
    /// the policy of the domain object and the names are to be read apart by the step returned.
    pub fn load(&mut self, contents: &HashMap<ContentFile, Option<Vec<u8>>>) -> ReadStep {
        let content = contents.get(&inf_file()).cloned().flatten();
        self.start(Some(content))
    }

    /// The dialog opens: the step returned reads the file too.
    pub fn open(&mut self) -> ReadStep {
        self.start(None)
    }

    /// The outcome of a reading. False if another reading started meanwhile: the outcome is
    /// dropped and nothing changes.
    pub fn loaded(&mut self, outcome: ReadOutcome) -> bool {
        if outcome.generation != self.generation {
            return false;
        }
        self.state = match outcome.result {
            Ok(model) => SessionState::Ready(Box::new(model)),
            Err(error) => SessionState::Unreadable(error),
        };
        true
    }

    pub fn state(&self) -> &SessionState {
        &self.state
    }

    pub fn model(&self) -> Option<&SecurityModel> {
        match &self.state {
            SessionState::Ready(model) => Some(model),
            _ => None,
        }
    }

    pub fn model_mut(&mut self) -> Option<&mut SecurityModel> {
        match &mut self.state {
            SessionState::Ready(model) => Some(model),
            _ => None,
        }
    }

    /// The error of the reading, if it failed.
    pub fn error(&self) -> Option<&GpoError> {
        match &self.state {
            SessionState::Unreadable(error) => Some(error),
            _ => None,
        }
    }

    /// Nodes of the section in the tree of the editor: « Security Settings » under Computer
    /// Configuration › Policies › Windows Settings, and its four pages.
    pub fn nodes(part: Part) -> Vec<(Anchor, Vec<EditorNode>)> {
        if part != Part::Computer {
            return Vec::new();
        }
        let page = |p: SecurityPage, icon: &'static str| {
            EditorNode::new(format!("secu:{}", page_key(p)), p.title())
                .section(SECTION)
                .icon(icon)
                .data(NodeData::Security(page_key(p).to_owned()))
        };
        let accounts = EditorNode::new("secu:comptes", tr("Account Policies")).children(vec![
            page(SecurityPage::Password, "dialog-password-symbolic"),
            page(SecurityPage::Lockout, "system-lock-screen-symbolic"),
        ]);
        let local = EditorNode::new("secu:locales", tr("Local Policies"))
            .children(vec![page(SecurityPage::Rights, "emblem-system-symbolic")]);
        let root = EditorNode::new("secu:ordinateur", tr("Security Settings"))
            .icon("security-high-symbolic")
            .children(vec![
                accounts,
                local,
                page(SecurityPage::Groups, "system-users-symbolic"),
            ]);
        vec![(Anchor::WindowsSettings, vec![root])]
    }

    /// The page a node of the section shows.
    pub fn node_page(node: &EditorNode) -> Option<SecurityPage> {
        let NodeData::Security(key) = &node.data else {
            return None;
        };
        page_of_key(key)
    }

    pub fn modifications(&self) -> Vec<Modification> {
        self.model()
            .map_or_else(Vec::new, SecurityModel::modifications)
    }

    pub fn discard(&mut self) {
        if let Some(model) = self.model_mut() {
            model.discard();
        }
    }
}

// --- Accounts and groups of a setting -----------------------------------------------------------

/// Groups whose name or identifier starts with the input (restricted group) (`filtre_groupes`).
pub fn groups_filter(input: &str) -> Option<String> {
    use annuaire_core::search::{self as q, Value};
    let text = input.trim();
    if text.is_empty() {
        return None;
    }
    let names: Vec<String> = ["name", "sAMAccountName"]
        .iter()
        .filter_map(|a| q::starts_with(a, text).ok())
        .collect();
    q::and(&[
        q::eq("objectClass", Value::Text("group")).ok()?,
        q::or(&names).ok()?,
    ])
    .ok()
}

fn object_sid(object: &Object) -> Option<Sid> {
    match object {
        Object::User { account, .. } | Object::Computer { account, .. } => account.sid,
        Object::Group { sid, .. } => *sid,
        _ => None,
    }
}

/// The SID of the object `dn`, for a search result that did not carry it. Blocking.
pub fn read_sid(source: &dyn Source, dn: &str) -> Result<Option<Sid>, Failure> {
    let record = source.record(dn, &["objectSid"])?;
    Ok(record
        .as_ref()
        .and_then(|r| r.values("objectSid").first().cloned())
        .and_then(|v| Sid::decode(&v).ok()))
}

/// What a page asks the dialog of the accounts and groups: its texts, the entries of the
/// setting (`None`: not defined), and its mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalsRequest {
    pub title: String,
    pub subtitle: String,
    pub explanation: String,
    pub entries: Option<Vec<String>>,
    /// The dialog chooses one group and closes, instead of editing a list.
    pub choose_group: bool,
    /// The setting can be « not defined » (a right); the lists of a restricted group are
    /// always defined.
    pub definable: bool,
}

/// An entry of the list: kept while `active`; `new` if added in this dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalRow {
    pub entry: String,
    pub active: bool,
    pub new: bool,
}

/// A principal proposed without a search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownPrincipal {
    pub entry: String,
    pub title: String,
    /// The SID as text, shown under the name.
    pub sid: String,
}

/// A result of the search: its row, and its SID when the search carried it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub view: shv::ElementView,
    pub sid: Option<Sid>,
}

impl Candidate {
    /// The name remembered for the entry.
    pub fn name(&self) -> String {
        if self.view.title.is_empty() {
            self.view.dn.clone()
        } else {
            self.view.title.clone()
        }
    }
}

/// What adding an entry did, for the interface to follow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Added {
    /// Choice of a group: the dialog closes on this entry.
    Chosen(String),
    /// The entry was already in the list: its row (index) is active again.
    Reactivated(usize),
    /// A row (index) was appended to the list.
    Appended(usize),
}

/// List of accounts and groups of a setting, or choice of a group: the state of the dialog
/// (`AnnuaireDialogueGpoPrincipaux`, less the widgets).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Principals {
    pub choose_group: bool,
    pub definable: bool,
    /// The setting is defined (switch « Define »); always true for a list that is not
    /// definable.
    pub defined: bool,
    pub rows: Vec<PrincipalRow>,
    candidates: Vec<Candidate>,
}

impl Principals {
    pub fn new(request: &PrincipalsRequest) -> Self {
        Self {
            choose_group: request.choose_group,
            definable: request.definable,
            // Lists of a restricted group: always defined (the GPMC writes both lines).
            defined: request.entries.is_some() || !request.definable,
            rows: request
                .entries
                .as_deref()
                .unwrap_or_default()
                .iter()
                .map(|e| PrincipalRow {
                    entry: e.clone(),
                    active: true,
                    new: false,
                })
                .collect(),
            candidates: Vec::new(),
        }
    }

    /// The switch « Define » is offered.
    pub fn defined_visible(&self) -> bool {
        self.definable && !self.choose_group
    }

    /// The current list and « Validate » are shown (not when choosing a group).
    pub fn list_visible(&self) -> bool {
        !self.choose_group
    }

    /// Title of the search and placeholder of its entry, when they differ from the default
    /// ones (choice of a group).
    pub fn search_labels(&self) -> Option<(String, String)> {
        self.choose_group
            .then(|| (tr("Group to restrict"), tr("Group name or identifier")))
    }

    /// Tooltip of a known principal.
    pub fn known_tooltip(&self) -> String {
        if self.choose_group {
            tr("Choose")
        } else {
            tr("Add")
        }
    }

    /// Tooltip of a result of the search.
    pub fn candidate_tooltip(&self) -> String {
        if self.choose_group {
            tr("Choose this group")
        } else {
            tr("Add")
        }
    }

    /// The principals proposed without a search: all of them for a list, the groups of
    /// `Builtin` for the choice of a group.
    pub fn known(&self, names: Option<&Names>) -> Vec<KnownPrincipal> {
        gsv::KNOWN_PRINCIPALS
            .iter()
            .filter(|text| !self.choose_group || text.starts_with("S-1-5-32-"))
            .map(|text| {
                let entry = gt::sid_entry(text);
                KnownPrincipal {
                    title: gsv::entry_name(&entry, names),
                    sid: (*text).to_owned(),
                    entry,
                }
            })
            .collect()
    }

    /// Title and subtitle of a row of the list.
    pub fn row_texts(row: &PrincipalRow, names: Option<&Names>) -> (String, String) {
        let name = gsv::entry_name(&row.entry, names);
        let detail = gsv::entry_sid(&row.entry)
            .map_or_else(|| tr("account name, without SID"), |s| s.to_string());
        let subtitle = if row.new {
            fill(&tr("Will be added · {d}"), &[("d", &detail)])
        } else {
            detail
        };
        (name, subtitle)
    }

    /// The entries kept.
    pub fn entries(&self) -> Vec<String> {
        self.rows
            .iter()
            .filter(|row| row.active)
            .map(|row| row.entry.clone())
            .collect()
    }

    /// The list can be edited: the setting is defined.
    pub fn list_sensitive(&self) -> bool {
        self.choose_group || self.defined
    }

    /// What the list says of itself when it shows no one (empty text: nothing to say).
    pub fn description(&self) -> String {
        if !self.list_sensitive() {
            tr("Not defined: the GPO says nothing about this setting.")
        } else if self.entries().is_empty() {
            tr("No one: the list is defined and empty.")
        } else {
            String::new()
        }
    }

    /// The LDAP filter of the search for the text typed; `None`: nothing to search.
    pub fn filter(&self, input: &str) -> Option<String> {
        if self.choose_group {
            groups_filter(input)
        } else {
            secv::delegates_filter(input)
        }
    }

    /// A new search starts: its results are forgotten.
    pub fn clear_candidates(&mut self) {
        self.candidates.clear();
    }

    /// Results received from the search; returns the rows to show, the first `limit` of the
    /// search only.
    pub fn receive(&mut self, items: &[Item], limit: usize) -> Vec<shv::ElementView> {
        let mut shown = Vec::new();
        for item in items {
            let view = shv::element_from_item(item);
            if self.candidates.len() < limit {
                shown.push(view.clone());
            }
            let sid = match item {
                Item::Object(object) => object_sid(object),
                Item::Unreadable { .. } => None,
            };
            self.candidates.push(Candidate { view, sid });
        }
        shown
    }

    /// Number of results received.
    pub fn received(&self) -> usize {
        self.candidates.len()
    }

    pub fn candidate(&self, dn: &str) -> Option<Candidate> {
        self.candidates.iter().find(|c| c.view.dn == dn).cloned()
    }

    /// Adds an entry (`*S-…`, or an account name): the choice when choosing a group; otherwise
    /// the setting becomes defined and the entry joins the list, or is kept again if it was
    /// there (case ignored).
    pub fn add(&mut self, entry: &str) -> Added {
        if self.choose_group {
            return Added::Chosen(entry.to_owned());
        }
        // Adding someone means defining the setting.
        self.defined = true;
        let existing = self
            .rows
            .iter()
            .position(|row| row.entry.eq_ignore_ascii_case(entry));
        if let Some(index) = existing {
            if let Some(row) = self.rows.get_mut(index) {
                row.active = true;
            }
            return Added::Reactivated(index);
        }
        let index = self.rows.len();
        self.rows.push(PrincipalRow {
            entry: entry.to_owned(),
            active: true,
            new: true,
        });
        Added::Appended(index)
    }

    /// The switch of a row moved.
    pub fn set_active(&mut self, index: usize, active: bool) {
        if let Some(row) = self.rows.get_mut(index) {
            row.active = active;
        }
    }

    /// What « Validate » gives back: the entries kept; `None`: not defined.
    pub fn result(&self) -> Option<Vec<String>> {
        self.defined.then(|| self.entries())
    }
}

#[cfg(test)]
mod tests;
