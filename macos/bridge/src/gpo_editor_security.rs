// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The security settings in the content editor of a GPO (`gpo_security_model`): the account
//! policies (password, lockout), the user rights and the restricted groups.
//!
//! The `SecuritySession` of the editor is read with the other sections (`gpo_editor.rs`). A
//! page says what it shows ([`SecurityPageView`]); a setting is changed in a sheet whose
//! controls cross as a [`SecuritySettingInput`]; the accounts and groups of a right or of a
//! restricted group, and the group to restrict, are chosen in a [`PrincipalsDialog`], which
//! holds a `gpo_security_model::Principals` and the search common to the bridge
//! (`shares::PrincipalSearch`) with the filter the model gives. « Confirm » gives the dialog
//! back to the editor ([`GpoContentEditor::confirm_principals`]), which puts its result in
//! the draft.

use std::sync::{Arc, Mutex};

use annuaire_codecs::gpt_tmpl::RestrictedGroup;
use annuaire_core::security_policy::{self as sp, Kind, SettingDef};
use annuaire_views::gpo_editor_views::{EditorNode, NodeData};
use annuaire_views::gpo_security_model::{
    self as gsm, Added, Names, Principals, PrincipalsRequest, SecurityModel, SessionState,
};
use annuaire_views::gpo_security_views::{self as gsv, SecurityPage};
use annuaire_views::gpo_write_views::gpo_error_message;

use crate::blocking::lock;
use crate::gpo_editor::{EditorDraft, GpoContentEditor, State};
use crate::shares::PrincipalSearch;
use crate::sheet::Candidates;
use crate::writes::WriteMessage;

// --- Records -------------------------------------------------------------------------------

/// The banner of the account pages: what the account policy of this GPO is worth.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityBanner {
    pub title: String,
    pub text: String,
    pub alert: bool,
}

/// How the value of an account setting is typed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SettingValueKind {
    /// A switch, titled `label`.
    Boolean { label: String },
    /// A number in `unit`, between the bounds; `never`: the title of the switch « no limit »
    /// when the setting has one.
    Number {
        unit: String,
        minimum: i64,
        maximum: i64,
        never: Option<String>,
    },
}

/// What the controls of an account setting hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SecuritySettingInput {
    /// The setting is defined in the GPO (switch « Define »).
    pub defined: bool,
    /// Value of a boolean setting.
    pub enabled: bool,
    /// « No limit » of a setting that has one.
    pub never: bool,
    pub number: i64,
}

impl From<gsm::SettingForm> for SecuritySettingInput {
    fn from(form: gsm::SettingForm) -> Self {
        Self {
            defined: form.defined,
            enabled: form.enabled,
            never: form.never,
            number: form.number,
        }
    }
}

impl From<SecuritySettingInput> for gsm::SettingForm {
    fn from(input: SecuritySettingInput) -> Self {
        Self {
            defined: input.defined,
            enabled: input.enabled,
            never: input.never,
            number: input.number,
        }
    }
}

/// A row of the password or lockout page; `key` names it to change it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecuritySettingRow {
    pub key: String,
    pub title: String,
    pub explanation: String,
    /// Its value in the GPO, and the value applied by the domain object when it carries it.
    pub subtitle: String,
    pub kind: SettingValueKind,
    /// The controls as the sheet opens them.
    pub input: SecuritySettingInput,
}

/// A fine-grained password policy, read for information.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PsoRow {
    pub title: String,
    pub text: String,
}

/// A row of the rights page; `name` names it to change it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityRightRow {
    pub name: String,
    pub title: String,
    pub explanation: String,
    /// A right that gives control of the machine.
    pub sensitive: bool,
    /// The accounts and groups it is granted to, or « Not Defined ».
    pub value: String,
}

/// A restricted group; `group` names it (its entry in the file).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestrictedGroupRow {
    pub group: String,
    pub title: String,
    pub summary: String,
    pub members: String,
    pub member_of: String,
}

/// What a page of the security settings shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SecurityPageView {
    /// The GPO is being read on the PDC emulator.
    Reading { text: String },
    /// The security settings could not be read.
    Unreadable { title: String, text: String },
    /// Password or lockout policy.
    Accounts {
        banner: SecurityBanner,
        /// Whether the file exists, read-only profile.
        state: String,
        settings: Vec<SecuritySettingRow>,
        /// The fine-grained password policies (password page only).
        psos: Vec<PsoRow>,
    },
    Rights {
        warning: String,
        sensitive_text: String,
        rows: Vec<SecurityRightRow>,
    },
    Groups {
        warning: String,
        none_title: String,
        none_text: String,
        members_label: String,
        member_of_label: String,
        remove_label: String,
        rows: Vec<RestrictedGroupRow>,
    },
}

// --- Pages ---------------------------------------------------------------------------------

fn setting_row(row: &gsv::SettingRow) -> SecuritySettingRow {
    let r = row.setting;
    let kind = if r.kind == Kind::Boolean {
        SettingValueKind::Boolean {
            label: gsm::enabled_label(),
        }
    } else {
        SettingValueKind::Number {
            unit: gsm::unit_title(r.key),
            minimum: r.minimum,
            maximum: r.maximum,
            never: r.never.map(|_| gsv::never_text(r.key)),
        }
    };
    SecuritySettingRow {
        key: r.key.to_owned(),
        title: row.title(),
        explanation: row.explanation(),
        subtitle: gsm::setting_subtitle(r, row.value, &row.domain),
        kind,
        input: gsm::SettingForm::of(row).into(),
    }
}

fn page_view(
    model: &SecurityModel,
    page: SecurityPage,
    read_only: bool,
    filter: &str,
) -> SecurityPageView {
    match page {
        SecurityPage::Password | SecurityPage::Lockout => {
            let banner = model.accounts_banner();
            let settings = page
                .settings_page()
                .map(|p| model.setting_rows(p).iter().map(setting_row).collect())
                .unwrap_or_default();
            SecurityPageView::Accounts {
                banner: SecurityBanner {
                    title: banner.title,
                    text: banner.text,
                    alert: banner.alert,
                },
                state: model.state_text(read_only),
                settings,
                psos: model
                    .pso_rows(page)
                    .into_iter()
                    .map(|(title, text)| PsoRow { title, text })
                    .collect(),
            }
        }
        SecurityPage::Rights => {
            let rows = model.right_rows();
            let shown: Vec<gsv::RightRow> = rows
                .iter()
                .filter(|row| gsm::right_visible(&rows, &row.name, filter))
                .cloned()
                .collect();
            SecurityPageView::Rights {
                warning: gsv::rights_warning(),
                sensitive_text: gsm::sensitive_right_text(),
                rows: shown
                    .into_iter()
                    .map(|row| SecurityRightRow {
                        value: model.names_list(row.entries.as_deref()),
                        name: row.name,
                        title: row.title,
                        explanation: row.explanation,
                        sensitive: row.sensitive,
                    })
                    .collect(),
            }
        }
        SecurityPage::Groups => {
            let labels = gsm::group_labels();
            SecurityPageView::Groups {
                warning: gsv::groups_warning(),
                none_title: labels.none_title,
                none_text: labels.none_text,
                members_label: labels.members,
                member_of_label: labels.member_of,
                remove_label: labels.remove,
                rows: model
                    .group_rows()
                    .into_iter()
                    .map(|row| RestrictedGroupRow {
                        group: row.group.group,
                        title: row.title,
                        summary: row.summary,
                        members: row.members,
                        member_of: row.member_of,
                    })
                    .collect(),
            }
        }
    }
}

/// The definition of the account setting `key`.
fn setting_def(key: &str) -> Option<&'static SettingDef> {
    [sp::Page::Password, sp::Page::Lockout]
        .into_iter()
        .flat_map(sp::settings)
        .find(|r| r.key == key)
}

impl GpoContentEditor {
    pub(crate) fn security_page(
        &self,
        state: &State,
        node: &EditorNode,
        filter: &str,
    ) -> SecurityPageView {
        let reading = || SecurityPageView::Reading {
            text: gsm::reading_text(),
        };
        let NodeData::Security(key) = &node.data else {
            return reading();
        };
        match state.security.state() {
            SessionState::Reading => reading(),
            SessionState::Unreadable(error) => {
                let (message, detail) = gpo_error_message(error, &self.domain);
                let mut text = gsm::cannot_read_text(&message);
                if !detail.is_empty() {
                    text.push('\n');
                    text.push_str(&detail);
                }
                SecurityPageView::Unreadable {
                    title: gsm::unreadable_title(),
                    text,
                }
            }
            SessionState::Ready(model) => match gsm::page_of_key(key) {
                Some(page) => page_view(model, page, self.read_only, filter),
                None => reading(),
            },
        }
    }

    fn with_security(
        &self,
        change: impl FnOnce(&mut SecurityModel) -> Option<()>,
    ) -> Option<EditorDraft> {
        let mut state = self.state();
        let model = state.security.model_mut()?;
        change(model)?;
        Some(self.draft_of(&state))
    }

    fn principals_dialog(
        &self,
        target: Target,
        request: PrincipalsRequest,
        names: Names,
    ) -> Arc<PrincipalsDialog> {
        Arc::new(PrincipalsDialog {
            target,
            state: Mutex::new(Dialog {
                principals: Principals::new(&request),
                names,
                learned: Vec::new(),
                chosen: None,
            }),
            request,
            search: PrincipalSearch::new(self.source.clone(), self.domain.clone()),
        })
    }
}

#[uniffi::export]
impl GpoContentEditor {
    /// The sheet of the account setting `key`: « Apply » with what its controls hold; None
    /// if the setting is unknown or the security settings are not read.
    pub fn set_security_setting(
        &self,
        key: String,
        input: SecuritySettingInput,
    ) -> Option<EditorDraft> {
        let r = setting_def(&key)?;
        let value = gsm::SettingForm::from(input).value(r);
        self.with_security(|model| {
            model.set_setting(r, value);
            Some(())
        })
    }

    /// The accounts and groups of the right `name`, in a dialog.
    pub fn right_dialog(&self, name: String) -> Option<Arc<PrincipalsDialog>> {
        let state = self.state();
        let model = state.security.model()?;
        let row = model.right_rows().into_iter().find(|r| r.name == name)?;
        let request = model.right_request(&row);
        Some(self.principals_dialog(Target::Right(name), request, model.names.clone()))
    }

    /// The members of the restricted group `group` (`members`), or the groups it is a
    /// member of, in a dialog.
    pub fn group_dialog(&self, group: String, members: bool) -> Option<Arc<PrincipalsDialog>> {
        let state = self.state();
        let model = state.security.model()?;
        let x = model.groups().into_iter().find(|g| g.group == group)?;
        let request = model.group_request(&x, members);
        Some(self.principals_dialog(Target::Group(x, members), request, model.names.clone()))
    }

    /// « Add Group… »: the group to restrict, chosen in a dialog.
    pub fn add_group_dialog(&self) -> Option<Arc<PrincipalsDialog>> {
        let state = self.state();
        let model = state.security.model()?;
        let request = model.add_group_request();
        Some(self.principals_dialog(Target::AddGroup, request, model.names.clone()))
    }

    /// « Confirm » of a dialog of the accounts and groups (or a group chosen): its result in
    /// the draft, the names it learned kept.
    pub fn confirm_principals(&self, dialog: Arc<PrincipalsDialog>) -> Option<EditorDraft> {
        let (result, chosen, learned) = {
            let d = lock(&dialog.state);
            (d.principals.result(), d.chosen.clone(), d.learned.clone())
        };
        dialog.search.stop();
        self.with_security(|model| {
            for (entry, name) in &learned {
                model.name(entry, name);
            }
            match &dialog.target {
                Target::Right(name) => model.set_right(name, result),
                Target::Group(x, members) => model.set_group_list(x, *members, result),
                Target::AddGroup => model.add_group(chosen?),
            }
            Some(())
        })
    }

    /// The restricted group `group` removed in the draft.
    pub fn remove_restricted_group(&self, group: String) -> Option<EditorDraft> {
        self.with_security(|model| {
            model.remove_group(&group);
            Some(())
        })
    }
}

// --- The dialog of the accounts and groups -------------------------------------------------

/// What « Confirm » changes.
#[derive(Debug, Clone)]
enum Target {
    Right(String),
    /// The members (true) or the groups it is a member of.
    Group(RestrictedGroup, bool),
    AddGroup,
}

#[derive(Debug)]
struct Dialog {
    principals: Principals,
    /// The names known when the dialog opened, and those learned since.
    names: Names,
    /// The names of the entries added from the search, to keep in the model.
    learned: Vec<(String, String)>,
    /// The group chosen (choice of a group).
    chosen: Option<String>,
}

/// A row of the current list: kept while `active`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PrincipalRowView {
    pub index: u32,
    pub title: String,
    pub subtitle: String,
    pub active: bool,
}

/// A built-in group or identity, offered without a search.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct KnownPrincipalView {
    pub entry: String,
    pub title: String,
    pub sid: String,
}

/// What the dialog shows.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PrincipalsView {
    pub title: String,
    pub subtitle: String,
    pub explanation: String,
    /// The switch « Define this policy setting » is offered, and its state.
    pub defined_visible: bool,
    pub defined: bool,
    /// The current list and « Confirm » are shown (not when choosing a group).
    pub list_visible: bool,
    pub list_sensitive: bool,
    /// What the list says of itself (not defined, empty); empty: nothing.
    pub description: String,
    pub rows: Vec<PrincipalRowView>,
    pub known: Vec<KnownPrincipalView>,
    /// Title of the search and placeholder of its field, when they differ (choice of a
    /// group).
    pub search_title: Option<String>,
    pub search_placeholder: Option<String>,
    pub known_tooltip: String,
    pub candidate_tooltip: String,
}

/// What adding someone did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PrincipalsAdded {
    /// The list changed.
    Shown {
        view: PrincipalsView,
    },
    /// Choice of a group: the dialog closes on it; confirm it.
    Chosen,
    /// The SID could not be read.
    Failed {
        message: WriteMessage,
    },
    Nothing,
}

/// The dialog of the accounts and groups of a setting, or of the choice of a group to
/// restrict (`gpo_security_model::Principals`).
#[derive(Debug, uniffi::Object)]
pub struct PrincipalsDialog {
    target: Target,
    request: PrincipalsRequest,
    state: Mutex<Dialog>,
    search: PrincipalSearch,
}

impl PrincipalsDialog {
    fn view_of(&self, d: &Dialog) -> PrincipalsView {
        let p = &d.principals;
        let labels = p.search_labels();
        PrincipalsView {
            title: self.request.title.clone(),
            subtitle: self.request.subtitle.clone(),
            explanation: self.request.explanation.clone(),
            defined_visible: p.defined_visible(),
            defined: p.defined,
            list_visible: p.list_visible(),
            list_sensitive: p.list_sensitive(),
            description: p.description(),
            rows: p
                .rows
                .iter()
                .enumerate()
                .map(|(i, row)| {
                    let (title, subtitle) = Principals::row_texts(row, Some(&d.names));
                    PrincipalRowView {
                        index: u32::try_from(i).unwrap_or(u32::MAX),
                        title,
                        subtitle,
                        active: row.active,
                    }
                })
                .collect(),
            known: p
                .known(Some(&d.names))
                .into_iter()
                .map(|k| KnownPrincipalView {
                    entry: k.entry,
                    title: k.title,
                    sid: k.sid,
                })
                .collect(),
            search_title: labels.as_ref().map(|l| l.0.clone()),
            search_placeholder: labels.map(|l| l.1),
            known_tooltip: p.known_tooltip(),
            candidate_tooltip: p.candidate_tooltip(),
        }
    }

    fn add(&self, d: &mut Dialog, entry: &str, name: Option<String>) -> PrincipalsAdded {
        if let Some(name) = name {
            d.learned.push((entry.to_owned(), name.clone()));
            if let Some(sid) = gsv::entry_sid(entry) {
                d.names
                    .entry(sid)
                    .or_insert(annuaire_core::security::SidName {
                        sid,
                        name,
                        dn: String::new(),
                        classes: Vec::new(),
                    });
            }
        }
        match d.principals.add(entry) {
            Added::Chosen(entry) => {
                d.chosen = Some(entry);
                PrincipalsAdded::Chosen
            }
            Added::Reactivated(_) | Added::Appended(_) => PrincipalsAdded::Shown {
                view: self.view_of(d),
            },
        }
    }
}

#[uniffi::export]
impl PrincipalsDialog {
    pub fn view(&self) -> PrincipalsView {
        self.view_of(&lock(&self.state))
    }

    /// The switch « Define this policy setting » moved.
    pub fn set_defined(&self, defined: bool) -> PrincipalsView {
        let mut d = lock(&self.state);
        d.principals.defined = defined;
        self.view_of(&d)
    }

    /// The switch of the row `index` moved.
    pub fn set_active(&self, index: u32, active: bool) -> PrincipalsView {
        let mut d = lock(&self.state);
        if let Ok(index) = usize::try_from(index) {
            d.principals.set_active(index, active);
        }
        self.view_of(&d)
    }

    /// A built-in group or identity added (or chosen).
    pub fn add_known(&self, entry: String) -> PrincipalsAdded {
        let mut d = lock(&self.state);
        self.add(&mut d, &entry, None)
    }

    /// The groups and accounts that match `text`, with the filter of the dialog; None if
    /// another search started meanwhile.
    pub async fn search(&self, text: String) -> Option<Candidates> {
        let filter = lock(&self.state).principals.filter(&text);
        self.search.search_filtered(filter).await
    }

    /// The result of DN `dn` added (or chosen), its SID read if the search did not give it.
    pub async fn add_found(&self, dn: String) -> PrincipalsAdded {
        match self.search.choose(dn).await {
            Ok(Some(principal)) => {
                let entry = gsv::entry(&principal.sid);
                let mut d = lock(&self.state);
                self.add(&mut d, &entry, Some(principal.name))
            }
            Ok(None) => PrincipalsAdded::Nothing,
            Err(mut message) => {
                message.title = gsm::unreadable_sid_title();
                PrincipalsAdded::Failed { message }
            }
        }
    }

    /// The dialog closes without confirming: a search still to come is dropped.
    pub fn stop(&self) {
        self.search.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_known_by_key() {
        assert!(setting_def("MinimumPasswordLength").is_some());
        assert!(setting_def("LockoutBadCount").is_some());
        assert!(setting_def("Absent").is_none());
    }

    #[test]
    fn a_setting_input_round_trip() {
        let input = SecuritySettingInput {
            defined: true,
            enabled: false,
            never: false,
            number: 12,
        };
        let form = gsm::SettingForm::from(input);
        assert_eq!(SecuritySettingInput::from(form), input);
        let r = setting_def("MinimumPasswordLength").expect("known");
        assert_eq!(form.value(r), Some(12));
        let undefined = SecuritySettingInput {
            defined: false,
            ..input
        };
        assert_eq!(gsm::SettingForm::from(undefined).value(r), None);
    }
}
