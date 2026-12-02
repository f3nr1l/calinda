// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The « Security » tab of the sheet (`annuaire_views::security_model`,
//! `delegation_model`): the permissions of an object said in plain words, by section, its
//! entries in SDDL, the removal of a permission or of an entry, an entry typed in SDDL and the
//! delegation wizard. Every write is a [`Proposal`] for the common preview, built from the
//! descriptor read again on the write connection; the tab reads again once written.
//!
//! [`ObjectSecurity`] follows the form of the sheet: a synchronous method per gesture, an
//! `async` method per reading. A removable row carries a rank; the entries to remove stay
//! here. The delegate of the wizard is searched by the common search of a principal
//! (`PrincipalSearch`), as for the permissions of a share.

use std::sync::{Arc, Mutex};

use annuaire_core::actions;
use annuaire_core::cache::Source;
use annuaire_core::changes::Changeset;
use annuaire_core::security::{self, Template};
use annuaire_views::delegation_model::{self as dm, AceDraft, Addition, Plan, Wizard};
use annuaire_views::i18n::tr;
use annuaire_views::security_model::{self as model, Received, Removal, Tab};
use annuaire_views::security_views::{self as sv, Section};
use annuaire_views::write_flow::WriteContext;

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::shares::PrincipalSearch;
use crate::sheet::Candidates;
use crate::writes::{Proposal, WriteMessage};

// --- Records -------------------------------------------------------------------------------

/// The sections of the permissions in plain words; the interface labels them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SecuritySectionKind {
    Deny,
    Delegations,
    Explicit,
    Inherited,
    Audit,
}

impl From<Section> for SecuritySectionKind {
    fn from(section: Section) -> Self {
        match section {
            Section::Deny => Self::Deny,
            Section::Delegations => Self::Delegations,
            Section::Explicit => Self::Explicit,
            Section::Inherited => Self::Inherited,
            Section::Audit => Self::Audit,
        }
    }
}

/// A permission or an entry.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityRow {
    pub title: String,
    pub subtitle: String,
    /// The rank to give to [`ObjectSecurity::remove`]; None if the row cannot be removed.
    pub removal: Option<u32>,
    /// Accessible name of the remove button (« Remove the delegation: … »).
    pub removal_label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecuritySection {
    pub kind: SecuritySectionKind,
    pub rows: Vec<SecurityRow>,
}

/// What the tab shows once the descriptor is read.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SecurityPage {
    pub owner: String,
    pub audit: String,
    /// The inheritable permissions without effect here, in a sentence; None without any.
    pub without_effect: Option<String>,
    pub sections: Vec<SecuritySection>,
    /// « Delegate… » is offered.
    pub delegable: bool,
    /// « Add… » and the remove buttons are offered.
    pub writable: bool,
    pub sddl: String,
    pub entries: Vec<SecurityRow>,
}

/// What a reading of the tab gives.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SecurityLoad {
    Shown {
        page: SecurityPage,
    },
    Failed {
        title: String,
        detail: String,
    },
    /// Already read, or overtaken by a newer reading: keep what is shown.
    Unchanged,
}

/// What a write of the tab comes to.
#[derive(Debug, uniffi::Enum)]
pub enum SecurityWrite {
    /// For `Domain::propose`; once written, [`ObjectSecurity::reload`].
    Propose { proposal: Arc<Proposal> },
    /// It cannot be prepared: an alert.
    Failed { message: WriteMessage },
    /// Nothing to write (the dialog is not ready).
    Nothing,
}

/// The dialog of an entry typed in SDDL, as the input reads.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AceEntryShown {
    /// The entry in plain words, the invitation, or why it is refused.
    pub plain: String,
    /// What will be written; empty while nothing is read.
    pub sddl: String,
    pub remarks: String,
    pub refused: bool,
    /// « Continue… » can be pressed.
    pub ready: bool,
}

impl From<dm::AceShown> for AceEntryShown {
    fn from(shown: dm::AceShown) -> Self {
        Self {
            plain: shown.plain,
            sddl: shown.sddl,
            remarks: shown.remarks,
            refused: shown.refused,
            ready: shown.ready,
        }
    }
}

/// A task of the delegation wizard.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DelegationTask {
    /// The rank to tick.
    pub index: u32,
    pub title: String,
}

/// What the wizard will write.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DelegationPreview {
    pub plain: String,
    pub sddl: String,
}

/// The delegate chosen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DelegateChosen {
    /// What the row « Delegate » shows.
    Chosen { label: String },
    /// Its SID cannot be read: an alert.
    Failed { message: WriteMessage },
    /// Not among the results, or without a SID.
    Nothing,
}

// --- Preparation ---------------------------------------------------------------------------

/// Reads the descriptor of `dn` on the write connection and builds the changeset with `build`.
async fn prepare(
    write: &Arc<WriteContext>,
    domain: &str,
    dn: String,
    title: String,
    build: impl FnOnce(&actions::ReadObject) -> Result<Changeset, actions::ActionError> + Send + 'static,
) -> Result<Changeset, WriteMessage> {
    let connection = write.connection.clone();
    let built = blocking("calinda security prepare", move || {
        dm::prepare(&connection, &dn, build)
    })
    .await;
    built.map_err(|error| {
        let (text, detail) = dm::prepared_problem(&error, domain);
        WriteMessage {
            title,
            text,
            detail,
        }
    })
}

fn proposed(result: Result<Changeset, WriteMessage>, remarks: Vec<String>) -> SecurityWrite {
    match result {
        Ok(changeset) => SecurityWrite::Propose {
            proposal: Proposal::changeset(dm::with_remarks(changeset, remarks)),
        },
        Err(message) => SecurityWrite::Failed { message },
    }
}

// --- The tab -------------------------------------------------------------------------------

/// The « Security » tab of one object.
#[derive(uniffi::Object)]
pub struct ObjectSecurity {
    source: Arc<dyn Source>,
    write: Arc<WriteContext>,
    domain: String,
    dn: String,
    read_only: bool,
    tab: Mutex<Tab>,
    /// The removals of the rows shown, by rank.
    removals: Mutex<Vec<Removal>>,
    search: Arc<PrincipalSearch>,
}

impl std::fmt::Debug for ObjectSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectSecurity")
            .field("dn", &self.dn)
            .finish_non_exhaustive()
    }
}

impl ObjectSecurity {
    fn row(&self, row: model::Row, removals: &mut Vec<Removal>) -> SecurityRow {
        let (removal, removal_label) = match row.removal {
            Some(removal) => {
                let label = removal.label();
                removals.push(removal);
                (u32::try_from(removals.len() - 1).ok(), Some(label))
            }
            None => (None, None),
        };
        SecurityRow {
            title: row.title,
            subtitle: row.subtitle,
            removal,
            removal_label,
        }
    }

    fn page_now(&self) -> Option<SecurityPage> {
        let page = lock(&self.tab).page(self.read_only)?;
        let mut removals = Vec::new();
        let sections = page
            .sections
            .into_iter()
            .map(|(section, rows)| SecuritySection {
                kind: section.into(),
                rows: rows
                    .into_iter()
                    .map(|r| self.row(r, &mut removals))
                    .collect(),
            })
            .collect();
        let entries = page
            .entries
            .into_iter()
            .map(|r| self.row(r, &mut removals))
            .collect();
        *lock(&self.removals) = removals;
        Some(SecurityPage {
            owner: page.owner,
            audit: page.audit,
            without_effect: page.without_effect,
            sections,
            delegable: page.delegable,
            writable: page.writable,
            sddl: page.sddl,
            entries,
        })
    }
}

#[uniffi::export]
impl ObjectSecurity {
    /// Reads the descriptor if it was not read since the last write; the page.
    pub async fn load(&self) -> SecurityLoad {
        let Some(generation) = lock(&self.tab).start_reading() else {
            return SecurityLoad::Unchanged;
        };
        let source = self.source.clone();
        let dn = self.dn.clone();
        let read = blocking("calinda security", move || model::read(&source, &dn)).await;
        let received = lock(&self.tab).received(generation, Some(read), &self.dn, &self.domain);
        match received {
            Received::Ignored => SecurityLoad::Unchanged,
            Received::Failed { title, detail } => SecurityLoad::Failed { title, detail },
            Received::Read => match self.page_now() {
                Some(page) => SecurityLoad::Shown { page },
                None => SecurityLoad::Unchanged,
            },
        }
    }

    /// « Read Again », and the reading after a write.
    pub async fn reload(&self) -> SecurityLoad {
        lock(&self.tab).invalidate();
        self.load().await
    }

    /// The row of rank `removal` removed, for the preview.
    pub async fn remove(&self, removal: u32) -> SecurityWrite {
        let Some(removal) = lock(&self.removals).get(removal as usize).cloned() else {
            return SecurityWrite::Nothing;
        };
        let aces = removal.aces.clone();
        let built = prepare(
            &self.write,
            &self.domain,
            self.dn.clone(),
            Removal::error_title(),
            move |object| actions::remove_aces(object, &aces),
        )
        .await;
        proposed(built, removal.remarks())
    }

    /// « Add… »: the dialog of an entry typed in SDDL; None before the reading.
    pub fn ace_entry(&self) -> Option<Arc<AceEntry>> {
        let (reading, nomenclature) = lock(&self.tab).shown().cloned()?;
        Some(Arc::new(AceEntry {
            write: self.write.clone(),
            domain: self.domain.clone(),
            draft: Mutex::new(AceDraft::new(reading, nomenclature)),
        }))
    }

    /// « Delegate… »: the wizard; None before the reading.
    pub fn delegation(&self) -> Option<Arc<DelegationWizard>> {
        let (reading, nomenclature) = lock(&self.tab).shown().cloned()?;
        Some(Arc::new(DelegationWizard {
            write: self.write.clone(),
            domain: self.domain.clone(),
            wizard: Mutex::new(Wizard::new(reading, nomenclature)),
            search: self.search.clone(),
        }))
    }

    /// Every row once read, `title\tsubtitle`, the owner, the audit and the SDDL first
    /// (trials).
    pub fn trial_lines(&self) -> Vec<String> {
        let Some(page) = self.page_now() else {
            return Vec::new();
        };
        let mut out = vec![page.owner, page.audit, page.sddl];
        for section in &page.sections {
            for row in &section.rows {
                out.push(format!(
                    "{:?}\t{}\t{}",
                    section.kind, row.title, row.subtitle
                ));
            }
        }
        for row in &page.entries {
            out.push(format!("ACE\t{}\t{}", row.title, row.subtitle));
        }
        out
    }
}

/// An entry typed in SDDL, while its dialog is open.
#[derive(uniffi::Object)]
pub struct AceEntry {
    write: Arc<WriteContext>,
    domain: String,
    draft: Mutex<AceDraft>,
}

impl std::fmt::Debug for AceEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AceEntry").finish_non_exhaustive()
    }
}

#[uniffi::export]
impl AceEntry {
    /// DN of the object, under the title.
    pub fn subtitle(&self) -> String {
        lock(&self.draft).subtitle().to_owned()
    }

    /// The text of the field changed.
    pub fn input(&self, text: String) -> AceEntryShown {
        lock(&self.draft).input_changed(&text).into()
    }

    /// The SIDs of the entry read named on the DC: the input read again with their names;
    /// None if there was nothing to name (or the naming failed: the SIDs stay as they are).
    pub async fn name_sids(&self, text: String) -> Option<AceEntryShown> {
        let unknown = lock(&self.draft).sids_to_name();
        if unknown.is_empty() {
            return None;
        }
        let connection = self.write.connection.clone();
        let names = blocking("calinda name sids", move || {
            security::name_sids(&connection, unknown)
        })
        .await
        .ok()?;
        let mut draft = lock(&self.draft);
        draft.named(names);
        Some(draft.input_changed(&text).into())
    }

    /// « Continue… »: the entry added, for the preview.
    pub async fn proposal(&self) -> SecurityWrite {
        let Some(addition): Option<Addition> = lock(&self.draft).addition() else {
            return SecurityWrite::Nothing;
        };
        let build = addition.clone();
        let built = prepare(
            &self.write,
            &self.domain,
            addition.dn.clone(),
            addition.error_title.clone(),
            move |object| build.build(object),
        )
        .await;
        if let Ok(changeset) = &built
            && changeset.operations.is_empty()
        {
            let (title, text) = Addition::already_present();
            return SecurityWrite::Failed {
                message: WriteMessage {
                    title,
                    text,
                    detail: String::new(),
                },
            };
        }
        proposed(built, addition.remarks)
    }
}

/// The delegation wizard, while its dialog is open.
#[derive(uniffi::Object)]
pub struct DelegationWizard {
    write: Arc<WriteContext>,
    domain: String,
    wizard: Mutex<Wizard>,
    search: Arc<PrincipalSearch>,
}

impl std::fmt::Debug for DelegationWizard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelegationWizard").finish_non_exhaustive()
    }
}

fn templates(ticked: &[u32]) -> Vec<Template> {
    Template::ALL
        .iter()
        .enumerate()
        .filter(|(i, _)| ticked.contains(&u32::try_from(*i).unwrap_or(u32::MAX)))
        .map(|(_, t)| *t)
        .collect()
}

#[uniffi::export]
impl DelegationWizard {
    /// Name of the object delegated on, under the title.
    pub fn subtitle(&self) -> String {
        lock(&self.wizard).subtitle()
    }

    /// The text of the row « Delegate » while none is chosen.
    pub fn no_delegate(&self) -> String {
        tr("None: search for a group or an account below.")
    }

    /// The tasks that can be delegated, in the order of the wizard of Windows.
    pub fn tasks(&self) -> Vec<DelegationTask> {
        Template::ALL
            .iter()
            .enumerate()
            .map(|(i, t)| DelegationTask {
                index: u32::try_from(i).unwrap_or(u32::MAX),
                title: sv::template_title(*t),
            })
            .collect()
    }

    /// The groups and accounts whose name starts with `text`; None if overtaken.
    pub async fn search(&self, text: String) -> Option<Candidates> {
        self.search.search(text).await
    }

    /// A result of the last search chosen as the delegate (its SID read if need be).
    pub async fn choose(&self, dn: String) -> DelegateChosen {
        let Some(view) = self.search.found(&dn) else {
            return DelegateChosen::Nothing;
        };
        match self.search.choose(dn).await {
            Ok(Some(principal)) => DelegateChosen::Chosen {
                label: lock(&self.wizard).choose_found(&view, principal.sid),
            },
            Ok(None) => DelegateChosen::Nothing,
            Err(message) => DelegateChosen::Failed { message },
        }
    }

    /// What the tasks ticked (by rank) will write; None while it cannot continue.
    pub fn preview(&self, ticked: Vec<u32>) -> Option<DelegationPreview> {
        lock(&self.wizard)
            .preview(&templates(&ticked))
            .map(|p| DelegationPreview {
                plain: p.plain,
                sddl: p.sddl,
            })
    }

    /// « Continue… »: the delegation, for the preview.
    pub async fn proposal(&self, ticked: Vec<u32>) -> SecurityWrite {
        let Some(plan): Option<Plan> = lock(&self.wizard).plan(&templates(&ticked)) else {
            return SecurityWrite::Nothing;
        };
        let build = plan.clone();
        let built = prepare(
            &self.write,
            &self.domain,
            plan.dn.clone(),
            plan.error_title.clone(),
            move |object| build.build(object),
        )
        .await;
        proposed(built, plan.remarks)
    }

    /// The dialog closes: a search still to come is dropped.
    pub fn close(&self) {
        self.search.stop();
    }
}

#[uniffi::export]
impl Domain {
    /// The « Security » tab of the object `dn`; nothing is read before
    /// [`ObjectSecurity::load`].
    pub fn object_security(&self, dn: String) -> Arc<ObjectSecurity> {
        Arc::new(ObjectSecurity {
            source: self.source.clone(),
            write: self.write.clone(),
            domain: self.profile.domain.clone(),
            dn,
            read_only: self.profile.read_only,
            tab: Mutex::new(Tab::default()),
            removals: Mutex::new(Vec::new()),
            search: Arc::new(PrincipalSearch::new(
                self.source.clone(),
                self.profile.domain.clone(),
            )),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_by_rank() {
        assert_eq!(templates(&[]), Vec::<Template>::new());
        assert_eq!(templates(&[0, 4]), vec![Template::ALL[0], Template::ALL[4]]);
        assert_eq!(templates(&[9]), Vec::<Template>::new());
    }
}
