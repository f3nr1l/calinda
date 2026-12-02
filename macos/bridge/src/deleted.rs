// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Deleted Objects » (`annuaire_views::deleted_model`, ADR 0024): the deleted objects of
//! the domain read on the write connection (the PDC emulator, whose versions guard the
//! restoration), filtered by text, kind and period; the dialog of a restoration (where, under
//! which name, with the objects that were under it), checked on the DC before the common
//! preview. A refusal for a name already taken proposes a free name for the field.
//!
//! [`DeletedObjects`] follows the form of the sheet: a synchronous method per gesture, an
//! `async` method per reading. A row is named by the text of its GUID.

use std::sync::{Arc, Mutex};

use annuaire_codecs::Guid;
use annuaire_core::recycle::{self, Bin, Filter};
use annuaire_core::source::{DirectSource, Item};
use annuaire_views::account_views::parent_label;
use annuaire_views::deleted_model::{self as dm, RestoreForm, RestoreStep};
use annuaire_views::deleted_views as dv;
use annuaire_views::write_flow::WriteContext;

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::writes::Proposal;

// --- Records -------------------------------------------------------------------------------

/// The choices of the filters: kinds of object and periods, the first meaning « all ».
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeletedFilters {
    pub kinds: Vec<String>,
    pub periods: Vec<String>,
}

/// The filters offered.
#[uniffi::export]
pub fn deleted_filters() -> DeletedFilters {
    DeletedFilters {
        kinds: dv::KINDS.iter().map(|k| dv::kind_label(*k)).collect(),
        periods: dv::PERIODS.iter().map(|p| dv::period_label(*p)).collect(),
    }
}

/// What the reading of the deleted objects gives.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum DeletedLoad {
    /// Read: the banner says what the forest does of a deletion.
    Read {
        banner: String,
    },
    Failed {
        title: String,
        description: String,
    },
    /// A newer reading started meanwhile.
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeletedRow {
    /// The GUID, as text: the key of the row.
    pub key: String,
    pub name: String,
    pub subtitle: String,
    /// Why it cannot be restored; None if it can.
    pub unrestorable: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeletedListing {
    pub rows: Vec<DeletedRow>,
    pub count: String,
}

/// What the rows chosen say.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeletedSelection {
    /// The attributes kept of one object, or « 3 objects selected ».
    pub detail: String,
    /// « Restore… » can be used.
    pub restorable: bool,
}

/// The dialog of a restoration, at its opening.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoreShown {
    pub title: String,
    /// The name of the only object, to change; None for several (no field).
    pub name: Option<String>,
    /// « Also restore the objects that were under it » is offered.
    pub children_offered: bool,
}

/// A container where to restore.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RestoreDestination {
    pub dn: String,
    /// The readable path.
    pub label: String,
}

/// What « Continue » of a restoration comes to.
#[derive(Debug, uniffi::Enum)]
pub enum RestoreOutcome {
    /// For `Domain::propose`; once written, the dialog closes and the list is read again.
    Propose { proposal: Arc<Proposal> },
    /// What prevents it, in the dialog; a free name for the field « Name » if one was taken.
    Refused {
        message: String,
        name: Option<String>,
    },
    /// The choice is incomplete or the DC cannot be read: the message, in the dialog.
    Failed { message: String },
}

// --- The window ----------------------------------------------------------------------------

#[derive(Default)]
struct State {
    bin: Option<Bin>,
    generation: u64,
}

/// The « Deleted Objects » window of a domain.
#[derive(uniffi::Object)]
pub struct DeletedObjects {
    source: Arc<DirectSource>,
    write: Arc<WriteContext>,
    domain: String,
    state: Mutex<State>,
}

impl std::fmt::Debug for DeletedObjects {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeletedObjects").finish_non_exhaustive()
    }
}

fn guids(bin: &Bin, keys: &[String]) -> Vec<Guid> {
    bin.objects
        .iter()
        .map(|o| o.guid)
        .filter(|g| keys.contains(&g.to_string()))
        .collect()
}

#[uniffi::export]
impl DeletedObjects {
    /// Reads the deleted objects (also « Read Again », and after a restoration).
    pub async fn read(&self) -> DeletedLoad {
        let generation = {
            let mut state = lock(&self.state);
            state.generation += 1;
            state.generation
        };
        let connection = self.write.connection.clone();
        let read = blocking("calinda deleted", move || recycle::read_bin(&connection)).await;
        let mut state = lock(&self.state);
        if state.generation != generation {
            return DeletedLoad::Stale;
        }
        match read {
            Ok(bin) => {
                let banner = dv::state_text(&bin);
                state.bin = Some(bin);
                DeletedLoad::Read { banner }
            }
            Err(failure) => {
                let (title, description) = dm::bin_failed(&failure, &self.domain);
                DeletedLoad::Failed { title, description }
            }
        }
    }

    /// The rows for the filter: the text typed, the rank of the kind and of the period.
    pub fn listing(&self, text: String, kind: u32, period: u32) -> DeletedListing {
        let filter: Filter = dm::filter(&text, kind as usize, period as usize, dm::now());
        let state = lock(&self.state);
        let Some(bin) = &state.bin else {
            return DeletedListing {
                rows: Vec::new(),
                count: String::new(),
            };
        };
        let listing = dm::listing(bin, &filter);
        DeletedListing {
            rows: listing
                .rows
                .into_iter()
                .map(|row| DeletedRow {
                    key: row.guid.to_string(),
                    name: row.name,
                    subtitle: row.subtitle,
                    unrestorable: row.unrestorable,
                })
                .collect(),
            count: listing.count,
        }
    }

    /// The rows chosen, by key.
    pub fn selection(&self, keys: Vec<String>) -> DeletedSelection {
        let state = lock(&self.state);
        let selected = state
            .bin
            .as_ref()
            .map(|b| guids(b, &keys))
            .unwrap_or_default();
        let selection = dm::selection(state.bin.as_ref(), &selected);
        DeletedSelection {
            detail: selection.detail,
            restorable: selection.restorable,
        }
    }

    /// « Restore… » of the rows chosen; None before the reading or without a row.
    pub fn restore(&self, keys: Vec<String>) -> Option<Arc<RestoreDialog>> {
        let bin = lock(&self.state).bin.clone()?;
        let selected = guids(&bin, &keys);
        if selected.is_empty() {
            return None;
        }
        Some(Arc::new(RestoreDialog {
            source: self.source.clone(),
            write: self.write.clone(),
            domain: self.domain.clone(),
            form: RestoreForm::new(bin, selected),
            searching: Mutex::new((0, Vec::new())),
        }))
    }
}

/// The dialog of a restoration.
#[derive(uniffi::Object)]
pub struct RestoreDialog {
    source: Arc<DirectSource>,
    write: Arc<WriteContext>,
    domain: String,
    form: RestoreForm,
    /// The generation of the last search of a destination, and what it found.
    searching: Mutex<(u64, Vec<String>)>,
}

impl std::fmt::Debug for RestoreDialog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RestoreDialog").finish_non_exhaustive()
    }
}

#[uniffi::export]
impl RestoreDialog {
    pub fn shown(&self) -> RestoreShown {
        RestoreShown {
            title: self.form.title.clone(),
            name: self.form.name.clone(),
            children_offered: self.form.children_offered,
        }
    }

    /// The OUs and containers whose name starts with `text` (all the OUs if empty), sorted
    /// by their path; None if a newer search started meanwhile.
    pub async fn destinations(&self, text: String) -> Option<Vec<RestoreDestination>> {
        let generation = {
            let mut searching = lock(&self.searching);
            searching.0 += 1;
            searching.1.clear();
            searching.0
        };
        let filter = dm::destinations_filter(text.trim());
        let source = self.source.clone();
        let items = blocking("calinda destinations", move || {
            let flux = source.search_under(filter, None, Box::new(|| {}));
            let mut items: Vec<Item> = Vec::new();
            while let Some(Ok(page)) = flux.next_page() {
                items.extend(page);
                if items.len() >= dm::MAX_DESTINATIONS {
                    break;
                }
            }
            items
        })
        .await;
        let mut searching = lock(&self.searching);
        if searching.0 != generation {
            return None;
        }
        let sorted = dm::destinations_received(&mut searching.1, &items);
        Some(
            sorted
                .into_iter()
                .map(|dn| RestoreDestination {
                    label: parent_label(&dn),
                    dn,
                })
                .collect(),
        )
    }

    /// « Continue »: the choice checked on the DC, then the changeset for the preview.
    pub async fn proceed(
        &self,
        elsewhere: bool,
        destination: Option<String>,
        name: String,
        children: bool,
    ) -> RestoreOutcome {
        let choice = match self.form.choice(elsewhere, destination, &name, children) {
            Ok(choice) => choice,
            Err(message) => return RestoreOutcome::Failed { message },
        };
        let connection = self.write.connection.clone();
        let bin = self.form.bin.clone();
        let prepared = blocking("calinda restore", move || {
            dm::prepare(&connection, &bin, &choice)
        })
        .await;
        match dm::restore_step(prepared, &self.domain) {
            RestoreStep::Propose(changeset) => RestoreOutcome::Propose {
                proposal: Proposal::changeset(changeset),
            },
            RestoreStep::Refused { message, name } => RestoreOutcome::Refused { message, name },
            RestoreStep::Failed(message) => RestoreOutcome::Failed { message },
        }
    }
}

#[uniffi::export]
impl Domain {
    /// The « Deleted Objects » window; nothing is read before [`DeletedObjects::read`].
    pub fn deleted_objects(&self) -> Arc<DeletedObjects> {
        Arc::new(DeletedObjects {
            source: self.source.clone(),
            write: self.write.clone(),
            domain: self.profile.domain.clone(),
            state: Mutex::new(State::default()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_offered() {
        let filters = deleted_filters();
        assert_eq!(filters.kinds.len(), dv::KINDS.len());
        assert_eq!(filters.kinds.first().map(String::as_str), Some("All kinds"));
        assert_eq!(filters.periods.len(), dv::PERIODS.len());
        assert_eq!(
            filters.periods.first().map(String::as_str),
            Some("Any date")
        );
    }
}
