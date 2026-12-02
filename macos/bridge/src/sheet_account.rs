// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The account tabs of the sheet and its protection against accidental deletion
//! (`annuaire_views::sheet_tabs`, ADR 0024): logon hours in a grid of local time, the
//! choice of delegation, the services, the SPNs (checked against the forest) and the
//! accounts allowed to delegate (RBCD). Every gesture is a change of the draft of the sheet,
//! like an input: it answers the bar and what the tabs show again.
//!
//! What is read after the display ([`Sheet::read_tabs`]) comes back as `None` when a newer
//! reading of the sheet started meanwhile.

use std::sync::{Arc, Mutex};

use annuaire_core::account_tabs::{self as at, Delegation};
use annuaire_core::cache::Source;
use annuaire_core::connection::Connection;
use annuaire_core::source::Item;
use annuaire_views::sheet_tabs::{
    self as st, HoursGrid, ProtectionRead, ProtectionView, Refusal, ServicePicker, SpnChecked,
    SpnStep, TabRow, TabsView,
};

use crate::blocking::{blocking, lock};
use crate::sheet::{Sheet, SheetBar};

// --- Records -------------------------------------------------------------------------------

/// « Protect object from accidental deletion ».
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProtectionRecord {
    pub active: bool,
    /// The switch can be moved: the protection is read and the profile writes.
    pub sensitive: bool,
    /// Why the switch waits or cannot be used; empty when the protection is read.
    pub subtitle: String,
}

impl From<ProtectionView> for ProtectionRecord {
    fn from(view: ProtectionView) -> Self {
        Self {
            active: view.active,
            sensitive: view.sensitive,
            subtitle: view.subtitle,
        }
    }
}

/// The choice of the « Delegation » tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DelegationChoice {
    None,
    Unconstrained,
    Constrained { any_protocol: bool },
}

impl From<Delegation> for DelegationChoice {
    fn from(choice: Delegation) -> Self {
        match choice {
            Delegation::None => Self::None,
            Delegation::Unconstrained => Self::Unconstrained,
            Delegation::Constrained { any_protocol } => Self::Constrained { any_protocol },
        }
    }
}

impl From<DelegationChoice> for Delegation {
    fn from(choice: DelegationChoice) -> Self {
        match choice {
            DelegationChoice::None => Self::None,
            DelegationChoice::Unconstrained => Self::Unconstrained,
            DelegationChoice::Constrained { any_protocol } => Self::Constrained { any_protocol },
        }
    }
}

/// A row of a list of a tab.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TabRowRecord {
    pub title: String,
    pub subtitle: String,
    /// What « Remove » gives back.
    pub key: String,
    /// « Remove “…” », for VoiceOver and the tooltip.
    pub remove_label: String,
}

fn rows(rows: Vec<TabRow>) -> Vec<TabRowRecord> {
    rows.into_iter()
        .map(|row| TabRowRecord {
            remove_label: st::remove_label(&row.title),
            title: row.title,
            subtitle: row.subtitle,
            key: row.key,
        })
        .collect()
}

/// The lists and summaries of the tabs, from the draft (or the values read).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TabsRecord {
    pub hours_summary: String,
    /// « Edit… », or « Show… » under a read-only profile.
    pub hours_button: String,
    pub add_services_visible: bool,
    pub services: Vec<TabRowRecord>,
    pub spns: Vec<TabRowRecord>,
    /// The services and the SPNs have a « Remove » button each.
    pub removable: bool,
    pub rbcd: Vec<TabRowRecord>,
    /// « Remove » on the RBCD rows.
    pub rbcd_editable: bool,
    /// Why the RBCD list cannot be written, when the DC refuses it.
    pub rbcd_description: Option<String>,
}

fn tabs_record(view: TabsView, read_only: bool) -> TabsRecord {
    TabsRecord {
        hours_summary: view.hours_summary,
        hours_button: st::hours_button_label(read_only),
        add_services_visible: view.add_services_visible,
        services: rows(view.services),
        spns: rows(view.spns),
        removable: view.removable,
        rbcd: rows(view.rbcd),
        rbcd_editable: view.rbcd_editable,
        rbcd_description: view.rbcd_description,
    }
}

/// What a gesture of the tabs came to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TabsAnswer {
    /// Why the change was not kept: to say in a notice.
    pub refusal: Option<String>,
    pub bar: SheetBar,
    pub tabs: TabsRecord,
}

/// What is read after the display.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TabsRead {
    /// The protection read: the switch as it must be shown; None if it could not be.
    pub protection: Option<ProtectionRecord>,
    /// Why the protection could not be read; the switch stays as it is.
    pub protection_note: Option<String>,
    pub tabs: TabsRecord,
}

/// A list of a tab, for « Remove ».
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TabList {
    Services,
    Spns,
    Rbcd,
}

/// What « Add » of a service principal name came to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SpnAnswer {
    /// The text that marks the entry (malformed, used by another account); None: unmarked.
    pub mark: Option<String>,
    /// The entry is emptied (added, or already in the list).
    pub clear: bool,
    /// Added without checking the forest: this notice.
    pub warning: Option<String>,
    /// Added: the bar and the tabs.
    pub answer: Option<TabsAnswer>,
}

// --- The grid of the logon hours -----------------------------------------------------------

/// A cell of the grid.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HoursCell {
    pub hour: u32,
    pub allowed: bool,
    /// « Monday, 08:00 to 09:00 ».
    pub label: String,
}

/// A row of the grid: a day, Monday first.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HoursDay {
    /// The day of the codec (0: Sunday): what the gestures take.
    pub day: u32,
    pub name: String,
    /// « All of Monday », the button of the row.
    pub whole_label: String,
    pub cells: Vec<HoursCell>,
}

/// The dialog of the logon hours, in the local time of this computer. Made by
/// [`Sheet::hours_editor`]; « OK » gives it back to [`Sheet::set_hours`].
#[derive(Debug, uniffi::Object)]
pub struct HoursEditor {
    grid: Mutex<HoursGrid>,
    read_only: bool,
}

#[uniffi::export]
impl HoursEditor {
    /// The sentence above the grid (the offset of the local time).
    pub fn explanation(&self) -> String {
        lock(&self.grid).explanation()
    }

    /// The grid can only be looked at.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    pub fn days(&self) -> Vec<HoursDay> {
        let grid = lock(&self.grid);
        st::DAYS
            .iter()
            .map(|&day| HoursDay {
                day: day as u32,
                name: st::day_name(day),
                whole_label: st::whole_day_label(day),
                cells: (0..24)
                    .map(|hour| HoursCell {
                        hour: hour as u32,
                        allowed: grid.allowed(day, hour),
                        label: st::cell_label(day, hour),
                    })
                    .collect(),
            })
            .collect()
    }

    pub fn set(&self, day: u32, hour: u32, allowed: bool) {
        lock(&self.grid).set(day as usize, hour as usize, allowed);
    }

    /// The button of a day: every hour allowed, or denied if they all were.
    pub fn toggle_day(&self, day: u32) {
        lock(&self.grid).toggle_day(day as usize);
    }

    /// « Allow All », « Deny All ».
    pub fn set_all(&self, allowed: bool) {
        lock(&self.grid).set_all(allowed);
    }
}

// --- « Add Services » ----------------------------------------------------------------------

/// A service found: a row to tick.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServiceRowRecord {
    pub spn: String,
    /// The account that offers it.
    pub account: String,
}

/// What a search of « Add Services » gives to show.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServicesFoundRecord {
    pub status: String,
    pub rows: Vec<ServiceRowRecord>,
}

/// The dialog « Add Services »: the accounts whose name starts with the text typed, each of
/// their SPNs a row to tick. Made by [`Sheet::services_picker`]; « Add » gives it back to
/// [`Sheet::add_services`].
#[derive(Debug, uniffi::Object)]
pub struct ServicesPicker {
    picker: Mutex<ServicePicker>,
    reader: Arc<Connection>,
    domain: String,
}

#[uniffi::export]
impl ServicesPicker {
    /// The sentence before any search.
    pub fn invitation(&self) -> String {
        ServicePicker::invitation()
    }

    /// The status while a search runs.
    pub fn searching(&self) -> String {
        ServicePicker::searching()
    }

    /// The text typed changed: the search, which replaces the one before; None if nothing
    /// is typed or if a newer search replaced it.
    pub async fn search(&self, typed: String) -> Option<ServicesFoundRecord> {
        let (asked, text) = lock(&self.picker).search(&typed)?;
        let reader = self.reader.clone();
        let found = blocking("calinda services", move || {
            ServicePicker::find(&reader, &text)
        })
        .await;
        let found = lock(&self.picker).found(asked, found, &self.domain)?;
        Some(ServicesFoundRecord {
            status: found.status,
            rows: found
                .rows
                .into_iter()
                .map(|row| ServiceRowRecord {
                    spn: row.spn,
                    account: row.account,
                })
                .collect(),
        })
    }

    /// A row ticked or not; true if « Add » can be pressed.
    pub fn tick(&self, row: u32, ticked: bool) -> bool {
        lock(&self.picker).tick(row as usize, ticked)
    }
}

// --- The gestures --------------------------------------------------------------------------

impl Sheet {
    fn tabs_now(&self, constrained: bool) -> TabsRecord {
        let model = lock(&self.model);
        tabs_record(
            model.tabs.view(
                &model.draft,
                model.read_only,
                constrained,
                st::local_offset_seconds(),
            ),
            model.read_only,
        )
    }

    fn answer(&self, kept: Result<(), Refusal>, constrained: bool) -> TabsAnswer {
        TabsAnswer {
            refusal: kept.err().map(|refusal| refusal.message),
            bar: self.bar_now(),
            tabs: self.tabs_now(constrained),
        }
    }
}

#[uniffi::export]
impl Sheet {
    /// What the account tabs show. `constrained`: « Trust this account for delegation to
    /// specified services only » is the choice shown.
    pub fn tabs(&self, constrained: bool) -> TabsRecord {
        self.tabs_now(constrained)
    }

    /// Reads after the display the protection (DACL of the object), the names of the
    /// accounts of the RBCD descriptor and whether the DC lets the account write it.
    pub async fn read_tabs(&self, constrained: bool) -> Option<TabsRead> {
        let (generation, dn, rbcd, account) = {
            let model = lock(&self.model);
            let account = model.record.as_ref().is_some_and(
                |record| matches!(&record.item, Item::Object(object) if object.account().is_some()),
            );
            (
                model.generation(),
                model.dn.clone(),
                model.tabs.rbcd.clone(),
                account,
            )
        };
        let source = self.source.clone();
        let read = blocking("calinda sheet tabs", move || {
            st::read_after_display(&*source as &dyn Source, &dn, &rbcd, account)
        })
        .await;
        let (protection, protection_note) = {
            let mut model = lock(&self.model);
            if !model.is_current(generation) {
                return None;
            }
            let model = &mut *model;
            match model
                .tabs
                .apply_read(&model.draft, read, &self.domain, model.read_only)
            {
                ProtectionRead::Known(view) => (Some(view.into()), None),
                ProtectionRead::Unknown(why) => (None, Some(why)),
            }
        };
        Some(TabsRead {
            protection,
            protection_note,
            tabs: self.tabs_now(constrained),
        })
    }

    /// The protection switch moved; the bar. Nothing is kept while the protection is not
    /// read.
    pub fn set_protection(&self, wanted: bool) -> SheetBar {
        {
            let mut model = lock(&self.model);
            let model = &mut *model;
            model.tabs.set_protection(&mut model.draft, wanted);
        }
        self.bar_now()
    }

    /// « Edit… » of the logon hours: the grid on the hours wanted.
    pub fn hours_editor(&self) -> Arc<HoursEditor> {
        let model = lock(&self.model);
        Arc::new(HoursEditor {
            grid: Mutex::new(HoursGrid::new(
                model.tabs.hours(&model.draft),
                st::local_offset_seconds(),
            )),
            read_only: model.read_only,
        })
    }

    /// « OK » of the grid: its hours go to the draft.
    pub fn set_hours(&self, editor: Arc<HoursEditor>, constrained: bool) -> TabsAnswer {
        let hours = lock(&editor.grid).chosen();
        let kept = {
            let mut model = lock(&self.model);
            let model = &mut *model;
            model.tabs.set_hours(&mut model.draft, &hours)
        };
        self.answer(kept, constrained)
    }

    /// The choice of the « Delegation » tab: the flags of `userAccountControl`, the list of
    /// services emptied when it no longer applies (as ADUC).
    pub fn choose_delegation(&self, choice: DelegationChoice) -> TabsAnswer {
        let kept = {
            let mut model = lock(&self.model);
            let model = &mut *model;
            model
                .tabs
                .choose_delegation(&mut model.draft, choice.into())
        };
        self.answer(kept, matches!(choice, DelegationChoice::Constrained { .. }))
    }

    /// « Remove » of the row `key` of a list.
    pub fn remove_tab_value(&self, list: TabList, key: String, constrained: bool) -> TabsAnswer {
        let kept = {
            let mut model = lock(&self.model);
            let model = &mut *model;
            match list {
                TabList::Services => {
                    model
                        .tabs
                        .remove_value(&mut model.draft, at::DELEGATE_TO, &key)
                }
                TabList::Spns => model.tabs.remove_value(&mut model.draft, at::SPN, &key),
                TabList::Rbcd => model
                    .tabs
                    .remove_rbcd(&mut model.draft, &key)
                    .unwrap_or(Ok(())),
            }
        };
        self.answer(kept, constrained)
    }

    /// « Add Services… » of a constrained delegation: the dialog.
    pub fn services_picker(&self) -> Arc<ServicesPicker> {
        let dn = lock(&self.model).dn.clone();
        Arc::new(ServicesPicker {
            picker: Mutex::new(ServicePicker::default()),
            reader: self.source.reader(&dn),
            domain: self.domain.clone(),
        })
    }

    /// « Add » of the dialog: the services ticked, those already there left out.
    pub fn add_services(&self, picker: Arc<ServicesPicker>) -> TabsAnswer {
        let chosen = lock(&picker.picker).chosen();
        let kept = {
            let mut model = lock(&self.model);
            let model = &mut *model;
            model.tabs.add_services(&mut model.draft, &chosen)
        };
        self.answer(kept, true)
    }

    /// « Add » of the SPN typed: its form, then the forest, where no other account may carry
    /// it.
    pub async fn add_spn(&self, typed: String, constrained: bool) -> SpnAnswer {
        let (step, dn) = {
            let model = lock(&self.model);
            (model.tabs.spn_step(&model.draft, &typed), model.dn.clone())
        };
        let spn = match step {
            SpnStep::Nothing => {
                return SpnAnswer {
                    mark: None,
                    clear: false,
                    warning: None,
                    answer: None,
                };
            }
            SpnStep::Malformed(text) => {
                return SpnAnswer {
                    mark: Some(text),
                    clear: false,
                    warning: None,
                    answer: None,
                };
            }
            SpnStep::Present => {
                return SpnAnswer {
                    mark: None,
                    clear: true,
                    warning: None,
                    answer: None,
                };
            }
            SpnStep::Check(spn) => spn,
        };
        let source = self.source.clone();
        let asked = spn.clone();
        let owners = blocking("calinda spn", move || {
            st::find_spn_owners(&*source as &dyn Source, &dn, &asked)
        })
        .await;
        match st::spn_checked(Some(owners), &spn) {
            SpnChecked::Refused(text) => SpnAnswer {
                mark: Some(text),
                clear: false,
                warning: None,
                answer: None,
            },
            SpnChecked::Add { warning } => {
                let kept = {
                    let mut model = lock(&self.model);
                    let model = &mut *model;
                    model.tabs.add_spn(&mut model.draft, &spn)
                };
                SpnAnswer {
                    mark: None,
                    clear: kept.is_ok(),
                    warning,
                    answer: Some(self.answer(kept, constrained)),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::logon_hours::LogonHours;

    use super::*;

    #[test]
    fn the_grid_of_the_hours() {
        let editor = HoursEditor {
            grid: Mutex::new(HoursGrid::new(LogonHours::default(), 0)),
            read_only: false,
        };
        let days = editor.days();
        // Monday first, Sunday last, 24 cells a day, every hour allowed at first.
        assert_eq!(days.len(), 7);
        assert_eq!((days[0].day, days[0].name.as_str()), (1, "Monday"));
        assert_eq!(days[6].day, 0);
        assert!(
            days.iter()
                .all(|d| d.cells.len() == 24 && d.cells.iter().all(|c| c.allowed))
        );
        assert_eq!(days[0].cells[8].label, "Monday, 08:00 to 09:00");
        assert_eq!(days[0].whole_label, "All of Monday");
        editor.set_all(false);
        editor.set(1, 8, true);
        let days = editor.days();
        assert!(days[0].cells[8].allowed && !days[0].cells[9].allowed);
        // A day partly allowed: its button allows all of it.
        editor.toggle_day(1);
        assert!(editor.days()[0].cells.iter().all(|c| c.allowed));
        assert!(!editor.days()[1].cells[8].allowed);
    }

    #[test]
    fn delegation_both_ways() {
        for choice in [
            DelegationChoice::None,
            DelegationChoice::Unconstrained,
            DelegationChoice::Constrained { any_protocol: true },
            DelegationChoice::Constrained {
                any_protocol: false,
            },
        ] {
            assert_eq!(DelegationChoice::from(Delegation::from(choice)), choice);
        }
    }
}
