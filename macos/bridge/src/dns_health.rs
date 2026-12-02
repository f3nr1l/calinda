// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « DNS health », in reading: the check of the DNS of a domain, its summary, the rows of
//! the anomalies and the details of those chosen (`annuaire_views::health_views`).
//!
//! The check runs in two blocking steps, each on a thread of the bridge: the state of the
//! DNS read on the DC (`dns_health::read_state`), then the diagnosis
//! (`dns_health::diagnose`, pure), made again alone when a setting changes. The state and
//! the last diagnosis are kept here (plain data, `Send`), behind a lock: the interface
//! refers to the rows by their rank.
//!
//! As the GTK window, the state is read on the PDC emulator through the connection of the
//! writes: the diagnosis and its fixes see the same DC.
//!
//! **Cancellation.** The reading of the core cannot be interrupted once started; a check
//! cancelled, or replaced by a newer one, goes on to its end on its thread and its result
//! is dropped (the call answers `None`).
//!
//! The fixes are writes: « Fix… » builds the requests of the anomalies chosen
//! (`health_views::fix_requests`) on the DC of the writes, for the common preview
//! (`dns_writes`).

use std::sync::{Arc, Mutex};

use annuaire_core::dns_health::{self, Diagnosis, DnsState, Settings, Severity};
use annuaire_views::health_views as hv;
use annuaire_views::i18n::tr;
use annuaire_views::write_flow::WriteContext;

use crate::blocking::{blocking, lock};
use crate::dns_writes::{self, DnsProposed};
use crate::domain::Domain;
use crate::error::BridgeError;

/// The thresholds of the diagnosis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct HealthSettings {
    /// Days past which a dynamic record is « not refreshed ».
    pub days: i64,
    /// Days past which a tombstone is « old ».
    pub tombstone_days: i64,
    /// Report too, as information, the static A without a computer account.
    pub statics: bool,
}

impl From<Settings> for HealthSettings {
    fn from(s: Settings) -> Self {
        Self {
            days: s.days,
            tombstone_days: s.tombstone_days,
            statics: s.statics,
        }
    }
}

impl From<HealthSettings> for Settings {
    fn from(s: HealthSettings) -> Self {
        Self {
            days: s.days,
            tombstone_days: s.tombstone_days,
            statics: s.statics,
        }
    }
}

/// The settings of a first check.
#[uniffi::export]
pub fn default_health_settings() -> HealthSettings {
    Settings::default().into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HealthSeverity {
    Critical,
    Warning,
    Information,
}

impl From<Severity> for HealthSeverity {
    fn from(s: Severity) -> Self {
        match s {
            Severity::Critical => Self::Critical,
            Severity::Warning => Self::Warning,
            Severity::Information => Self::Information,
        }
    }
}

/// A row of the table of the anomalies.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AnomalyRow {
    /// Rank in the diagnosis: what [`DnsHealth::chosen`] takes.
    pub index: u32,
    pub level: HealthSeverity,
    pub severity: String,
    pub rule: String,
    pub title: String,
    /// The label of the fix, or « to fix by hand ».
    pub fix: String,
    pub fixable: bool,
    pub accessible: String,
}

/// Which gestures are offered for the anomalies chosen (`health_views::gestures`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HealthGestures {
    pub fix: bool,
    pub select_all: bool,
    pub undo: bool,
    /// « Fix… », « Fix the 3 Issues… ».
    pub button: String,
    /// Why nothing is fixed; empty otherwise.
    pub notice: String,
}

impl From<hv::Gestures> for HealthGestures {
    fn from(g: hv::Gestures) -> Self {
        Self {
            fix: g.fix,
            select_all: g.select_all,
            undo: g.undo,
            button: g.button,
            notice: g.notice.unwrap_or_default(),
        }
    }
}

/// What the window shows once the diagnosis is made.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HealthReport {
    /// From the most severe anomaly to the least.
    pub rows: Vec<AnomalyRow>,
    /// « 57 issues: 2 critical, … », or « No issues in … »; with the remarks.
    pub summary: String,
    /// « Read on dc1.lab.test on … ».
    pub reading: String,
    /// What stands under the table while nothing is chosen; None without anomaly (the
    /// summary then stands for the whole page).
    pub details: Option<String>,
    pub gestures: HealthGestures,
    /// The settings of the diagnosis, brought within the bounds of the window
    /// (`health_views::bounded`): what the fields show.
    pub settings: HealthSettings,
}

/// The details and the gestures for the rows chosen.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HealthChoice {
    /// None: leave the text there.
    pub details: Option<String>,
    pub gestures: HealthGestures,
}

/// The report of a diagnosis.
fn report(writing: bool, state: &DnsState, diagnosis: &Diagnosis) -> HealthReport {
    let shown = hv::shown(state, diagnosis);
    let rows = shown
        .lines
        .iter()
        .enumerate()
        .map(|(index, line)| AnomalyRow {
            index: u32::try_from(index).unwrap_or(u32::MAX),
            level: line.anomaly.severity.into(),
            severity: line.severity.clone(),
            rule: line.rule.clone(),
            title: line.title.clone(),
            fix: line.fix.clone(),
            fixable: line.fixable,
            accessible: line.accessible.clone(),
        })
        .collect::<Vec<_>>();
    HealthReport {
        gestures: hv::gestures(writing, &[], rows.len()).into(),
        rows,
        summary: shown.summary,
        reading: shown.reading,
        details: shown.details,
        settings: diagnosis.settings.into(),
    }
}

/// The details and the gestures for the rows `indexes` of `diagnosis`.
fn choice(writing: bool, diagnosis: Option<&Diagnosis>, indexes: &[u32]) -> HealthChoice {
    let Some(diagnosis) = diagnosis else {
        return HealthChoice {
            details: None,
            gestures: hv::gestures(writing, &[], 0).into(),
        };
    };
    let chosen: Vec<_> = indexes
        .iter()
        .filter_map(|&i| diagnosis.anomalies.get(i as usize).cloned())
        .collect();
    let rows = diagnosis.anomalies.len();
    HealthChoice {
        details: hv::chosen_text(&chosen, rows),
        gestures: hv::gestures(writing, &chosen, rows).into(),
    }
}

#[derive(Debug, Default)]
struct Kept {
    state: Option<Arc<DnsState>>,
    diagnosis: Option<Diagnosis>,
    /// Counts the checks and diagnoses asked: only the last one is shown.
    generation: u64,
}

/// The DNS health of an open domain.
#[derive(Debug, uniffi::Object)]
pub struct DnsHealth {
    opened: Arc<Domain>,
    /// The connection to the PDC emulator, where the state is read and the fixes built.
    write: Arc<WriteContext>,
    domain: String,
    kept: Arc<Mutex<Kept>>,
}

impl DnsHealth {
    /// The domain is open and its profile allows writes: what the gestures are computed for.
    fn writing(&self) -> bool {
        self.opened.is_open() && !self.write.profile.read_only
    }

    fn next_generation(&self) -> u64 {
        let mut kept = lock(&self.kept);
        kept.generation += 1;
        kept.generation
    }

    /// Diagnoses `state` on a thread; the report if no newer check came meanwhile.
    async fn diagnose_kept(
        &self,
        state: Arc<DnsState>,
        settings: Settings,
        generation: u64,
    ) -> Option<HealthReport> {
        let reading = state.clone();
        let diagnosis = blocking("calinda dns diagnosis", move || {
            dns_health::diagnose(&reading, settings, None)
        })
        .await;
        let report = report(self.writing(), &state, &diagnosis);
        let mut kept = lock(&self.kept);
        if kept.generation != generation {
            return None;
        }
        kept.diagnosis = Some(diagnosis);
        Some(report)
    }
}

#[uniffi::export]
impl DnsHealth {
    #[uniffi::constructor]
    pub fn new(domain: Arc<Domain>) -> Arc<Self> {
        Arc::new(Self {
            write: domain.write.clone(),
            domain: domain.profile.domain.clone(),
            opened: domain,
            kept: Arc::default(),
        })
    }

    /// Reads the state of the DNS on the PDC emulator, then diagnoses it. None: cancelled,
    /// or replaced by a newer check.
    pub async fn check(
        &self,
        settings: HealthSettings,
    ) -> Result<Option<HealthReport>, BridgeError> {
        let generation = self.next_generation();
        let write = self.write.clone();
        let read = blocking("calinda dns health", move || {
            dns_health::read_state(&write.connection)
        })
        .await;
        if lock(&self.kept).generation != generation {
            return Ok(None);
        }
        let state =
            Arc::new(read.map_err(|e| BridgeError::from(hv::read_problem(&e, &self.domain)))?);
        {
            let mut kept = lock(&self.kept);
            kept.state = Some(state.clone());
            kept.diagnosis = None;
        }
        let settings = hv::bounded(settings.into());
        Ok(self.diagnose_kept(state, settings, generation).await)
    }

    /// Diagnoses again the state read, with other settings, without reading the directory.
    /// None: nothing read yet, or replaced by a newer check.
    pub async fn diagnose(&self, settings: HealthSettings) -> Option<HealthReport> {
        let generation = self.next_generation();
        let state = lock(&self.kept).state.clone()?;
        self.diagnose_kept(state, hv::bounded(settings.into()), generation)
            .await
    }

    /// The check or the diagnosis in progress answers None; what was shown stays.
    pub fn cancel(&self) {
        self.next_generation();
    }

    /// The details and the gestures for the rows chosen (their ranks).
    pub fn chosen(&self, indexes: Vec<u32>) -> HealthChoice {
        choice(
            self.writing(),
            lock(&self.kept).diagnosis.as_ref(),
            &indexes,
        )
    }

    /// « Fix… » for the rows chosen (their ranks): the fixes built on the DC of the writes,
    /// for the preview; `Nothing` when none of them has a fix, or writes are not allowed.
    pub async fn fix(&self, indexes: Vec<u32>) -> DnsProposed {
        if !self.writing() {
            return DnsProposed::Nothing;
        }
        let requests = {
            let kept = lock(&self.kept);
            let Some(diagnosis) = kept.diagnosis.as_ref() else {
                return DnsProposed::Nothing;
            };
            let chosen: Vec<_> = indexes
                .iter()
                .filter_map(|&i| diagnosis.anomalies.get(i as usize).cloned())
                .collect();
            hv::fix_requests(&chosen)
        };
        let Some(requests) = requests else {
            return DnsProposed::Nothing;
        };
        dns_writes::propose(self.write.clone(), requests, tr("Cannot fix"), false).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_cross_both_ways() {
        let settings = default_health_settings();
        assert!(settings.days > 0 && settings.tombstone_days > 0 && !settings.statics);
        assert_eq!(HealthSettings::from(Settings::from(settings)), settings);
    }

    #[test]
    fn report_and_choice_of_a_diagnosis() {
        let state = DnsState {
            dc: "dc1.lab.test".into(),
            ..DnsState::default()
        };
        let diagnosis = dns_health::diagnose(&state, Settings::default(), None);
        let shown = report(false, &state, &diagnosis);
        assert_eq!(shown.rows.len(), diagnosis.anomalies.len());
        assert_eq!(shown.reading, "Read on dc1.lab.test");
        assert_eq!(
            shown.gestures.notice,
            "Read-only profile: diagnosis only, no fix."
        );
        assert!(!shown.gestures.fix);
        assert_eq!(shown.settings, default_health_settings());
        // Nothing read: nothing to say, nothing to fix.
        let none = choice(true, None, &[0]);
        assert!(none.details.is_none() && !none.gestures.fix && !none.gestures.select_all);
        // A rank out of the diagnosis is ignored.
        let out = choice(true, Some(&diagnosis), &[u32::MAX]);
        assert_eq!(out.gestures.select_all, !diagnosis.anomalies.is_empty());
        if let Some(first) = shown.rows.first() {
            let one = choice(false, Some(&diagnosis), &[first.index]);
            assert!(one.details.is_some());
        }
    }
}
