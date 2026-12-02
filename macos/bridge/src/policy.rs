// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The « Policy » tab of the sheet (`annuaire_views::policy_views::PolicyTab`): the resultant
//! policy of a user or a computer, read on the write connection, applied GPOs by priority,
//! those not applied and why; the loopback mode of a computer, and for a user the policy
//! computed again on a computer typed. Nothing is written.
//!
//! [`ObjectPolicy`] follows the form of the sheet: an `async` method per reading, which
//! answers `None` when a newer reading overtook it.

use std::sync::{Arc, Mutex};

use annuaire_core::gpo::RsopData;
use annuaire_views::policy_views::{
    self as pv, LoadOutcome, LoopbackRequest, PolicyTab, PolicyView,
};
use annuaire_views::write_flow::WriteContext;

use crate::blocking::{blocking, lock};
use crate::domain::Domain;

// --- Records -------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyRowRecord {
    pub title: String,
    pub subtitle: String,
    /// The row carries the warning icon.
    pub alert: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyShown {
    pub title: String,
    pub summary: String,
    /// What was not evaluated; hidden when empty.
    pub remarks: Vec<PolicyRowRecord>,
    pub applied: Vec<PolicyRowRecord>,
    pub denied: Vec<PolicyRowRecord>,
    pub denied_visible: bool,
}

fn rows(rows: Vec<pv::PolicyRow>) -> Vec<PolicyRowRecord> {
    rows.into_iter()
        .map(|r| PolicyRowRecord {
            title: r.title,
            subtitle: r.subtitle,
            alert: r.alert,
        })
        .collect()
}

impl From<PolicyView> for PolicyShown {
    fn from(view: PolicyView) -> Self {
        Self {
            title: view.title,
            summary: view.summary,
            remarks: rows(view.remarks),
            applied: rows(view.applied),
            denied: rows(view.denied),
            denied_visible: view.denied_visible,
        }
    }
}

/// What a reading of the tab gives.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PolicyLoad {
    Shown {
        view: PolicyShown,
        /// A user: the entry of a computer is offered.
        computer_entry: bool,
        /// The loopback row.
        loopback: String,
        /// A computer: its loopback mode is still to read ([`ObjectPolicy::mode`]).
        mode_pending: bool,
    },
    Failed {
        title: String,
        detail: String,
    },
    /// Already up to date, or overtaken: keep what is shown.
    Unchanged,
}

/// What the entry of a computer gives: the policy computed on it, and the loopback row.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyLoopback {
    /// None: the policy shown stays.
    pub view: Option<PolicyShown>,
    pub loopback: String,
}

/// The label of the warning icon of a row.
#[uniffi::export]
pub fn policy_alert_label() -> String {
    pv::alert_label()
}

// --- The tab -------------------------------------------------------------------------------

#[derive(Default)]
struct State {
    tab: PolicyTab,
    /// The computer whose mode remains to be read, and the generation of its reading.
    pending: Option<(u64, RsopData)>,
}

/// The « Policy » tab of one account.
#[derive(uniffi::Object)]
pub struct ObjectPolicy {
    write: Arc<WriteContext>,
    domain: String,
    dn: String,
    state: Mutex<State>,
}

impl std::fmt::Debug for ObjectPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectPolicy")
            .field("dn", &self.dn)
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
impl ObjectPolicy {
    /// The tab is shown: the policy read unless it is up to date.
    pub async fn load(&self) -> PolicyLoad {
        let Some(generation) = lock(&self.state).tab.load(&self.dn) else {
            return PolicyLoad::Unchanged;
        };
        let connection = self.write.connection.clone();
        let dn = self.dn.clone();
        let read = blocking("calinda policy read", move || pv::read(&connection, &dn)).await;
        let mut state = lock(&self.state);
        match state.tab.loaded(generation, read, &self.domain) {
            None => PolicyLoad::Unchanged,
            Some(LoadOutcome::Failed(failure)) => PolicyLoad::Failed {
                title: failure.title,
                detail: failure.detail,
            },
            Some(LoadOutcome::Shown(loaded)) => {
                let loaded = *loaded;
                let mode_pending = loaded.read_mode.is_some();
                state.pending = loaded.read_mode.map(|data| (generation, data));
                PolicyLoad::Shown {
                    view: loaded.view.into(),
                    computer_entry: loaded.computer_entry,
                    loopback: loaded.loopback,
                    mode_pending,
                }
            }
        }
    }

    /// The loopback mode of the computer shown, once read: the loopback row; None if there
    /// is none to read or the reading was overtaken.
    pub async fn mode(&self) -> Option<String> {
        let (generation, data) = lock(&self.state).pending.take()?;
        let connection = self.write.connection.clone();
        let read = blocking("calinda policy mode", move || {
            pv::read_mode(&connection, &data)
        })
        .await;
        lock(&self.state)
            .tab
            .mode_read(generation, read, &self.domain)
    }

    /// The entry of a computer validated with `typed`: the policy computed on it; empty, the
    /// user's own list read again. None if overtaken.
    pub async fn loopback(&self, typed: String) -> Option<PolicyLoopback> {
        let request = lock(&self.state).tab.loopback(&typed);
        match request {
            LoopbackRequest::Reload { .. } => match self.load().await {
                PolicyLoad::Shown { view, loopback, .. } => Some(PolicyLoopback {
                    view: Some(view),
                    loopback,
                }),
                PolicyLoad::Failed { title, .. } => Some(PolicyLoopback {
                    view: None,
                    loopback: title,
                }),
                PolicyLoad::Unchanged => None,
            },
            LoopbackRequest::Compute {
                generation,
                dn,
                computer,
                ..
            } => {
                let connection = self.write.connection.clone();
                let read = blocking("calinda policy loopback", move || {
                    pv::read_loopback(&connection, &dn, &computer)
                })
                .await;
                let outcome =
                    lock(&self.state)
                        .tab
                        .loopback_read(generation, read, &self.domain)?;
                Some(PolicyLoopback {
                    view: outcome.view.map(PolicyShown::from),
                    loopback: outcome.loopback,
                })
            }
        }
    }

    /// The row shown while the computation on `typed` runs (« Computing on … »); None for an
    /// empty entry.
    pub fn computing(&self, typed: String) -> Option<String> {
        let probe = PolicyTab::default().loopback(&typed);
        match probe {
            LoopbackRequest::Compute { loopback, .. } => Some(loopback),
            LoopbackRequest::Reload { .. } => None,
        }
    }

    /// The account changed in the directory: the next [`ObjectPolicy::load`] reads again.
    pub fn invalidate(&self) {
        lock(&self.state).tab.invalidate();
    }
}

#[uniffi::export]
impl Domain {
    /// The « Policy » tab of the account `dn`; nothing is read before [`ObjectPolicy::load`].
    pub fn object_policy(&self, dn: String) -> Arc<ObjectPolicy> {
        Arc::new(ObjectPolicy {
            write: self.write.clone(),
            domain: self.profile.domain.clone(),
            dn,
            state: Mutex::new(State::default()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_of_a_computation() {
        let policy = ObjectPolicy {
            write: Arc::new(WriteContext::new(annuaire_core::profile::Profile::new(
                "lab.test",
            ))),
            domain: "lab.test".into(),
            dn: "CN=x,DC=lab,DC=test".into(),
            state: Mutex::new(State::default()),
        };
        assert_eq!(policy.computing("  ".into()), None);
        assert_eq!(
            policy.computing("pc1".into()).as_deref(),
            Some("Computing on pc1…")
        );
    }
}
