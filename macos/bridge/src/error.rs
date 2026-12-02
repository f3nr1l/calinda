// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The one error of the bridge: a message already worded for the user (`annuaire-views`),
//! the technical detail, and what the interface does about it.

use annuaire_views::errors::Problem;
use annuaire_views::i18n::{fill, tr};
use annuaire_views::texts;

use crate::profiles::StoreError;

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Error)]
pub enum BridgeError {
    Problem {
        /// What to show, in the language of the interface.
        message: String,
        /// Technical detail, possibly empty.
        detail: String,
        /// No valid ticket: ask for one, then try again.
        needs_ticket: bool,
        /// A Kerberos failure: the state of the ticket is to be read again.
        kerberos: bool,
    },
}

impl BridgeError {
    pub(crate) fn message(message: String, detail: String) -> Self {
        Self::Problem {
            message,
            detail,
            needs_ticket: false,
            kerberos: false,
        }
    }
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self::Problem {
            message, detail, ..
        } = self;
        if detail.is_empty() {
            write!(f, "{message}")
        } else {
            write!(f, "{message} ({detail})")
        }
    }
}

impl std::error::Error for BridgeError {}

impl From<Problem> for BridgeError {
    fn from(problem: Problem) -> Self {
        Self::Problem {
            message: problem.message,
            detail: problem.detail,
            needs_ticket: problem.ticket,
            kerberos: problem.kerberos,
        }
    }
}

impl From<StoreError> for BridgeError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Profile(error) => {
                Self::message(texts::profile_error(&error), String::new())
            }
            StoreError::Duplicate(domain) => Self::message(
                fill(
                    &tr("A profile already exists for {domaine}."),
                    &[("domaine", &domain)],
                ),
                String::new(),
            ),
            // No message of the catalogue for a file of this computer that cannot be read
            // or written: the text of the system.
            StoreError::Io(error) => Self::message(error.to_string(), String::new()),
            StoreError::Format(detail) => Self::message(detail, String::new()),
        }
    }
}
