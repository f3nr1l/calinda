// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The Kerberos ticket of a realm, for the home screen: its state, and a ticket obtained
//! by password.

use annuaire_core::kerberos::{self, Ticket};
use annuaire_views::profile_form::{principal_message, ticket_message};
use annuaire_views::texts;

use crate::error::BridgeError;

/// The ticket that opens a domain, as the home screen shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TicketState {
    pub valid: bool,
    /// Empty without a ticket.
    pub principal: String,
    /// Local date and time of the end of validity; empty without a ticket or without limit.
    pub end: String,
    /// The whole sentence: « user@REALM, valid until … », « No valid ticket in the session
    /// cache ».
    pub description: String,
}

impl TicketState {
    pub(crate) fn of(ticket: Option<&Ticket>) -> Self {
        Self {
            valid: ticket.is_some(),
            principal: ticket.map(|t| t.principal.clone()).unwrap_or_default(),
            end: texts::format_date(ticket.and_then(|t| t.end)),
            description: texts::describe_ticket(ticket),
        }
    }
}

/// The state of the ticket of the realm of `domain` (blocking: the cache is a local
/// service).
pub(crate) fn state(domain: &str) -> TicketState {
    TicketState::of(kerberos::read_ticket_for(domain).as_ref())
}

/// Asks the KDC for a ticket (blocking). `account`: a logon name alone, completed by the
/// realm of `domain`, or `user@REALM`. `password` is overwritten as soon as GSSAPI has read
/// it, and before that if the account is refused.
pub(crate) fn obtain(
    domain: &str,
    account: &str,
    mut password: Vec<u8>,
) -> Result<TicketState, BridgeError> {
    let realm = kerberos::realm_of_domain(domain);
    let principal = match kerberos::principal_from_input(account, Some(&realm)) {
        Ok(principal) => principal,
        Err(error) => {
            password.fill(0);
            std::hint::black_box(&password);
            return Err(BridgeError::message(
                principal_message(&error),
                String::new(),
            ));
        }
    };
    match kerberos::obtain_ticket(&principal, &mut password) {
        Ok(ticket) => Ok(TicketState::of(Some(&ticket))),
        Err(error) => Err(BridgeError::message(
            ticket_message(&error, &principal),
            error.detail,
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use annuaire_core::kerberos::{TicketError, TicketErrorKind};

    use super::*;

    #[test]
    fn states() {
        let none = TicketState::of(None);
        assert!(!none.valid && none.principal.is_empty() && none.end.is_empty());
        assert_eq!(none.description, "No valid ticket in the session cache");
        let ticket = Ticket {
            principal: "administrator@LAB.TEST".into(),
            end: Some(SystemTime::now() + Duration::from_secs(3600)),
        };
        let state = TicketState::of(Some(&ticket));
        assert!(state.valid && !state.end.is_empty());
        assert_eq!(state.principal, "administrator@LAB.TEST");
        assert_eq!(
            state.description,
            format!("administrator@LAB.TEST, valid until {}", state.end)
        );
    }

    #[test]
    fn refused_account() {
        let error = obtain("lab.test", "a/b", b"secret".to_vec()).unwrap_err();
        let BridgeError::Problem { message, .. } = error;
        assert_eq!(
            message,
            "The user name contains a character that is not allowed."
        );
        let error = TicketError {
            kind: TicketErrorKind::NoKdc,
            detail: String::new(),
        };
        assert_eq!(
            ticket_message(&error, "x@LAB.TEST"),
            "No Kerberos server responds for the realm LAB.TEST."
        );
    }
}
