// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Reading after a write (ADR 0009, `after_write` of the GTK window): the objects an
//! application touched are read again on the DC that wrote them (the write connection, the
//! PDC emulator), and the source of the domain holds them as their present state
//! (`DirectSource::note_written`): until its own DC has them, the readings of these objects
//! (a sheet, a list, the attributes) go to the DC of the writes. Without it, a sheet read
//! again on another DC right after the write says the object does not exist.
//!
//! The preview (`writes.rs`) and the series (`bulk.rs`) do it before they hand the effect
//! `Reread` to the interface, which then reads again what was written.

use std::sync::Arc;

use annuaire_core::Connection;
use annuaire_core::changes::Report;
use annuaire_core::reread;
use annuaire_core::source::DirectSource;

use crate::blocking::blocking;

/// The source of a domain and the connection of its writes.
#[derive(Clone)]
pub(crate) struct Reader {
    pub(crate) source: Arc<DirectSource>,
    pub(crate) connection: Arc<Connection>,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader").finish_non_exhaustive()
    }
}

impl Reader {
    /// Reads again what `reports` touched on the DC of the writes and gives it to the
    /// source; nothing to do without a report. A reading that fails is left: the readings
    /// then go to the DC of reading, as before.
    pub(crate) async fn note(&self, reports: Vec<Report>) {
        if reports.is_empty() {
            return;
        }
        let (source, connection) = (self.source.clone(), self.connection.clone());
        blocking("calinda reread", move || {
            for report in &reports {
                let touched = reread::touched(report);
                if let Ok(read) = reread::reread(&connection, &touched) {
                    source.note_written(&read, connection.clone());
                }
            }
        })
        .await;
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::profile::Profile;

    use super::*;

    #[test]
    fn nothing_to_read_without_a_report() {
        let profile = Profile::new("lab.test");
        // Neither connection opens: no report, no reading.
        let reader = Reader {
            source: Arc::new(DirectSource::new(profile.clone())),
            connection: Arc::new(annuaire_core::source::pdc_connection(&profile)),
        };
        crate::blocking::tests::wait(reader.note(Vec::new()));
        assert!(!reader.source.read_elsewhere("CN=x,DC=lab,DC=test"));
    }
}
