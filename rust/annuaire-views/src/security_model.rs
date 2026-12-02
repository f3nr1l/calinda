// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! State of the « Security » tab of the sheet, without a toolkit (J4.2): when the descriptor
//! is read ([`Tab`]), what the tab shows once it is ([`Page`]) and what the removal of a row
//! says in the common preview ([`Removal`]). The sentences come from `security_views`; the
//! delegation wizard and the entry typed in SDDL are in `delegation_model`.
//!
//! The tab reads nothing until it is shown. The interface asks [`Tab::start_reading`], runs
//! [`read`] off its main thread, and gives the answer back with the number of the reading.

use std::sync::Arc;

use annuaire_codecs::sd::Ace;
use annuaire_core::cache::Source;
use annuaire_core::connection::Failure;
use annuaire_core::security::{Nomenclature, SecurityReading};

use crate::errors;
use crate::i18n::{fill, tr};
use crate::security_views::{self as sv, AceLine, RightLine, Section};

/// The descriptor of the object, and the names of the GUIDs and SIDs if they could be read.
pub type Read = (
    Result<Option<SecurityReading>, Failure>,
    Option<Arc<Nomenclature>>,
);

/// Reads the descriptor (on the DC) and the nomenclature (once per source), at the same
/// time. Blocking: to run off the interface thread. Without nomenclature, GUIDs and SIDs are
/// not named, but the tab stays useful.
pub fn read(source: &Arc<dyn Source>, dn: &str) -> Read {
    std::thread::scope(|scope| {
        let nomenclature = scope.spawn(|| source.nomenclature());
        let reading = source.security(dn);
        (reading, nomenclature.join().ok().and_then(Result::ok))
    })
}

/// What became of an answer given to [`Tab::received`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// Answer of an outdated reading, or reading lost: nothing to show.
    Ignored,
    /// The descriptor is kept: [`Tab::page`] gives what to show.
    Read,
    /// The error page: its title and its description.
    Failed { title: String, detail: String },
}

/// The removal of a row: the ACEs that go, and how it is named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removal {
    pub aces: Vec<Ace>,
    /// « Remove the delegation », « Remove the permission », « Remove this entry »: the
    /// tooltip of the button.
    pub what: String,
    /// The row removed.
    pub name: String,
}

impl Removal {
    /// Accessible name of the button, and first remark of the preview.
    pub fn label(&self) -> String {
        fill(
            &tr("{quoi}: {nom}"),
            &[("quoi", &self.what), ("nom", &self.name)],
        )
    }

    /// What the common preview says besides the diff.
    pub fn remarks(&self) -> Vec<String> {
        vec![self.label(), sv::undo_remark()]
    }

    /// Title of the error when the removal cannot be prepared.
    pub fn error_title() -> String {
        tr("Cannot remove")
    }
}

/// A row of a list of the tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub title: String,
    pub subtitle: String,
    /// None: the row cannot be removed from here (inherited, default of the class, or
    /// read-only profile).
    pub removal: Option<Removal>,
}

/// What the tab shows once the descriptor is read (`afficher`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Name of the owner, with its SID when it is known.
    pub owner: String,
    pub audit: String,
    /// The inheritable permissions that do not apply to the object: None if there are none.
    pub without_effect: Option<String>,
    /// The rows in clear of each section; a section without row is not shown.
    pub sections: Vec<(Section, Vec<Row>)>,
    /// « Delegate… » is offered.
    pub delegable: bool,
    /// « Add an entry… » is offered.
    pub writable: bool,
    /// The whole descriptor in SDDL.
    pub sddl: String,
    /// Each ACE, in SDDL and in clear.
    pub entries: Vec<Row>,
}

fn right_row(line: &RightLine, read_only: bool) -> Row {
    Row {
        title: line.text.clone(),
        subtitle: line.detail.clone(),
        removal: (line.removable && !read_only).then(|| Removal {
            aces: line.aces.clone(),
            what: if line.delegation.is_empty() {
                tr("Remove the permission")
            } else {
                tr("Remove the delegation")
            },
            name: line.text.clone(),
        }),
    }
}

fn ace_row(line: &AceLine, read_only: bool) -> Row {
    Row {
        title: line.sddl.clone(),
        subtitle: format!("{} {}.", line.text, line.detail),
        removal: (line.removable && !read_only).then(|| Removal {
            aces: vec![line.ace.clone()],
            what: tr("Remove this entry"),
            name: line.sddl.clone(),
        }),
    }
}

/// The page of a descriptor read; `read_only`: the profile does not write.
pub fn page(
    reading: &SecurityReading,
    nomenclature: Option<&Nomenclature>,
    read_only: bool,
) -> Page {
    let (name, sid) = sv::owner(reading);
    let view = sv::sections(reading, nomenclature);
    let domain = nomenclature.and_then(|n| n.domain_sid);
    Page {
        owner: if sid.is_empty() {
            name
        } else {
            format!("{name} · {sid}")
        },
        audit: sv::sacl_state(reading),
        without_effect: (view.without_effect > 0).then(|| without_effect_text(view.without_effect)),
        sections: view
            .sections
            .iter()
            .map(|s| {
                (
                    s.section,
                    s.lines.iter().map(|l| right_row(l, read_only)).collect(),
                )
            })
            .collect(),
        delegable: sv::can_delegate(&reading.classes) && !read_only,
        writable: !read_only,
        sddl: sv::descriptor_sddl(&reading.descriptor, domain.as_ref()),
        entries: sv::ace_lines(reading, nomenclature)
            .iter()
            .map(|l| ace_row(l, read_only))
            .collect(),
    }
}

/// The remark under the sections, for `n` permissions without effect on the object.
pub fn without_effect_text(n: usize) -> String {
    fill(
        &tr(
            "{n} inheritable permission(s) do not apply to this object (inherit only, or restricted to another class): see “ACEs and SDDL”.",
        ),
        &[("n", &n.to_string())],
    )
}

/// What the tab knows of the reading of the descriptor.
#[derive(Debug, Default)]
pub struct Tab {
    up_to_date: bool,
    /// Number of the reading in progress: an answer of an outdated reading is ignored.
    generation: u64,
    shown: Option<(SecurityReading, Option<Arc<Nomenclature>>)>,
}

impl Tab {
    /// The next presentation reads again: « Read again » of the sheet, or a write
    /// (`invalider`).
    pub fn invalidate(&mut self) {
        self.up_to_date = false;
    }

    /// The tab is shown: the number of the reading to start, None if what is shown is up to
    /// date (`charger`).
    pub fn start_reading(&mut self) -> Option<u64> {
        if std::mem::replace(&mut self.up_to_date, true) {
            return None;
        }
        self.generation += 1;
        Some(self.generation)
    }

    /// The answer of the reading `generation` of the object `dn` (None if it was lost);
    /// `domain` names the domain in the messages.
    pub fn received(
        &mut self,
        generation: u64,
        read: Option<Read>,
        dn: &str,
        domain: &str,
    ) -> Received {
        if self.generation != generation {
            return Received::Ignored;
        }
        let Some((reading, nomenclature)) = read else {
            return Received::Ignored;
        };
        match reading {
            Ok(Some(reading)) => {
                self.shown = Some((reading, nomenclature));
                Received::Read
            }
            Ok(None) => {
                self.up_to_date = false;
                Received::Failed {
                    title: tr("This object no longer exists."),
                    detail: dn.to_owned(),
                }
            }
            Err(failure) => {
                self.up_to_date = false;
                let problem = errors::failure_problem(&failure, domain);
                Received::Failed {
                    title: problem.message,
                    detail: problem.detail,
                }
            }
        }
    }

    /// The descriptor shown and its nomenclature: what the wizard and the entry in SDDL
    /// start from.
    pub fn shown(&self) -> Option<&(SecurityReading, Option<Arc<Nomenclature>>)> {
        self.shown.as_ref()
    }

    /// DN of the object whose descriptor is shown.
    pub fn dn(&self) -> Option<&str> {
        self.shown.as_ref().map(|(r, _)| r.dn.as_str())
    }

    /// What to show of the descriptor read.
    pub fn page(&self, read_only: bool) -> Option<Page> {
        self.shown
            .as_ref()
            .map(|(reading, nomenclature)| page(reading, nomenclature.as_deref(), read_only))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readings() {
        let mut tab = Tab::default();
        assert_eq!(tab.start_reading(), Some(1));
        // Shown again while it reads, or once read: nothing more.
        assert_eq!(tab.start_reading(), None);
        // A lost reading leaves the tab as it is.
        assert_eq!(tab.received(1, None, "CN=x", "lab.test"), Received::Ignored);
        assert_eq!(tab.start_reading(), None);
        // « Read again »: a new reading, the answer of the former one is ignored.
        tab.invalidate();
        assert_eq!(tab.start_reading(), Some(2));
        assert_eq!(
            tab.received(1, Some((Ok(None), None)), "CN=x", "lab.test"),
            Received::Ignored
        );
        // The object is gone: the error names it, and the next presentation reads again.
        assert_eq!(
            tab.received(2, Some((Ok(None), None)), "CN=x", "lab.test"),
            Received::Failed {
                title: "This object no longer exists.".into(),
                detail: "CN=x".into()
            }
        );
        assert!(tab.shown().is_none() && tab.dn().is_none() && tab.page(false).is_none());
        assert_eq!(tab.start_reading(), Some(3));
    }

    #[test]
    fn removal_texts() {
        let removal = Removal {
            aces: Vec::new(),
            what: "Remove the delegation".into(),
            name: "Helpdesk can reset passwords".into(),
        };
        assert_eq!(
            removal.label(),
            "Remove the delegation: Helpdesk can reset passwords"
        );
        assert_eq!(removal.remarks(), vec![removal.label(), sv::undo_remark()]);
        assert_eq!(Removal::error_title(), "Cannot remove");
    }

    #[test]
    fn rows_and_removals() {
        let line = RightLine {
            text: "Helpdesk: reset passwords".into(),
            detail: "Explicit".into(),
            aces: Vec::new(),
            removable: true,
            delegation: "Reset".into(),
        };
        let row = right_row(&line, false);
        assert_eq!(row.title, "Helpdesk: reset passwords");
        assert_eq!(row.subtitle, "Explicit");
        assert_eq!(
            row.removal.as_ref().map(|r| r.what.as_str()),
            Some("Remove the delegation")
        );
        // A read-only profile removes nothing.
        assert_eq!(right_row(&line, true).removal, None);
        let plain = RightLine {
            delegation: String::new(),
            ..line.clone()
        };
        assert_eq!(
            right_row(&plain, false).removal.map(|r| r.what),
            Some("Remove the permission".to_owned())
        );
        let inherited = RightLine {
            removable: false,
            ..line
        };
        assert_eq!(right_row(&inherited, false).removal, None);
        assert!(without_effect_text(3).starts_with("3 inheritable permission(s)"));
    }
}
