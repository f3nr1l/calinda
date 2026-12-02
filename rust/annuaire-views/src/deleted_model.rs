// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! « Deleted Objects » (J9.1, ADR 0024), without a toolkit: the list of the window and the
//! dialog of a restoration. The texts of a deleted object are in `deleted_views`, the reading
//! and the changesets in `annuaire_core::recycle`.
//!
//! The window reads the bin (`recycle::read_bin`, blocking; [`bin_failed`] if it cannot),
//! then shows [`listing`] for the [`filter`] typed and [`selection`] for the rows chosen.
//! The dialog is opened on [`RestoreForm::new`]; « Continue » builds the choice
//! ([`RestoreForm::choice`]), checks it on the DC ([`prepare`], blocking) and reads the answer
//! ([`restore_step`]): a changeset for the common preview, or what prevents the restoration.

use annuaire_codecs::Guid;
use annuaire_codecs::time::{self, UtcTime};
use annuaire_core::changes::Changeset;
use annuaire_core::connection::{Connection, Failure};
use annuaire_core::recycle::{self, Bin, Filter, Problem, Restoration};
use annuaire_core::source::Item;

use crate::account_views as av;
use crate::catalog::AppCatalog;
use crate::deleted_views as dv;
use crate::errors;
use crate::i18n::{fill, tr};

/// Rows shown at most.
pub const MAX_ROWS: usize = 500;

/// Destinations proposed at most by a search of the dialog.
pub const MAX_DESTINATIONS: usize = 200;

/// The present instant, None if the clock is out of the range of the directory.
pub fn now() -> Option<UtcTime> {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    let nttime = time::unix_to_nttime(i64::try_from(seconds).ok()?).ok()?;
    time::nttime_to_utc(nttime).ok().flatten()
}

// --- The window --------------------------------------------------------------------------

/// What the window says when no domain is open.
pub fn no_domain_title() -> String {
    tr("No domain is open.")
}

/// The error page when the bin cannot be read: its title and its description.
pub fn bin_failed(failure: &Failure, domain: &str) -> (String, String) {
    (
        tr("Deleted objects cannot be read"),
        errors::failure_problem(failure, domain).message,
    )
}

/// The filter of the list: the text typed, the kind and the period chosen in their lists
/// (`deleted_views::KINDS`, `deleted_views::PERIODS`), `now` for the period.
pub fn filter(text: &str, kind: usize, period: usize, now: Option<UtcTime>) -> Filter {
    Filter {
        text: text.to_owned(),
        kind: dv::KINDS.get(kind).copied().flatten(),
        since: dv::PERIODS
            .get(period)
            .copied()
            .flatten()
            .and_then(|days| now?.add_seconds(-days * 86_400)),
    }
}

/// A row of the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedRow {
    pub guid: Guid,
    pub name: String,
    pub subtitle: String,
    /// Why the object cannot be restored, at the end of the row.
    pub unrestorable: Option<String>,
}

/// The list, filtered: [`MAX_ROWS`] rows at most, from the most recent deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub rows: Vec<DeletedRow>,
    pub count: String,
}

pub fn listing(bin: &Bin, filter: &Filter) -> Listing {
    let matching: Vec<&recycle::DeletedObject> = bin
        .objects
        .iter()
        .filter(|o| recycle::matches(o, filter))
        .collect();
    let rows: Vec<DeletedRow> = matching
        .iter()
        .take(MAX_ROWS)
        .map(|object| DeletedRow {
            guid: object.guid,
            name: object.name.clone(),
            subtitle: dv::row_subtitle(bin, object),
            unrestorable: bin.unrestorable(object).map(dv::unrestorable_text),
        })
        .collect();
    Listing {
        count: dv::count_text(rows.len(), matching.len(), bin.objects.len()),
        rows,
    }
}

/// What the rows chosen show: what the object kept (or how many are chosen), and whether
/// « Restore… » can be pressed (the profile allowing it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub detail: String,
    pub restorable: bool,
}

pub fn selection(bin: Option<&Bin>, selected: &[Guid]) -> Selection {
    let detail = match (selected, bin) {
        ([one], Some(bin)) => bin.get(one).map(dv::kept_text),
        ([_, _, ..], _) => Some(fill(
            &tr("{n} objects selected."),
            &[("n", &selected.len().to_string())],
        )),
        _ => None,
    };
    Selection {
        detail: detail.unwrap_or_else(|| tr("Select a deleted object to see what it kept.")),
        restorable: bin.is_some_and(|b| {
            selected
                .iter()
                .filter_map(|g| b.get(g))
                .any(|o| b.unrestorable(o).is_none())
        }),
    }
}

// --- The dialog of a restoration ---------------------------------------------------------

/// What the dialog of a restoration shows and keeps for the objects chosen.
#[derive(Debug, Clone)]
pub struct RestoreForm {
    pub bin: Bin,
    pub selected: Vec<Guid>,
    pub title: String,
    /// The name of the single object chosen, that can be changed; None for several objects
    /// (the name is not asked).
    pub name: Option<String>,
    /// An object chosen had objects under it: « with the objects under them » is offered.
    pub children_offered: bool,
}

impl RestoreForm {
    pub fn new(bin: Bin, selected: Vec<Guid>) -> Self {
        let objects: Vec<&recycle::DeletedObject> =
            selected.iter().filter_map(|g| bin.get(g)).collect();
        let title = match objects.as_slice() {
            [one] => fill(&tr("Restore “{nom}”"), &[("nom", &one.name)]),
            many => fill(
                &tr("Restore {n} objects"),
                &[("n", &many.len().to_string())],
            ),
        };
        let name = match objects.as_slice() {
            [one] => Some(one.name.clone()),
            _ => None,
        };
        let children_offered = objects
            .iter()
            .any(|o| bin.children(&o.guid).next().is_some());
        Self {
            bin,
            selected,
            title,
            name,
            children_offered,
        }
    }

    /// What « Continue » asks. `elsewhere`: another container than the last known parent is
    /// wanted, `destination` being the one chosen; `name`: the text of the field « Name »;
    /// `children`: the switch of the objects under them. The error is the text to show.
    pub fn choice(
        &self,
        elsewhere: bool,
        destination: Option<String>,
        name: &str,
        children: bool,
    ) -> Result<Restoration, String> {
        let target = if elsewhere {
            Some(destination.ok_or_else(|| tr("Choose a destination."))?)
        } else {
            None
        };
        let name = name.trim().to_owned();
        let original = match self.selected.as_slice() {
            [one] => self.bin.get(one).map(|o| o.name.clone()),
            _ => None,
        };
        Ok(Restoration {
            selected: self.selected.clone(),
            target,
            name: (original.as_ref().is_some_and(|o| *o != name) && !name.is_empty())
                .then_some(name),
            children: self.children_offered && children,
        })
    }
}

/// The filter of the destinations of the dialog: the OUs, or the OUs and containers whose
/// name starts with `text` (`Source::search_under`), as the dialog « Move ».
pub fn destinations_filter(text: &str) -> String {
    if text.is_empty() {
        return "(objectClass=organizationalUnit)".to_owned();
    }
    let start = annuaire_core::search::starts_with("name", text).unwrap_or_default();
    format!("(&(|(objectClass=organizationalUnit)(objectClass=container)){start})")
}

/// A page of the search of the destinations: `found` keeps the DN received, in the order of
/// the flux, [`MAX_DESTINATIONS`] at most; returns them sorted by their label, to show in
/// place of those shown.
pub fn destinations_received(found: &mut Vec<String>, items: &[Item]) -> Vec<String> {
    for item in items {
        if let Item::Object(object) = item
            && found.len() < MAX_DESTINATIONS
        {
            found.push(object.common().dn.clone());
        }
    }
    let mut sorted = found.clone();
    sorted.sort_by_cached_key(|d| av::parent_label(d));
    sorted
}

/// The changeset that brings back what `choice` asks, or what prevents it. Blocking: the
/// names and containers are checked on the DC.
pub fn prepare(
    connection: &Connection,
    bin: &Bin,
    choice: &Restoration,
) -> Result<Result<Changeset, Vec<Problem>>, Failure> {
    recycle::prepare(connection, bin, choice, &AppCatalog)
}

/// What « Continue » comes to, once the choice is checked ([`prepare`]).
#[derive(Debug)]
pub enum RestoreStep {
    /// The changeset, for the preview.
    Propose(Changeset),
    /// What prevents the restoration; `name`: a free name proposed, for the field « Name »
    /// when it is shown.
    Refused {
        message: String,
        name: Option<String>,
    },
    /// The DC could not be asked: the message to show.
    Failed(String),
}

pub fn restore_step(
    prepared: Result<Result<Changeset, Vec<Problem>>, Failure>,
    domain: &str,
) -> RestoreStep {
    match prepared {
        Ok(Ok(changeset)) => RestoreStep::Propose(changeset),
        Ok(Err(problems)) => {
            let texts: Vec<String> = problems.iter().map(dv::problem_text).collect();
            RestoreStep::Refused {
                message: texts.join("\n"),
                name: match problems.as_slice() {
                    [Problem::NameTaken { free, .. }] => Some(dv::free_name(free)),
                    _ => None,
                },
            }
        }
        Err(failure) => RestoreStep::Failed(errors::failure_problem(&failure, domain).message),
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::time::NT_EPOCH;

    use super::*;

    #[test]
    fn the_filter_of_the_list() {
        let all = filter("ui-", 0, 0, Some(NT_EPOCH));
        assert_eq!(all.text, "ui-");
        assert_eq!(all.kind, None);
        assert_eq!(all.since, None);
        let now = NT_EPOCH.add_seconds(10 * 86_400);
        let week = filter("", 1, 2, now);
        assert_eq!(week.kind, dv::KINDS.get(1).copied().flatten());
        assert_eq!(week.since, NT_EPOCH.add_seconds(3 * 86_400));
        // Out of the lists: no criterion; without a clock, no period.
        let out = filter("", 99, 99, now);
        assert_eq!((out.kind, out.since), (None, None));
        assert_eq!(filter("", 0, 2, None).since, None);
    }

    #[test]
    fn nothing_selected_invites_to_select() {
        let nothing = selection(None, &[]);
        assert_eq!(
            nothing.detail,
            "Select a deleted object to see what it kept."
        );
        assert!(!nothing.restorable);
        let two = selection(None, &[Guid::default(), Guid::default()]);
        assert_eq!(two.detail, "2 objects selected.");
        assert!(!two.restorable);
    }

    #[test]
    fn the_filter_of_the_destinations() {
        assert_eq!(destinations_filter(""), "(objectClass=organizationalUnit)");
        assert_eq!(
            destinations_filter("Par"),
            "(&(|(objectClass=organizationalUnit)(objectClass=container))(name=Par*))"
        );
    }

    #[test]
    fn a_restoration_refused() {
        let step = restore_step(Ok(Err(Vec::new())), "lab.test");
        let RestoreStep::Refused { message, name } = step else {
            panic!("refused");
        };
        assert_eq!((message.as_str(), name), ("", None));
        let step = restore_step(
            Ok(Ok(Changeset {
                operations: Vec::new(),
                remarks: Vec::new(),
            })),
            "lab.test",
        );
        assert!(matches!(step, RestoreStep::Propose(_)));
    }
}
