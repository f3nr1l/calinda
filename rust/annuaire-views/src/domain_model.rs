// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The open domain (J2.1 to J2.3, J2.11), without a toolkit: what each event of a domain
//! being opened or shown comes to. The interface keeps the source, the tree and the table;
//! this module decides what to do of an opening that failed ([`opening_failure`]), of a step
//! of the synchronization of the local copy ([`sync_step`]), of what a delta read
//! ([`delta_needs_reading`]), of the end of a reading of the table ([`contents_end`]) and of
//! the objects read again after a write ([`plan_reread`]: the rows to change in place, or
//! the whole table at once). The rows, their sort and what a reading again changes are in
//! `views` (`RowView`, `SortedKeys`, `update`).

use std::collections::{HashMap, HashSet};

use annuaire_codecs::time::UtcTime;
use annuaire_core::cache::{SyncPhase, SyncState};
use annuaire_core::changes::{Operation, Report};
use annuaire_core::reread::Reread;
use annuaire_core::store::{Changes, raw_parent};

use crate::errors::{self, Problem};
use crate::i18n::{fill, tr};
use crate::texts;
use crate::views::{self, RowView, SortedKeys, Update};

/// Beyond this number of rows touched by a write, the table is rebuilt at once rather than
/// row by row (`RELECTURE_SUR_PLACE`).
pub const REREAD_IN_PLACE: usize = 50;

// --- Opening -----------------------------------------------------------------------------

/// What an opening that failed asks of the interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpeningFailure {
    /// No valid ticket: ask for one, then open again.
    AskTicket,
    /// A dialog with the problem under this title; `refresh_ticket`: a Kerberos failure, the
    /// state of the ticket of the home screen is read again.
    Report { title: String, refresh_ticket: bool },
}

pub fn opening_failure(problem: &Problem, domain: &str) -> OpeningFailure {
    if problem.ticket {
        return OpeningFailure::AskTicket;
    }
    OpeningFailure::Report {
        title: fill(&tr("Cannot connect to {domaine}"), &[("domaine", domain)]),
        refresh_ticket: problem.kerberos,
    }
}

/// The body of the dialog of a blocking error: the message, then the technical detail
/// (`signaler`).
pub fn report_body(problem: &Problem) -> String {
    if problem.detail.is_empty() {
        problem.message.clone()
    } else {
        format!("{}\n\n{}", problem.message, problem.detail)
    }
}

/// The label of the button that closes the dialog of an error.
pub fn close_label() -> String {
    tr("Close")
}

// --- Local copy (JC.2) -------------------------------------------------------------------

/// Status bar: (text, tooltip) of the copy that served the display (`texts::describe_copy`,
/// with the message of a failed synchronization).
pub fn copy_status(
    shown_date: Option<UtcTime>,
    state: Option<&SyncState>,
    domain: &str,
) -> (String, String) {
    let error = state
        .and_then(|s| s.error.as_deref())
        .map(|e| errors::sync_message(e, domain))
        .unwrap_or_default();
    texts::describe_copy(shown_date, state, &error)
}

/// What a step of a synchronization changes in what is shown (`_synchro_recue`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncStep {
    /// Only the status bar.
    Nothing,
    /// Copy made anew: the levels of the tree loaded and the table are read again, from it.
    ReloadAll,
    /// A delta: the table is dated `date`, the rows changed are updated in place as after a
    /// write (`Source::delta_reread`, then [`delta_needs_reading`]), and the levels of the
    /// tree of `parents` (keys of DN) are read again.
    Delta {
        date: Option<UtcTime>,
        changes: Changes,
        parents: HashSet<String>,
    },
    /// Nothing changed: the table is dated `date`.
    Dated(Option<UtcTime>),
}

/// `shown`: the table shows a reading of the copy (it has a date).
pub fn sync_step(state: &SyncState, shown: bool) -> SyncStep {
    if !(state.phase == SyncPhase::UpToDate && state.date.is_some()) {
        return SyncStep::Nothing;
    }
    if state.complete {
        return SyncStep::ReloadAll;
    }
    match (&state.changes, shown) {
        (Some(changes), true) => SyncStep::Delta {
            date: state.date,
            // The levels of the tree where an object appeared, left or moved.
            parents: changes
                .objects
                .values()
                .filter(|(before, after)| before != after)
                .flat_map(|(before, after)| [before, after])
                .flatten()
                .map(|dn| raw_parent(dn))
                .collect(),
            changes: changes.clone(),
        },
        (_, true) => SyncStep::Dated(state.date),
        (_, false) => SyncStep::Nothing,
    }
}

/// What a delta changed, once read from the copy: true if the table must be read again
/// entirely (nothing could be read, or an object appeared that may satisfy the search
/// shown), false if the rows are updated in place ([`plan_reread`]).
pub fn delta_needs_reading(reread: Option<&Reread>, search: bool) -> bool {
    match reread {
        None => true,
        Some(reread) => search && !reread.appeared.is_empty(),
    }
}

// --- Table -------------------------------------------------------------------------------

/// The title of the page shown when the table is empty.
pub fn empty_title(search: bool) -> String {
    if search {
        tr("No results")
    } else {
        tr("Empty container")
    }
}

/// What the end of a reading of the table shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentsEnd {
    /// The rows stay as they are.
    Done,
    /// Nothing was read: the empty page ([`empty_title`]).
    Empty,
    /// The reading failed before any row: the error page.
    Error { title: String, detail: String },
    /// The reading failed after some rows: this notice.
    Incomplete(String),
}

pub fn contents_end(problem: Option<&Problem>, empty: bool) -> ContentsEnd {
    match problem {
        None if empty => ContentsEnd::Empty,
        None => ContentsEnd::Done,
        Some(problem) if empty => ContentsEnd::Error {
            title: problem.message.clone(),
            detail: problem.detail.clone(),
        },
        Some(problem) => ContentsEnd::Incomplete(fill(
            &tr("Incomplete list: {message}"),
            &[("message", &problem.message)],
        )),
    }
}

// --- After a write (J2.11) ---------------------------------------------------------------

/// The levels of the tree a write may have changed: the parents of the objects written or
/// put back, and the destination of a move (keys of DN).
pub fn written_parents(report: &Report) -> HashSet<String> {
    let mut parents: HashSet<String> = HashSet::new();
    let rollback = report.rollback.iter().flat_map(|c| c.operations.iter());
    for op in report.changeset.operations.iter().chain(rollback) {
        parents.insert(raw_parent(op.dn()));
        if let Operation::Rename {
            parent: Some(parent),
            ..
        } = op
        {
            parents.insert(parent.to_lowercase());
        }
    }
    parents
}

/// What the window says when the objects written cannot be read again.
pub fn reread_failed_notice(message: &str) -> String {
    fill(
        &tr("Cannot read again on the write DC ({message}): list read again."),
        &[("message", message)],
    )
}

/// A row of a table rebuilt at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Slot {
    /// The row shown at this position before, unchanged.
    Kept(usize),
    /// A row read again or added.
    New(Box<RowView>),
}

/// How the table takes the objects read again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RereadChange {
    /// Few rows: those at `remove` leave (positions before the change, from the last to the
    /// first), then each row of `insert` enters at its position, in this order.
    InPlace {
        remove: Vec<usize>,
        insert: Vec<(usize, RowView)>,
    },
    /// Many rows (a batch disabled): the whole table, sorted, in one change.
    Rebuild(Vec<Slot>),
}

/// What the objects read again change in the table, and the rows to select again (DN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RereadPlan {
    pub change: RereadChange,
    pub reselect: HashSet<String>,
}

/// Plans the update in place of the table (`appliquer_relecture`). `rows`: the rows of the
/// table, in the order of its model; `chosen`: the DN selected; `update`: what the reading
/// again changes (`views::update`); `keep_activity`: the last activity of a row was read on
/// every DC and is kept; `keys`: the sort keys of the table, brought up to date here. None if
/// nothing changes.
pub fn plan_reread(
    rows: &[&RowView],
    chosen: &HashSet<String>,
    update: &Update,
    keep_activity: bool,
    keys: &mut SortedKeys,
) -> Option<RereadPlan> {
    if update.is_empty() {
        return None;
    }
    let read_again = |old: Option<&&RowView>, item: &annuaire_core::source::Item| -> RowView {
        let mut view = views::row_from_item(item);
        if let (true, Some(old)) = (keep_activity, old) {
            view.activity_sort = old.activity_sort;
        }
        view
    };
    let new: Vec<(usize, RowView)> = update
        .replace
        .iter()
        .map(|(p, item)| (*p, read_again(rows.get(*p), item)))
        .collect();
    let added: Vec<RowView> = update.add.iter().map(|i| read_again(None, i)).collect();
    let mut reselect: HashSet<String> = new
        .iter()
        .filter(|(p, _)| rows.get(*p).is_some_and(|r| chosen.contains(&r.dn)))
        .map(|(_, r)| r.dn.clone())
        .collect();
    let mut leaving: Vec<usize> = update
        .remove
        .iter()
        .copied()
        .chain(new.iter().map(|(p, _)| *p))
        .collect();
    leaving.sort_unstable();
    leaving.dedup();
    let change = if leaving.len() + added.len() <= REREAD_IN_PLACE {
        leaving.reverse();
        for &position in &leaving {
            keys.remove(position);
        }
        let insert = new
            .into_iter()
            .map(|(_, row)| row)
            .chain(added)
            .map(|row| (keys.insert(&row), row))
            .collect();
        RereadChange::InPlace {
            remove: leaving,
            insert,
        }
    } else {
        // One « items-changed » and one sort.
        reselect.extend(chosen.iter().cloned());
        let mut replaced: HashMap<usize, RowView> = new.into_iter().collect();
        let mut all: Vec<Slot> = (0..rows.len())
            .filter(|p| !update.remove.contains(p))
            .map(|p| {
                replaced
                    .remove(&p)
                    .map_or(Slot::Kept(p), |view| Slot::New(Box::new(view)))
            })
            .collect();
        all.extend(added.into_iter().map(|view| Slot::New(Box::new(view))));
        let sorted = {
            let views: Vec<&RowView> = all
                .iter()
                .filter_map(|slot| match slot {
                    Slot::Kept(p) => rows.get(*p).copied(),
                    Slot::New(view) => Some(&**view),
                })
                .collect();
            let order = keys.order.clone();
            keys.sort(&views, order)
        };
        let mut slots: Vec<Option<Slot>> = all.into_iter().map(Some).collect();
        RereadChange::Rebuild(
            sorted
                .into_iter()
                .filter_map(|i| slots.get_mut(i).and_then(Option::take))
                .collect(),
        )
    };
    Some(RereadPlan { change, reselect })
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::time::NT_EPOCH;

    use super::*;

    fn problem(ticket: bool, kerberos: bool, detail: &str) -> Problem {
        Problem {
            message: "refused".into(),
            detail: detail.into(),
            ticket,
            kerberos,
        }
    }

    fn row(name: &str) -> RowView {
        RowView {
            dn: format!("CN={name},DC=lab,DC=test"),
            name: name.to_owned(),
            ..RowView::default()
        }
    }

    fn state(phase: SyncPhase, complete: bool, changes: Option<Changes>) -> SyncState {
        SyncState {
            phase,
            date: Some(NT_EPOCH),
            reason: None,
            changes,
            complete,
            error: None,
        }
    }

    #[test]
    fn an_opening_without_ticket_asks_for_one() {
        assert_eq!(
            opening_failure(&problem(true, true, ""), "lab.test"),
            OpeningFailure::AskTicket
        );
        assert_eq!(
            opening_failure(&problem(false, true, ""), "lab.test"),
            OpeningFailure::Report {
                title: "Cannot connect to lab.test".into(),
                refresh_ticket: true,
            }
        );
        assert_eq!(
            opening_failure(&problem(false, false, ""), "lab.test"),
            OpeningFailure::Report {
                title: "Cannot connect to lab.test".into(),
                refresh_ticket: false,
            }
        );
    }

    #[test]
    fn the_body_of_a_report_has_the_detail_if_any() {
        assert_eq!(report_body(&problem(false, false, "")), "refused");
        assert_eq!(
            report_body(&problem(false, false, "rc 49")),
            "refused\n\nrc 49"
        );
    }

    #[test]
    fn a_step_of_the_synchronization() {
        // Not up to date: only the status bar.
        assert_eq!(
            sync_step(&state(SyncPhase::Synchronizing, true, None), true),
            SyncStep::Nothing
        );
        let mut undated = state(SyncPhase::UpToDate, true, None);
        undated.date = None;
        assert_eq!(sync_step(&undated, true), SyncStep::Nothing);
        // Copy made anew: everything, even if the table shows a reading on the DC.
        assert_eq!(
            sync_step(&state(SyncPhase::UpToDate, true, None), false),
            SyncStep::ReloadAll
        );
        // Nothing changed.
        assert_eq!(
            sync_step(&state(SyncPhase::UpToDate, false, None), true),
            SyncStep::Dated(Some(NT_EPOCH))
        );
        assert_eq!(
            sync_step(&state(SyncPhase::UpToDate, false, None), false),
            SyncStep::Nothing
        );
        // A delta: the parents of what appeared, left or moved, not of what only changed.
        let mut changes = Changes::default();
        changes.objects.insert(
            vec![1],
            (None, Some("CN=new,OU=Paris,DC=lab,DC=test".into())),
        );
        changes.objects.insert(
            vec![2],
            (
                Some("CN=same,OU=Lyon,DC=lab,DC=test".into()),
                Some("CN=same,OU=Lyon,DC=lab,DC=test".into()),
            ),
        );
        let step = sync_step(
            &state(SyncPhase::UpToDate, false, Some(changes.clone())),
            true,
        );
        let SyncStep::Delta {
            parents,
            changes: kept,
            ..
        } = step
        else {
            panic!("a delta");
        };
        assert_eq!(kept, changes);
        assert_eq!(
            parents,
            HashSet::from(["ou=paris,dc=lab,dc=test".to_owned()])
        );
        // The table reads the DC: the delta does not touch it.
        assert_eq!(
            sync_step(&state(SyncPhase::UpToDate, false, Some(changes)), false),
            SyncStep::Nothing
        );
    }

    #[test]
    fn the_end_of_a_reading() {
        assert_eq!(contents_end(None, true), ContentsEnd::Empty);
        assert_eq!(contents_end(None, false), ContentsEnd::Done);
        let failed = problem(false, false, "detail");
        assert_eq!(
            contents_end(Some(&failed), true),
            ContentsEnd::Error {
                title: "refused".into(),
                detail: "detail".into(),
            }
        );
        assert_eq!(
            contents_end(Some(&failed), false),
            ContentsEnd::Incomplete("Incomplete list: refused".into())
        );
        assert_eq!(empty_title(true), "No results");
        assert_eq!(empty_title(false), "Empty container");
    }

    #[test]
    fn a_delta_unreadable_reads_the_table_again() {
        assert!(delta_needs_reading(None, false));
        assert!(delta_needs_reading(None, true));
    }

    #[test]
    fn few_rows_leave_in_place() {
        let views = [row("a"), row("b"), row("c")];
        let rows: Vec<&RowView> = views.iter().collect();
        let mut keys = SortedKeys::default();
        for view in &rows {
            keys.insert(view);
        }
        let update = Update {
            remove: vec![0, 2],
            ..Update::default()
        };
        let chosen = HashSet::from([row("b").dn]);
        let plan = plan_reread(&rows, &chosen, &update, false, &mut keys).unwrap();
        assert_eq!(
            plan.change,
            RereadChange::InPlace {
                remove: vec![2, 0],
                insert: Vec::new(),
            }
        );
        // Nothing replaced: the selection stays where it is.
        assert!(plan.reselect.is_empty());
        assert!(plan_reread(&rows, &chosen, &Update::default(), false, &mut keys).is_none());
    }

    #[test]
    fn many_rows_rebuild_the_table() {
        let views: Vec<RowView> = (0..60).map(|i| row(&format!("u{i:02}"))).collect();
        let rows: Vec<&RowView> = views.iter().collect();
        let mut keys = SortedKeys::default();
        for view in &rows {
            keys.insert(view);
        }
        let update = Update {
            remove: (0..51).collect(),
            ..Update::default()
        };
        let chosen = HashSet::from([row("u55").dn]);
        let plan = plan_reread(&rows, &chosen, &update, false, &mut keys).unwrap();
        let RereadChange::Rebuild(slots) = plan.change else {
            panic!("rebuilt at once");
        };
        assert_eq!(slots.len(), 9);
        assert!(slots.iter().all(|s| matches!(s, Slot::Kept(p) if *p >= 51)));
        // The whole table changes: what was selected is selected again.
        assert_eq!(plan.reselect, chosen);
    }
}
