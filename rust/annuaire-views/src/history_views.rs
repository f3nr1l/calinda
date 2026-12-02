// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! History of the changes, Ctrl+Z and resuming at the start, without their widgets (J2.7,
//! J2.9, `annuaire.ui.historique`, `annuler_derniere` of `annuaire.ui.clavier`).
//!
//! [`History`] reads the local journal and lists the applications of the open domain, from
//! the most recent to the oldest. [`undo_plan`] says how one of them is undone: the whole
//! series of a change in bulk (ADR 0026), the inverse of what stays applied
//! (`changes::inverse`), or, for a deletion, the restoration of the objects still under
//! `Deleted Objects` (`recycle::undo`, ADR 0024), read on the DC by [`undo_of_deletion`]. The
//! inverse is proposed through the common preview as the resumption of the application undone,
//! which is then no longer offered. [`last_undo`] is Ctrl+Z.
//!
//! When a domain opens, [`to_settle`] looks for the applications interrupted by an abrupt
//! stop or left incomplete (`to_resume`), reads the directory to settle the doubtful
//! operations (`ascertain`), and returns the question to ask ([`Settlement`]): undo
//! (`inverse`), complete (`completion`: a propagation cut by the stop starts again, then the
//! operations not done), ignore, when the change was finished or undone outside Calinda
//! ([`ignore`], in the journal only), or later.
//!
//! The functions said blocking read the directory, the journal or the folder of the backups:
//! the interface runs them outside its main thread.

use annuaire_codecs::Guid;
use annuaire_core::changes::{self, Changeset, Operation, Report};
use annuaire_core::{propagation, recycle, writer};

use crate::catalog::AppCatalog;
use crate::errors;
use crate::i18n::{fill, tr, tr_n};
use crate::preview_views::{self as pv, HistoryEntry};
use crate::write_flow::{ErrorMessage, WriteContext};

// --- The list --------------------------------------------------------------------------------

/// The journal as the history shows it: the applications of the open domain, and the reports
/// behind them.
#[derive(Debug, Clone, Default)]
pub struct History {
    reports: Vec<Report>,
    entries: Vec<HistoryEntry>,
}

impl History {
    /// Reads the local journal (`reload`).
    pub fn read(context: &WriteContext) -> Self {
        let reports = writer::read_journal(&context.journal);
        let entries = pv::history_entries(&reports, &context.profile.domain);
        Self { reports, entries }
    }

    /// The applications of the domain, from the most recent to the oldest.
    pub fn entries(&self) -> &[HistoryEntry] {
        &self.entries
    }

    /// The whole journal: an inverse expects the versions the later applications left
    /// (ADR 0006 § 5.1).
    pub fn reports(&self) -> &[Report] {
        &self.reports
    }

    pub fn report(&self, id: &str) -> Option<&Report> {
        self.reports.iter().find(|r| r.id == id)
    }

    /// The objects `entry` deleted, to look for under `Deleted Objects` ([`restorable`]);
    /// empty if it cannot be undone or deleted nothing: its undo is the plain one.
    pub fn deleted(&self, entry: &HistoryEntry) -> Vec<Guid> {
        if !entry.undoable {
            return Vec::new();
        }
        self.report(&entry.id)
            .map(recycle::deleted_guids)
            .unwrap_or_default()
    }
}

/// The button of the undo of the history. A deletion whose objects are still under `Deleted
/// Objects` is undone by their restoration: the button says so once the DC answered
/// (`restorable`).
pub fn undo_label(restorable: bool) -> String {
    if restorable {
        tr("Restore from Deleted Objects")
    } else {
        tr("Undo this change")
    }
}

/// Whether one of the deleted objects `guids` can still be restored. Blocking; false if the DC
/// cannot say.
pub fn restorable(context: &WriteContext, guids: &[Guid]) -> bool {
    matches!(recycle::find(&context.connection, guids), Ok(bin)
        if bin.objects.iter().any(|o| bin.unrestorable(o).is_none()))
}

// --- Undo ------------------------------------------------------------------------------------

/// How an application of the journal is undone.
#[derive(Debug, Clone)]
pub enum UndoPlan {
    /// A batch of a change in bulk: the whole series of this identifier is undone (ADR 0026,
    /// `bulk_flow::undo_proposal`).
    Series(String),
    /// Propose this changeset as the resumption of the application `resumes`.
    Propose {
        changeset: Changeset,
        resumes: String,
    },
    /// A deletion: [`undo_of_deletion`] first, then propose its changeset, if any, as the
    /// resumption of the application.
    ReadDeleted,
    /// The inverse cannot be computed: nothing is proposed.
    Nothing,
}

/// How `report` is undone; `reports`: the journal, whose later applications give the versions
/// the inverse expects (empty: the report alone).
pub fn undo_plan(report: &Report, reports: &[Report]) -> UndoPlan {
    // A batch of a change in bulk: the whole series is undone (ADR 0026).
    if let Some(series) = &report.series {
        return UndoPlan::Series(series.id.clone());
    }
    if !recycle::deleted_guids(report).is_empty() {
        return UndoPlan::ReadDeleted;
    }
    match pv::inverse(report, reports) {
        Some(changeset) => UndoPlan::Propose {
            changeset,
            resumes: report.id.clone(),
        },
        None => UndoPlan::Nothing,
    }
}

/// The inverse of a deletion: the objects it deleted that are still under `Deleted Objects`
/// are restored rather than recreated (`recycle::undo`, read on the DC); otherwise, or if the
/// DC cannot say, the inverse of the journal. Blocking.
pub fn undo_of_deletion(
    context: &WriteContext,
    report: &Report,
    reports: &[Report],
) -> Option<Changeset> {
    match recycle::undo(&context.connection, report, reports, &AppCatalog) {
        Ok(Some(changeset)) => Some(changeset),
        _ => pv::inverse(report, reports),
    }
}

/// What Ctrl+Z does.
#[derive(Debug, Clone)]
pub enum LastUndo {
    /// No change to undo: this notice.
    Nothing(String),
    /// This notice, then the undo of `report` ([`undo_plan`] with `reports`).
    Undo {
        notice: String,
        report: Box<Report>,
        /// The whole journal: an object already brought back by a previous Ctrl+Z is expected
        /// in the version this one left (ADR 0006 § 5.1).
        reports: Vec<Report>,
    },
}

/// The last change of the open domain that can be undone (`annuler_derniere`).
pub fn last_undo(context: &WriteContext) -> LastUndo {
    let reports = writer::read_journal(&context.journal);
    let Some(report) = pv::last_undoable(&reports, &context.profile.domain) else {
        return LastUndo::Nothing(tr("No change to undo."));
    };
    LastUndo::Undo {
        notice: fill(
            &tr("Undo of “{titre}”"),
            &[("titre", &pv::changeset_title(&report.changeset))],
        ),
        report: Box::new(report.clone()),
        reports,
    }
}

// --- Backups of the propagations -------------------------------------------------------------

fn megabytes(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / 1_048_576.0)
}

fn journal() -> annuaire_core::journal::Journal {
    annuaire_core::journal::Journal::new(
        None,
        annuaire_core::journal::MAX_SIZE,
        annuaire_core::journal::ARCHIVES,
    )
}

/// At the start: removes the backups of propagation the journal no longer names and older
/// than `days` (the retention of the settings; 0: none removed). A failure is left for the
/// next start. Blocking.
pub fn purge_old_backups(days: u64) {
    if days == 0 {
        return;
    }
    let journal = journal();
    let Ok(stored) = propagation::inventory(None, || writer::read_journal(&journal)) else {
        return;
    };
    let _ = propagation::purge(
        None,
        &stored,
        std::time::Duration::from_secs(days * 86_400),
        std::time::SystemTime::now(),
    );
}

/// « Backups of propagations »: what the folder holds, and the removal of the backups the
/// journal no longer names, whatever their age.
#[derive(Debug, Clone)]
pub struct Backups {
    stored: Vec<propagation::Stored>,
    dir: Option<std::path::PathBuf>,
    pub title: String,
    pub text: String,
    pub close_label: String,
    /// The destructive answer, when some backups are no longer named: [`Backups::remove`].
    pub remove_label: Option<String>,
}

impl Backups {
    /// The backups of the folder of the application and what the journal says of them.
    /// Blocking.
    pub fn read(context: &WriteContext) -> Result<Self, ErrorMessage> {
        Self::read_in(None, || writer::read_journal(&context.journal))
    }

    fn read_in(
        dir: Option<&std::path::Path>,
        journal: impl FnOnce() -> Vec<Report>,
    ) -> Result<Self, ErrorMessage> {
        let shown = dir.map_or_else(propagation::backup_dir, std::path::Path::to_path_buf);
        let stored = propagation::inventory(dir, journal).map_err(|e| {
            ErrorMessage::new(
                tr("Cannot read the backups"),
                shown.display().to_string(),
                e.to_string(),
            )
        })?;
        let size = |kept: bool| -> (usize, u64) {
            stored
                .iter()
                .filter(|s| s.referenced == kept)
                .fold((0, 0), |(n, b), s| (n + 1, b + s.size))
        };
        let (named, named_bytes) = size(true);
        let (loose, loose_bytes) = size(false);
        let named_text = fill(
            &tr_n(
                "{n} backup ({taille} MB) is named by the log: Ctrl+Z, the history and resuming read it, it is kept.",
                "{n} backups ({taille} MB) are named by the log: Ctrl+Z, the history and resuming read them, they are kept.",
                named as u64,
            ),
            &[
                ("n", &named.to_string()),
                ("taille", &megabytes(named_bytes)),
            ],
        );
        let loose_text = fill(
            &tr_n(
                "{n} backup ({taille} MB) is no longer named by the log (its older entries are gone) and can be removed.",
                "{n} backups ({taille} MB) are no longer named by the log (its older entries are gone) and can be removed.",
                loose as u64,
            ),
            &[
                ("n", &loose.to_string()),
                ("taille", &megabytes(loose_bytes)),
            ],
        );
        Ok(Self {
            title: tr("Backups of propagations"),
            text: format!("{}\n\n{named_text}\n{loose_text}", shown.display()),
            close_label: tr("Close"),
            remove_label: (loose > 0).then(|| tr("Remove the backups no longer named")),
            stored,
            dir: dir.map(std::path::Path::to_path_buf),
        })
    }

    /// Removes the backups the journal no longer names; returns the notice that says what was
    /// removed.
    pub fn remove(&self) -> Result<String, ErrorMessage> {
        let done = propagation::purge(
            self.dir.as_deref(),
            &self.stored,
            std::time::Duration::ZERO,
            std::time::SystemTime::now(),
        );
        match done {
            Ok(purged) => Ok(fill(
                &tr_n(
                    "{n} backup removed ({taille} MB).",
                    "{n} backups removed ({taille} MB).",
                    purged.removed as u64,
                ),
                &[
                    ("n", &purged.removed.to_string()),
                    ("taille", &megabytes(purged.bytes)),
                ],
            )),
            Err(e) => Err(ErrorMessage::new(
                tr("Cannot remove the backups"),
                self.dir
                    .clone()
                    .unwrap_or_else(propagation::backup_dir)
                    .display()
                    .to_string(),
                e.to_string(),
            )),
        }
    }
}

// --- Resuming at the start -------------------------------------------------------------------

/// An answer to a [`Settlement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// Asked again at the next opening of the domain; also what closing the question means.
    Later,
    /// After [`ignore_question`] is confirmed: [`ignore`].
    Ignore,
    /// « Undo what was done ».
    Undo,
    /// « Complete », when offered.
    Complete,
}

/// An application to settle (abrupt stop, incomplete rollback): the question asked when its
/// domain opens (`_demander`).
#[derive(Debug, Clone)]
pub struct Settlement {
    pub title: String,
    pub text: String,
    pub later_label: String,
    pub ignore_label: String,
    /// The destructive answer.
    pub undo_label: String,
    /// The suggested answer; None when nothing stays to complete.
    pub complete_label: Option<String>,
    report: Report,
    complete: Option<Changeset>,
}

impl Settlement {
    /// The question for `interrupted`, an application of the journal to resume, once the
    /// directory settled its doubtful operations (`settled`, from `writer::ascertain`).
    pub fn new(interrupted: &Report, settled: Report) -> Self {
        let complete = changes::completion(interrupted, &settled)
            .ok()
            .filter(|c| !c.operations.is_empty());
        let mut text = format!(
            "{}\n\n{}",
            pv::describe(&settled, &[]),
            fill(
                &tr("Started on {date} on {dc}."),
                &[("date", &settled.timestamp), ("dc", &settled.dc)],
            )
        );
        if let Some(cut) = changes::cut_propagation(interrupted, &settled) {
            text.push_str("\n\n");
            text.push_str(&cut_text(cut));
        }
        Self {
            title: fill(
                &tr("Change to settle: {titre}"),
                &[("titre", &pv::changeset_title(&settled.changeset))],
            ),
            text,
            later_label: tr("Later"),
            ignore_label: tr("Ignore"),
            undo_label: tr("Undo what was done"),
            complete_label: complete.is_some().then(|| tr("Complete")),
            report: settled,
            complete,
        }
    }

    /// The application to settle, as the directory left it.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// The changeset to propose for `choice`, as the resumption of [`Settlement::report`];
    /// None when the choice writes nothing in the directory (later, ignore) or nothing stays
    /// to write.
    pub fn changeset(&self, choice: Choice) -> Option<Changeset> {
        match choice {
            Choice::Undo => changes::inverse(&self.report, &[], &AppCatalog).ok(),
            Choice::Complete => self.complete.clone(),
            Choice::Later | Choice::Ignore => None,
        }
    }
}

/// What the dialog says of a propagation cut by a stop of the application (ADR 0023 § 8):
/// what its backup holds, and what each choice does.
fn cut_text(cut: &Operation) -> String {
    let Operation::PropagateInheritance { unc, backup, .. } = cut else {
        return String::new();
    };
    let saved = propagation::saved_count(&propagation::backup_path(backup, None)).unwrap_or(0);
    fill(
        &tr_n(
            "The propagation under {chemin} was cut by a stop of the application; its backup holds {n} element. « Complete » propagates again and writes only what is not yet as it must be; « Undo what was done » writes back what was saved.",
            "The propagation under {chemin} was cut by a stop of the application; its backup holds {n} elements. « Complete » propagates again and writes only what is not yet as it must be; « Undo what was done » writes back what was saved.",
            saved as u64,
        ),
        &[("chemin", unc), ("n", &saved.to_string())],
    )
}

/// The first application of the open domain to settle (`proposer_reprise`): None if there is
/// none, the question to ask, or why the directory could not settle it. Blocking.
pub fn to_settle(context: &WriteContext) -> Option<Result<Settlement, ErrorMessage>> {
    let first = writer::to_resume(&context.journal)
        .into_iter()
        .find(|r| r.domain == context.profile.domain)?;
    Some(match writer::ascertain(&context.connection, &first) {
        Ok(settled) => Ok(Settlement::new(&first, settled)),
        Err(failure) => {
            let problem = errors::failure_problem(&failure, &context.profile.domain);
            Err(ErrorMessage::new(
                tr("Cannot resume"),
                problem.message,
                problem.detail,
            ))
        }
    })
}

/// The confirmation asked before an application is ignored; « Cancel » is the default answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoreQuestion {
    pub title: String,
    pub text: String,
    pub cancel_label: String,
    /// The destructive answer: [`ignore`].
    pub ignore_label: String,
}

pub fn ignore_question() -> IgnoreQuestion {
    IgnoreQuestion {
        title: tr("Ignore this change?"),
        text: tr(
            "The entry will no longer be offered; nothing is modified in the directory or on the servers.",
        ),
        cancel_label: tr("Cancel"),
        ignore_label: tr("Ignore"),
    }
}

/// « Ignore », once confirmed: journals that the application is settled, without writing
/// anything in the directory or on the servers. Returns the notice. Blocking.
pub fn ignore(context: &WriteContext, report: &Report) -> Result<String, ErrorMessage> {
    match writer::ignore(&context.journal, report) {
        Ok(_) => Ok(tr("Change ignored, it will no longer be offered.")),
        Err(e) => Err(ErrorMessage::new(
            tr("Cannot write the log"),
            context.journal.path.display().to_string(),
            e.to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use annuaire_core::changes::{Applied, Change, Issue, Read, Series};
    use annuaire_core::journal::Journal;
    use annuaire_core::profile::Profile;

    use super::*;

    /// A folder of its own under the temporary folder, removed when dropped.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "calinda-history-views-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("temporary folder");
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn context(folder: &Folder) -> WriteContext {
        let profile = Profile::new("lab.test");
        // The connection opens at its first use: never here.
        WriteContext {
            connection: Arc::new(annuaire_core::source::pdc_connection(&profile)),
            journal: Arc::new(Journal::new(
                Some(folder.0.join("journal.jsonl")),
                annuaire_core::journal::MAX_SIZE,
                annuaire_core::journal::ARCHIVES,
            )),
            profile,
        }
    }

    fn modification(dn: &str) -> Operation {
        Operation::modify(
            dn,
            vec![Change::new("description", vec![b"old".to_vec()], vec![b"new".to_vec()]).unwrap()],
            Some(Read {
                dc: "dc1".into(),
                usn: 4,
            }),
        )
        .unwrap()
    }

    fn report(id: &str, domain: &str, issue: Issue, applied: bool) -> Report {
        let operation = modification("CN=a,DC=lab,DC=test");
        Report {
            id: id.into(),
            timestamp: "2026-12-01T08:00:00Z".into(),
            domain: domain.into(),
            dc: "dc1.lab.test".into(),
            user: "u:administrator".into(),
            changeset: Changeset {
                operations: vec![operation.clone()],
                remarks: Vec::new(),
            },
            applied: if applied {
                vec![Applied {
                    operation,
                    after: Some(Read {
                        dc: "dc1".into(),
                        usn: 5,
                    }),
                    before: None,
                }]
            } else {
                Vec::new()
            },
            issue,
            error: None,
            rollback: None,
            origins: Vec::new(),
            rollback_applied: Vec::new(),
            rollback_error: None,
            doubtful: None,
            doubtful_rollback: None,
            resumes: None,
            resumed_by: None,
            series: None,
        }
    }

    fn journal_of(context: &WriteContext, reports: &[Report]) {
        for report in reports {
            let serde_json::Value::Object(record) =
                changes::report_to_json(report).expect("a report that can be journaled")
            else {
                panic!("a record of the journal is an object");
            };
            context.journal.write(&record).expect("journal written");
        }
    }

    #[test]
    fn history_of_the_open_domain() {
        let folder = Folder::new("history");
        let context = context(&folder);
        assert!(History::read(&context).entries().is_empty());
        let mut resumed = report("3", "lab.test", Issue::Applied, true);
        resumed.resumes = Some("1".into());
        journal_of(
            &context,
            &[
                report("1", "lab.test", Issue::Applied, true),
                report("2", "other.test", Issue::Applied, true),
                resumed,
                report("4", "lab.test", Issue::Refused, false),
                report("5", "lab.test", Issue::Applied, true),
            ],
        );
        let history = History::read(&context);
        // The other domain is left out; the most recent first.
        let ids: Vec<&str> = history.entries().iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["5", "4", "3", "1"]);
        let undoable: Vec<bool> = history.entries().iter().map(|e| e.undoable).collect();
        // Refused: nothing applied; 1: already undone by 3.
        assert_eq!(undoable, [true, false, true, false]);
        assert_eq!(history.reports().len(), 5);
        assert_eq!(
            history.report("1").and_then(|r| r.resumed_by.as_deref()),
            Some("3")
        );
        assert!(history.report("6").is_none());
        // A modification deleted nothing: the plain undo.
        let first = history.entries().first().expect("an entry");
        assert!(history.deleted(first).is_empty());
        assert_eq!(undo_label(false), "Undo this change");
        assert_eq!(undo_label(true), "Restore from Deleted Objects");
    }

    #[test]
    fn ctrl_z_takes_the_last_change_not_yet_undone() {
        let folder = Folder::new("ctrl-z");
        let context = context(&folder);
        let LastUndo::Nothing(notice) = last_undo(&context) else {
            panic!("an empty journal has nothing to undo");
        };
        assert_eq!(notice, "No change to undo.");
        let mut undo = report("3", "lab.test", Issue::Applied, true);
        undo.resumes = Some("2".into());
        journal_of(
            &context,
            &[
                report("1", "lab.test", Issue::Applied, true),
                report("2", "lab.test", Issue::Applied, true),
                undo,
                report("4", "other.test", Issue::Applied, true),
            ],
        );
        // 2 is undone by 3, 3 is an undo, 4 is of another domain: 1 is the one.
        let LastUndo::Undo {
            notice,
            report,
            reports,
        } = last_undo(&context)
        else {
            panic!("a change to undo");
        };
        assert_eq!(report.id, "1");
        assert_eq!(notice, "Undo of “Modification: a”");
        assert_eq!(reports.len(), 4);
    }

    #[test]
    fn how_an_application_is_undone() {
        let applied = report("1", "lab.test", Issue::Applied, true);
        let UndoPlan::Propose { changeset, resumes } = undo_plan(&applied, &[]) else {
            panic!("the inverse of a modification is proposed");
        };
        assert_eq!(resumes, "1");
        assert_eq!(changeset.operations.len(), 1);
        // A batch of a change in bulk: its whole series, whatever stays applied of it.
        let mut batch = applied.clone();
        batch.series = Some(Series {
            id: "series-7".into(),
            rank: 2,
            total: 3,
            title: "Import of users.csv".into(),
        });
        assert!(matches!(undo_plan(&batch, &[]), UndoPlan::Series(id) if id == "series-7"));
        // Nothing applied: an empty inverse, that the door of the writes tells as no change.
        let refused = report("2", "lab.test", Issue::Refused, false);
        let UndoPlan::Propose { changeset, .. } = undo_plan(&refused, &[]) else {
            panic!("an empty inverse is still proposed");
        };
        assert_eq!(
            crate::write_flow::route(true, &changeset, false),
            crate::write_flow::Route::NoChange("No change.".into())
        );
    }

    #[test]
    fn question_of_an_application_to_settle() {
        let interrupted = report("1", "lab.test", Issue::Interrupted, false);
        let settlement = Settlement::new(&interrupted, interrupted.clone());
        assert_eq!(settlement.title, "Change to settle: Modification: a");
        assert!(
            settlement
                .text
                .ends_with("Started on 2026-12-01T08:00:00Z on dc1.lab.test.")
        );
        assert_eq!(settlement.later_label, "Later");
        assert_eq!(settlement.undo_label, "Undo what was done");
        // Nothing was written: the operation stays to do.
        assert_eq!(settlement.complete_label.as_deref(), Some("Complete"));
        let complete = settlement
            .changeset(Choice::Complete)
            .expect("the completion");
        assert_eq!(complete.operations.len(), 1);
        assert!(settlement.changeset(Choice::Later).is_none());
        assert!(settlement.changeset(Choice::Ignore).is_none());
        assert_eq!(settlement.report().id, "1");
        // Everything was written before the stop: nothing to complete, the undo stays.
        let done = report("2", "lab.test", Issue::Interrupted, true);
        let settlement = Settlement::new(&done, done.clone());
        assert_eq!(settlement.complete_label, None);
        assert!(settlement.changeset(Choice::Complete).is_none());
        let undo = settlement.changeset(Choice::Undo).expect("the inverse");
        assert_eq!(undo.operations.len(), 1);
    }

    #[test]
    fn application_ignored_in_the_journal_only() {
        let folder = Folder::new("ignore");
        let context = context(&folder);
        let interrupted = report("1", "lab.test", Issue::Interrupted, true);
        journal_of(&context, std::slice::from_ref(&interrupted));
        assert_eq!(writer::to_resume(&context.journal).len(), 1);
        let question = ignore_question();
        assert_eq!(question.title, "Ignore this change?");
        assert_eq!(
            (
                question.cancel_label.as_str(),
                question.ignore_label.as_str()
            ),
            ("Cancel", "Ignore")
        );
        assert_eq!(
            ignore(&context, &interrupted).as_deref(),
            Ok("Change ignored, it will no longer be offered.")
        );
        // Settled: no longer offered at the start, nor undone by Ctrl+Z.
        assert!(writer::to_resume(&context.journal).is_empty());
        assert!(matches!(last_undo(&context), LastUndo::Nothing(_)));
        // A journal that cannot be written: said with its path.
        let nowhere = WriteContext {
            journal: Arc::new(Journal::new(
                Some(folder.0.join("journal.jsonl").join("under-a-file")),
                annuaire_core::journal::MAX_SIZE,
                annuaire_core::journal::ARCHIVES,
            )),
            connection: context.connection.clone(),
            profile: context.profile.clone(),
        };
        let error = ignore(&nowhere, &interrupted).expect_err("a file is not a folder");
        assert_eq!(error.title, "Cannot write the log");
        assert!(error.text.ends_with("under-a-file"));
    }

    #[test]
    fn backups_no_longer_named_are_removed() {
        let folder = Folder::new("backups");
        let dir = folder.0.join("backups");
        // No folder yet: nothing kept, nothing to remove.
        let none = Backups::read_in(Some(&dir), Vec::new).expect("a missing folder is empty");
        assert_eq!(none.remove_label, None);
        assert!(none.text.starts_with(&dir.display().to_string()));
        assert!(
            none.text
                .contains("0 backups (0.0 MB) are named by the log")
        );
        std::fs::create_dir_all(&dir).expect("folder of the backups");
        let (named, loose) = ("20261201080000-0a1b2c3d", "20261101080000-0a1b2c3d");
        assert!(propagation::valid_id(named) && propagation::valid_id(loose));
        std::fs::write(
            propagation::backup_path(named, Some(&dir)),
            vec![b'x'; 2048],
        )
        .expect("backup");
        std::fs::write(
            propagation::backup_path(loose, Some(&dir)),
            vec![b'x'; 1_048_576],
        )
        .expect("backup");
        let mut naming = report("1", "lab.test", Issue::Applied, true);
        naming.changeset.operations = vec![Operation::propagate_inheritance(
            "fs1.lab.test",
            "Commun",
            "Compta",
            false,
            named,
            3,
        )];
        let journal = vec![naming];
        let backups = Backups::read_in(Some(&dir), || journal.clone()).expect("folder read");
        assert_eq!(backups.title, "Backups of propagations");
        assert!(
            backups
                .text
                .contains("1 backup (0.0 MB) is named by the log")
        );
        assert!(
            backups
                .text
                .contains("1 backup (1.0 MB) is no longer named by the log")
        );
        assert_eq!(
            backups.remove_label.as_deref(),
            Some("Remove the backups no longer named")
        );
        assert_eq!(
            backups.remove().as_deref(),
            Ok("1 backup removed (1.0 MB).")
        );
        assert!(propagation::backup_path(named, Some(&dir)).exists());
        assert!(!propagation::backup_path(loose, Some(&dir)).exists());
        let after = Backups::read_in(Some(&dir), || journal.clone()).expect("folder read");
        assert_eq!(after.remove_label, None);
    }
}
