// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The door of the writes (`annuaire_views::write_flow`), the history, the undo of the last
//! change and the resumption at the opening of a domain (`annuaire_views::history_views`).
//!
//! A changeset never crosses the bridge: what the interface can propose is a [`Proposal`],
//! an object made by the bridge (the draft of a sheet, the « Undo » of an announcement, an
//! entry of the history, the answer to a question of resumption). [`Domain::propose`] says
//! where it goes: a notice, an error, or a [`WritePreview`], the preview that checks,
//! applies and announces it.
//!
//! [`WritePreview`] is the reference for the convention of `machine.rs`: the interface shows
//! [`WritePreview::shown`], calls [`WritePreview::start`], awaits [`WritePreview::next`] in a
//! loop, gives every gesture to [`WritePreview::send`] and carries out the effects it gets,
//! in order.

use std::sync::{Arc, Mutex, OnceLock};

use annuaire_core::changes::{Changeset, Report};
use annuaire_core::dns_write::Request;
use annuaire_views::dns_form;
use annuaire_views::history_views::{self as hv, Choice, LastUndo, Settlement, UndoPlan};
use annuaire_views::preview_views::{HistoryEntry, PreviewLine};
use annuaire_views::write_flow::{
    self as wf, Announcement, Effect, ErrorMessage, Event, FlowOptions, PropagationEnd, Route,
    Undo, WriteContext, WriteFlow,
};

use crate::blocking::{blocking, lock};
use crate::domain::Domain;
use crate::machine::Jobs;
use crate::written::Reader;

// --- Records -------------------------------------------------------------------------------

/// A message to show in an alert: the title, the clear sentence under it, and the technical
/// detail, folded (empty: none).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WriteMessage {
    pub title: String,
    pub text: String,
    pub detail: String,
}

impl From<ErrorMessage> for WriteMessage {
    fn from(error: ErrorMessage) -> Self {
        Self {
            title: error.title,
            text: error.text,
            detail: error.detail,
        }
    }
}

/// A row of the table of a preview: object, action, attribute, before, after.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreviewRow {
    pub object: String,
    pub action: String,
    pub attribute: String,
    pub before: String,
    pub after: String,
}

impl From<PreviewLine> for PreviewRow {
    fn from(line: PreviewLine) -> Self {
        Self {
            object: line.object,
            action: line.action,
            attribute: line.attribute,
            before: line.before,
            after: line.after,
        }
    }
}

fn rows(lines: Vec<PreviewLine>) -> Vec<PreviewRow> {
    lines.into_iter().map(PreviewRow::from).collect()
}

/// What a preview shows at once, before the directory answered.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PreviewShown {
    pub rows: Vec<PreviewRow>,
    pub summary: String,
    /// What deserves a second look, one per line.
    pub warnings: Option<String>,
    /// Read-only profile: the banner that says nothing will be written.
    pub banner: Option<String>,
    /// A deletion: « Apply » in the destructive role (`writes::Options::destructive` of the
    /// GTK application).
    pub destructive: bool,
}

/// The fixed texts of the preview and of the messages after it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WriteLabels {
    pub details: String,
    pub close: String,
    pub undo: String,
}

/// The texts of the alerts of the door, in the language of the interface.
#[uniffi::export]
pub fn write_labels() -> WriteLabels {
    WriteLabels {
        details: wf::details_label(),
        close: wf::close_label(),
        undo: wf::undo_label(),
    }
}

/// How the result of an application is told.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum WriteAnnouncement {
    /// Everything is applied: a short notice, with « Undo » if given.
    Applied {
        text: String,
        undo: Option<Arc<Proposal>>,
    },
    /// Refused, undone, incomplete or interrupted: an alert.
    Failed { message: WriteMessage },
}

impl From<Announcement> for WriteAnnouncement {
    fn from(announcement: Announcement) -> Self {
        match announcement {
            Announcement::Applied { text, undo } => Self::Applied {
                text,
                undo: undo.map(|undo| {
                    Proposal::new(match undo {
                        Undo::Inverse { changeset, resumes } => Kind::Changeset {
                            changeset,
                            resumes: Some(resumes),
                        },
                        // Its objects restored rather than recreated, once the DC is read.
                        Undo::Deletion(report) => Kind::Undo {
                            report,
                            reports: Vec::new(),
                        },
                    })
                }),
            },
            Announcement::Failed(error) => Self::Failed {
                message: error.into(),
            },
        }
    }
}

/// What a propagation of an applied changeset did.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum PropagationOutcome {
    /// Everything is written: a short notice.
    Written { text: String },
    /// Elements were refused, or the propagation was stopped: an alert, with the folded
    /// list of the refusals and « Resume » (the default answer) when it is offered.
    Partial {
        title: String,
        text: String,
        refused_label: String,
        refused: Vec<String>,
        close_label: String,
        resume_label: Option<String>,
        resume: Option<Arc<Proposal>>,
    },
}

impl From<PropagationEnd> for PropagationOutcome {
    fn from(end: PropagationEnd) -> Self {
        match end {
            PropagationEnd::Written(text) => Self::Written { text },
            PropagationEnd::Partial(alert) => {
                let alert = *alert;
                let (resume_label, resume) = match alert.resume {
                    Some((label, resumption)) => (
                        Some(label),
                        Some(Proposal::new(Kind::Changeset {
                            changeset: resumption.changeset(),
                            resumes: None,
                        })),
                    ),
                    None => (None, None),
                };
                Self::Partial {
                    title: alert.title,
                    text: alert.text,
                    refused_label: alert.refused_label,
                    refused: alert.refused,
                    close_label: alert.close_label,
                    resume_label,
                    resume,
                }
            }
        }
    }
}

/// Where the propagations of a changeset being written are.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct WriteProgress {
    /// Part of the elements examined, once their number is known.
    pub fraction: Option<f64>,
    pub text: String,
    /// Every propagation is over: « Stop » has nothing left to stop.
    pub finished: bool,
}

/// What an application wrote, for the windows that read again what it touched: opaque to
/// Swift, which hands it to them.
#[derive(Debug, uniffi::Object)]
pub struct WrittenReport {
    pub(crate) report: Report,
}

// --- Proposal ------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Kind {
    /// A changeset ready, and the application of the journal it resumes, if any.
    Changeset {
        changeset: Changeset,
        resumes: Option<String>,
    },
    /// A DNS changeset just built on the DC of the writes from `requests`, which build it
    /// again after a conflict on the SOA (`dns_form::retry`): no SOA to read first.
    Dns {
        changeset: Changeset,
        requests: Vec<Request>,
    },
    /// The undo of an application of the journal (`history_views::undo_plan`): decided when
    /// proposed, the DC read first for a deletion.
    Undo {
        report: Box<Report>,
        reports: Vec<Report>,
    },
    /// The undo of a whole series (a change in bulk), by its identifier (`bulk.rs`).
    SeriesUndo { id: String },
}

/// Something the interface can propose to write, made by the bridge. Proposing it twice
/// proposes the same changeset twice: the prior verification of the second refuses what
/// the first wrote.
#[derive(Debug, uniffi::Object)]
pub struct Proposal {
    kind: Kind,
    /// A deletion (of objects, of a GPO, of a share): its preview says so.
    destructive: bool,
}

impl Proposal {
    fn new(kind: Kind) -> Arc<Self> {
        Arc::new(Self {
            kind,
            destructive: false,
        })
    }

    /// The same proposal, marked as a deletion.
    pub(crate) fn as_destructive(&self) -> Arc<Self> {
        Arc::new(Self {
            kind: self.kind.clone(),
            destructive: true,
        })
    }

    pub(crate) fn changeset(changeset: Changeset) -> Arc<Self> {
        Self::new(Kind::Changeset {
            changeset,
            resumes: None,
        })
    }

    /// The undo of the series `id`, opened by `Domain::open_series` (`bulk.rs`).
    pub(crate) fn series_undo(id: String) -> Arc<Self> {
        Self::new(Kind::SeriesUndo { id })
    }

    /// The series this proposal undoes, if it is the undo of a change in bulk.
    pub(crate) fn series_id(&self) -> Option<String> {
        match &self.kind {
            Kind::SeriesUndo { id } => Some(id.clone()),
            Kind::Undo { report, reports } => match hv::undo_plan(report, reports) {
                UndoPlan::Series(id) => Some(id),
                _ => None,
            },
            _ => None,
        }
    }

    /// A DNS changeset built by `dns_form::build` from `requests`.
    pub(crate) fn dns(changeset: Changeset, requests: Vec<Request>) -> Arc<Self> {
        Self::new(Kind::Dns {
            changeset,
            requests,
        })
    }
}

/// Where a proposal went.
#[derive(Debug, uniffi::Enum)]
pub enum Proposed {
    /// The preview, to show as a sheet of the window.
    Preview { preview: Arc<WritePreview> },
    /// Nothing to write: this notice.
    Notice { text: String },
    /// Nothing proposed: this alert.
    Failed { message: WriteMessage },
    /// Nothing can be proposed (an inverse that cannot be computed), and nothing to say.
    Nothing,
    /// The undo of a change in bulk (a whole series): a series of its own, to open by
    /// `Domain::open_series` with the same proposal.
    NotYet,
}

/// The changeset of `kind` and the application it resumes, once the DC is read for the
/// undo of a deletion (blocking). Err: what to answer instead.
fn decide(context: &WriteContext, kind: Kind) -> Result<(Changeset, Option<String>), Proposed> {
    match kind {
        Kind::Changeset { changeset, resumes } => Ok((changeset, resumes)),
        Kind::Dns { changeset, .. } => Ok((changeset, None)),
        Kind::Undo { report, reports } => match hv::undo_plan(&report, &reports) {
            UndoPlan::Propose { changeset, resumes } => Ok((changeset, Some(resumes))),
            UndoPlan::ReadDeleted => hv::undo_of_deletion(context, &report, &reports)
                .map(|changeset| (changeset, Some(report.id.clone())))
                .ok_or(Proposed::Nothing),
            UndoPlan::Nothing => Err(Proposed::Nothing),
            UndoPlan::Series(_) => Err(Proposed::NotYet),
        },
        Kind::SeriesUndo { .. } => Err(Proposed::NotYet),
    }
}

/// Where a proposal goes (`writes::propose` of the GTK application). Blocking.
fn propose(context: Arc<WriteContext>, kind: Kind, destructive: bool) -> Proposed {
    let requests = match &kind {
        Kind::Dns { requests, .. } => Some(requests.clone()),
        _ => None,
    };
    let (changeset, resumes) = match decide(&context, kind) {
        Ok(decided) => decided,
        Err(answer) => return answer,
    };
    let (changeset, retry) = match wf::route(true, &changeset, requests.is_some()) {
        Route::NoDomain(error) => {
            return Proposed::Failed {
                message: error.into(),
            };
        }
        Route::NoChange(text) => return Proposed::Notice { text },
        Route::Preview => (changeset, requests.map(dns_form::retry)),
        // A DNS changeset come from the journal: the SOA read before the preview.
        Route::RefreshSoa => match wf::refresh_soa(&context, changeset) {
            Ok((changeset, retry)) => (changeset, Some(retry)),
            Err(error) => {
                return Proposed::Failed {
                    message: error.into(),
                };
            }
        },
    };
    Proposed::Preview {
        preview: WritePreview::with(
            context,
            changeset,
            FlowOptions { resumes, retry },
            destructive,
        ),
    }
}

/// The reports of the effects `Reread`, to read again on the DC of the writes.
fn rereads(effects: &[PreviewEffect]) -> Vec<Report> {
    effects
        .iter()
        .filter_map(|e| match e {
            PreviewEffect::Reread { report, .. } => Some(report.report.clone()),
            _ => None,
        })
        .collect()
}

impl Domain {
    /// What reads again on the DC of the writes after an application (`written.rs`).
    pub(crate) fn reader(&self) -> Reader {
        Reader {
            source: self.source.clone(),
            connection: self.write.connection.clone(),
        }
    }
}

// --- The preview ---------------------------------------------------------------------------

/// A gesture of the administrator in a preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PreviewEvent {
    Apply,
    /// The propagations end after the batch being written.
    Stop,
    /// The preview was closed without applying (Escape, « Cancel »).
    Closed,
}

/// What the interface does for a preview, in the order given.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum PreviewEffect {
    /// Replace the rows of the table (the SIDs are named).
    Rows {
        rows: Vec<PreviewRow>,
    },
    /// The verification is over: its state, the problems found, and whether « Apply » can
    /// now be pressed (and take the focus).
    Checked {
        state: String,
        problems: Option<String>,
        ready: bool,
    },
    /// The write starts: « Apply » and « Cancel » are disabled, the preview cannot be closed;
    /// with propagations, the progress shows `progress` until `WritePreview::progress` says
    /// more.
    Applying {
        progress: Option<String>,
    },
    /// « Stop » is taken: it cannot be pressed again; the text of the progress.
    Stopping {
        text: String,
    },
    /// The write is over: close the preview. What follows is shown by the window.
    Close,
    Announce {
        announcement: WriteAnnouncement,
    },
    Propagation {
        outcome: PropagationOutcome,
    },
    /// Read again what the report may have changed: the table, the open sheets of these
    /// objects; the DNS windows take the report itself (`DnsBrowser::after_write`).
    Reread {
        objects: Vec<String>,
        report: Arc<WrittenReport>,
    },
    /// The end, for who proposed the changeset: whether something was written.
    Finished {
        written: bool,
    },
}

/// The preview of a changeset, its prior verification, its confirmation and its
/// application: `write_flow::WriteFlow` behind the convention of `machine.rs`.
#[derive(uniffi::Object)]
pub struct WritePreview {
    flow: Mutex<WriteFlow>,
    jobs: Jobs<Event>,
    destructive: bool,
    /// Reads again on the DC of the writes what an application touched (`written.rs`); set
    /// by `Domain::propose`.
    reader: OnceLock<Reader>,
}

impl std::fmt::Debug for WritePreview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WritePreview")
            .field("flow", &*lock(&self.flow))
            .field("jobs", &self.jobs)
            .finish()
    }
}

impl WritePreview {
    #[cfg(test)]
    fn new(context: Arc<WriteContext>, changeset: Changeset, options: FlowOptions) -> Arc<Self> {
        Self::with(context, changeset, options, false)
    }

    /// `destructive`: a deletion, which the preview says (`PreviewShown::destructive`).
    fn with(
        context: Arc<WriteContext>,
        changeset: Changeset,
        options: FlowOptions,
        destructive: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            flow: Mutex::new(WriteFlow::new(context, changeset, options)),
            jobs: Jobs::default(),
            destructive,
            reader: OnceLock::new(),
        })
    }

    /// The effects for the interface; the jobs started here.
    fn carry(&self, effects: Vec<Effect>) -> Vec<PreviewEffect> {
        let mut shown = Vec::new();
        for effect in effects {
            shown.push(match effect {
                Effect::Run(job) => {
                    let name = match job {
                        wf::Job::NameSids { .. } => "calinda names",
                        wf::Job::Check { .. } => "calinda check",
                        wf::Job::Apply { .. } => "calinda apply",
                    };
                    let lost = job.lost();
                    self.jobs.spawn(name, move || job.run(), lost);
                    continue;
                }
                Effect::Lines(lines) => PreviewEffect::Rows { rows: rows(lines) },
                Effect::Checked {
                    state,
                    problems,
                    ready,
                } => PreviewEffect::Checked {
                    state,
                    problems,
                    ready,
                },
                Effect::Applying { progress } => PreviewEffect::Applying { progress },
                Effect::Stopping(text) => PreviewEffect::Stopping { text },
                Effect::Close => PreviewEffect::Close,
                Effect::Announce(announcement) => PreviewEffect::Announce {
                    announcement: announcement.into(),
                },
                Effect::Propagation(end) => PreviewEffect::Propagation {
                    outcome: end.into(),
                },
                Effect::Reread(report) => {
                    let mut objects: Vec<String> = Vec::new();
                    for operation in &report.changeset.operations {
                        let dn = operation.dn();
                        if !dn.is_empty() && !objects.iter().any(|o| o.eq_ignore_ascii_case(dn)) {
                            objects.push(dn.to_owned());
                        }
                    }
                    PreviewEffect::Reread {
                        objects,
                        report: Arc::new(WrittenReport { report: *report }),
                    }
                }
                Effect::Finished(report) => PreviewEffect::Finished {
                    written: report.is_some(),
                },
            });
        }
        shown
    }
}

#[uniffi::export]
impl WritePreview {
    /// What the preview shows at once.
    pub fn shown(&self) -> PreviewShown {
        let preview = lock(&self.flow).preview();
        PreviewShown {
            rows: rows(preview.lines),
            summary: preview.summary,
            warnings: preview.warnings,
            banner: preview.banner,
            destructive: self.destructive,
        }
    }

    /// The first effects, once the preview is shown: the SIDs are named and the changeset
    /// checked, by jobs whose effects `next` gives. To call once.
    pub fn start(&self) -> Vec<PreviewEffect> {
        let effects = lock(&self.flow).start();
        self.carry(effects)
    }

    /// A gesture of the administrator, and what to do of it.
    pub fn send(&self, event: PreviewEvent) -> Vec<PreviewEffect> {
        let event = match event {
            PreviewEvent::Apply => Event::Apply,
            PreviewEvent::Stop => Event::Stop,
            PreviewEvent::Closed => Event::Closed,
        };
        // The lock is released before the jobs start: `carry` does not take it.
        let effects = lock(&self.flow).handle(event);
        self.carry(effects)
    }

    /// The effects of the next job that ends; None when no job runs: after `start` or
    /// `send`, await it until None. One caller at a time.
    pub async fn next(&self) -> Option<Vec<PreviewEffect>> {
        let event = self.jobs.next().await?;
        let effects = lock(&self.flow).handle(event);
        let shown = self.carry(effects);
        // What was written is read on the DC of the writes before the interface reads it.
        if let Some(reader) = self.reader.get() {
            reader.note(rereads(&shown)).await;
        }
        Some(shown)
    }

    /// Where the propagations of the changeset being written are; None if it has none, or
    /// is not being written yet. To read again and again while the progress is shown.
    pub fn progress(&self) -> Option<WriteProgress> {
        lock(&self.flow).progress().map(|p| WriteProgress {
            fraction: p.fraction,
            text: p.text,
            finished: p.finished,
        })
    }
}

// --- History -------------------------------------------------------------------------------

/// An application of the journal, as the history lists it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HistoryRow {
    pub id: String,
    pub title: String,
    pub subtitle: String,
    pub detail: String,
    /// Something stays applied and no application resumed it yet.
    pub undoable: bool,
}

impl From<&HistoryEntry> for HistoryRow {
    fn from(entry: &HistoryEntry) -> Self {
        Self {
            id: entry.id.clone(),
            title: entry.title.clone(),
            subtitle: entry.subtitle.clone(),
            detail: entry.detail.clone(),
            undoable: entry.undoable,
        }
    }
}

/// The journal as the history shows it, read once; « Read again » reads a new one.
#[derive(Debug, uniffi::Object)]
pub struct History {
    history: hv::History,
    context: Arc<WriteContext>,
}

#[uniffi::export]
impl History {
    /// The applications of the open domain, from the most recent to the oldest.
    pub fn rows(&self) -> Vec<HistoryRow> {
        self.history
            .entries()
            .iter()
            .map(HistoryRow::from)
            .collect()
    }

    /// The label of the button of the undo: « Restore from Deleted Objects » once
    /// `restorable` said so, « Undo this change » otherwise.
    pub fn undo_label(&self, restorable: bool) -> String {
        hv::undo_label(restorable)
    }

    /// Whether the entry `id` deleted objects still under `Deleted Objects` (read on the
    /// DC); false for any other entry.
    pub async fn restorable(&self, id: String) -> bool {
        let Some(entry) = self.history.entries().iter().find(|e| e.id == id) else {
            return false;
        };
        let guids = self.history.deleted(entry);
        if guids.is_empty() {
            return false;
        }
        let context = self.context.clone();
        blocking("calinda restorable", move || {
            hv::restorable(&context, &guids)
        })
        .await
    }

    /// The undo of the entry `id`, to give to `Domain::propose`; None if it cannot be
    /// undone.
    pub fn undo(&self, id: String) -> Option<Arc<Proposal>> {
        let entry = self.history.entries().iter().find(|e| e.id == id)?;
        if !entry.undoable {
            return None;
        }
        let report = self.history.report(&id)?.clone();
        // The whole journal: an inverse expects the versions the later applications left.
        Some(Proposal::new(Kind::Undo {
            report: Box::new(report),
            reports: self.history.reports().to_vec(),
        }))
    }
}

/// What Cmd+Z does: the notice to show at once, and the undo to propose after it.
#[derive(Debug, uniffi::Record)]
pub struct LastUndoRecord {
    pub notice: String,
    pub proposal: Option<Arc<Proposal>>,
}

// --- Resumption at the opening --------------------------------------------------------------

/// An answer to a question of resumption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SettlementChoice {
    /// Asked again at the next opening; also what closing the question means.
    Later,
    /// « Undo what was done », the destructive answer.
    Undo,
    /// « Complete », when offered: the suggested answer.
    Complete,
}

/// The question about an application interrupted by an abrupt stop or left incomplete.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SettlementQuestion {
    pub title: String,
    pub text: String,
    pub later_label: String,
    pub ignore_label: String,
    pub undo_label: String,
    pub complete_label: Option<String>,
}

/// The confirmation asked before « Ignore »; « Cancel » is the default answer.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct IgnoreConfirmation {
    pub title: String,
    pub text: String,
    pub cancel_label: String,
    pub ignore_label: String,
}

/// What a step that writes only the journal comes to.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Told {
    Notice { text: String },
    Failed { message: WriteMessage },
}

/// An application to settle, and the answers to it.
#[derive(Debug, uniffi::Object)]
pub struct PendingSettlement {
    settlement: Settlement,
    context: Arc<WriteContext>,
}

#[uniffi::export]
impl PendingSettlement {
    pub fn question(&self) -> SettlementQuestion {
        let s = &self.settlement;
        SettlementQuestion {
            title: s.title.clone(),
            text: s.text.clone(),
            later_label: s.later_label.clone(),
            ignore_label: s.ignore_label.clone(),
            undo_label: s.undo_label.clone(),
            complete_label: s.complete_label.clone(),
        }
    }

    /// The changeset to propose for `choice`, as the resumption of the application; None
    /// when the choice writes nothing (later) or nothing stays to write.
    pub fn choose(&self, choice: SettlementChoice) -> Option<Arc<Proposal>> {
        let choice = match choice {
            SettlementChoice::Later => Choice::Later,
            SettlementChoice::Undo => Choice::Undo,
            SettlementChoice::Complete => Choice::Complete,
        };
        let changeset = self.settlement.changeset(choice)?;
        Some(Proposal::new(Kind::Changeset {
            changeset,
            resumes: Some(self.settlement.report().id.clone()),
        }))
    }

    /// The confirmation to ask before [`PendingSettlement::ignore`].
    pub fn ignore_confirmation(&self) -> IgnoreConfirmation {
        let q = hv::ignore_question();
        IgnoreConfirmation {
            title: q.title,
            text: q.text,
            cancel_label: q.cancel_label,
            ignore_label: q.ignore_label,
        }
    }

    /// « Ignore », once confirmed: the journal says the application is settled; nothing is
    /// written in the directory.
    pub async fn ignore(&self) -> Told {
        let context = self.context.clone();
        let report = self.settlement.report().clone();
        blocking("calinda ignore", move || {
            match hv::ignore(&context, &report) {
                Ok(text) => Told::Notice { text },
                Err(error) => Told::Failed {
                    message: error.into(),
                },
            }
        })
        .await
    }
}

/// What the opening of a domain finds to settle.
#[derive(Debug, uniffi::Enum)]
pub enum ToSettle {
    Question {
        settlement: Arc<PendingSettlement>,
    },
    /// The directory could not settle it: this alert.
    Failed {
        message: WriteMessage,
    },
}

// --- On the domain -------------------------------------------------------------------------

#[uniffi::export]
impl Domain {
    /// Where `proposal` goes: a preview, a notice, an alert. The DC may be read first (the
    /// undo of a deletion, a DNS changeset of the journal).
    pub async fn propose(&self, proposal: Arc<Proposal>) -> Proposed {
        let context = self.write.clone();
        let (kind, destructive) = (proposal.kind.clone(), proposal.destructive);
        let proposed = blocking("calinda propose", move || {
            propose(context, kind, destructive)
        })
        .await;
        if let Proposed::Preview { preview } = &proposed {
            let _ = preview.reader.set(self.reader());
        }
        proposed
    }

    /// The history of the changes made from this computer in this domain (the local
    /// journal).
    pub async fn history(&self) -> Arc<History> {
        let context = self.write.clone();
        blocking("calinda history", move || {
            Arc::new(History {
                history: hv::History::read(&context),
                context,
            })
        })
        .await
    }

    /// Cmd+Z: the last change of the domain that can be undone.
    pub async fn last_undo(&self) -> LastUndoRecord {
        let context = self.write.clone();
        blocking("calinda undo", move || match hv::last_undo(&context) {
            LastUndo::Nothing(notice) => LastUndoRecord {
                notice,
                proposal: None,
            },
            LastUndo::Undo {
                notice,
                report,
                reports,
            } => LastUndoRecord {
                notice,
                proposal: Some(Proposal::new(Kind::Undo { report, reports })),
            },
        })
        .await
    }

    /// At the opening: the first application of this domain interrupted by an abrupt stop
    /// or left incomplete, read on the DC; None if there is none.
    pub async fn to_settle(&self) -> Option<ToSettle> {
        let context = self.write.clone();
        blocking("calinda resume", move || {
            hv::to_settle(&context).map(|settled| match settled {
                Ok(settlement) => ToSettle::Question {
                    settlement: Arc::new(PendingSettlement {
                        settlement,
                        context: context.clone(),
                    }),
                },
                Err(error) => ToSettle::Failed {
                    message: error.into(),
                },
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::changes::{Change, Operation, Read};
    use annuaire_core::journal::Journal;
    use annuaire_core::profile::Profile;

    use super::*;

    fn context(read_only: bool) -> Arc<WriteContext> {
        let mut profile = Profile::new("lab.test");
        profile.read_only = read_only;
        // The connection opens at its first use and the journal is written at the first
        // application: neither happens here.
        Arc::new(WriteContext {
            connection: Arc::new(annuaire_core::source::pdc_connection(&profile)),
            journal: Arc::new(Journal::new(
                Some(std::env::temp_dir().join("calinda-bridge-never-written.jsonl")),
                annuaire_core::journal::MAX_SIZE,
                annuaire_core::journal::ARCHIVES,
            )),
            profile,
        })
    }

    fn changeset(operations: Vec<Operation>) -> Changeset {
        Changeset {
            operations,
            remarks: Vec::new(),
        }
    }

    fn modification() -> Operation {
        Operation::modify(
            "CN=a,DC=lab,DC=test",
            vec![Change::new("description", vec![b"old".to_vec()], vec![b"new".to_vec()]).unwrap()],
            Some(Read {
                dc: "dc1".into(),
                usn: 4,
            }),
        )
        .unwrap()
    }

    #[test]
    fn where_a_proposal_goes() {
        let empty = Kind::Changeset {
            changeset: changeset(Vec::new()),
            resumes: None,
        };
        assert!(matches!(
            propose(context(false), empty, false),
            Proposed::Notice { text } if text == "No change."
        ));
        let one = Kind::Changeset {
            changeset: changeset(vec![modification()]),
            resumes: None,
        };
        let Proposed::Preview { preview } = propose(context(true), one, true) else {
            panic!("a preview expected");
        };
        let shown = preview.shown();
        assert!(shown.destructive);
        assert_eq!(shown.rows.len(), 1);
        assert_eq!(shown.summary, "1 operation on 1 object(s).");
        assert_eq!(
            shown.banner.as_deref(),
            Some("Read-only profile: no write possible. Edit the profile to write.")
        );
    }

    #[test]
    fn what_is_read_again_after_a_write() {
        let report = Report {
            id: "r1".into(),
            timestamp: String::new(),
            domain: "lab.test".into(),
            dc: "dc1.lab.test".into(),
            user: String::new(),
            changeset: changeset(vec![modification()]),
            applied: Vec::new(),
            issue: annuaire_core::changes::Issue::Applied,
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
        };
        let effects = vec![
            PreviewEffect::Close,
            PreviewEffect::Reread {
                objects: vec!["CN=x,DC=lab,DC=test".into()],
                report: Arc::new(WrittenReport {
                    report: report.clone(),
                }),
            },
            PreviewEffect::Finished { written: true },
        ];
        // The report of the effect `Reread` alone, for the DC of the writes.
        assert_eq!(rereads(&effects), vec![report]);
        assert!(rereads(&[PreviewEffect::Close]).is_empty());
    }

    #[test]
    fn gestures_before_the_verification() {
        let preview = WritePreview::new(
            context(false),
            changeset(vec![modification()]),
            FlowOptions::default(),
        );
        // « Apply » before the verification answered does nothing.
        assert!(preview.send(PreviewEvent::Apply).is_empty());
        assert!(preview.progress().is_none());
        // Closed without applying: who proposed learns that nothing was written, once.
        assert!(matches!(
            preview.send(PreviewEvent::Closed).as_slice(),
            [PreviewEffect::Finished { written: false }]
        ));
        assert!(preview.send(PreviewEvent::Closed).is_empty());
        // No job was started: `next` ends at once.
        assert!(crate::blocking::tests::wait(preview.next()).is_none());
    }

    #[test]
    fn labels() {
        let labels = write_labels();
        assert_eq!(labels.details, "Technical details");
        assert_eq!(labels.undo, "Cancel");
    }
}
