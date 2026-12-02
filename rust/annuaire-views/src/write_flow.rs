// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The door of the writes without its widgets (J2.7, J2.8, `annuaire.ui.ecrire`): what a
//! changeset proposed becomes, step by step, whatever the interface that shows it.
//!
//! Where to write: the open domain keeps a [`WriteContext`] (connection to the PDC emulator,
//! distinct from the source of the readings, and the local journal). The operations of a
//! changeset carry a `Read` (DC, `uSNChanged`) that only compares on the same DC (ADR 0006,
//! 2): the versions are read through `WriteContext::connection`, not through the source.
//!
//! The steps. [`route`] says where a changeset goes first: nowhere (no domain, no change),
//! to [`refresh_soa`] (a DNS changeset come from the journal), or to the preview. The preview
//! is a [`WriteFlow`]: [`WriteFlow::preview`] gives what it shows at once, [`WriteFlow::start`]
//! and [`WriteFlow::handle`] give the [`Effect`]s the interface carries out. An effect
//! [`Effect::Run`] holds a [`Job`], blocking: the interface runs it outside its main thread, its
//! own way, and gives back the [`Event`] it returns. Nothing here waits, spawns or wakes.

use std::collections::HashSet;
use std::sync::Arc;

use annuaire_codecs::Sid;
use annuaire_core::changes::{Changeset, Direction, ErrorRecord, Issue, Operation, Report};
use annuaire_core::connection::Connection;
use annuaire_core::dns_write;
use annuaire_core::journal::Journal;
use annuaire_core::profile::Profile;
use annuaire_core::propagation;
use annuaire_core::security;
use annuaire_core::writer::{self, ApplyError, Outcome, Retry};

use crate::catalog::AppCatalog;
use crate::errors;
use crate::i18n::{fill, tr};
use crate::preview_views::{self as pv, PreviewLine};

/// What writing in a domain needs: connection to the PDC and local journal
/// (`ContexteEcriture`).
#[derive(Debug)]
pub struct WriteContext {
    pub profile: Profile,
    pub connection: Arc<Connection>,
    pub journal: Arc<Journal>,
}

impl WriteContext {
    pub fn new(profile: Profile) -> Self {
        Self {
            connection: Arc::new(annuaire_core::source::pdc_connection(&profile)),
            journal: Arc::new(Journal::new(
                None,
                annuaire_core::journal::MAX_SIZE,
                annuaire_core::journal::ARCHIVES,
            )),
            profile,
        }
    }

    pub fn close(&self) {
        self.connection.close();
    }
}

// --- Messages (J2.8) --------------------------------------------------------------------------

/// An error to show: the clear sentence under its title, and the technical detail, folded
/// (empty: none).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ErrorMessage {
    pub title: String,
    pub text: String,
    pub detail: String,
}

impl ErrorMessage {
    pub fn new(title: String, text: String, detail: String) -> Self {
        Self {
            title,
            text,
            detail,
        }
    }
}

/// Title of the folded technical detail of an error.
pub fn details_label() -> String {
    tr("Technical details")
}

/// The button that closes a message.
pub fn close_label() -> String {
    tr("Close")
}

/// The button « Undo » of the announcement of a change applied.
pub fn undo_label() -> String {
    tr("Cancel")
}

/// The banner of a preview under a read-only profile.
pub fn read_only_text() -> String {
    tr("Read-only profile: no write possible. Edit the profile to write.")
}

/// What the announcement of a change applied offers to undo.
#[derive(Debug, Clone)]
pub enum Undo {
    /// Propose this changeset, the inverse of the change, as the resumption of the
    /// application `resumes`.
    Inverse {
        changeset: Changeset,
        resumes: String,
    },
    /// A deletion: its objects restored rather than recreated, once the DC is read
    /// (`history_views::undo_plan` of this report, with no later application).
    Deletion(Box<Report>),
}

/// How the result of an application is told.
#[derive(Debug, Clone)]
pub enum Announcement {
    /// Everything is applied: a short notice, with « Undo » if `undo` is given.
    Applied { text: String, undo: Option<Undo> },
    /// Refused, undone, incomplete or interrupted.
    Failed(ErrorMessage),
}

/// Notice if everything is applied (with « Undo »), error otherwise (`signaler_bilan`).
pub fn report_announcement(outcome: &Outcome) -> Announcement {
    let report = &outcome.report;
    if report.issue == Issue::Applied {
        let text = fill(
            &tr("Change applied ({n} operation(s))."),
            &[("n", &report.changeset.operations.len().to_string())],
        );
        // A deletion: its objects restored rather than recreated, once the DC is read.
        if !annuaire_core::recycle::deleted_guids(report).is_empty() {
            return Announcement::Applied {
                text,
                undo: Some(Undo::Deletion(Box::new(report.clone()))),
            };
        }
        return Announcement::Applied {
            text,
            undo: pv::inverse(report, &[]).map(|changeset| Undo::Inverse {
                changeset,
                resumes: report.id.clone(),
            }),
        };
    }
    let title = match report.issue {
        Issue::Refused => tr("Change refused, nothing was written"),
        Issue::Cancelled => tr("Change undone, the directory is back to its previous state"),
        Issue::Incomplete => tr("Incomplete change"),
        _ => tr("Interrupted change"),
    };
    let detail = report
        .error
        .as_ref()
        .map(|e| e.detail.clone())
        .unwrap_or_default();
    Announcement::Failed(ErrorMessage::new(
        title,
        pv::describe(report, &outcome.problems),
        detail,
    ))
}

// --- Propagations (ADR 0023 § 5) --------------------------------------------------------------

/// The backups of the propagations of a changeset (ADR 0023 § 5).
pub fn propagations(changeset: &Changeset) -> Vec<String> {
    changeset
        .operations
        .iter()
        .filter_map(|op| match op {
            Operation::PropagateInheritance { backup, .. } => Some(backup.clone()),
            _ => None,
        })
        .collect()
}

/// Where the propagations of a changeset being written are.
#[derive(Debug, Clone, PartialEq)]
pub struct Progress {
    /// Part of the elements examined, once their number is known.
    pub fraction: Option<f64>,
    pub text: String,
    /// Every propagation is over: « Stop » has nothing left to stop.
    pub finished: bool,
}

fn progress_of(controls: &[Arc<propagation::Control>]) -> Progress {
    let progress: Vec<_> = controls.iter().map(|c| c.progress()).collect();
    let (examined, total, written) = progress.iter().fold((0, 0, 0), |(e, t, w), p| {
        (e + p.examined, t + p.total.max(p.examined), w + p.written)
    });
    Progress {
        fraction: (total > 0).then(|| (examined as f64 / total as f64).min(1.0)),
        text: fill(
            &tr("{examines} of {total} elements examined, {ecrits} written"),
            &[
                ("examines", &examined.to_string()),
                ("total", &total.to_string()),
                ("ecrits", &written.to_string()),
            ],
        ),
        finished: progress.iter().all(|p| p.finished) && !progress.is_empty(),
    }
}

/// A new propagation of a folder whose propagation was stopped: it goes on where the stop
/// left it.
#[derive(Debug, Clone)]
pub struct Resumption {
    server: String,
    share: String,
    path: String,
    replace: bool,
    parts: propagation::Parts,
    count: usize,
}

impl Resumption {
    /// The changeset to propose when « Resume » is chosen (a new backup each time).
    pub fn changeset(&self) -> Changeset {
        let operation = Operation::propagate_parts(
            &self.server,
            &self.share,
            &self.path,
            self.replace,
            self.parts.clone(),
            &propagation::new_id(),
            self.count,
        );
        Changeset {
            operations: vec![operation],
            remarks: vec![tr(
                "Resumption of a propagation stopped: what is already as it must be is not written again.",
            )],
        }
    }
}

/// A propagation that left elements as they were, or was stopped.
#[derive(Debug, Clone)]
pub struct PropagationAlert {
    pub title: String,
    pub text: String,
    /// Title of the folded list of `refused`.
    pub refused_label: String,
    /// The elements left as they were and why, one per line; empty: no list.
    pub refused: Vec<String>,
    pub close_label: String,
    /// « Resume », the default answer when offered, and what it proposes.
    pub resume: Option<(String, Resumption)>,
}

/// What a propagation of an applied changeset did.
#[derive(Debug, Clone)]
pub enum PropagationEnd {
    /// Everything is written: a short notice.
    Written(String),
    /// Elements were refused, or the propagation was stopped: a message to answer.
    Partial(Box<PropagationAlert>),
}

/// What the propagations of a changeset did, once it is written: one end per propagation of an
/// applied changeset, none otherwise. The controls of the propagations are forgotten: to be
/// called once per report.
pub fn propagation_ends(report: &Report) -> Vec<PropagationEnd> {
    let mut ends = Vec::new();
    for op in &report.changeset.operations {
        let Operation::PropagateInheritance {
            server,
            share,
            path,
            replace,
            parts,
            backup,
            direction,
            count,
            unc,
        } = op
        else {
            continue;
        };
        let control = propagation::control(backup);
        let progress = control.progress();
        let refusals = control.refusals();
        propagation::forget(backup);
        if report.issue != Issue::Applied {
            continue;
        }
        let counts = fill(
            &tr("{ecrits} elements written, {examines} examined under {chemin}."),
            &[
                ("ecrits", &progress.written.to_string()),
                ("examines", &progress.examined.to_string()),
                ("chemin", unc),
            ],
        );
        if refusals.is_empty() && !progress.stopped {
            ends.push(PropagationEnd::Written(counts));
            continue;
        }
        let mut lines: Vec<String> = refusals
            .iter()
            .take(30)
            .map(|r| format!("{} — {}", r.path, refusal_text(&r.reason)))
            .collect();
        if refusals.len() > 30 {
            lines.push(fill(
                &tr("and {n} more"),
                &[("n", &(refusals.len() - 30).to_string())],
            ));
        }
        let title = if progress.stopped {
            tr("Propagation stopped")
        } else {
            tr("Propagation done, with refusals")
        };
        let mut text = counts;
        if progress.stopped {
            text.push(' ');
            text.push_str(&tr(
                "What is written stays written and saved: Ctrl+Z writes it back. « Resume » propagates again from the folder and writes only what is not yet as it must be.",
            ));
        }
        if !refusals.is_empty() {
            text.push(' ');
            text.push_str(&fill(
                &tr("{n} elements were left as they were."),
                &[("n", &refusals.len().to_string())],
            ));
        }
        let resumable = progress.stopped && *direction == Direction::Compute;
        ends.push(PropagationEnd::Partial(Box::new(PropagationAlert {
            title,
            text,
            refused_label: tr("Elements left as they were"),
            refused: lines,
            close_label: tr("Close"),
            resume: resumable.then(|| {
                (
                    tr("Resume"),
                    Resumption {
                        server: server.clone(),
                        share: share.clone(),
                        path: path.clone(),
                        replace: *replace,
                        parts: parts.clone(),
                        count: *count,
                    },
                )
            }),
        })));
    }
    ends
}

/// Why an element was left as it was, in words.
pub fn refusal_text(reason: &propagation::Reason) -> String {
    use propagation::Reason;
    let status = |s: u32| format!("NTSTATUS 0x{s:08X}");
    match reason {
        Reason::Unlisted(s) => fill(
            &tr("its folder cannot be listed ({statut})"),
            &[("statut", &status(*s))],
        ),
        Reason::Unreadable(0xC000_0061) => {
            tr("its auditing entries cannot be read: the account does not hold SeSecurityPrivilege")
        }
        Reason::Unreadable(s) => fill(
            &tr("its permissions cannot be read ({statut})"),
            &[("statut", &status(*s))],
        ),
        // STATUS_INVALID_OWNER: the owner given to another account (J8.7).
        Reason::Refused(0xC000_005A) => tr(
            "the server refused the owner: giving ownership to another account needs SeRestorePrivilege",
        ),
        // STATUS_PRIVILEGE_NOT_HELD: the auditing entries (J8.7).
        Reason::Refused(0xC000_0061) => tr(
            "the server refused the auditing entries: the account does not hold SeSecurityPrivilege",
        ),
        Reason::Refused(s) => fill(
            &tr("the server refused the write ({statut})"),
            &[("statut", &status(*s))],
        ),
        Reason::NotAsWritten => tr("read again, its permissions are not those written"),
        Reason::Changed => tr("changed since the propagation, left as it is"),
        Reason::NotSaved => tr(
            "its permissions could not be read before its owner was replaced: there is nothing to write back",
        ),
    }
}

// --- Before the preview -----------------------------------------------------------------------

/// Where a changeset proposed goes first (`proposer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// No domain is open: this error, and nothing was tried.
    NoDomain(ErrorMessage),
    /// An empty changeset: this notice, and nothing was tried.
    NoChange(String),
    /// A DNS changeset come from the journal (undo, resume): [`refresh_soa`] first, then the
    /// preview of what it returns.
    RefreshSoa,
    /// The preview ([`WriteFlow`]).
    Preview,
}

/// Where `changeset` goes first. `open`: a domain is open (it has a [`WriteContext`]);
/// `retry`: the changeset comes with its new attempt after a conflict (DNS: the serial number
/// of the SOA overtaken by another write). A DNS changeset proposed without it gets its
/// increment of the SOA read on the DC first: the inverse of an increment would lower the
/// serial number.
pub fn route(open: bool, changeset: &Changeset, retry: bool) -> Route {
    if !open {
        return Route::NoDomain(ErrorMessage::new(
            tr("Cannot write"),
            tr("No domain is open."),
            String::new(),
        ));
    }
    if changeset.operations.is_empty() {
        return Route::NoChange(tr("No change."));
    }
    if !retry && dns_write::touches_dns(changeset) {
        return Route::RefreshSoa;
    }
    Route::Preview
}

/// DNS changeset come from the journal (undo, resume): SOA read before the preview
/// (`_proposer_dns`). Blocking. Returns the changeset to preview and its new attempt after a
/// conflict, or why nothing is proposed.
pub fn refresh_soa(
    context: &WriteContext,
    changeset: Changeset,
) -> Result<(Changeset, Retry), ErrorMessage> {
    match dns_write::refresh_soa(&context.connection, changeset.clone(), Arc::new(AppCatalog)) {
        Ok(up_to_date) => Ok((
            up_to_date,
            dns_write::soa_up_to_date(changeset, Arc::new(AppCatalog)),
        )),
        Err(error) => {
            let (text, detail) = crate::dns_form::prepare_message(&error, &context.profile.domain);
            Err(ErrorMessage::new(tr("Change not proposed"), text, detail))
        }
    }
}

// --- The preview, its verification and its application ----------------------------------------

/// What the preview of a changeset shows at once, before the directory answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preview {
    /// The table object / action / attribute / before / after.
    pub lines: Vec<PreviewLine>,
    pub summary: String,
    /// What the changeset does that deserves a second look, one per line; None: nothing.
    pub warnings: Option<String>,
    /// Read-only profile: the banner that says nothing will be written.
    pub banner: Option<String>,
}

/// The result of the prior verification (J1.10), in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// The DC could not be asked: nothing can be applied.
    Impossible(String),
    /// Problems found: nothing will be written.
    Problems {
        state: String,
        problems: String,
    },
    Passed(String),
}

/// Where a preview is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// The prior verification runs.
    Checking,
    /// The verification failed or found problems, or the profile is read-only: the preview
    /// can only be closed.
    Blocked,
    /// « Apply » can be pressed.
    Ready,
    /// The changeset is being written: the preview cannot be closed.
    Applying,
    /// Applied, or closed without applying.
    Done,
}

/// What happened to a preview: an answer of the administrator, or the result of a [`Job`].
#[derive(Debug)]
pub enum Event {
    /// The SIDs of the changeset are named (None: the directory did not say).
    Named(Option<Vec<PreviewLine>>),
    Checked(Check),
    /// « Apply ».
    Apply,
    /// « Stop »: the propagations end after the batch being written.
    Stop,
    Applied(Box<Result<Outcome, ApplyError>>),
    /// The preview was closed by the administrator.
    Closed,
}

/// What the interface does for a preview, in the order given.
#[derive(Debug)]
pub enum Effect {
    /// Run the job outside the main thread and give its event back to [`WriteFlow::handle`].
    /// If the job cannot end (its thread is lost), give [`Job::lost`] instead, if any.
    Run(Job),
    /// Replace the rows of the table.
    Lines(Vec<PreviewLine>),
    /// The verification is over: its state, the problems found, and whether « Apply » can now
    /// be pressed.
    Checked {
        state: String,
        problems: Option<String>,
        ready: bool,
    },
    /// The write starts: no answer is possible but « Stop », the preview cannot be closed.
    /// `progress`: the changeset has propagations, followed by [`WriteFlow::progress`] (to be
    /// read again and again while the preview lives); the text to show before they start.
    Applying {
        progress: Option<String>,
    },
    /// « Stop » is taken: it cannot be pressed again; the text of the progress.
    Stopping(String),
    /// The write is over: close the preview. What follows is shown by the window.
    Close,
    Announce(Announcement),
    Propagation(PropagationEnd),
    /// Read again what the report may have changed (table, tree).
    Reread(Box<Report>),
    /// The end, for who proposed the changeset: the report, or None if nothing was tried.
    Finished(Option<Box<Report>>),
}

/// A blocking step of a preview, to run outside the main thread.
pub enum Job {
    /// Delegates and other SIDs of the ACEs: named once the directory answered (J4.2).
    NameSids {
        context: Arc<WriteContext>,
        changeset: Changeset,
        sids: HashSet<Sid>,
    },
    /// The prior verification, on the write DC (or the file server of the shares).
    Check {
        context: Arc<WriteContext>,
        changeset: Changeset,
    },
    Apply {
        context: Arc<WriteContext>,
        changeset: Changeset,
        resumes: Option<String>,
        retry: Option<Retry>,
    },
}

impl std::fmt::Debug for Job {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NameSids { .. } => "Job::NameSids",
            Self::Check { .. } => "Job::Check",
            Self::Apply { .. } => "Job::Apply",
        })
    }
}

impl Job {
    /// Runs the step and returns the event to give to [`WriteFlow::handle`]. Blocking.
    pub fn run(self) -> Event {
        match self {
            Self::NameSids {
                context,
                changeset,
                sids,
            } => Event::Named(
                security::name_sids(&context.connection, sids)
                    .ok()
                    .map(|names| pv::lines(&changeset, Some(&names))),
            ),
            Self::Check { context, changeset } => Event::Checked(check(&context, &changeset)),
            Self::Apply {
                context,
                changeset,
                resumes,
                retry,
            } => Event::Applied(Box::new(writer::apply(
                &context.connection,
                &context.profile,
                &changeset,
                context.journal.clone(),
                Arc::new(AppCatalog),
                resumes,
                retry,
            ))),
        }
    }

    /// The event to give instead when the job could not end (its thread is lost): an
    /// application is then told as not applied; the other jobs leave the preview as it is.
    pub fn lost(&self) -> Option<Event> {
        match self {
            Self::Apply { .. } => Some(Event::Applied(Box::new(Err(ApplyError::Record(
                ErrorRecord {
                    class: String::new(),
                    message: tr("Change not applied"),
                    detail: String::new(),
                },
            ))))),
            _ => None,
        }
    }
}

/// The prior verification of `changeset` and its result in words. Blocking.
fn check(context: &WriteContext, changeset: &Changeset) -> Check {
    // A changeset on shares is written on its file server, not on the DC (ADR 0023); one
    // that also writes the directory (a home folder, ADR 0027) names the DC, as its report.
    let on_servers = changeset.operations.iter().all(Operation::is_file_share);
    let server = changeset
        .operations
        .iter()
        .find_map(|o| o.server().map(str::to_owned))
        .filter(|_| on_servers);
    let problems = match writer::verify(&context.connection, changeset, Arc::new(AppCatalog)) {
        Ok(problems) => problems,
        Err(failure) => {
            return Check::Impossible(fill(
                &tr("Check not possible: {message}"),
                &[(
                    "message",
                    &errors::failure_problem(&failure, &context.profile.domain).message,
                )],
            ));
        }
    };
    let dc = server.unwrap_or_else(|| {
        context
            .connection
            .state()
            .map_or_else(|| "?".to_owned(), |s| s.dc.clone())
    });
    check_text(&problems, &dc)
}

/// The result of a verification made on `dc`, in words.
pub fn check_text(problems: &[writer::Problem], dc: &str) -> Check {
    if problems.is_empty() {
        return Check::Passed(fill(&tr("Check passed. Writing on {dc}."), &[("dc", dc)]));
    }
    Check::Problems {
        state: fill(
            &tr("The check on {dc} found problems: nothing will be written."),
            &[("dc", dc)],
        ),
        problems: problems
            .iter()
            .map(pv::problem_text)
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// How a changeset is written, beyond its operations.
#[derive(Default)]
pub struct FlowOptions {
    /// Identifier of the application of the journal this one undoes or finishes.
    pub resumes: Option<String>,
    /// New attempt after a conflict (DNS: the serial number of the SOA overtaken by another
    /// write).
    pub retry: Option<Retry>,
}

impl std::fmt::Debug for FlowOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowOptions")
            .field("resumes", &self.resumes)
            .finish_non_exhaustive()
    }
}

/// The preview of a changeset, its prior verification, its confirmation and its application
/// (`AnnuaireDialogueApercu`), as a state machine: the interface shows [`WriteFlow::preview`],
/// carries out the effects of [`WriteFlow::start`], then gives every answer of the
/// administrator and every result of a job to [`WriteFlow::handle`] and carries out the effects
/// it returns.
pub struct WriteFlow {
    context: Arc<WriteContext>,
    changeset: Changeset,
    resumes: Option<String>,
    retry: Option<Retry>,
    stage: Stage,
    /// The propagations followed while the changeset is written.
    followed: Vec<Arc<propagation::Control>>,
}

impl std::fmt::Debug for WriteFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteFlow")
            .field("stage", &self.stage)
            .finish_non_exhaustive()
    }
}

impl WriteFlow {
    pub fn new(context: Arc<WriteContext>, changeset: Changeset, options: FlowOptions) -> Self {
        Self {
            context,
            changeset,
            resumes: options.resumes,
            retry: options.retry,
            stage: Stage::Checking,
            followed: Vec::new(),
        }
    }

    pub fn stage(&self) -> Stage {
        self.stage
    }

    pub fn changeset(&self) -> &Changeset {
        &self.changeset
    }

    /// What the preview shows at once.
    pub fn preview(&self) -> Preview {
        let warnings = pv::warnings(&self.changeset);
        Preview {
            lines: pv::lines(&self.changeset, None),
            summary: pv::summary(&self.changeset),
            warnings: (!warnings.is_empty()).then(|| warnings.join("\n")),
            banner: self.context.profile.read_only.then(read_only_text),
        }
    }

    /// The first effects, once the preview is built: the SIDs to name, if any, and the prior
    /// verification.
    pub fn start(&mut self) -> Vec<Effect> {
        let mut effects = Vec::new();
        let sids = pv::quoted_sids(&self.changeset);
        if !sids.is_empty() {
            effects.push(Effect::Run(Job::NameSids {
                context: self.context.clone(),
                changeset: self.changeset.clone(),
                sids,
            }));
        }
        effects.push(Effect::Run(Job::Check {
            context: self.context.clone(),
            changeset: self.changeset.clone(),
        }));
        effects
    }

    /// Where the propagations of the changeset being written are; None if it has none, or is
    /// not being written yet.
    pub fn progress(&self) -> Option<Progress> {
        (!self.followed.is_empty()).then(|| progress_of(&self.followed))
    }

    /// What `event` changes, and what the interface does of it.
    pub fn handle(&mut self, event: Event) -> Vec<Effect> {
        match event {
            // The SIDs stay as they are without their names.
            Event::Named(lines) => lines.map(Effect::Lines).into_iter().collect(),
            Event::Checked(check) => self.checked(check),
            Event::Apply => self.apply(),
            Event::Stop => {
                for id in propagations(&self.changeset) {
                    propagation::control(&id).stop();
                }
                vec![Effect::Stopping(tr(
                    "Stopping after the batch being written…",
                ))]
            }
            Event::Applied(result) => self.applied(*result),
            Event::Closed => {
                if self.stage == Stage::Done {
                    return Vec::new();
                }
                // Closed without applying: the caller learns it too.
                self.stage = Stage::Done;
                vec![Effect::Finished(None)]
            }
        }
    }

    fn checked(&mut self, check: Check) -> Vec<Effect> {
        if self.stage != Stage::Checking {
            return Vec::new();
        }
        let (state, problems, passed) = match check {
            Check::Impossible(state) => (state, None, false),
            Check::Problems { state, problems } => (state, Some(problems), false),
            Check::Passed(state) => (state, None, true),
        };
        let ready = passed && !self.context.profile.read_only;
        self.stage = if ready { Stage::Ready } else { Stage::Blocked };
        vec![Effect::Checked {
            state,
            problems,
            ready,
        }]
    }

    fn apply(&mut self) -> Vec<Effect> {
        if self.stage != Stage::Ready {
            return Vec::new();
        }
        self.stage = Stage::Applying;
        // The propagations of the changeset (ADR 0023 § 5) are followed while it is written:
        // a bar of progress, and « Stop », which ends them after the batch being written.
        self.followed = propagations(&self.changeset)
            .iter()
            .map(|id| propagation::control(id))
            .collect();
        vec![
            Effect::Applying {
                progress: (!self.followed.is_empty()).then(|| tr("Propagation about to start…")),
            },
            Effect::Run(Job::Apply {
                context: self.context.clone(),
                changeset: self.changeset.clone(),
                resumes: self.resumes.clone(),
                retry: self.retry.take(),
            }),
        ]
    }

    fn applied(&mut self, result: Result<Outcome, ApplyError>) -> Vec<Effect> {
        if self.stage != Stage::Applying {
            return Vec::new();
        }
        self.stage = Stage::Done;
        let mut effects = vec![Effect::Close];
        match &result {
            Err(ApplyError::Failure(failure)) => {
                let problem = errors::failure_problem(failure, &self.context.profile.domain);
                effects.push(Effect::Announce(Announcement::Failed(ErrorMessage::new(
                    tr("Change not applied"),
                    problem.message,
                    problem.detail,
                ))));
            }
            Err(ApplyError::Record(record)) => {
                effects.push(Effect::Announce(Announcement::Failed(ErrorMessage::new(
                    tr("Change not applied"),
                    record.message.clone(),
                    record.detail.clone(),
                ))));
            }
            Ok(outcome) => {
                effects.push(Effect::Announce(report_announcement(outcome)));
                effects.extend(
                    propagation_ends(&outcome.report)
                        .into_iter()
                        .map(Effect::Propagation),
                );
                // The window reads again what may have changed (table, tree).
                if outcome.report.issue != Issue::Refused {
                    effects.push(Effect::Reread(Box::new(outcome.report.clone())));
                }
            }
        }
        effects.push(Effect::Finished(result.ok().map(|o| Box::new(o.report))));
        effects
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::changes::{Applied, Change, Read};

    use super::*;

    fn context(read_only: bool) -> Arc<WriteContext> {
        let mut profile = Profile::new("lab.test");
        profile.read_only = read_only;
        // The connection opens at its first use and the journal is written at the first
        // application: neither happens here.
        Arc::new(WriteContext {
            connection: Arc::new(annuaire_core::source::pdc_connection(&profile)),
            journal: Arc::new(Journal::new(
                Some(std::env::temp_dir().join("calinda-write-flow-never-written.jsonl")),
                annuaire_core::journal::MAX_SIZE,
                annuaire_core::journal::ARCHIVES,
            )),
            profile,
        })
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

    fn changeset(operations: Vec<Operation>) -> Changeset {
        Changeset {
            operations,
            remarks: Vec::new(),
        }
    }

    fn report(issue: Issue, operations: Vec<Operation>, applied: usize) -> Report {
        let applied = operations
            .iter()
            .take(applied)
            .map(|operation| Applied {
                operation: operation.clone(),
                after: Some(Read {
                    dc: "dc1".into(),
                    usn: 5,
                }),
                before: None,
            })
            .collect();
        Report {
            id: "20261201-1".into(),
            timestamp: "2026-12-01T08:00:00Z".into(),
            domain: "lab.test".into(),
            dc: "dc1.lab.test".into(),
            user: "u:administrator".into(),
            changeset: changeset(operations),
            applied,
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

    fn propagation_op(backup: &str) -> Operation {
        Operation::propagate_inheritance("fs1.lab.test", "Commun", "Compta", false, backup, 12)
    }

    #[test]
    fn where_a_changeset_goes_first() {
        let one = changeset(vec![modification()]);
        let Route::NoDomain(error) = route(false, &one, false) else {
            panic!("no domain is open");
        };
        assert_eq!(error.title, "Cannot write");
        assert_eq!(error.text, "No domain is open.");
        // The missing domain is said before the empty changeset.
        assert!(matches!(
            route(false, &changeset(Vec::new()), false),
            Route::NoDomain(_)
        ));
        assert_eq!(
            route(true, &changeset(Vec::new()), false),
            Route::NoChange("No change.".into())
        );
        assert_eq!(route(true, &one, false), Route::Preview);
        assert_eq!(route(true, &one, true), Route::Preview);
    }

    #[test]
    fn preview_of_a_read_only_profile() {
        let flow = WriteFlow::new(
            context(true),
            changeset(vec![modification()]),
            FlowOptions::default(),
        );
        let preview = flow.preview();
        assert_eq!(preview.summary, "1 operation on 1 object(s).");
        assert_eq!(preview.lines.len(), 1);
        assert_eq!(preview.warnings, None);
        assert_eq!(
            preview.banner.as_deref(),
            Some("Read-only profile: no write possible. Edit the profile to write.")
        );
        let writable = WriteFlow::new(
            context(false),
            changeset(vec![modification()]),
            FlowOptions::default(),
        );
        assert_eq!(writable.preview().banner, None);
    }

    #[test]
    fn verification_in_words() {
        assert_eq!(
            check_text(&[], "dc1.lab.test"),
            Check::Passed("Check passed. Writing on dc1.lab.test.".into())
        );
        let problem = writer::Problem {
            index: 0,
            dn: "CN=a,DC=lab,DC=test".into(),
            kind: writer::ProblemKind::Missing,
            message: "the object no longer exists".into(),
        };
        let Check::Problems { state, problems } = check_text(std::slice::from_ref(&problem), "dc1")
        else {
            panic!("problems expected");
        };
        assert_eq!(
            state,
            "The check on dc1 found problems: nothing will be written."
        );
        assert_eq!(problems, pv::problem_text(&problem));
    }

    #[test]
    fn nominal_flow_until_the_application() {
        let mut flow = WriteFlow::new(
            context(false),
            changeset(vec![modification()]),
            FlowOptions {
                resumes: Some("20261130-7".into()),
                retry: None,
            },
        );
        // No SID quoted: the verification alone.
        let first = flow.start();
        assert!(matches!(first.as_slice(), [Effect::Run(Job::Check { .. })]));
        // « Apply » before the verification answered does nothing.
        assert!(flow.handle(Event::Apply).is_empty());
        let checked = flow.handle(Event::Checked(Check::Passed("ok".into())));
        assert!(matches!(
            checked.as_slice(),
            [Effect::Checked { state, problems: None, ready: true }] if state == "ok"
        ));
        assert_eq!(flow.stage(), Stage::Ready);
        assert!(flow.progress().is_none());
        let applying = flow.handle(Event::Apply);
        let [
            Effect::Applying { progress: None },
            Effect::Run(Job::Apply { resumes, .. }),
        ] = applying.as_slice()
        else {
            panic!("the application expected: {applying:?}");
        };
        assert_eq!(resumes.as_deref(), Some("20261130-7"));
        assert_eq!(flow.stage(), Stage::Applying);
        // A second « Apply » while writing is ignored.
        assert!(flow.handle(Event::Apply).is_empty());
        let outcome = Outcome {
            report: report(Issue::Applied, vec![modification()], 1),
            problems: Vec::new(),
        };
        let done = flow.handle(Event::Applied(Box::new(Ok(outcome))));
        let [
            Effect::Close,
            Effect::Announce(Announcement::Applied { text, undo }),
            Effect::Reread(read),
            Effect::Finished(Some(finished)),
        ] = done.as_slice()
        else {
            panic!("the end of an application expected: {done:?}");
        };
        assert_eq!(text, "Change applied (1 operation(s)).");
        let Some(Undo::Inverse { changeset, resumes }) = undo else {
            panic!("the inverse is offered");
        };
        assert_eq!(resumes, "20261201-1");
        assert_eq!(changeset.operations.len(), 1);
        assert_eq!(read.id, finished.id);
        assert_eq!(flow.stage(), Stage::Done);
        // The preview closes itself after: nobody is told twice.
        assert!(flow.handle(Event::Closed).is_empty());
    }

    #[test]
    fn what_blocks_the_application() {
        // Problems found.
        let mut flow = WriteFlow::new(
            context(false),
            changeset(vec![modification()]),
            FlowOptions::default(),
        );
        let effects = flow.handle(Event::Checked(Check::Problems {
            state: "state".into(),
            problems: "p1\np2".into(),
        }));
        assert!(matches!(
            effects.as_slice(),
            [Effect::Checked { problems: Some(p), ready: false, .. }] if p == "p1\np2"
        ));
        assert_eq!(flow.stage(), Stage::Blocked);
        assert!(flow.handle(Event::Apply).is_empty());
        // The DC did not answer.
        let mut flow = WriteFlow::new(
            context(false),
            changeset(vec![modification()]),
            FlowOptions::default(),
        );
        let effects = flow.handle(Event::Checked(Check::Impossible("no".into())));
        assert!(matches!(
            effects.as_slice(),
            [Effect::Checked {
                problems: None,
                ready: false,
                ..
            }]
        ));
        // Read-only profile: the verification passes, « Apply » stays out of reach.
        let mut flow = WriteFlow::new(
            context(true),
            changeset(vec![modification()]),
            FlowOptions::default(),
        );
        let effects = flow.handle(Event::Checked(Check::Passed("ok".into())));
        assert!(matches!(
            effects.as_slice(),
            [Effect::Checked { ready: false, .. }]
        ));
        assert!(flow.handle(Event::Apply).is_empty());
        // Closed without applying: the caller learns that nothing was tried, once.
        assert!(matches!(
            flow.handle(Event::Closed).as_slice(),
            [Effect::Finished(None)]
        ));
        assert!(flow.handle(Event::Closed).is_empty());
    }

    #[test]
    fn application_that_wrote_nothing() {
        let ready = || {
            let mut flow = WriteFlow::new(
                context(false),
                changeset(vec![modification()]),
                FlowOptions::default(),
            );
            flow.handle(Event::Checked(Check::Passed("ok".into())));
            let effects = flow.handle(Event::Apply);
            let job = effects.into_iter().find_map(|e| match e {
                Effect::Run(job) => Some(job),
                _ => None,
            });
            (flow, job.expect("the application"))
        };
        // The thread of the application lost: told as not applied.
        let (mut flow, job) = ready();
        let lost = job.lost().expect("an application lost is told");
        let effects = flow.handle(lost);
        let [
            Effect::Close,
            Effect::Announce(Announcement::Failed(error)),
            Effect::Finished(None),
        ] = effects.as_slice()
        else {
            panic!("an error expected: {effects:?}");
        };
        assert_eq!(error.title, "Change not applied");
        assert_eq!(error.text, "Change not applied");
        // The verification lost leaves the preview as it is.
        let mut other = WriteFlow::new(
            context(false),
            changeset(vec![modification()]),
            FlowOptions::default(),
        );
        assert!(other.start().iter().all(|e| match e {
            Effect::Run(job) => job.lost().is_none(),
            _ => true,
        }));
        // Refused by the verification of the writer: an error, and nothing is read again.
        let (mut flow, _) = ready();
        let outcome = Outcome {
            report: report(Issue::Refused, vec![modification()], 0),
            problems: Vec::new(),
        };
        let effects = flow.handle(Event::Applied(Box::new(Ok(outcome))));
        let [
            Effect::Close,
            Effect::Announce(Announcement::Failed(error)),
            Effect::Finished(Some(_)),
        ] = effects.as_slice()
        else {
            panic!("a refusal expected: {effects:?}");
        };
        assert_eq!(error.title, "Change refused, nothing was written");
    }

    #[test]
    fn titles_of_the_failures() {
        let title = |issue| {
            let outcome = Outcome {
                report: report(issue, vec![modification()], 0),
                problems: Vec::new(),
            };
            match report_announcement(&outcome) {
                Announcement::Failed(error) => error.title,
                Announcement::Applied { .. } => panic!("not applied"),
            }
        };
        assert_eq!(
            title(Issue::Cancelled),
            "Change undone, the directory is back to its previous state"
        );
        assert_eq!(title(Issue::Incomplete), "Incomplete change");
        assert_eq!(title(Issue::Interrupted), "Interrupted change");
        let mut failed = report(Issue::Cancelled, vec![modification()], 0);
        failed.error = Some(ErrorRecord {
            class: "LdapError".into(),
            message: "refused".into(),
            detail: "rc 50".into(),
        });
        let Announcement::Failed(error) = report_announcement(&Outcome {
            report: failed,
            problems: Vec::new(),
        }) else {
            panic!("not applied");
        };
        assert_eq!(error.detail, "rc 50");
    }

    #[test]
    fn propagations_followed_and_told() {
        let backup = "20261201080000-0a1b2c3d";
        let operations = vec![modification(), propagation_op(backup)];
        assert_eq!(propagations(&changeset(operations.clone())), [backup]);
        let mut flow = WriteFlow::new(
            context(false),
            changeset(operations.clone()),
            FlowOptions::default(),
        );
        flow.handle(Event::Checked(Check::Passed("ok".into())));
        let effects = flow.handle(Event::Apply);
        assert!(matches!(
            effects.first(),
            Some(Effect::Applying { progress: Some(text) }) if text == "Propagation about to start…"
        ));
        let progress = flow.progress().expect("a propagation is followed");
        assert_eq!(progress.fraction, None);
        assert_eq!(progress.text, "0 of 0 elements examined, 0 written");
        assert!(!progress.finished);
        let stopping = flow.handle(Event::Stop);
        assert!(matches!(
            stopping.as_slice(),
            [Effect::Stopping(text)] if text == "Stopping after the batch being written…"
        ));
        assert!(propagation::control(backup).stopping());
        // Applied: the counts in a notice, and the control forgotten.
        let ends = propagation_ends(&report(Issue::Applied, operations.clone(), 2));
        let [PropagationEnd::Written(text)] = ends.as_slice() else {
            panic!("a notice expected: {ends:?}");
        };
        assert_eq!(
            text,
            "0 elements written, 0 examined under \\\\fs1.lab.test\\Commun\\Compta."
        );
        assert!(!propagation::control(backup).stopping());
        // Not applied: nothing is told of the propagation.
        assert!(propagation_ends(&report(Issue::Cancelled, operations, 0)).is_empty());
        propagation::forget(backup);
    }

    #[test]
    fn refusals_in_words() {
        use propagation::Reason;
        assert_eq!(
            refusal_text(&Reason::Unlisted(0xC000_0022)),
            "its folder cannot be listed (NTSTATUS 0xC0000022)"
        );
        assert_eq!(
            refusal_text(&Reason::Refused(0xC000_005A)),
            "the server refused the owner: giving ownership to another account needs SeRestorePrivilege"
        );
        assert_eq!(
            refusal_text(&Reason::Refused(0xC000_0022)),
            "the server refused the write (NTSTATUS 0xC0000022)"
        );
        assert_eq!(
            refusal_text(&Reason::Changed),
            "changed since the propagation, left as it is"
        );
    }
}
