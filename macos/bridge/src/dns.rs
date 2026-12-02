// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The DNS window of a domain, in reading: its zones, the tree of the names of a zone, the
//! records of the name chosen, the filter of the names.
//!
//! **Where the state lives.** `annuaire_views::dns_state::DnsState` holds the trees as
//! `Rc<Branch>`: it is not `Send`, and the trees of a zone of thousands of names are too
//! big to copy at each question. So each window gets a thread of its own, named
//! `calinda dns <domain>`, which owns the `DnsState` from start to end. The object given to
//! Swift, [`DnsBrowser`], only sends commands to that thread and awaits their answers,
//! which are plain records (copies). The pages of a zone being read wake the same thread
//! up (the notifier of the flux puts a message in its queue), so the reading, the tree and
//! the answers never need a lock. The thread ends when the browser goes.
//!
//! Every question is `async`: the main thread of the interface never waits for the thread
//! of the window, which may be busy decoding a page or reading the zones on the DC.
//!
//! **Writes.** The gestures (`dns_state::actions`, in [`DnsActions`]) open the dialog of a
//! record ([`DnsBrowser::record_form`]) or build a deletion ([`DnsBrowser::deletion`]); both
//! end at the common gate (`dns_writes`). After a write, [`DnsBrowser::after_write`] reads
//! again on the DC of the writes the nodes it touched, rebuilds their zones and says which
//! name and which line to choose.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::rc::Rc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};
use std::time::SystemTime;

use annuaire_core::changes::{Report, parent_dn};
use annuaire_core::dns::{self as core_dns, Node, NodePages, Zone};
use annuaire_core::dns_write::Request;
use annuaire_core::source::DirectSource;
use annuaire_views::dns_form::RecordForm;
use annuaire_views::dns_state::{self as ds, DnsState, Situation};
use annuaire_views::dns_views::{self as dv, Branch, RecordLine};
use annuaire_views::errors;
use annuaire_views::i18n::tr;
use annuaire_views::write_flow::WriteContext;

use crate::blocking::lock;
use crate::dns_writes::{self, DnsProposed, DnsRecordForm};
use crate::domain::Domain;
use crate::error::BridgeError;
use crate::writes::WrittenReport;

// --- Records -------------------------------------------------------------------------------

/// The picture of a row of the tree (the interface chooses its symbol).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DnsIcon {
    Zone,
    /// A name without names below.
    Name,
    /// A name with names below.
    Folder,
    Tombstone,
    Unreadable,
}

impl DnsIcon {
    fn of(name: &str) -> Self {
        match name {
            dv::ZONE_ICON => Self::Zone,
            dv::FOLDER_ICON => Self::Folder,
            dv::TOMBSTONE_ICON => Self::Tombstone,
            dv::UNREADABLE_ICON => Self::Unreadable,
            _ => Self::Name,
        }
    }
}

/// A setting of a zone: its label and its value, both worded.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsSetting {
    pub name: String,
    pub value: String,
}

fn settings(zone: &Zone) -> Vec<DnsSetting> {
    dv::settings_lines(&zone.settings)
        .into_iter()
        .map(|(name, value)| DnsSetting { name, value })
        .collect()
}

/// A zone of the domain, as the tree and the inspector show it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsZone {
    /// The identity of the zone in every question.
    pub dn: String,
    pub name: String,
    /// The partition, or « root hints, … ».
    pub subtitle: String,
    pub accessible: String,
    pub reverse: bool,
    pub root_hints: bool,
    /// The settings on one line.
    pub settings_summary: String,
    pub settings: Vec<DnsSetting>,
    /// When the zone object last changed (`whenChanged`); empty if unknown.
    pub modified: String,
}

impl From<&Zone> for DnsZone {
    fn from(zone: &Zone) -> Self {
        Self {
            dn: zone.dn.clone(),
            name: zone.name.clone(),
            subtitle: dv::name_subtitle(zone, None),
            accessible: dv::name_accessible(zone, None),
            reverse: zone.reverse(),
            root_hints: zone.root_hints(),
            settings_summary: dv::settings_summary(&zone.settings),
            settings: settings(zone),
            modified: zone.modified.map(dv::format_time).unwrap_or_default(),
        }
    }
}

/// A name of the tree of a zone, below the zone itself.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsName {
    pub zone_dn: String,
    /// Labels from the zone down: the identity of the name in its zone.
    pub path: Vec<String>,
    /// The label shown in the tree.
    pub name: String,
    /// The full name, shown in the list of the filter.
    pub fqdn: String,
    /// « deleted (tombstone) », « unreadable with this account », or empty.
    pub subtitle: String,
    pub accessible: String,
    pub icon: DnsIcon,
    /// Names below: the row can be unfolded.
    pub expandable: bool,
}

fn name_of(zone: &Zone, branch: &Branch) -> DnsName {
    DnsName {
        zone_dn: zone.dn.clone(),
        path: branch.path.clone(),
        name: if branch.is_root() {
            zone.name.clone()
        } else {
            branch.name().to_owned()
        },
        fqdn: branch.fqdn(),
        subtitle: dv::name_subtitle(zone, Some(branch)),
        accessible: dv::name_accessible(zone, Some(branch)),
        icon: DnsIcon::of(branch.icon()),
        expandable: !branch.children.is_empty(),
    }
}

fn names_of(zone: &Zone, branches: &[Rc<Branch>]) -> Vec<DnsName> {
    branches.iter().map(|b| name_of(zone, b)).collect()
}

/// Which gestures of the writes are offered, and why not (`dns_state::actions`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsActions {
    pub add: bool,
    pub modify: bool,
    pub delete: bool,
    pub undo: bool,
    /// Why nothing, or not this record, can be changed; empty otherwise.
    pub notice: String,
}

impl From<ds::Actions> for DnsActions {
    fn from(a: ds::Actions) -> Self {
        Self {
            add: a.add,
            modify: a.modify,
            delete: a.delete,
            undo: a.undo,
            notice: a.notice.unwrap_or_default(),
        }
    }
}

/// A record of the name chosen, as the table shows it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsRecord {
    /// Rank in the table: the identity of the row.
    pub index: u32,
    pub rtype: String,
    pub data: String,
    /// « 3600 s (1 h) ».
    pub ttl: String,
    /// « static », or the date of the last refresh of a dynamic record.
    pub timestamp: String,
    pub remark: String,
    pub modifiable: bool,
    /// The gestures when this record is the one chosen.
    pub actions: DnsActions,
}

/// The page shown instead of the table for a name without records of its own.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsEmpty {
    pub title: String,
    pub description: String,
    pub icon: DnsIcon,
}

/// What the right side shows for the name chosen: its records, and of it alone.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsNameView {
    pub title: String,
    pub subtitle: String,
    /// What the table shows and what it does not (« 3 records at this name; 2 names
    /// below… »).
    pub summary: String,
    /// For the root of a zone: its settings on one line, and each of them.
    pub settings_summary: Option<String>,
    pub settings: Vec<DnsSetting>,
    pub records: Vec<DnsRecord>,
    pub empty: Option<DnsEmpty>,
    /// « Read on the controller on … ».
    pub freshness: String,
    /// The gestures while no record is chosen.
    pub actions: DnsActions,
}

/// What decides whether the window can write: the domain is still open (its connection of
/// the writes exists), and its profile.
#[derive(Debug, Clone, Copy)]
struct Writing {
    context: bool,
    read_only: bool,
}

/// The gestures for `branch` of `zone`, with `line` chosen.
fn actions_of(
    zone: &Zone,
    branch: &Branch,
    writing: Writing,
    line: Option<&RecordLine>,
) -> DnsActions {
    ds::actions(Situation {
        context: writing.context,
        read_only: writing.read_only,
        name_chosen: !zone.root_hints(),
        unreadable: branch.unreadable(),
        line,
    })
    .into()
}

fn view_of(state: &DnsState, zone: &Zone, branch: &Branch, writing: Writing) -> DnsNameView {
    let view = state.name_view(zone, branch);
    let records = view
        .lines
        .iter()
        .enumerate()
        .map(|(index, line)| DnsRecord {
            index: u32::try_from(index).unwrap_or(u32::MAX),
            rtype: line.rtype.clone(),
            data: line.data.clone(),
            ttl: line.ttl.clone(),
            timestamp: line.timestamp.clone(),
            remark: line.remark.clone(),
            modifiable: line.modifiable,
            actions: actions_of(zone, branch, writing, Some(line)),
        })
        .collect();
    DnsNameView {
        title: view.title,
        subtitle: view.subtitle,
        summary: view.summary,
        settings: if view.settings.is_some() {
            settings(zone)
        } else {
            Vec::new()
        },
        settings_summary: view.settings.map(|(summary, _)| summary),
        records,
        empty: view.empty.map(|(title, description, icon)| DnsEmpty {
            title,
            description,
            icon: DnsIcon::of(icon),
        }),
        freshness: view.freshness,
        actions: actions_of(zone, branch, writing, None),
    }
}

/// The name to choose after a write, and its line.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsChoice {
    pub zone_dn: String,
    /// The labels to unfold from the zone down; empty for the zone itself.
    pub path: Vec<String>,
    /// The rank of the line written among the records of the name, to choose it; None when
    /// it is not shown (gone into tombstone, so hidden).
    pub line: Option<u32>,
}

/// What a write changed in the window.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DnsWritten {
    /// The zones whose trees were built again: to ask again from their first level.
    pub zones: Vec<String>,
    pub choice: Option<DnsChoice>,
}

/// A step of the reading of a zone.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ZoneStep {
    /// Nodes received so far; for a zone read before, the names of its tree.
    pub received: u64,
    /// The names directly under the zone: the first ones while the zone is read (from
    /// `dns_state::FIRST_NAMES` nodes received), all of them at the end.
    pub names: Vec<DnsName>,
    /// The zone is read; `names` is its whole first level.
    pub complete: bool,
}

// --- An answer awaited from the thread of the window ------------------------------------

#[derive(Debug)]
struct Slot<T> {
    value: Option<T>,
    /// The thread dropped the reply without answering (it ended).
    closed: bool,
    waker: Option<Waker>,
}

/// The sending half of an answer; dropped unanswered, the awaiting side gets `None`.
#[derive(Debug)]
pub(crate) struct Reply<T>(Arc<Mutex<Slot<T>>>);

impl<T> Reply<T> {
    pub(crate) fn send(self, value: T) {
        let waker = {
            let mut slot = lock(&self.0);
            slot.value = Some(value);
            slot.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

impl<T> Drop for Reply<T> {
    fn drop(&mut self) {
        let waker = {
            let mut slot = lock(&self.0);
            slot.closed = true;
            slot.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// A reply and the future that awaits it.
pub(crate) fn promise<T: Send>() -> (Reply<T>, impl Future<Output = Option<T>> + Send) {
    let slot = Arc::new(Mutex::new(Slot {
        value: None,
        closed: false,
        waker: None,
    }));
    let reply = Reply(slot.clone());
    let future = std::future::poll_fn(move |context| {
        let mut slot = lock(&slot);
        if let Some(value) = slot.value.take() {
            Poll::Ready(Some(value))
        } else if slot.closed {
            Poll::Ready(None)
        } else {
            slot.waker = Some(context.waker().clone());
            Poll::Pending
        }
    });
    (reply, future)
}

// --- The reading of a zone, pulled by the interface ------------------------------------

#[derive(Debug, Default)]
struct ReadingState {
    steps: VecDeque<Result<ZoneStep, BridgeError>>,
    done: bool,
    cancelled: bool,
    waker: Option<Waker>,
}

/// The reading of a zone as one window follows it. Several readings may follow the same
/// zone (its row unfolded, its root chosen): the zone is read once.
#[derive(Debug, Default, uniffi::Object)]
pub struct ZoneReading(Mutex<ReadingState>);

impl ZoneReading {
    fn push(&self, step: Result<ZoneStep, BridgeError>, last: bool) {
        let waker = {
            let mut state = lock(&self.0);
            if state.cancelled || state.done {
                return;
            }
            state.steps.push_back(step);
            state.done = last;
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn cancelled(&self) -> bool {
        lock(&self.0).cancelled
    }
}

#[uniffi::export]
impl ZoneReading {
    /// The next step; `None` after the last one, or once cancelled. The first names come
    /// (once) while the zone is read, then the whole first level.
    pub async fn next(&self) -> Result<Option<ZoneStep>, BridgeError> {
        std::future::poll_fn(|context| {
            let mut state = lock(&self.0);
            if state.cancelled {
                return Poll::Ready(Ok(None));
            }
            match state.steps.pop_front() {
                Some(step) => Poll::Ready(step.map(Some)),
                None if state.done => Poll::Ready(Ok(None)),
                None => {
                    state.waker = Some(context.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }

    /// The interface no longer follows this reading; the zone goes on being read for the
    /// others, and is kept.
    pub fn cancel(&self) {
        let waker = {
            let mut state = lock(&self.0);
            state.cancelled = true;
            state.steps.clear();
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

// --- The thread of the window ----------------------------------------------------------

enum Message {
    /// The zones of the domain; `refresh` forgets what was read first.
    Zones {
        refresh: bool,
        reply: Reply<Result<Vec<DnsZone>, BridgeError>>,
    },
    Read {
        zone: String,
        reading: Arc<ZoneReading>,
    },
    /// Pages arrived for the zone being read (from the thread of the connection).
    Pages {
        zone: String,
    },
    Children {
        zone: String,
        path: Vec<String>,
        reply: Reply<Option<Vec<DnsName>>>,
    },
    View {
        zone: String,
        path: Vec<String>,
        reply: Reply<Option<DnsNameView>>,
    },
    Filter {
        zone: String,
        text: String,
        reply: Reply<Option<Vec<DnsName>>>,
    },
    Tombstones {
        shown: bool,
        reply: Reply<()>,
    },
    RecordForm {
        zone: String,
        path: Vec<String>,
        line: Option<u32>,
        reply: Reply<Option<Arc<DnsRecordForm>>>,
    },
    Deletion {
        zone: String,
        path: Vec<String>,
        line: u32,
        reply: Reply<Option<Vec<Request>>>,
    },
    AfterWrite {
        report: Arc<WrittenReport>,
        reply: Reply<Result<Option<DnsWritten>, BridgeError>>,
    },
    Quit,
}

/// A zone being read.
struct Loading {
    flux: NodePages,
    received: Vec<Node>,
    started: SystemTime,
    followers: Vec<Arc<ZoneReading>>,
    first_names_given: bool,
}

struct Worker {
    source: Arc<DirectSource>,
    domain: String,
    /// The domain open, for whether it still is.
    opened: Arc<Domain>,
    /// The connection to the DC of the writes, where the nodes written are read again.
    write: Arc<WriteContext>,
    state: DnsState,
    loadings: HashMap<String, Loading>,
    /// For the notifiers of the fluxes.
    sender: Sender<Message>,
}

impl Worker {
    fn run(mut self, receiver: &Receiver<Message>) {
        while let Ok(message) = receiver.recv() {
            match message {
                Message::Zones { refresh, reply } => reply.send(self.zones(refresh)),
                Message::Read { zone, reading } => self.read(&zone, reading),
                Message::Pages { zone } => self.pages(&zone),
                Message::Children { zone, path, reply } => {
                    reply.send(self.with_branch(&zone, &path, |zone, branch, _| {
                        names_of(zone, &branch.children)
                    }));
                }
                Message::View { zone, path, reply } => {
                    let writing = self.writing();
                    reply.send(self.with_branch(&zone, &path, |zone, branch, state| {
                        view_of(state, zone, branch, writing)
                    }));
                }
                Message::Filter { zone, text, reply } => {
                    reply.send(self.with_branch(&zone, &[], |zone, root, _| {
                        let root = Rc::new(root.clone());
                        names_of(zone, &dv::matching_names(&root, &text))
                    }));
                }
                Message::Tombstones { shown, reply } => {
                    self.state.set_tombstones(shown);
                    reply.send(());
                }
                Message::RecordForm {
                    zone,
                    path,
                    line,
                    reply,
                } => reply.send(self.record_form(&zone, &path, line)),
                Message::Deletion {
                    zone,
                    path,
                    line,
                    reply,
                } => reply.send(self.deletion(&zone, &path, line)),
                Message::AfterWrite { report, reply } => {
                    reply.send(self.after_write(&report.report));
                }
                Message::Quit => break,
            }
        }
        self.stop();
    }

    fn zone(&self, dn: &str) -> Option<Zone> {
        self.state.zones().iter().find(|z| z.dn == dn).cloned()
    }

    fn writing(&self) -> Writing {
        Writing {
            context: self.opened.is_open(),
            read_only: self.write.profile.read_only,
        }
    }

    /// The line at `rank` of the name at `path` (None: no line), with the zone, the relative
    /// name and the gestures offered (`dns_state::actions`).
    fn chosen_line(
        &mut self,
        zone: &str,
        path: &[String],
        rank: Option<u32>,
    ) -> Option<(Zone, String, Option<RecordLine>, DnsActions)> {
        let writing = self.writing();
        self.with_branch(zone, path, |zone, branch, state| {
            let line = match rank {
                Some(rank) => Some(
                    state
                        .name_view(zone, branch)
                        .lines
                        .into_iter()
                        .nth(rank as usize)?,
                ),
                None => None,
            };
            let actions = actions_of(zone, branch, writing, line.as_ref());
            Some((zone.clone(), branch.relative(), line, actions))
        })
        .flatten()
    }

    /// The dialog of an addition at the name at `path` (`line` None), or of the modification
    /// of its line `line`; None if the gesture is not offered there.
    fn record_form(
        &mut self,
        zone: &str,
        path: &[String],
        line: Option<u32>,
    ) -> Option<Arc<DnsRecordForm>> {
        let (zone, name, line, actions) = self.chosen_line(zone, path, line)?;
        let value = match line {
            Some(line) if actions.modify => Some(line.value),
            Some(_) => return None,
            None if actions.add => None,
            None => return None,
        };
        let form = RecordForm::new(&zone, self.state.zones().to_vec(), value);
        Some(DnsRecordForm::new(form, name, self.write.clone()))
    }

    /// The deletion of the line `line` of the name at `path`; None if not offered.
    fn deletion(&mut self, zone: &str, path: &[String], line: u32) -> Option<Vec<Request>> {
        let (zone, name, line, actions) = self.chosen_line(zone, path, Some(line))?;
        let line = line.filter(|_| actions.delete)?;
        Some(ds::deletion(zone, name, &line))
    }

    /// Reads again on the DC of the writes the nodes `report` touched (blocking, on this
    /// thread: the questions wait for it), then rebuilds their zones (`apres_ecriture`).
    fn after_write(&mut self, report: &Report) -> Result<Option<DnsWritten>, BridgeError> {
        let dns = self.state.after_write(report);
        if dns.is_empty() {
            return Ok(None);
        }
        let read = core_dns::reread_nodes(&self.write.connection, &dns)
            .map_err(|f| BridgeError::from(errors::failure_problem(&f, &self.domain)))?;
        let parents: Vec<String> = read
            .iter()
            .filter_map(|(dn, _)| parent_dn(dn).ok().map(|zone| ds::key(&zone)))
            .collect();
        self.state.reread(read);
        let zones = self
            .state
            .zones()
            .iter()
            .filter(|z| parents.contains(&ds::key(&z.dn)) && self.state.loaded(z))
            .map(|z| z.dn.clone())
            .collect();
        let choice = self.state.take_choice().and_then(|(zone_key, path)| {
            let zone = self
                .state
                .zones()
                .iter()
                .find(|z| ds::key(&z.dn) == zone_key)?
                .clone();
            let line = self
                .with_branch(&zone.dn, &path, |zone, branch, state| {
                    state.written_line(&state.name_view(zone, branch).lines)
                })
                .flatten()
                .and_then(|i| u32::try_from(i).ok());
            Some(DnsChoice {
                zone_dn: zone.dn,
                path,
                line,
            })
        });
        Ok(Some(DnsWritten { zones, choice }))
    }

    /// The readings in progress end; those who follow them get nothing more.
    fn stop(&mut self) {
        for (_, loading) in self.loadings.drain() {
            loading.flux.cancel();
            for follower in loading.followers {
                follower.cancel();
            }
        }
    }

    fn zones(&mut self, refresh: bool) -> Result<Vec<DnsZone>, BridgeError> {
        if refresh {
            self.stop();
            self.state.forget();
        }
        if refresh || self.state.zones().is_empty() {
            let zones = self
                .source
                .dns_zones()
                .map_err(|f| BridgeError::from(errors::failure_problem(&f, &self.domain)))?;
            self.state.set_zones(zones);
        }
        Ok(self.state.zones().iter().map(DnsZone::from).collect())
    }

    /// Answers about the name at `path` of a zone read; None while the zone is not.
    fn with_branch<T>(
        &mut self,
        zone: &str,
        path: &[String],
        answer: impl FnOnce(&Zone, &Branch, &DnsState) -> T,
    ) -> Option<T> {
        let zone = self.zone(zone)?;
        if !self.state.loaded(&zone) {
            return None;
        }
        let root = self.state.branch(&zone);
        let branch = dv::find(&root, path)?;
        Some(answer(&zone, &branch, &self.state))
    }

    fn final_step(&mut self, zone: &Zone) -> ZoneStep {
        let root = self.state.branch(zone);
        ZoneStep {
            received: u64::try_from(root.descendants()).unwrap_or(u64::MAX),
            names: names_of(zone, &root.children),
            complete: true,
        }
    }

    fn read(&mut self, dn: &str, reading: Arc<ZoneReading>) {
        let Some(zone) = self.zone(dn) else {
            reading.push(
                Err(BridgeError::message(
                    format!("unknown zone {dn}"),
                    String::new(),
                )),
                true,
            );
            return;
        };
        if self.state.loaded(&zone) {
            let step = self.final_step(&zone);
            reading.push(Ok(step), true);
            return;
        }
        if let Some(loading) = self.loadings.get_mut(dn) {
            loading.followers.push(reading);
            return;
        }
        let sender = self.sender.clone();
        let wake = zone.dn.clone();
        let flux = self.source.dns_nodes(
            &zone,
            Box::new(move || {
                let _ = sender.send(Message::Pages { zone: wake.clone() });
            }),
        );
        self.loadings.insert(
            zone.dn.clone(),
            Loading {
                flux,
                received: Vec::new(),
                started: SystemTime::now(),
                followers: vec![reading],
                first_names_given: false,
            },
        );
    }

    /// Takes the pages arrived for the zone: the first names once there are enough, the
    /// tree at the end (`_charger_zone` and `_deplier` of the GTK window).
    fn pages(&mut self, dn: &str) {
        let Some(zone) = self.zone(dn) else { return };
        let Some(loading) = self.loadings.get_mut(dn) else {
            return;
        };
        loading.followers.retain(|f| !f.cancelled());
        let pages = match loading.flux.available() {
            Ok(pages) => pages,
            Err(error) => {
                let problem = BridgeError::from(errors::search_problem(&error, &self.domain));
                if let Some(loading) = self.loadings.remove(dn) {
                    for follower in loading.followers {
                        follower.push(Err(problem.clone()), true);
                    }
                }
                return;
            }
        };
        for page in pages {
            loading.received.extend(
                page.iter()
                    .map(|e| core_dns::node_from_entry(e, &zone.name)),
            );
        }
        if !loading.flux.finished() {
            if !loading.first_names_given && loading.received.len() >= ds::FIRST_NAMES {
                loading.first_names_given = true;
                let first = self.state.first_names(&zone, &loading.received);
                let step = ZoneStep {
                    received: loading.received.len() as u64,
                    names: names_of(&zone, &first),
                    complete: false,
                };
                for follower in &loading.followers {
                    follower.push(Ok(step.clone()), false);
                }
            }
            return;
        }
        let Some(loading) = self.loadings.remove(dn) else {
            return;
        };
        self.state
            .zone_read(&zone, &loading.received, loading.started);
        let mut step = self.final_step(&zone);
        step.received = loading.received.len() as u64;
        for follower in loading.followers {
            follower.push(Ok(step.clone()), true);
        }
    }
}

// --- The object of the interface -------------------------------------------------------

/// The DNS window of an open domain (see the head of this file). Made from the domain;
/// several windows can browse the same domain, each with its own thread.
#[derive(Debug, uniffi::Object)]
pub struct DnsBrowser {
    sender: Sender<Message>,
    write: Arc<WriteContext>,
}

impl std::fmt::Debug for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Zones { .. } => "Zones",
            Self::Read { .. } => "Read",
            Self::Pages { .. } => "Pages",
            Self::Children { .. } => "Children",
            Self::View { .. } => "View",
            Self::Filter { .. } => "Filter",
            Self::Tombstones { .. } => "Tombstones",
            Self::RecordForm { .. } => "RecordForm",
            Self::Deletion { .. } => "Deletion",
            Self::AfterWrite { .. } => "AfterWrite",
            Self::Quit => "Quit",
        })
    }
}

impl Drop for DnsBrowser {
    fn drop(&mut self) {
        let _ = self.sender.send(Message::Quit);
    }
}

/// The thread of the window is gone (it panicked): said as an error of the bridge.
fn gone() -> BridgeError {
    BridgeError::message("the DNS window stopped".to_owned(), String::new())
}

impl DnsBrowser {
    async fn ask<T: Send>(&self, message: impl FnOnce(Reply<T>) -> Message) -> Option<T> {
        let (reply, answer) = promise();
        if self.sender.send(message(reply)).is_err() {
            return None;
        }
        answer.await
    }
}

#[uniffi::export]
impl DnsBrowser {
    #[uniffi::constructor]
    pub fn new(domain: Arc<Domain>) -> Arc<Self> {
        let source = domain.source();
        let write = domain.write.clone();
        let (sender, receiver) = mpsc::channel();
        let theirs = sender.clone();
        let name = source.profile().domain.clone();
        let theirs_write = write.clone();
        std::thread::Builder::new()
            .name(format!("calinda dns {name}"))
            .spawn(move || {
                // Made here: the state never leaves this thread.
                let worker = Worker {
                    source,
                    domain: name,
                    opened: domain,
                    write: theirs_write,
                    state: DnsState::default(),
                    loadings: HashMap::new(),
                    sender: theirs,
                };
                worker.run(&receiver);
            })
            .expect("thread of the DNS window");
        Arc::new(Self { sender, write })
    }

    /// The zones of the domain, read on the DC the first time (place, then name, the root
    /// hints last). Empty: the directory has no DNS zone (« No DNS zone in the
    /// directory »).
    pub async fn zones(&self) -> Result<Vec<DnsZone>, BridgeError> {
        self.ask(|reply| Message::Zones {
            refresh: false,
            reply,
        })
        .await
        .unwrap_or_else(|| Err(gone()))
    }

    /// « Refresh »: the zones read again, the names of every zone forgotten.
    pub async fn refresh(&self) -> Result<Vec<DnsZone>, BridgeError> {
        self.ask(|reply| Message::Zones {
            refresh: true,
            reply,
        })
        .await
        .unwrap_or_else(|| Err(gone()))
    }

    /// Follows the reading of a zone, started now if it is not read nor being read.
    pub fn read_zone(&self, zone_dn: String) -> Arc<ZoneReading> {
        let reading = Arc::new(ZoneReading::default());
        let message = Message::Read {
            zone: zone_dn,
            reading: reading.clone(),
        };
        if self.sender.send(message).is_err() {
            reading.push(Err(gone()), true);
        }
        reading
    }

    /// The names directly under the name at `path` of a zone read; None while the zone is
    /// not read, or if the name is no longer there.
    pub async fn children(&self, zone_dn: String, path: Vec<String>) -> Option<Vec<DnsName>> {
        self.ask(|reply| Message::Children {
            zone: zone_dn,
            path,
            reply,
        })
        .await
        .flatten()
    }

    /// What the right side shows for the name at `path` (empty: the zone itself).
    pub async fn name_view(&self, zone_dn: String, path: Vec<String>) -> Option<DnsNameView> {
        self.ask(|reply| Message::View {
            zone: zone_dn,
            path,
            reply,
        })
        .await
        .flatten()
    }

    /// The names of a zone read that the filter keeps (`dns_views::matching_names`).
    pub async fn filter(&self, zone_dn: String, text: String) -> Option<Vec<DnsName>> {
        self.ask(|reply| Message::Filter {
            zone: zone_dn,
            text,
            reply,
        })
        .await
        .flatten()
    }

    /// The names in tombstone shown or hidden: the trees of the zones read are built again,
    /// to ask again from their first level.
    pub async fn set_tombstones(&self, shown: bool) {
        self.ask(|reply| Message::Tombstones { shown, reply }).await;
    }

    /// « New record » at the name at `path` (`line` None), or « Edit » of its record at
    /// rank `line`: the dialog; None if the gesture is not offered there.
    pub async fn record_form(
        &self,
        zone_dn: String,
        path: Vec<String>,
        line: Option<u32>,
    ) -> Option<Arc<DnsRecordForm>> {
        self.ask(|reply| Message::RecordForm {
            zone: zone_dn,
            path,
            line,
            reply,
        })
        .await
        .flatten()
    }

    /// « Delete » of the record at rank `line` of the name at `path`: built on the DC of the
    /// writes, for the preview (which is the confirmation).
    pub async fn deletion(&self, zone_dn: String, path: Vec<String>, line: u32) -> DnsProposed {
        let requests = self
            .ask(|reply| Message::Deletion {
                zone: zone_dn,
                path,
                line,
                reply,
            })
            .await
            .flatten();
        let Some(requests) = requests else {
            return DnsProposed::Nothing;
        };
        dns_writes::propose(self.write.clone(), requests, tr("Cannot delete"), false).await
    }

    /// After a write in the domain: the nodes it touched read again on the DC of the writes;
    /// None if it touched no DNS node. The error says why they could not be read (« Cannot
    /// read again after writing »).
    pub async fn after_write(
        &self,
        report: Arc<WrittenReport>,
    ) -> Result<Option<DnsWritten>, BridgeError> {
        self.ask(|reply| Message::AfterWrite { report, reply })
            .await
            .unwrap_or_else(|| Err(gone()))
    }
}

#[cfg(test)]
mod tests {
    use annuaire_codecs::dns_property::ZoneSettings;
    use annuaire_codecs::dns_record::{self, Record, RecordData};
    use annuaire_core::dns::{Partition, node_dn};

    use super::*;
    use crate::blocking::tests::wait;

    const ZONE_DN: &str = "DC=lab.test,CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=test";
    const READ_ONLY: Writing = Writing {
        context: true,
        read_only: true,
    };
    const WRITABLE: Writing = Writing {
        context: true,
        read_only: false,
    };

    fn zone() -> Zone {
        Zone {
            name: "lab.test".into(),
            dn: ZONE_DN.into(),
            partition: Partition::Domain,
            settings: ZoneSettings::default(),
            modified: None,
        }
    }

    fn node(name: &str, values: Vec<Vec<u8>>) -> Node {
        Node {
            dn: node_dn(ZONE_DN, name),
            name: name.into(),
            zone: "lab.test".into(),
            values,
            tombstone: false,
            modified: None,
            unreadable: false,
        }
    }

    fn a(address: &str) -> Vec<u8> {
        Record::new(dns_record::A, RecordData::Address(address.parse().unwrap()))
            .encode()
            .unwrap()
    }

    fn read_state() -> DnsState {
        let mut state = DnsState::default();
        state.set_zones(vec![zone()]);
        let nodes = [
            node("@", vec![a("192.0.2.1")]),
            node("_ldap._tcp.dc._msdcs", Vec::new()),
            node("poste", vec![a("192.0.2.7")]),
        ];
        state.zone_read(&zone(), &nodes, SystemTime::UNIX_EPOCH);
        state
    }

    #[test]
    fn records_of_the_tree_and_of_a_name() {
        let mut state = read_state();
        let zone = zone();
        let root = state.branch(&zone);
        let names = names_of(&zone, &root.children);
        assert_eq!(
            names.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
            ["_msdcs", "poste"]
        );
        assert_eq!(names[0].icon, DnsIcon::Folder);
        assert!(names[0].expandable && !names[1].expandable);
        assert_eq!(names[1].fqdn, "poste.lab.test");
        assert_eq!(names[1].path, ["poste"]);
        assert_eq!(names[1].icon, DnsIcon::Name);

        let root_name = name_of(&zone, &root);
        assert_eq!(root_name.name, "lab.test");
        assert_eq!(root_name.icon, DnsIcon::Zone);
        assert_eq!(root_name.subtitle, "DomainDnsZones");

        let view = view_of(&state, &zone, &root, READ_ONLY);
        assert_eq!(view.title, "lab.test");
        assert!(view.settings_summary.is_some() && !view.settings.is_empty());
        assert_eq!(view.records.len(), 1);
        assert_eq!(view.records[0].rtype, "A");
        assert!(view.empty.is_none());
        // A read-only profile: nothing offered, and the reason given.
        assert!(!view.actions.add && !view.records[0].actions.modify);
        assert_eq!(
            view.actions.notice,
            "Read-only profile: no change possible."
        );

        let poste = dv::find(&root, &["POSTE".to_owned()]).unwrap();
        let writable = view_of(&state, &zone, &poste, WRITABLE);
        assert!(writable.settings_summary.is_none() && writable.settings.is_empty());
        assert!(writable.actions.add && !writable.actions.modify);
        assert!(writable.records[0].actions.modify && writable.records[0].actions.delete);
        assert!(writable.actions.notice.is_empty());

        // An intermediate name: no record, the page that says why.
        let msdcs = dv::find(&root, &["_msdcs".to_owned()]).unwrap();
        let empty = view_of(&state, &zone, &msdcs, READ_ONLY).empty.unwrap();
        // The domain closed: nothing offered either, and that is said.
        let closed = Writing {
            context: false,
            read_only: false,
        };
        let gone = view_of(&state, &zone, &poste, closed);
        assert!(!gone.actions.add && !gone.records[0].actions.delete);
        assert_eq!(gone.actions.notice, "No domain open to write to.");
        assert_eq!(empty.title, "No record at this name");
    }

    #[test]
    fn zone_record() {
        let record = DnsZone::from(&zone());
        assert_eq!(record.accessible, "lab.test, DomainDnsZones");
        assert!(!record.reverse && !record.root_hints);
        assert_eq!(record.settings.len(), 3);
        assert!(record.modified.is_empty());
    }

    #[test]
    fn an_answer_or_its_absence() {
        let (reply, answer) = promise();
        std::thread::spawn(move || reply.send(7));
        assert_eq!(wait(answer), Some(7));
        let (reply, answer) = promise::<u8>();
        std::thread::spawn(move || drop(reply));
        assert_eq!(wait(answer), None);
    }

    #[test]
    fn a_reading_gives_its_steps_then_ends() {
        let reading = Arc::new(ZoneReading::default());
        let step = ZoneStep {
            received: 1,
            names: Vec::new(),
            complete: false,
        };
        let theirs = reading.clone();
        let last = ZoneStep {
            complete: true,
            ..step.clone()
        };
        let sent = last.clone();
        std::thread::spawn(move || {
            theirs.push(Ok(step), false);
            theirs.push(Ok(sent), true);
            // After the last step, nothing more is taken.
            theirs.push(Err(gone()), true);
        });
        assert!(!wait(reading.next()).unwrap().unwrap().complete);
        assert_eq!(wait(reading.next()).unwrap(), Some(last));
        assert_eq!(wait(reading.next()).unwrap(), None);
        // A cancelled reading ends at once.
        let cancelled = ZoneReading::default();
        cancelled.cancel();
        assert_eq!(wait(cancelled.next()).unwrap(), None);
    }
}
