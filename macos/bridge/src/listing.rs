// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! A list of objects being read: the content of a container or the result of a search.
//!
//! The core produces pages on the thread of the connection (`ObjectFlux`); its notifier only
//! wakes the future of `Listing::next` up. The interface awaits `next` in a loop and gets
//! *updates*: the rows that arrived, already worded by `annuaire-views`, and the order in
//! which to show every row received so far. The sort is the one of `annuaire-views`
//! (`SortOrder`): the interface asks for a column, it never compares rows itself.
//!
//! Nothing here runs on the main thread of the interface: `next` is polled on the executor
//! of the caller (the cooperative pool of Swift), where the rows are made and sorted.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use annuaire_core::source::{Item, Notifier, ObjectFlux};
use annuaire_views::errors;
use annuaire_views::views::{self, RowView, SortKey, SortOrder};

use crate::blocking::lock;
use crate::error::BridgeError;

/// What an object is, for the picture the interface gives it (its own symbols).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Icon {
    User,
    Computer,
    Group,
    Folder,
    Contact,
    Domain,
    DomainController,
    Unreadable,
    Other,
}

impl Icon {
    /// From the icon name that `annuaire-views` chooses for GTK.
    pub(crate) fn of(name: &str) -> Self {
        match name {
            "avatar-default-symbolic" => Self::User,
            "computer-symbolic" => Self::Computer,
            views::GROUP_ICON => Self::Group,
            "folder-symbolic" => Self::Folder,
            "x-office-address-book-symbolic" => Self::Contact,
            views::DOMAIN_ICON => Self::Domain,
            views::DC_ICON => Self::DomainController,
            views::UNREADABLE_ICON => Self::Unreadable,
            _ => Self::Other,
        }
    }
}

/// A row of the table, as shown: every text comes from `annuaire-views`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Row {
    /// Rank of arrival in the listing: the identity of the row, and what `Update::order`
    /// refers to.
    pub index: u32,
    pub dn: String,
    pub icon: Icon,
    pub name: String,
    pub kind: String,
    /// The kind as the core names it (`utilisateur`, `ou`…), not shown: what the
    /// actions on a selection are decided from (`Domain::allowed_actions`).
    pub kind_name: String,
    pub location: String,
    pub identifier: String,
    pub description_text: String,
    pub mail: String,
    pub state: String,
    pub activity: String,
    pub modified: String,
}

impl Row {
    fn from_view(index: u32, view: &RowView) -> Self {
        Self {
            index,
            dn: view.dn.clone(),
            icon: Icon::of(&view.icon),
            name: view.name.clone(),
            kind: view.kind_label.clone(),
            kind_name: view.kind.clone(),
            location: view.location(),
            identifier: view.id.clone(),
            description_text: view.description.clone(),
            mail: view.mail.clone(),
            state: view.state.clone(),
            activity: view.activity_text(),
            modified: view.modified_text(),
        }
    }
}

/// A column of the table that can order it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Column {
    Name,
    Kind,
    Location,
    Identifier,
    Description,
    Mail,
    State,
    Activity,
    Modified,
}

impl Column {
    /// The name of the column for `annuaire_views::views::SortOrder`.
    fn key(self) -> &'static str {
        match self {
            Self::Name => "nom",
            Self::Kind => "type",
            Self::Location => "emplacement",
            Self::Identifier => "identifiant",
            Self::Description => "description",
            Self::Mail => "courriel",
            Self::State => "etat",
            Self::Activity => "activite",
            Self::Modified => "modifie",
        }
    }
}

/// What changed in a listing since the previous update.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Update {
    /// The rows that arrived, in the order of arrival (`Row::index` goes on from the
    /// previous update).
    pub rows: Vec<Row>,
    /// Every row received so far, by `Row::index`, in the order to show.
    pub order: Vec<u32>,
    pub total: u64,
    /// False once the last row is given.
    pub loading: bool,
    /// The status bar: « 20 012 objects », « …, loading… ».
    pub status: String,
}

/// The waker of the future that waits for the listing, fired by the notifier of the flux.
#[derive(Debug, Default)]
struct Wakeup(Mutex<Option<Waker>>);

impl Wakeup {
    fn set(&self, waker: &Waker) {
        let mut slot = lock(&self.0);
        if !slot.as_ref().is_some_and(|w| w.will_wake(waker)) {
            *slot = Some(waker.clone());
        }
    }

    fn fire(&self) {
        let waker = lock(&self.0).take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[derive(Debug)]
struct State {
    /// Objects received from the flux, not yet given to the interface.
    waiting: VecDeque<Item>,
    /// The rows given, by index.
    views: Vec<RowView>,
    /// Their sort keys under `order`, by index.
    keys: Vec<SortKey>,
    /// Indexes in the order shown.
    display: Vec<u32>,
    order: SortOrder,
    /// The order the interface asked for, until it is applied.
    wanted: Option<SortOrder>,
    /// The last update of the reading was given (or its error).
    done: bool,
    failed: bool,
    cancelled: bool,
}

impl State {
    /// Indexes sorted by their keys; a tie keeps the order of arrival.
    fn sort(&self, indexes: &mut [u32]) {
        let key = |i: &u32| self.keys.get(*i as usize);
        indexes.sort_by(|a, b| match (key(a), key(b)) {
            (Some(x), Some(y)) => self.order.compare(x, y),
            _ => std::cmp::Ordering::Equal,
        });
    }

    /// Takes the new rows in: their keys, and their place in the order shown (one merge of
    /// two sorted lists, where rows already shown stay before new ones on a tie).
    fn add(&mut self, items: &[Item]) -> Vec<Row> {
        let first = self.views.len();
        let mut rows = Vec::with_capacity(items.len());
        for item in items {
            let view = views::row_from_item(item);
            let index = u32::try_from(self.views.len()).unwrap_or(u32::MAX);
            rows.push(Row::from_view(index, &view));
            self.keys.push(self.order.key(&view));
            self.views.push(view);
        }
        let last = u32::try_from(self.views.len()).unwrap_or(u32::MAX);
        let mut new: Vec<u32> = (u32::try_from(first).unwrap_or(u32::MAX)..last).collect();
        self.sort(&mut new);
        let old = std::mem::take(&mut self.display);
        let mut merged = Vec::with_capacity(old.len() + new.len());
        let (mut olds, mut news) = (old.into_iter().peekable(), new.into_iter().peekable());
        loop {
            let take_new = match (olds.peek(), news.peek()) {
                (Some(o), Some(n)) => {
                    match (self.keys.get(*o as usize), self.keys.get(*n as usize)) {
                        (Some(x), Some(y)) => self.order.compare(y, x) == std::cmp::Ordering::Less,
                        _ => false,
                    }
                }
                (None, Some(_)) => true,
                (Some(_), None) => false,
                (None, None) => break,
            };
            merged.extend(if take_new { news.next() } else { olds.next() });
        }
        self.display = merged;
        rows
    }

    /// Applies the order asked for, if it differs; true if the order shown changed.
    fn reorder(&mut self) -> bool {
        let Some(order) = self.wanted.take().filter(|o| *o != self.order) else {
            return false;
        };
        self.keys = self.views.iter().map(|view| order.key(view)).collect();
        self.order = order;
        let mut display: Vec<u32> =
            (0..u32::try_from(self.views.len()).unwrap_or(u32::MAX)).collect();
        self.sort(&mut display);
        self.display = display;
        true
    }

    fn update(&self, rows: Vec<Row>) -> Update {
        let total = self.views.len() as u64;
        let loading = !self.done;
        Update {
            rows,
            order: self.display.clone(),
            total,
            loading,
            status: views::describe_count(total, total, loading),
        }
    }
}

/// A reading in progress, then the rows read, for as long as the interface shows them.
#[derive(Debug, uniffi::Object)]
pub struct Listing {
    flux: ObjectFlux,
    wakeup: Arc<Wakeup>,
    /// For the messages of the errors.
    domain: String,
    /// Most rows given by one update.
    batch: usize,
    state: Mutex<State>,
}

impl Listing {
    /// Starts the reading with `open(notifier)`. `batch`: most rows per update; 0 for the
    /// page of the core as it comes.
    pub(crate) fn start(
        domain: &str,
        batch: u32,
        open: impl FnOnce(Notifier) -> ObjectFlux,
    ) -> Arc<Self> {
        let wakeup = Arc::new(Wakeup::default());
        let relay = wakeup.clone();
        let flux = open(Box::new(move || relay.fire()));
        Arc::new(Self {
            flux,
            wakeup,
            domain: domain.to_owned(),
            batch: if batch == 0 {
                usize::MAX
            } else {
                batch as usize
            },
            state: Mutex::new(State {
                waiting: VecDeque::new(),
                views: Vec::new(),
                keys: Vec::new(),
                display: Vec::new(),
                order: SortOrder::default(),
                wanted: None,
                done: false,
                failed: false,
                cancelled: false,
            }),
        })
    }

    fn poll(&self, context: &mut Context<'_>) -> Poll<Result<Option<Update>, BridgeError>> {
        // Before looking at the flux: a page that arrives meanwhile wakes this waker.
        self.wakeup.set(context.waker());
        let mut state = lock(&self.state);
        if state.cancelled || state.failed {
            return Poll::Ready(Ok(None));
        }
        let reordered = state.reorder();
        let fail = |state: &mut State, error: &annuaire_core::search::SearchError| {
            state.done = true;
            state.failed = true;
            Poll::Ready(Err(errors::search_problem(error, &self.domain).into()))
        };
        loop {
            if !state.waiting.is_empty() {
                let count = state.waiting.len().min(self.batch);
                let items: Vec<Item> = state.waiting.drain(..count).collect();
                let rows = state.add(&items);
                return Poll::Ready(Ok(Some(state.update(rows))));
            }
            if state.done {
                break;
            }
            match self.flux.available() {
                Ok(pages) if !pages.is_empty() => {
                    state.waiting.extend(pages.into_iter().flatten());
                    continue;
                }
                Ok(_) => {}
                Err(error) => return fail(&mut state, &error),
            }
            if !self.flux.finished() {
                break;
            }
            // Finished since the last look: what remains is a last page, or the error.
            match self.flux.available() {
                Ok(pages) => state.waiting.extend(pages.into_iter().flatten()),
                Err(error) => return fail(&mut state, &error),
            }
            if state.waiting.is_empty() {
                state.done = true;
                return Poll::Ready(Ok(Some(state.update(Vec::new()))));
            }
        }
        if reordered {
            return Poll::Ready(Ok(Some(state.update(Vec::new()))));
        }
        Poll::Pending
    }
}

#[uniffi::export]
impl Listing {
    /// The next update: rows that arrived, the end of the reading, or a new order after
    /// `set_order`. It waits as long as nothing changes, also after the reading ended (the
    /// order can still change). None once the listing is cancelled, or after its error.
    /// One caller at a time.
    pub async fn next(&self) -> Result<Option<Update>, BridgeError> {
        std::future::poll_fn(|context| self.poll(context)).await
    }

    /// Asks for another order; the next update carries it.
    pub fn set_order(&self, column: Column, descending: bool) {
        lock(&self.state).wanted = Some(SortOrder {
            column: column.key().into(),
            descending,
        });
        self.wakeup.fire();
    }

    /// Stops the reading (the cursor of the search is freed on the DC) and ends `next`.
    pub fn cancel(&self) {
        lock(&self.state).cancelled = true;
        self.flux.cancel();
        self.wakeup.fire();
    }
}

impl Drop for Listing {
    /// A listing the interface let go of without cancelling it does not keep reading.
    fn drop(&mut self) {
        self.flux.cancel();
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::search::SearchError;
    use annuaire_core::session::Entry;
    use annuaire_core::source::CAPACITY;

    use super::*;
    use crate::blocking::tests::wait;

    fn user(name: &str, description: &str) -> Item {
        let text = |value: &str| vec![value.as_bytes().to_vec()];
        Item::from_entry(&Entry {
            dn: format!("CN={name},OU=Staff,DC=lab,DC=test"),
            attributes: vec![
                (
                    "objectClass".into(),
                    ["top", "person", "organizationalPerson", "user"]
                        .iter()
                        .map(|c| c.as_bytes().to_vec())
                        .collect(),
                ),
                ("name".into(), text(name)),
                ("sAMAccountName".into(), text(&name.to_lowercase())),
                ("description".into(), text(description)),
                ("userAccountControl".into(), text("512")),
            ],
        })
    }

    /// A listing fed by hand, and the flux to feed it.
    fn listing(batch: u32) -> (Arc<Listing>, ObjectFlux) {
        let mut flux = None;
        let listing = Listing::start("lab.test", batch, |notifier| {
            let opened = ObjectFlux::new(CAPACITY, Some(notifier));
            flux = Some(opened.clone());
            opened
        });
        (listing, flux.unwrap())
    }

    fn names(update: &Update, all: &[Row]) -> Vec<String> {
        update
            .order
            .iter()
            .map(|&i| all[i as usize].name.clone())
            .collect()
    }

    #[test]
    fn rows_by_batches_in_the_order_of_the_names() {
        let (listing, flux) = listing(2);
        flux.put(
            vec![user("Zoé", "c"), user("alice", "b"), user("Émile", "a")],
            None,
        );
        let mut all = Vec::new();
        let first = wait(listing.next()).unwrap().unwrap();
        assert_eq!(first.rows.len(), 2);
        assert!(first.loading);
        all.extend(first.rows.clone());
        // Name ascending, without case nor accents.
        assert_eq!(names(&first, &all), ["alice", "Zoé"]);
        let second = wait(listing.next()).unwrap().unwrap();
        all.extend(second.rows.clone());
        assert_eq!(second.rows.iter().map(|r| r.index).collect::<Vec<_>>(), [2]);
        assert_eq!(names(&second, &all), ["alice", "Émile", "Zoé"]);
        assert!(second.loading);
        // The end is an update of its own, with the final status.
        let end = wait(listing.next()).unwrap().unwrap();
        assert!(end.rows.is_empty() && !end.loading);
        assert_eq!(end.total, 3);
        assert_eq!(end.status, "3 objects");
        assert_eq!(names(&end, &all), ["alice", "Émile", "Zoé"]);
        // A row carries the texts of the views.
        assert_eq!(all[1].identifier, "alice");
        assert_eq!(all[1].kind, "User");
        assert_eq!(all[1].state, "Enabled");
        assert_eq!(all[1].location, "Staff");
        assert_eq!(all[1].icon, Icon::User);
    }

    #[test]
    fn order_asked_by_the_interface() {
        let (listing, flux) = listing(0);
        flux.put(vec![user("b", "1"), user("a", "3"), user("c", "2")], None);
        let first = wait(listing.next()).unwrap().unwrap();
        let all = first.rows.clone();
        assert_eq!(first.rows.len(), 3); // batch 0: the page as it comes
        assert!(!wait(listing.next()).unwrap().unwrap().loading);
        // After the end, `next` waits for a change of order.
        listing.set_order(Column::Description, true);
        let sorted = wait(listing.next()).unwrap().unwrap();
        assert!(sorted.rows.is_empty() && !sorted.loading);
        assert_eq!(names(&sorted, &all), ["a", "c", "b"]);
        listing.set_order(Column::Name, true);
        assert_eq!(
            names(&wait(listing.next()).unwrap().unwrap(), &all),
            ["c", "b", "a"]
        );
    }

    #[test]
    fn new_rows_take_their_place_under_the_current_order() {
        let (listing, flux) = listing(0);
        listing.set_order(Column::Name, true);
        let more = flux.clone();
        flux.put(
            vec![user("b", ""), user("d", "")],
            Some(Box::new(move || {
                more.put(vec![user("c", ""), user("a", ""), user("e", "")], None);
            })),
        );
        let mut all = Vec::new();
        let mut last = None;
        while let Some(update) = wait(listing.next()).unwrap() {
            all.extend(update.rows.clone());
            let ended = !update.loading;
            last = Some(update);
            if ended {
                break;
            }
        }
        assert_eq!(names(&last.unwrap(), &all), ["e", "d", "c", "b", "a"]);
    }

    #[test]
    fn error_after_the_rows() {
        let (listing, flux) = listing(0);
        let failing = flux.clone();
        flux.put(
            vec![user("a", "")],
            Some(Box::new(move || failing.finish(Some(SearchError::Closed)))),
        );
        assert_eq!(wait(listing.next()).unwrap().unwrap().rows.len(), 1);
        let error = wait(listing.next()).unwrap_err();
        let BridgeError::Problem { message, .. } = error;
        assert_eq!(message, "The connection has been closed.");
        assert_eq!(wait(listing.next()).unwrap(), None);
    }

    #[test]
    fn cancellation_ends_the_wait_and_the_reading() {
        let (listing, flux) = listing(0);
        let waiting = listing.clone();
        let waiter = std::thread::spawn(move || wait(waiting.next()));
        std::thread::sleep(std::time::Duration::from_millis(50));
        listing.cancel();
        assert_eq!(waiter.join().unwrap().unwrap(), None);
        assert!(flux.cancelled());
        // Dropping a listing cancels its flux too.
        let (listing, flux) = self::listing(0);
        drop(listing);
        assert!(flux.cancelled());
    }
}
