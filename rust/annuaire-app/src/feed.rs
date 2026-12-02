// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Link of a flux of pages of the core with the loop of the interface
//! (`annuaire.vue.alimentation`). The flux is produced on the thread of the connection; its
//! notifier only wakes a local task of the GLib loop up, by a channel. What to take and by
//! which chunks is decided by `annuaire_views::feed::Pump`; the task only follows its steps:
//! between two chunks, the loop draws and reads the input. The objects are already decoded
//! by the core; a chunk only makes rows.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use annuaire_core::search::SearchError;
use annuaire_core::source::{Item, Notifier, ObjectFlux};
use annuaire_views::feed::{Pump, Step};
use futures_util::StreamExt;
use gtk::glib;

/// A flux being fed to the interface; `cancel` stops it (pages not yet given are dropped and
/// the flux frees its cursor). Neither `deliver` nor `finish` are called after `cancel`.
#[derive(Debug)]
pub struct Feed {
    pump: Rc<RefCell<Pump>>,
}

impl Feed {
    /// Starts the search with `open(notifier)`; `deliver` gets each chunk, then `finish` once
    /// (None if the flux ended normally).
    pub fn start(
        open: impl FnOnce(Notifier) -> ObjectFlux,
        deliver: impl Fn(Vec<Item>) + 'static,
        finish: impl FnOnce(Option<Arc<SearchError>>) + 'static,
    ) -> Rc<Self> {
        let (sender, mut wakes) = futures_channel::mpsc::unbounded::<()>();
        let flux = open(Box::new(move || {
            let _ = sender.unbounded_send(());
        }));
        let pump = Rc::new(RefCell::new(Pump::new(flux)));
        let feed = Rc::new(Self { pump: pump.clone() });
        glib::spawn_future_local(async move {
            loop {
                // The borrow ends with the statement: `deliver` may cancel the feed.
                let step = pump.borrow_mut().step();
                match step {
                    Step::Deliver(items) => {
                        deliver(items);
                        // The rest at the next turn of the loop.
                        glib::timeout_future(Duration::ZERO).await;
                    }
                    Step::Wait => {
                        if wakes.next().await.is_none() {
                            return;
                        }
                    }
                    Step::Finished { rest, error } => {
                        for page in rest {
                            deliver(page);
                        }
                        let tell = pump.borrow_mut().conclude();
                        if tell {
                            finish(error);
                        }
                        return;
                    }
                    Step::Stopped => return,
                }
            }
        });
        feed
    }

    pub fn cancel(&self) {
        self.pump.borrow_mut().cancel();
    }

    pub fn finished(&self) -> bool {
        self.pump.borrow().finished_or_cancelled()
    }
}
