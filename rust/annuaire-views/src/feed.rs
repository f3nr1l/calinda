// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! A flux of pages of the core given to an interface by chunks (`annuaire.vue.alimentation`),
//! without a loop of its own. The flux is produced on the thread of the connection; its
//! notifier must only wake the interface up. The interface then calls [`Pump::step`] on its
//! own thread until it answers [`Step::Wait`] (come back at the next wake) or
//! [`Step::Finished`]: between two chunks it lets its loop draw and read the input. The
//! objects are already decoded by the core; a chunk only makes rows.
//!
//! ```text
//! wake ─▶ step ─▶ Deliver(chunk) ─▶ (one turn of the loop) ─▶ step …
//!              ├▶ Wait            ─▶ (next wake)            ─▶ step …
//!              ├▶ Finished        ─▶ rest delivered, conclude() says whether to tell the end
//!              └▶ Stopped         ─▶ nothing more (cancelled)
//! ```

use std::collections::VecDeque;
use std::sync::Arc;

use annuaire_core::search::SearchError;
use annuaire_core::source::{Item, ObjectFlux};

/// Items given per pass in the loop.
pub const CHUNK: usize = 250;

/// What the interface does next.
#[derive(Debug)]
pub enum Step {
    /// These items now, then one turn of the loop of the interface before the next step.
    Deliver(Vec<Item>),
    /// Nothing arrived: the next step at the next wake of the notifier.
    Wait,
    /// The flux ended: the last pages, given at once, and the production error if any (None
    /// if the flux ended normally). [`Pump::conclude`] follows.
    Finished {
        rest: Vec<Vec<Item>>,
        error: Option<Arc<SearchError>>,
    },
    /// Cancelled: neither items nor end are given any more.
    Stopped,
}

/// A flux being fed to an interface; `cancel` stops it (pages not yet given are dropped and
/// the flux frees its cursor).
#[derive(Debug)]
pub struct Pump {
    flux: ObjectFlux,
    /// Pages taken from the flux and not yet entirely given.
    pages: VecDeque<VecDeque<Item>>,
    /// The pages that arrived are to take at the next step (at the start, and after a wake).
    take: bool,
    cancelled: bool,
    done: bool,
}

impl Pump {
    pub fn new(flux: ObjectFlux) -> Self {
        Self {
            flux,
            pages: VecDeque::new(),
            take: true,
            cancelled: false,
            done: false,
        }
    }

    /// The next thing to do; see the module.
    pub fn step(&mut self) -> Step {
        if self.cancelled || self.done {
            return Step::Stopped;
        }
        if self.take && self.pages.is_empty() {
            self.take = false;
            match self.flux.available() {
                Ok(pages) => self.pages.extend(pages.into_iter().map(VecDeque::from)),
                Err(error) => return self.finished(Vec::new(), Some(error)),
            }
        }
        while let Some(page) = self.pages.front_mut() {
            if page.is_empty() {
                self.pages.pop_front();
                continue;
            }
            let chunk: Vec<Item> = page.drain(..page.len().min(CHUNK)).collect();
            return Step::Deliver(chunk);
        }
        if self.flux.finished() {
            // Every page was given: what remains is the production error, if any.
            return match self.flux.available() {
                Ok(rest) => self.finished(rest, None),
                Err(error) => self.finished(Vec::new(), Some(error)),
            };
        }
        self.take = true;
        Step::Wait
    }

    fn finished(&mut self, rest: Vec<Vec<Item>>, error: Option<Arc<SearchError>>) -> Step {
        self.pages.clear();
        Step::Finished { rest, error }
    }

    /// After [`Step::Finished`], once its rest is delivered: the feeding is over. True if the
    /// end is to be told (false if it was cancelled meanwhile).
    pub fn conclude(&mut self) -> bool {
        self.done = true;
        !self.cancelled
    }

    /// Stops the feeding, unless it is over.
    pub fn cancel(&mut self) {
        if !self.done {
            self.cancelled = true;
            self.pages.clear();
            self.flux.cancel();
        }
    }

    /// Over or cancelled.
    pub fn finished_or_cancelled(&self) -> bool {
        self.done || self.cancelled
    }
}

#[cfg(test)]
mod tests {
    use annuaire_core::source::CAPACITY;

    use super::*;

    fn items(n: usize) -> Vec<Item> {
        (0..n)
            .map(|i| Item::Unreadable {
                dn: format!("CN={i}"),
                name: i.to_string(),
                error: String::new(),
            })
            .collect()
    }

    fn delivered(step: Step) -> usize {
        match step {
            Step::Deliver(chunk) => chunk.len(),
            other => panic!("expected a chunk, got {other:?}"),
        }
    }

    #[test]
    fn pages_are_given_by_chunks_then_the_end() {
        let flux = ObjectFlux::new(CAPACITY, None);
        let mut pump = Pump::new(flux.clone());
        assert!(matches!(pump.step(), Step::Wait));
        // One page of 600 items and an empty one: 250, 250, 100; never two pages in a chunk.
        flux.put(items(600), Some(Box::new(|| {})));
        flux.put(Vec::new(), Some(Box::new(|| {})));
        assert_eq!(delivered(pump.step()), CHUNK);
        assert_eq!(delivered(pump.step()), CHUNK);
        assert_eq!(delivered(pump.step()), 100);
        assert!(matches!(pump.step(), Step::Wait));
        flux.put(items(3), None);
        assert_eq!(delivered(pump.step()), 3);
        match pump.step() {
            Step::Finished { rest, error } => {
                assert!(rest.is_empty());
                assert!(error.is_none());
            }
            other => panic!("{other:?}"),
        }
        assert!(!pump.finished_or_cancelled());
        assert!(pump.conclude());
        assert!(pump.finished_or_cancelled());
        assert!(matches!(pump.step(), Step::Stopped));
        // Over: a cancellation changes nothing.
        pump.cancel();
        assert!(!flux.cancelled());
    }

    #[test]
    fn production_error_after_the_pages() {
        let flux = ObjectFlux::new(CAPACITY, None);
        let mut pump = Pump::new(flux.clone());
        flux.put(items(2), Some(Box::new(|| {})));
        flux.finish(Some(SearchError::Closed));
        assert_eq!(delivered(pump.step()), 2);
        match pump.step() {
            Step::Finished { rest, error } => {
                assert!(rest.is_empty());
                assert!(matches!(error.as_deref(), Some(SearchError::Closed)));
            }
            other => panic!("{other:?}"),
        }
        assert!(pump.conclude());
    }

    #[test]
    fn error_at_once() {
        let flux = ObjectFlux::new(CAPACITY, None);
        let mut pump = Pump::new(flux.clone());
        flux.finish(Some(SearchError::Closed));
        assert!(matches!(pump.step(), Step::Finished { error: Some(_), .. }));
    }

    #[test]
    fn cancellation_drops_what_is_left() {
        let flux = ObjectFlux::new(CAPACITY, None);
        let mut pump = Pump::new(flux.clone());
        flux.put(items(300), Some(Box::new(|| {})));
        assert_eq!(delivered(pump.step()), CHUNK);
        pump.cancel();
        assert!(flux.cancelled());
        assert!(pump.finished_or_cancelled());
        assert!(matches!(pump.step(), Step::Stopped));
    }

    #[test]
    fn cancelled_while_the_rest_is_delivered() {
        let flux = ObjectFlux::new(CAPACITY, None);
        let mut pump = Pump::new(flux.clone());
        flux.finish(None);
        assert!(matches!(pump.step(), Step::Finished { error: None, .. }));
        pump.cancel();
        // The end is not told.
        assert!(!pump.conclude());
    }
}
