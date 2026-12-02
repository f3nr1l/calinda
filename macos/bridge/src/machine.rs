// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! How a state machine of `annuaire-views` crosses the bridge. The convention, followed by
//! `writes::WritePreview` and to be followed by every other machine:
//!
//! 1. The machine is held by a uniffi object, behind a mutex; Swift never sees it.
//! 2. What the interface answers is an *event* (a uniffi enum with the gestures only:
//!    « Apply », « Stop », « Closed »…), given to a synchronous method `send(event)` that
//!    returns the *effects* to carry out, in order, as plain records (a uniffi enum).
//! 3. An effect that holds a blocking job (`Effect::Run(Job)`) never crosses: the object runs
//!    the job itself on a thread named after it ([`Jobs::spawn`]), with the event to give if
//!    the thread is lost (`Job::lost`).
//! 4. The interface awaits `next()` in a loop: it gives the effects of the next job that
//!    ended, once the machine handled its event, and `None` when no job runs and none ended:
//!    the loop then stops, and starts again after the next `send` that started a job.
//! 5. One task awaits `next()` at a time. `send` never waits; the lock of the machine is
//!    never held across an `await`.
//! 6. Effects that the interface carries out with something of the bridge carry an object
//!    (a `Proposal` for « Undo »), never a type of the core.
//! 7. What changes all the time without an event (the progress of a propagation) is read
//!    by a plain method, polled by the interface while it shows it.
//!
//! [`Jobs`] is the part shared by every machine: the threads of the jobs and the queue of
//! their events.

use std::collections::VecDeque;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};
use std::task::{Poll, Waker};

use crate::blocking::lock;

struct Queue<E> {
    /// Events of the jobs that ended, in the order they ended.
    ended: VecDeque<E>,
    /// Jobs still running.
    running: usize,
    waker: Option<Waker>,
}

/// The blocking jobs of a machine and the events they return.
pub(crate) struct Jobs<E> {
    queue: Arc<Mutex<Queue<E>>>,
}

impl<E> std::fmt::Debug for Jobs<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let queue = lock(&self.queue);
        f.debug_struct("Jobs")
            .field("ended", &queue.ended.len())
            .field("running", &queue.running)
            .finish()
    }
}

impl<E> Default for Jobs<E> {
    fn default() -> Self {
        Self {
            queue: Arc::new(Mutex::new(Queue {
                ended: VecDeque::new(),
                running: 0,
                waker: None,
            })),
        }
    }
}

impl<E: Send + 'static> Jobs<E> {
    /// Runs `work` on a thread named `name`; its event goes to [`Jobs::next`]. If the work
    /// panics, `lost` goes instead, if any.
    pub(crate) fn spawn(
        &self,
        name: &str,
        work: impl FnOnce() -> E + Send + 'static,
        lost: Option<E>,
    ) {
        lock(&self.queue).running += 1;
        let queue = self.queue.clone();
        let spawned = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                let event = catch_unwind(AssertUnwindSafe(work)).ok().or(lost);
                let waker = {
                    let mut queue = lock(&queue);
                    queue.running -= 1;
                    queue.ended.extend(event);
                    queue.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
            });
        if spawned.is_err() {
            // No thread: the job is lost as if it had panicked.
            lock(&self.queue).running -= 1;
        }
    }

    /// The event of the next job that ends; None when no job runs and none ended.
    pub(crate) fn next(&self) -> impl Future<Output = Option<E>> + Send + '_ {
        std::future::poll_fn(move |context| {
            let mut queue = lock(&self.queue);
            if let Some(event) = queue.ended.pop_front() {
                return Poll::Ready(Some(event));
            }
            if queue.running == 0 {
                return Poll::Ready(None);
            }
            queue.waker = Some(context.waker().clone());
            Poll::Pending
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::blocking::tests::wait;

    #[test]
    fn events_in_the_order_they_end() {
        let jobs = Jobs::default();
        assert_eq!(wait(jobs.next()), None);
        jobs.spawn(
            "test slow",
            || {
                std::thread::sleep(Duration::from_millis(60));
                1
            },
            None,
        );
        jobs.spawn("test fast", || 2, None);
        assert_eq!(wait(jobs.next()), Some(2));
        assert_eq!(wait(jobs.next()), Some(1));
        assert_eq!(wait(jobs.next()), None);
    }

    #[test]
    fn a_lost_job_gives_its_event() {
        let jobs = Jobs::default();
        jobs.spawn("test lost", || panic!("lost on purpose"), Some(7));
        jobs.spawn("test lost silently", || panic!("lost on purpose"), None);
        assert_eq!(wait(jobs.next()), Some(7));
        assert_eq!(wait(jobs.next()), None);
    }
}
