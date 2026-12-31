// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The threads of the pipeline, lent to a set that connects blocks: the thread that connects cuts
//! its work into tasks, does them, and those of the others that are free help it.
//!
//! The calling thread never waits for a task nobody has begun: with every other thread busy, it does
//! them all itself, and loses only what cutting the work cost.

use std::collections::VecDeque;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;

use crate::job_queue::JobQueue;
use crate::pipeline::Job;

/// A part of some work, which owns all it needs: any thread may do it.
pub type SharedTask<Output> = Box<dyn FnOnce() -> Output + Send>;

/// The threads that share the work of connecting blocks ([`crate::OrderedSet::connect_together`]).
pub struct Crew<'run> {
    /// None when the calling thread is alone.
    helpers: Option<Helpers<'run>>,
}

#[derive(Clone, Copy)]
struct Helpers<'run> {
    queue: &'run JobQueue<Job>,
    count: usize,
}

impl fmt::Debug for Crew<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Crew")
            .field("thread_count", &self.thread_count())
            .finish()
    }
}

impl<'run> Crew<'run> {
    /// The calling thread alone.
    #[must_use]
    pub const fn alone() -> Crew<'static> {
        Crew { helpers: None }
    }

    /// The calling thread, and the `worker_count` ones that take their jobs from `queue`.
    pub(crate) fn with_workers(queue: &'run JobQueue<Job>, worker_count: usize) -> Crew<'run> {
        let helpers = Helpers {
            queue,
            count: worker_count,
        };
        Crew {
            helpers: (worker_count > 0).then_some(helpers),
        }
    }

    /// How many threads there are, the calling one included.
    #[must_use]
    pub fn thread_count(&self) -> usize {
        let helper_count = self.helpers.map_or(0, |helpers| helpers.count);
        helper_count.saturating_add(1)
    }

    /// The same crew, `most` threads of it at most: waking one costs as much as a few hundred looks
    /// at a table, and a small work ends before its last helper is awake.
    #[must_use]
    pub fn at_most(&self, most: usize) -> Crew<'run> {
        let most_helpers = most.saturating_sub(1);
        let helpers = self.helpers.map(|helpers| Helpers {
            count: helpers.count.min(most_helpers),
            ..helpers
        });
        Crew {
            helpers: helpers.filter(|helpers| helpers.count > 0),
        }
    }

    /// Does every task, on the calling thread and on those of the others that are free, and gives
    /// their results in the order of the tasks.
    ///
    /// # Panics
    ///
    /// When a task panicked, with its panic, once every other task is done.
    #[must_use]
    pub fn share<Output: Send + 'static>(&self, tasks: Vec<SharedTask<Output>>) -> Vec<Output> {
        let task_count = tasks.len();
        let Some(helpers) = self.helpers.filter(|_| task_count > 1) else {
            return tasks.into_iter().map(|task| task()).collect();
        };
        let work = Arc::new(SharedWork::cut_into(tasks));
        for _ in 0..helpers.count.min(task_count.saturating_sub(1)) {
            let job = Job::Help(Arc::clone(&work) as Arc<dyn HelpWanted>);
            helpers.queue.push(job.priority(), job);
        }
        work.help();
        let results = work.wait_for_all(task_count);
        results
            .into_iter()
            .map(|result| result.unwrap_or_else(|panic_payload| resume_unwind(panic_payload)))
            .collect()
    }
}

/// Work that another thread may take a part of.
pub(crate) trait HelpWanted: Send + Sync {
    /// Does the tasks nobody has begun, until there is none.
    fn help(&self);
}

/// Tasks, and the results of those done.
struct SharedWork<Output> {
    not_begun: Mutex<VecDeque<(usize, SharedTask<Output>)>>,
    /// Each with the place of its task, in the order they came.
    done: Mutex<Vec<(usize, thread::Result<Output>)>>,
    one_more_done: Condvar,
}

impl<Output: Send> SharedWork<Output> {
    fn cut_into(tasks: Vec<SharedTask<Output>>) -> SharedWork<Output> {
        SharedWork {
            done: Mutex::new(Vec::with_capacity(tasks.len())),
            not_begun: Mutex::new(tasks.into_iter().enumerate().collect()),
            one_more_done: Condvar::new(),
        }
    }

    fn next_task(&self) -> Option<(usize, SharedTask<Output>)> {
        locked(&self.not_begun).pop_front()
    }

    /// The results of the `task_count` tasks, in their order, once all are done.
    fn wait_for_all(&self, task_count: usize) -> Vec<thread::Result<Output>> {
        let mut done = locked(&self.done);
        while done.len() < task_count {
            done = self
                .one_more_done
                .wait(done)
                .unwrap_or_else(PoisonError::into_inner);
        }
        let mut results = std::mem::take(&mut *done);
        drop(done);
        results.sort_unstable_by_key(|(place, _)| *place);
        results.into_iter().map(|(_, result)| result).collect()
    }
}

impl<Output: Send> HelpWanted for SharedWork<Output> {
    /// A panic is kept as the result of its task, for the thread that waits for it: what the task
    /// owned is lost with it, and nobody reads it again.
    fn help(&self) {
        while let Some((place, task)) = self.next_task() {
            let result = catch_unwind(AssertUnwindSafe(task));
            locked(&self.done).push((place, result));
            self.one_more_done.notify_one();
        }
    }
}

/// No task runs while a lock is held: a poisoned one still guards a whole list.
fn locked<Content>(list: &Mutex<Content>) -> MutexGuard<'_, Content> {
    list.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
