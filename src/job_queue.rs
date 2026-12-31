// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The queue the threads of the pipeline take their work from, the oldest block first: the verdict
//! waits for the oldest block, so nothing is more urgent.
//!
//! Closing the queue drops the jobs that are useless once the verdict is known and keeps the
//! others, those that free memory; the threads finish them before they stop.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

/// The rank of a job: lower is served first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct JobPriority {
    /// Position of the block in the segment.
    pub(crate) block_position: usize,
    /// For one block, the earlier stage first (check before verify).
    pub(crate) stage_rank: u8,
    /// For one block and stage, the earlier slice first.
    pub(crate) slice_index: usize,
}

/// A job and its rank; the heap is a max-heap, so the order is reversed.
struct QueuedJob<Job> {
    priority: JobPriority,
    job: Job,
}

impl<Job> PartialEq for QueuedJob<Job> {
    fn eq(&self, other: &Self) -> bool {
        self.priority == other.priority
    }
}

impl<Job> Eq for QueuedJob<Job> {}

impl<Job> PartialOrd for QueuedJob<Job> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<Job> Ord for QueuedJob<Job> {
    fn cmp(&self, other: &Self) -> Ordering {
        other.priority.cmp(&self.priority)
    }
}

struct QueueState<Job> {
    jobs: BinaryHeap<QueuedJob<Job>>,
    is_closed: bool,
}

/// Jobs waiting for a thread, served by priority.
pub(crate) struct JobQueue<Job> {
    state: Mutex<QueueState<Job>>,
    job_available: Condvar,
}

impl<Job> JobQueue<Job> {
    pub(crate) fn new() -> JobQueue<Job> {
        JobQueue {
            state: Mutex::new(QueueState {
                jobs: BinaryHeap::new(),
                is_closed: false,
            }),
            job_available: Condvar::new(),
        }
    }

    /// A panic never happens while the lock is held (jobs run outside it), so a
    /// poisoned lock still guards a consistent heap: it is used as it is.
    fn locked_state(&self) -> MutexGuard<'_, QueueState<Job>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn push(&self, priority: JobPriority, job: Job) {
        let mut state = self.locked_state();
        state.jobs.push(QueuedJob { priority, job });
        drop(state);
        self.job_available.notify_one();
    }

    /// The most urgent job, without waiting.
    pub(crate) fn try_pop(&self) -> Option<Job> {
        let mut state = self.locked_state();
        state.jobs.pop().map(|queued| queued.job)
    }

    /// The most urgent job, waiting for one; `None` once the queue is closed and empty.
    pub(crate) fn pop_blocking(&self) -> Option<Job> {
        let mut state = self.locked_state();
        loop {
            if let Some(queued) = state.jobs.pop() {
                return Some(queued.job);
            }
            if state.is_closed {
                return None;
            }
            state = self
                .job_available
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Drops every waiting job and wakes every waiting thread, which then stops.
    #[cfg(test)]
    pub(crate) fn close(&self) {
        self.close_keeping(|_| false);
    }

    /// Drops the waiting jobs `is_kept` refuses and closes the queue: the threads drain
    /// the jobs kept, then stop.
    pub(crate) fn close_keeping(&self, is_kept: impl FnMut(&Job) -> bool) {
        let mut is_kept = is_kept;
        let mut state = self.locked_state();
        state.is_closed = true;
        state.jobs.retain(|queued| is_kept(&queued.job));
        drop(state);
        self.job_available.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::{JobPriority, JobQueue, QueuedJob};

    fn priority(block_position: usize, stage_rank: u8, slice_index: usize) -> JobPriority {
        JobPriority {
            block_position,
            stage_rank,
            slice_index,
        }
    }

    /// Two jobs of one rank are equal for the queue, whatever they do; of two ranks they are not.
    #[test]
    fn derived_queued_jobs_compare_by_their_rank_alone() {
        let queued = |rank: JobPriority, job: &'static str| QueuedJob {
            priority: rank,
            job,
        };

        assert!(queued(priority(2, 1, 0), "verify") == queued(priority(2, 1, 0), "release"));
        assert!(queued(priority(2, 1, 0), "verify") != queued(priority(2, 1, 1), "verify"));
        assert!(queued(priority(2, 1, 0), "verify") > queued(priority(3, 0, 0), "check"));
    }

    #[test]
    fn passing_the_oldest_block_is_served_first() {
        let queue = JobQueue::new();
        queue.push(priority(5, 0, 0), "check 5");
        queue.push(priority(2, 1, 1), "verify 2, slice 1");
        queue.push(priority(2, 1, 0), "verify 2, slice 0");
        queue.push(priority(3, 0, 0), "check 3");

        let served: Vec<_> = std::iter::from_fn(|| queue.try_pop()).collect();

        assert_eq!(
            served,
            vec![
                "verify 2, slice 0",
                "verify 2, slice 1",
                "check 3",
                "check 5"
            ]
        );
    }

    #[test]
    fn breaking_a_closed_queue_serves_nothing_and_drops_its_jobs() {
        let queue = JobQueue::new();
        queue.push(priority(0, 0, 0), 1);
        queue.close();

        assert_eq!(queue.try_pop(), None);
        assert_eq!(queue.pop_blocking(), None);
    }

    #[test]
    fn neutral_an_empty_open_queue_answers_without_blocking_on_try() {
        let queue: JobQueue<u8> = JobQueue::new();
        assert_eq!(queue.try_pop(), None);
        queue.push(priority(0, 0, 0), 7);
        assert_eq!(queue.try_pop(), Some(7));
    }

    #[test]
    fn inverse_closing_wakes_every_waiting_thread() {
        let queue: JobQueue<u8> = JobQueue::new();
        thread::scope(|scope| {
            let waiters: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| queue.pop_blocking()))
                .collect();
            queue.close();
            for waiter in waiters {
                assert_eq!(waiter.join().unwrap(), None);
            }
        });
    }

    /// Closing keeps the jobs still worth doing: they are served, then nothing.
    #[test]
    fn inverse_closing_while_keeping_some_jobs_serves_exactly_those_then_stops() {
        let queue = JobQueue::new();
        for job in 0..6 {
            queue.push(priority(job, 0, 0), job);
        }
        queue.close_keeping(|job| job % 2 == 0);

        let mut served = Vec::new();
        while let Some(job) = queue.pop_blocking() {
            served.push(job);
        }

        assert_eq!(served, vec![0, 2, 4]);
        assert_eq!(queue.try_pop(), None);
    }

    #[test]
    fn derived_every_job_pushed_is_served_exactly_once_across_threads() {
        let queue = JobQueue::new();
        let job_count = 1_000_usize;
        for job in 0..job_count {
            queue.push(priority(job, 0, 0), job);
        }
        let mut served: Vec<usize> = thread::scope(|scope| {
            let takers: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| std::iter::from_fn(|| queue.try_pop()).collect::<Vec<_>>()))
                .collect();
            takers
                .into_iter()
                .flat_map(|taker| taker.join().unwrap())
                .collect()
        });
        served.sort_unstable();
        assert_eq!(served, (0..job_count).collect::<Vec<_>>());
    }
}
