// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the calling thread does when it has nothing to connect or confirm: with the role
//! `HelpsWhenIdle`, it takes other work; with `OrderedStagesOnly`, never.

use std::num::NonZeroUsize;
use std::sync::{Condvar, Mutex};
use std::thread::{self, ThreadId};
use std::time::Duration;

use bitcoin2050_validation::pipeline::DEFAULT_VERIFY_SLICE_INPUT_BYTES;
use bitcoin2050_validation::test_support::{MarkerVerifier, generate_chain};
use bitcoin2050_validation::verify::{InputToVerify, InputVerdict, InputVerifier};
use bitcoin2050_validation::{
    OrderedThreadRole, PipelineOptions, UndoRetention, validate_in_pipeline, validate_sequentially,
};

const COINS: usize = 64;

/// Who has verified what so far.
#[derive(Default)]
struct Progress {
    has_ordered_thread_verified: bool,
    has_worker_given_up_waiting: bool,
}

/// Holds the worker's first input until the ordered thread (the calling one) has verified
/// an input itself, or until `patience` runs out: with a single worker, only a helping
/// ordered thread can release it.
struct WaitForTheOrderedThread {
    ordered_thread: ThreadId,
    patience: Duration,
    progress: Mutex<Progress>,
    changed: Condvar,
}

impl WaitForTheOrderedThread {
    fn new(patience: Duration) -> WaitForTheOrderedThread {
        WaitForTheOrderedThread {
            ordered_thread: thread::current().id(),
            patience,
            progress: Mutex::new(Progress::default()),
            changed: Condvar::new(),
        }
    }

    fn has_ordered_thread_verified(&self) -> bool {
        self.progress.lock().unwrap().has_ordered_thread_verified
    }
}

impl InputVerifier for WaitForTheOrderedThread {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let mut progress = self.progress.lock().unwrap();
        if thread::current().id() == self.ordered_thread {
            progress.has_ordered_thread_verified = true;
            self.changed.notify_all();
        } else if !progress.has_worker_given_up_waiting {
            let (waited, timeout) = self
                .changed
                .wait_timeout_while(progress, self.patience, |progress| {
                    !progress.has_ordered_thread_verified
                })
                .unwrap();
            progress = waited;
            progress.has_worker_given_up_waiting = timeout.timed_out();
        }
        drop(progress);
        MarkerVerifier.verify_input(input)
    }
}

fn one_worker(role: OrderedThreadRole) -> PipelineOptions {
    PipelineOptions {
        worker_count: 1,
        window_blocks: NonZeroUsize::new(4).unwrap(),
        verify_slice_transactions: NonZeroUsize::MIN,
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        ordered_thread_role: role,
    }
}

/// The single worker is held on its first input; the calling thread, idle, takes another slice,
/// verifies it, and releases the worker. The verdict is that of one thread.
#[test]
fn derived_the_ordered_thread_takes_jobs_when_idle() {
    let chain = generate_chain(92, COINS, 6, &[]);
    let verifier = WaitForTheOrderedThread::new(Duration::from_secs(10));
    let mut set = chain.initial_store().unwrap();

    let report = validate_in_pipeline(
        &mut set,
        &chain.segment(),
        &verifier,
        one_worker(OrderedThreadRole::HelpsWhenIdle),
        UndoRetention::Discard,
    )
    .unwrap();

    assert!(verifier.has_ordered_thread_verified());
    let mut sequential_set = chain.initial_store().unwrap();
    let sequential = validate_sequentially(
        &mut sequential_set,
        &chain.segment(),
        &MarkerVerifier,
        UndoRetention::Discard,
    )
    .unwrap();
    assert_eq!(report.outcome, sequential.outcome);
}

/// The other role: a dedicated ordered thread never verifies, even when the worker is
/// held (it gives up waiting after a short patience).
#[test]
fn neutral_a_dedicated_ordered_thread_never_takes_unordered_jobs() {
    let chain = generate_chain(92, COINS, 6, &[]);
    let verifier = WaitForTheOrderedThread::new(Duration::from_millis(200));
    let mut set = chain.initial_store().unwrap();

    let report = validate_in_pipeline(
        &mut set,
        &chain.segment(),
        &verifier,
        one_worker(OrderedThreadRole::OrderedStagesOnly),
        UndoRetention::Discard,
    )
    .unwrap();

    assert!(!verifier.has_ordered_thread_verified());
    assert_eq!(report.outcome.confirmed_block_count, 6);
}
