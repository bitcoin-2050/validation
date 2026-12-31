// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Faults of the set, of the verifier or of the options: an execution ends with an internal error,
//! never a hang, and never leaves the set past its last confirmed block.

use std::num::NonZeroUsize;
use std::sync::{Condvar, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use bitcoin2050_utxo_store::{ApplyError, ReferenceStore, SpentCoins};
use bitcoin2050_validation::check::CheckedBlock;
use bitcoin2050_validation::pipeline::DEFAULT_VERIFY_SLICE_INPUT_BYTES;
use bitcoin2050_validation::prepared_set::KeyPreparer;
use bitcoin2050_validation::test_support::{MarkerVerifier, generate_chain};
use bitcoin2050_validation::verify::ConnectedBlock;
use bitcoin2050_validation::{
    ExecutionError, OrderedSet, OrderedThreadRole, PipelineOptions, UndoRetention,
    validate_in_pipeline, validate_sequentially,
};

const COINS: usize = 64;
/// Long enough for a loaded machine to finish a short chain; a hang never ends.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// A set that panics on its connection number `panic_at` (counted from 0): a fault of a
/// future disk engine, or a bug, on the ordered thread.
struct PanickingSet {
    inner: ReferenceStore,
    connections_done: usize,
    panic_at: usize,
}

impl OrderedSet for PanickingSet {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        None
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        assert!(
            self.connections_done != self.panic_at,
            "a store fault on the ordered thread"
        );
        self.connections_done += 1;
        self.inner.connect_checked(block)
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        self.inner.disconnect_connected(block)
    }
}

/// How an execution run on another thread ended.
#[derive(Debug, PartialEq, Eq)]
enum Ending {
    /// It returned this error, or this count of confirmed blocks.
    Returned(Result<usize, ExecutionError>),
    /// It panicked: the panic reached the caller.
    PanicReachedTheCaller,
    /// No answer before the timeout: a hang.
    NoAnswer,
}

/// Runs `execution` on its own thread and waits for it, at most [`ANSWER_TIMEOUT`].
fn ending_of(execution: impl FnOnce() -> Result<usize, ExecutionError> + Send + 'static) -> Ending {
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let result = execution();
        sender.send(result).unwrap();
    });
    match receiver.recv_timeout(ANSWER_TIMEOUT) {
        Ok(result) => Ending::Returned(result),
        Err(mpsc::RecvTimeoutError::Disconnected) => Ending::PanicReachedTheCaller,
        Err(mpsc::RecvTimeoutError::Timeout) => Ending::NoAnswer,
    }
}

fn options(worker_count: usize) -> PipelineOptions {
    PipelineOptions {
        worker_count,
        window_blocks: NonZeroUsize::new(8).unwrap(),
        verify_slice_transactions: NonZeroUsize::new(2).unwrap(),
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        ordered_thread_role: OrderedThreadRole::HelpsWhenIdle,
    }
}

/// A set that panics at its third connection ends the pipeline with an internal error that names
/// the block, with and without workers, as it ends the executor on one thread; never a hang.
#[test]
fn breaking_a_panic_on_the_ordered_thread_ends_the_pipeline_without_hanging() {
    let expected = Ending::Returned(Err(ExecutionError::OrderedThreadPanicked { position: 2 }));
    for worker_count in [0, 3] {
        let chain = generate_chain(61, COINS, 8, &[]);
        let ending = ending_of(move || {
            let mut set = PanickingSet {
                inner: chain.initial_store().unwrap(),
                connections_done: 0,
                panic_at: 2,
            };
            let report = validate_in_pipeline(
                &mut set,
                &chain.segment(),
                &MarkerVerifier,
                options(worker_count),
                UndoRetention::Discard,
            )?;
            Ok(report.outcome.confirmed_block_count)
        });

        assert_eq!(ending, expected, "{worker_count} workers");
    }
    let chain = generate_chain(61, COINS, 8, &[]);
    let sequential_ending = ending_of(move || {
        let mut set = PanickingSet {
            inner: chain.initial_store().unwrap(),
            connections_done: 0,
            panic_at: 2,
        };
        let report = validate_sequentially(
            &mut set,
            &chain.segment(),
            &MarkerVerifier,
            UndoRetention::Discard,
        )?;
        Ok(report.outcome.confirmed_block_count)
    });
    assert_eq!(sequential_ending, expected, "sequential");
}

/// Panics in the verification of one block: a fault of the verifier, on a worker.
struct PanicAtHeight {
    panicking_height: u32,
}

impl bitcoin2050_validation::verify::InputVerifier for PanicAtHeight {
    fn verify_input(
        &self,
        input: &bitcoin2050_validation::verify::InputToVerify<'_>,
    ) -> bitcoin2050_validation::verify::InputVerdict {
        assert!(
            input.height != self.panicking_height,
            "a verifier fault at one block"
        );
        bitcoin2050_validation::verify::InputVerdict::Valid
    }
}

/// The set after the first `block_count` blocks of `chain`, all valid.
fn set_after(
    chain: &bitcoin2050_validation::test_support::GeneratedChain,
    block_count: usize,
) -> ReferenceStore {
    let mut set = chain.initial_store().unwrap();
    let prefix = bitcoin2050_validation::test_support::generated_segment(
        chain.first_height,
        &chain.blocks[..block_count],
    );
    let report =
        validate_sequentially(&mut set, &prefix, &MarkerVerifier, UndoRetention::Discard).unwrap();
    assert_eq!(report.outcome.first_failure, None);
    set
}

/// A verifier that panics at block 3 of 8 stops the pipeline with an internal error, and the set
/// is left at a block before 3, every block connected past the last confirmed one taken back;
/// never a set holding block 3, which no verification ever passed.
#[test]
fn breaking_a_worker_panic_leaves_the_set_at_the_last_confirmed_block() {
    let chain = generate_chain(62, COINS, 8, &[]);
    let prefixes: Vec<ReferenceStore> = (0..=8).map(|count| set_after(&chain, count)).collect();
    for attempt in 0..3 {
        let mut set = chain.initial_store().unwrap();
        let result = validate_in_pipeline(
            &mut set,
            &chain.segment(),
            &PanicAtHeight {
                panicking_height: chain.first_height + 3,
            },
            PipelineOptions {
                ordered_thread_role: OrderedThreadRole::OrderedStagesOnly,
                ..options(3)
            },
            UndoRetention::Discard,
        );

        assert_eq!(
            result.unwrap_err(),
            ExecutionError::WorkerPanicked { position: 3 },
            "attempt {attempt}"
        );
        let prefix_held = prefixes.iter().position(|prefix| *prefix == set);
        assert!(
            matches!(prefix_held, Some(0..=3)),
            "attempt {attempt}: the set holds the first {prefix_held:?} blocks"
        );
    }
}

/// A number of workers past the bound is refused before any thread starts, and the set is
/// untouched.
#[test]
fn breaking_more_workers_than_the_bound_are_refused_before_any_thread_starts() {
    let chain = generate_chain(63, COINS, 2, &[]);
    let mut set = chain.initial_store().unwrap();
    let worker_count = bitcoin2050_validation::pipeline::LARGEST_WORKER_COUNT + 1;

    let refused = validate_in_pipeline(
        &mut set,
        &chain.segment(),
        &MarkerVerifier,
        options(worker_count),
        UndoRetention::Discard,
    );

    assert_eq!(
        refused.unwrap_err(),
        ExecutionError::TooManyWorkers { worker_count }
    );
    assert_eq!(set, chain.initial_store().unwrap());
}

/// Panics in the verification of the first two blocks; block 0's verification waits until
/// block 1's has panicked (or a patience runs out), so that the later block's panic
/// reaches the ordered thread first.
struct LaterPanicFirst {
    first_height: u32,
    has_later_block_panicked: Mutex<bool>,
    later_block_panicked: Condvar,
}

/// The longest block 0's verification waits for block 1's panic.
const PATIENCE_FOR_THE_LATER_PANIC: Duration = Duration::from_secs(5);

impl bitcoin2050_validation::verify::InputVerifier for LaterPanicFirst {
    fn verify_input(
        &self,
        input: &bitcoin2050_validation::verify::InputToVerify<'_>,
    ) -> bitcoin2050_validation::verify::InputVerdict {
        if input.height == self.first_height + 1 {
            *self.has_later_block_panicked.lock().unwrap() = true;
            self.later_block_panicked.notify_all();
        }
        if input.height == self.first_height {
            let has_panicked = self.has_later_block_panicked.lock().unwrap();
            let waited = self.later_block_panicked.wait_timeout_while(
                has_panicked,
                PATIENCE_FOR_THE_LATER_PANIC,
                |has_panicked| !*has_panicked,
            );
            drop(waited.unwrap());
        }
        assert!(
            input.height > self.first_height + 1,
            "a verifier fault in one of the first two blocks"
        );
        bitcoin2050_validation::verify::InputVerdict::Valid
    }
}

/// Slices large enough to hold a whole generated block: one verification job per block.
const LARGE_SLICE_TRANSACTIONS: usize = 256;

/// The internal fault names the first block that panicked **in chain order**, whatever the order
/// the panics come in, as a verdict names the first invalid block; and the set holds exactly the
/// blocks before it.
#[test]
fn breaking_the_first_panicking_block_in_chain_order_is_reported_whatever_the_timing() {
    let chain = generate_chain(64, COINS, 6, &[]);
    for worker_count in [2, 3] {
        let mut set = chain.initial_store().unwrap();
        let result = validate_in_pipeline(
            &mut set,
            &chain.segment(),
            &LaterPanicFirst {
                first_height: chain.first_height,
                has_later_block_panicked: Mutex::new(false),
                later_block_panicked: Condvar::new(),
            },
            PipelineOptions {
                verify_slice_transactions: NonZeroUsize::new(LARGE_SLICE_TRANSACTIONS).unwrap(),
                verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
                ordered_thread_role: OrderedThreadRole::OrderedStagesOnly,
                ..options(worker_count)
            },
            UndoRetention::Discard,
        );

        assert_eq!(
            result.unwrap_err(),
            ExecutionError::WorkerPanicked { position: 0 },
            "{worker_count} workers"
        );
        assert_eq!(
            set,
            chain.initial_store().unwrap(),
            "{worker_count} workers"
        );
    }
}
