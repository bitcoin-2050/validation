// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The workers a pipeline holds back start for a block whose scripts are dear, and for nothing
//! else: the verdict is the same whenever they start.

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::{Condvar, Mutex, mpsc};
use std::thread::{self, ThreadId};
use std::time::Duration;

use bitcoin2050_utxo_store::{Coin, ReferenceStore};

use super::ordered_stage::{OrderedStage, SleepingWorkers};
use super::{
    PipelineOptions, PipelineRun, ScriptsLeftToVerify, StartWorkers, WorkerStart,
    validate_in_pipeline_run,
};
use crate::execution_error::ExecutionError;
use crate::job_queue::JobQueue;
use crate::outcome::{BlockError, ExecutionReport, UndoRetention};
use crate::pipeline::jobs::JobContext;
use crate::test_support::unit::{FIRST_HEIGHT, block_with, outpoint_of_byte, transaction_spending};
use crate::test_support::{
    MarkerVerifier, PlannedFault, REJECTED_INPUT_ERROR, REJECTED_INPUT_MARKER, generate_chain,
    generated_segment, store_holding,
};
use crate::verify::{
    InputToVerify, InputVerdict, InputVerifier, TransactionVerifyFault, VerifyError,
};

const COIN_SATS: u64 = 1_000;
const INPUT_COUNT: usize = 8;
/// Enough for eight inputs to be dear: 264 signatures, where one thread keeps 64.
const CHECKS_OF_A_DEAR_SCRIPT: usize = 33;
/// How long a verifier waits for a second thread before it says that none came.
const LONGEST_WAIT_FOR_ANOTHER_THREAD: Duration = Duration::from_secs(10);
const THREADS: NonZeroUsize = NonZeroUsize::new(4).unwrap();

#[derive(Debug, Default)]
struct ThreadsSeen {
    threads: HashSet<ThreadId>,
    has_given_up: bool,
}

/// The verifier of generated chains, that notes the threads that call it. When it waits for
/// `wanted_thread_count` of them, a call does not return before they all came: alone, the first
/// thread would have verified everything before another one woke.
struct ThreadNotingVerifier {
    seen: Mutex<ThreadsSeen>,
    another_came: Condvar,
    wanted_thread_count: usize,
}

impl ThreadNotingVerifier {
    fn waiting_for(wanted_thread_count: usize) -> ThreadNotingVerifier {
        ThreadNotingVerifier {
            seen: Mutex::new(ThreadsSeen::default()),
            another_came: Condvar::new(),
            wanted_thread_count,
        }
    }

    fn threads(&self) -> HashSet<ThreadId> {
        self.seen.lock().unwrap().threads.clone()
    }
}

impl InputVerifier for ThreadNotingVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let mut seen = self.seen.lock().unwrap();
        seen.threads.insert(thread::current().id());
        self.another_came.notify_all();
        let is_waiting = |so_far: &mut ThreadsSeen| {
            so_far.threads.len() < self.wanted_thread_count && !so_far.has_given_up
        };
        let (mut seen_at_last, waited) = self
            .another_came
            .wait_timeout_while(seen, LONGEST_WAIT_FOR_ANOTHER_THREAD, is_waiting)
            .unwrap();
        if waited.timed_out() {
            seen_at_last.has_given_up = true;
        }
        drop(seen_at_last);
        MarkerVerifier.verify_input(input)
    }
}

/// A script that checks `check_count` signatures, three bytes for each.
fn script_of_checks(check_count: usize) -> Vec<u8> {
    const DUPLICATE_CHECK_DROP: [u8; 3] = [0x6e, 0xac, 0x75];
    DUPLICATE_CHECK_DROP.repeat(check_count)
}

/// Whether the last input of the block is one the verifier refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LastInput {
    Accepted,
    Refused,
}

/// A store of [`INPUT_COUNT`] coins locked by `script_pubkey`, and the block whose one
/// transaction spends them all.
fn block_spending_coins_of(
    script_pubkey: &[u8],
    last_input: LastInput,
) -> (ReferenceStore, Vec<Vec<u8>>) {
    let mut held = Vec::new();
    let mut wire_outpoints = Vec::new();
    for byte in (0x42_u8..).take(INPUT_COUNT) {
        let (outpoint, wire_outpoint) = outpoint_of_byte(byte);
        let coin = Coin {
            height: FIRST_HEIGHT - 10,
            is_coinbase: false,
            amount_sats: COIN_SATS,
            script_pubkey: script_pubkey.into(),
        };
        held.push((outpoint, coin));
        wire_outpoints.push(wire_outpoint);
    }
    let mut transaction = transaction_spending(&wire_outpoints, COIN_SATS);
    if last_input == LastInput::Refused {
        transaction.inputs[INPUT_COUNT - 1].script_sig = REJECTED_INPUT_MARKER.to_vec();
    }
    (
        store_holding(&held).unwrap(),
        vec![block_with(vec![transaction])],
    )
}

fn dear_block(last_input: LastInput) -> (ReferenceStore, Vec<Vec<u8>>) {
    block_spending_coins_of(&script_of_checks(CHECKS_OF_A_DEAR_SCRIPT), last_input)
}

/// Every input in a slice of its own: each thread that wakes finds one.
fn options_of_one_input_a_slice() -> PipelineOptions {
    PipelineOptions {
        verify_slice_input_bytes: NonZeroUsize::MIN,
        ..PipelineOptions::with_threads(THREADS)
    }
}

fn validate(
    store: &mut ReferenceStore,
    blocks: &[Vec<u8>],
    verifier: &dyn InputVerifier,
    worker_start: WorkerStart<'_>,
) -> Result<ExecutionReport, ExecutionError> {
    let run = PipelineRun {
        options: options_of_one_input_a_slice(),
        retention: UndoRetention::Keep,
        worker_start,
    };
    let segment = generated_segment(FIRST_HEIGHT, blocks);
    validate_in_pipeline_run(store, &segment, verifier, run).map_err(|stopped| stopped.fault)
}

fn every_script_left() -> ScriptsLeftToVerify {
    ScriptsLeftToVerify::of_first_block(vec![1])
}

/// Eight inputs that check 264 signatures between them: the workers held back are woken, and
/// verify the block with the calling thread.
#[test]
fn passing_a_block_of_dear_scripts_wakes_the_workers_held_back() {
    let (mut store, blocks) = dear_block(LastInput::Accepted);
    let verifier = ThreadNotingVerifier::waiting_for(2);
    let scripts_left = every_script_left();

    let report = validate(
        &mut store,
        &blocks,
        &verifier,
        WorkerStart::AtADearBlock(&scripts_left),
    )
    .unwrap();

    assert_eq!(report.outcome.confirmed_block_count, 1);
    assert_eq!(report.outcome.first_failure, None);
    assert!(verifier.threads().len() >= 2, "{:?}", verifier.threads());
}

/// Eight inputs of one signature at most each: nobody is woken, the calling thread verifies them
/// all.
#[test]
fn neutral_a_block_of_cheap_scripts_is_verified_by_the_calling_thread_alone() {
    let (mut store, blocks) = block_spending_coins_of(&[0x51], LastInput::Accepted);
    let verifier = ThreadNotingVerifier::waiting_for(1);
    let scripts_left = every_script_left();

    let report = validate(
        &mut store,
        &blocks,
        &verifier,
        WorkerStart::AtADearBlock(&scripts_left),
    )
    .unwrap();

    assert_eq!(report.outcome.confirmed_block_count, 1);
    assert_eq!(verifier.threads(), HashSet::from([thread::current().id()]));
}

/// The same dear scripts, known to have passed before: they wake nobody.
#[test]
fn inverse_dear_scripts_that_passed_before_wake_nobody() {
    let (mut store, blocks) = dear_block(LastInput::Accepted);
    let verifier = ThreadNotingVerifier::waiting_for(1);
    let no_script_left = ScriptsLeftToVerify::of_first_block(Vec::new());

    let report = validate(
        &mut store,
        &blocks,
        &verifier,
        WorkerStart::AtADearBlock(&no_script_left),
    )
    .unwrap();

    assert_eq!(report.outcome.confirmed_block_count, 1);
    assert_eq!(verifier.threads(), HashSet::from([thread::current().id()]));
}

/// A dear block whose last input is refused: the workers woken on the way give the verdict of
/// one thread, the input named, and the coins are back in the set.
#[test]
fn breaking_a_refused_input_of_a_dear_block_has_the_verdict_of_one_thread() {
    let (initial, blocks) = dear_block(LastInput::Refused);
    let scripts_left = every_script_left();
    let expected_error = BlockError::Verify(VerifyError::Transaction {
        transaction_position: 1,
        fault: TransactionVerifyFault::InputRejected {
            input_index: INPUT_COUNT - 1,
            error: REJECTED_INPUT_ERROR,
        },
    });

    let mut set_of_woken = initial.clone();
    let woken = validate(
        &mut set_of_woken,
        &blocks,
        &ThreadNotingVerifier::waiting_for(2),
        WorkerStart::AtADearBlock(&scripts_left),
    )
    .unwrap();
    let mut set_of_all = initial.clone();
    let by_all = validate(
        &mut set_of_all,
        &blocks,
        &MarkerVerifier,
        WorkerStart::AtOnce,
    )
    .unwrap();

    let failure = woken.outcome.first_failure.clone().unwrap();
    assert_eq!(failure.error, expected_error);
    assert_eq!(woken.outcome, by_all.outcome);
    assert_eq!(set_of_woken, initial);
    assert_eq!(set_of_all, initial);
}

/// Counts the threads asked of it, and starts none: a system out of threads.
#[derive(Debug, Default)]
struct NoThreadToGive {
    asked_count: usize,
}

impl StartWorkers for NoThreadToGive {
    fn start(&mut self, wanted: usize) -> usize {
        self.asked_count += wanted;
        0
    }
}

/// The system gives none of the three threads asked for a dear block: the calling thread
/// verifies it alone, and nothing waits for a worker that never started.
#[test]
fn breaking_workers_the_system_refuses_leave_the_calling_thread_to_finish() {
    let (mut store, blocks) = dear_block(LastInput::Accepted);
    let segment = generated_segment(FIRST_HEIGHT, &blocks);
    let verifier = ThreadNotingVerifier::waiting_for(1);
    let context = JobContext {
        segment,
        verifier: &verifier,
        key_preparer: None,
        block_times: std::sync::Arc::new(segment.block_times()),
    };
    let queue = JobQueue::new();
    let alone = PipelineOptions {
        worker_count: 0,
        ..options_of_one_input_a_slice()
    };
    let mut no_thread = NoThreadToGive::default();
    let scripts_left = every_script_left();
    let sleeping_workers = SleepingWorkers {
        starter: &mut no_thread,
        worker_count: THREADS.get() - 1,
        scripts_left: &scripts_left,
    };
    let (report_sender, reports) = mpsc::channel();
    drop(report_sender);

    let report = OrderedStage::new(&mut store, &context, &queue, alone, UndoRetention::Keep)
        .with_sleeping_workers(Some(sleeping_workers))
        .run(&reports)
        .unwrap();

    assert_eq!(report.outcome.confirmed_block_count, 1);
    assert_eq!(no_thread.asked_count, THREADS.get() - 1);
    assert_eq!(verifier.threads(), HashSet::from([thread::current().id()]));
}

/// A chain of twelve blocks, one of them invalid or none: the verdict, the records and the set
/// are the same whether the workers start at once or wait for a dear block.
#[test]
fn derived_the_outcome_is_the_same_whenever_the_workers_start() {
    let one_invalid_block = vec![(7, PlannedFault::OutputsExceedInputs)];
    for faults in [Vec::new(), one_invalid_block] {
        let chain = generate_chain(29, 40, 12, &faults);
        let no_script_left_in_the_first = ScriptsLeftToVerify::default();

        let mut set_at_once = chain.initial_store().unwrap();
        let at_once = validate(
            &mut set_at_once,
            &chain.blocks,
            &MarkerVerifier,
            WorkerStart::AtOnce,
        );
        let mut set_held_back = chain.initial_store().unwrap();
        let held_back = validate(
            &mut set_held_back,
            &chain.blocks,
            &MarkerVerifier,
            WorkerStart::AtADearBlock(&no_script_left_in_the_first),
        );

        assert_eq!(held_back.unwrap().outcome, at_once.unwrap().outcome);
        assert_eq!(set_held_back, set_at_once);
    }
}
