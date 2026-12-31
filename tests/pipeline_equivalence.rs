// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The pipeline against one thread: same verdict, same first invalid block, same undo records,
//! same set, whatever the number of threads, the window, the slices and the timing.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::Duration;

use bitcoin2050_utxo_store::ReferenceStore;
use bitcoin2050_validation::check::CheckError;
use bitcoin2050_validation::pipeline::DEFAULT_VERIFY_SLICE_INPUT_BYTES;
use bitcoin2050_validation::test_support::{
    ChainGenerator, GeneratedChain, MarkerVerifier, PlannedFault, SeededRandom, generate_chain,
    generated_segment,
};
use bitcoin2050_validation::verify::{InputToVerify, InputVerdict, InputVerifier};
use bitcoin2050_validation::{
    BlockError, ChainOutcome, ChainSegment, ExecutionError, OrderedSet, OrderedStore,
    OrderedThreadRole, PipelineOptions, UndoRetention, disconnect_blocks, validate_in_pipeline,
    validate_sequentially,
};

const COINS: usize = 64;

/// Options with the ordered thread kept to the ordered stages, the only role there was
/// when these tests were written; `helping` gives the other role.
fn options(
    worker_count: usize,
    window_blocks: usize,
    verify_slice_transactions: usize,
) -> PipelineOptions {
    PipelineOptions {
        worker_count,
        window_blocks: NonZeroUsize::new(window_blocks).unwrap(),
        verify_slice_transactions: NonZeroUsize::new(verify_slice_transactions).unwrap(),
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        ordered_thread_role: OrderedThreadRole::OrderedStagesOnly,
    }
}

/// The same options with the ordered thread helping when idle.
fn helping(pipeline_options: PipelineOptions) -> PipelineOptions {
    PipelineOptions {
        ordered_thread_role: OrderedThreadRole::HelpsWhenIdle,
        ..pipeline_options
    }
}

fn sequential_run(
    chain: &GeneratedChain,
    verifier: &dyn InputVerifier,
    retention: UndoRetention,
) -> (ReferenceStore, ChainOutcome) {
    let mut store = chain.initial_store().unwrap();
    let report = validate_sequentially(&mut store, &chain.segment(), verifier, retention).unwrap();
    (store, report.outcome)
}

fn pipeline_run(
    chain: &GeneratedChain,
    verifier: &dyn InputVerifier,
    pipeline_options: PipelineOptions,
    retention: UndoRetention,
) -> (ReferenceStore, ChainOutcome) {
    let mut store = chain.initial_store().unwrap();
    let report = validate_in_pipeline(
        &mut store,
        &chain.segment(),
        verifier,
        pipeline_options,
        retention,
    )
    .unwrap();
    (store, report.outcome)
}

/// Holds the verification of one block until another block's rejected input has been
/// verified: the later block then fails first in time.
struct GatedVerifier {
    held_height: u32,
    releasing_height: u32,
    is_released: Mutex<bool>,
    released: Condvar,
    was_held_block_overtaken: Mutex<bool>,
}

/// Long enough never to expire on a loaded machine when the pipeline is right; short
/// enough to end a wrong test.
const GATE_TIMEOUT: Duration = Duration::from_secs(20);

impl GatedVerifier {
    fn new(held_height: u32, releasing_height: u32) -> GatedVerifier {
        GatedVerifier {
            held_height,
            releasing_height,
            is_released: Mutex::new(false),
            released: Condvar::new(),
            was_held_block_overtaken: Mutex::new(false),
        }
    }

    fn wait_for_release(&self) {
        let is_released = self.is_released.lock().unwrap();
        let (is_released, _) = self
            .released
            .wait_timeout_while(is_released, GATE_TIMEOUT, |is_released| !*is_released)
            .unwrap();
        *self.was_held_block_overtaken.lock().unwrap() = *is_released;
    }
}

impl InputVerifier for GatedVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let verdict = MarkerVerifier.verify_input(input);
        let is_rejection = matches!(verdict, InputVerdict::Invalid { .. });
        if input.height == self.releasing_height && is_rejection {
            *self.is_released.lock().unwrap() = true;
            self.released.notify_all();
        }
        if input.height == self.held_height {
            self.wait_for_release();
        }
        verdict
    }
}

/// Sleeps on every input of one block: later blocks get checked meanwhile.
struct SlowBlockVerifier {
    slow_height: u32,
}

impl InputVerifier for SlowBlockVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        if input.height == self.slow_height {
            thread::sleep(Duration::from_millis(20));
        }
        MarkerVerifier.verify_input(input)
    }
}

/// Makes some blocks slow and others fast, chosen from a seed: blocks then finish their
/// verification in a shuffled order, the case the ordering must survive.
struct JitterVerifier {
    seed: u64,
}

/// How long a slow block waits per input.
const JITTER_PER_INPUT: Duration = Duration::from_micros(300);

impl InputVerifier for JitterVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let mut random = SeededRandom::new(self.seed ^ u64::from(input.height));
        if random.one_in(2) {
            thread::sleep(JITTER_PER_INPUT);
        }
        MarkerVerifier.verify_input(input)
    }
}

struct PanickingVerifier;

impl InputVerifier for PanickingVerifier {
    fn verify_input(&self, _input: &InputToVerify<'_>) -> InputVerdict {
        panic!("a verifier fault");
    }
}

/// Records, for each height, how many inputs are being verified right now, and the
/// widest distance seen between two heights verified at the same time.
#[derive(Default)]
struct SpreadRecordingVerifier {
    in_flight: Mutex<BTreeMap<u32, usize>>,
    widest_spread_blocks: Mutex<u32>,
}

impl InputVerifier for SpreadRecordingVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        {
            let mut in_flight = self.in_flight.lock().unwrap();
            *in_flight.entry(input.height).or_default() += 1;
            let lowest = *in_flight.keys().next().unwrap();
            let highest = *in_flight.keys().next_back().unwrap();
            let mut widest = self.widest_spread_blocks.lock().unwrap();
            *widest = (*widest).max(highest - lowest);
        }
        thread::sleep(Duration::from_micros(200));
        let mut in_flight = self.in_flight.lock().unwrap();
        let count = in_flight.get_mut(&input.height).unwrap();
        *count -= 1;
        if *count == 0 {
            in_flight.remove(&input.height);
        }
        MarkerVerifier.verify_input(input)
    }
}

#[test]
fn passing_pipeline_confirms_a_valid_chain_like_the_sequential_executor() {
    let chain = generate_chain(30, COINS, 24, &[]);
    let (sequential_store, sequential_outcome) =
        sequential_run(&chain, &MarkerVerifier, UndoRetention::Keep);
    assert_eq!(sequential_outcome.confirmed_block_count, 24);

    for thread_count in 1..=8 {
        let pipeline_options =
            PipelineOptions::with_threads(NonZeroUsize::new(thread_count).unwrap());
        let (store, outcome) = pipeline_run(
            &chain,
            &MarkerVerifier,
            pipeline_options,
            UndoRetention::Keep,
        );

        assert_eq!(outcome, sequential_outcome, "{thread_count} threads");
        assert_eq!(store, sequential_store, "{thread_count} threads");
    }
}

/// Block 2 is held until block 6 has failed: the later failure comes first in time, yet
/// block 2 is the one reported, and blocks 3 to 6, connected meanwhile, are undone. One
/// slice per block, so that the held block occupies one worker of three.
#[test]
fn breaking_an_earlier_failure_found_later_in_time_is_the_one_reported() {
    let faults = [
        (2, PlannedFault::RejectedByVerifier),
        (6, PlannedFault::RejectedByVerifier),
    ];
    let chain = generate_chain(31, COINS, 10, &faults);
    let verifier = GatedVerifier::new(chain.first_height + 2, chain.first_height + 6);
    let (sequential_store, sequential_outcome) =
        sequential_run(&chain, &MarkerVerifier, UndoRetention::Discard);

    let (store, outcome) = pipeline_run(
        &chain,
        &verifier,
        options(3, 8, 256),
        UndoRetention::Discard,
    );

    assert!(
        *verifier.was_held_block_overtaken.lock().unwrap(),
        "block 6 failed before block 2"
    );
    assert_eq!(outcome.first_failure.as_ref().unwrap().position, 2);
    assert_eq!(outcome, sequential_outcome);
    assert_eq!(store, sequential_store);
}

/// A later block fails its check while an earlier block's slow verification is still
/// running, and that earlier block fails too: it is reported.
#[test]
fn breaking_a_later_check_failure_does_not_hide_a_slower_earlier_failure() {
    let faults = [
        (1, PlannedFault::OutputsExceedInputs),
        (4, PlannedFault::BadMerkleRoot),
    ];
    let chain = generate_chain(32, COINS, 8, &faults);
    let verifier = SlowBlockVerifier {
        slow_height: chain.first_height + 1,
    };
    let (sequential_store, sequential_outcome) =
        sequential_run(&chain, &MarkerVerifier, UndoRetention::Discard);

    let (store, outcome) =
        pipeline_run(&chain, &verifier, options(4, 8, 1), UndoRetention::Discard);

    let failure = outcome.first_failure.as_ref().unwrap();
    assert_eq!(failure.position, 1);
    assert!(matches!(failure.error, BlockError::Verify(_)));
    assert_eq!(outcome, sequential_outcome);
    assert_eq!(store, sequential_store);
}

#[test]
fn breaking_a_check_failure_alone_is_reported_with_the_blocks_before_it_kept() {
    let chain = generate_chain(33, COINS, 8, &[(5, PlannedFault::BadMerkleRoot)]);
    let (sequential_store, sequential_outcome) =
        sequential_run(&chain, &MarkerVerifier, UndoRetention::Discard);

    let (store, outcome) = pipeline_run(
        &chain,
        &MarkerVerifier,
        options(3, 8, 2),
        UndoRetention::Discard,
    );

    let failure = outcome.first_failure.as_ref().unwrap();
    assert_eq!(
        failure.error,
        BlockError::Check(CheckError::MerkleRootMismatch)
    );
    assert_eq!(outcome.confirmed_block_count, 5);
    assert_eq!(outcome, sequential_outcome);
    assert_eq!(store, sequential_store);
}

/// A panic in a thread is an internal fault, reported, never a hang nor a verdict.
#[test]
fn breaking_a_panicking_verifier_stops_the_pipeline_with_an_internal_error() {
    let chain = generate_chain(34, COINS, 6, &[]);
    for worker_count in [0, 3] {
        let mut store = chain.initial_store().unwrap();
        let result = validate_in_pipeline(
            &mut store,
            &chain.segment(),
            &PanickingVerifier,
            options(worker_count, 4, 2),
            UndoRetention::Discard,
        );

        assert_eq!(
            result.unwrap_err(),
            ExecutionError::WorkerPanicked { position: 0 },
            "{worker_count} workers"
        );
    }
}

#[test]
fn neutral_window_and_slice_size_change_neither_the_verdict_nor_the_set() {
    let chain = generate_chain(
        35,
        COINS,
        16,
        &[(11, PlannedFault::DoubleSpendAcrossBlocks)],
    );
    let (sequential_store, sequential_outcome) =
        sequential_run(&chain, &MarkerVerifier, UndoRetention::Keep);

    for window_blocks in [1, 2, 3, 7, 16, 64] {
        for slice_transactions in [1, 2, 5, 256] {
            let pipeline_options = options(3, window_blocks, slice_transactions);
            let (store, outcome) = pipeline_run(
                &chain,
                &MarkerVerifier,
                pipeline_options,
                UndoRetention::Keep,
            );

            assert_eq!(
                outcome, sequential_outcome,
                "window {window_blocks}, slices {slice_transactions}"
            );
            assert_eq!(
                store, sequential_store,
                "window {window_blocks}, slices {slice_transactions}"
            );
        }
    }
}

#[test]
fn neutral_an_empty_segment_confirms_nothing_and_changes_nothing() {
    let chain = generate_chain(36, COINS, 0, &[]);
    let (store, outcome) = pipeline_run(
        &chain,
        &MarkerVerifier,
        options(2, 4, 4),
        UndoRetention::Discard,
    );

    assert_eq!(outcome, ChainOutcome::default());
    assert_eq!(store, chain.initial_store().unwrap());
}

/// A reorganisation, on 200 seeds: branch A connected, disconnected back to the fork,
/// branch B (sometimes with a fault) connected. The pipeline and the reference end on
/// the same set and verdict.
#[test]
fn inverse_reorganisation_disconnect_then_reconnect_matches_the_reference() {
    for seed in 0..200_u64 {
        let reorganisation = Reorganisation::generate(seed);
        let sequential = reorganisation.run_sequentially();
        let mut random = SeededRandom::new(seed);
        let pipeline_options = options(random.below(6), 1 + random.below(6), 1 + random.below(4));

        let pipelined = reorganisation.run_in_pipeline(pipeline_options);

        assert_eq!(pipelined, sequential, "seed {seed}, {pipeline_options:?}");
    }
}

/// Branch A and branch B from a common prefix.
struct Reorganisation {
    common_and_a: GeneratedChain,
    fork_position: usize,
    branch_b: Vec<Vec<u8>>,
}

impl Reorganisation {
    fn generate(seed: u64) -> Reorganisation {
        let mut random = SeededRandom::new(seed ^ 0x5eed);
        let fork_position = random.below(5);
        let length_of_a = 1 + random.below(4);
        let branch_b_length = 1 + random.below(5);
        let mut fault_in_b = None;
        if random.one_in(2) {
            let kind = PlannedFault::ALL[random.below(PlannedFault::ALL.len())];
            fault_in_b = Some((random.below(branch_b_length), kind));
        }
        let mut generator = ChainGenerator::new(seed, COINS);
        let initial_coins = generator.initial_coins().to_vec();
        let first_height = generator.next_height();
        let common: Vec<_> = (0..fork_position)
            .map(|_| generator.next_block(None))
            .collect();
        let mut generator_b = generator.clone();
        generator_b.reseed(seed.wrapping_mul(31).wrapping_add(7));
        let mut blocks = common;
        blocks.extend((0..length_of_a).map(|_| generator.next_block(None)));
        let branch_b = (0..branch_b_length)
            .map(|position| {
                let fault = fault_in_b.filter(|(fault_position, _)| *fault_position == position);
                generator_b.next_block(fault.map(|(_, kind)| kind))
            })
            .collect();
        Reorganisation {
            common_and_a: GeneratedChain {
                first_height,
                initial_coins,
                blocks,
            },
            fork_position,
            branch_b,
        }
    }

    fn branch_b_segment(&self) -> ChainSegment<'_> {
        let fork_height =
            self.common_and_a.first_height + u32::try_from(self.fork_position).unwrap();
        generated_segment(fork_height, &self.branch_b)
    }

    fn run_sequentially(&self) -> (ReferenceStore, ChainOutcome) {
        let mut store = self.common_and_a.initial_store().unwrap();
        let segment_a = self.common_and_a.segment();
        let branch_a =
            validate_sequentially(&mut store, &segment_a, &MarkerVerifier, UndoRetention::Keep)
                .unwrap();
        disconnect_blocks(
            &mut store,
            &branch_a.outcome.undo_records[self.fork_position..],
        )
        .unwrap();
        let branch_b = validate_sequentially(
            &mut store,
            &self.branch_b_segment(),
            &MarkerVerifier,
            UndoRetention::Discard,
        )
        .unwrap();
        (store, branch_b.outcome)
    }

    fn run_in_pipeline(&self, pipeline_options: PipelineOptions) -> (ReferenceStore, ChainOutcome) {
        let initial = self.common_and_a.initial_store().unwrap();
        self.run_in_pipeline_on(initial, pipeline_options)
    }

    /// The reorganisation through the pipeline, on any set.
    fn run_in_pipeline_on<Set: OrderedSet>(
        &self,
        mut store: Set,
        pipeline_options: PipelineOptions,
    ) -> (Set, ChainOutcome) {
        let segment_a = self.common_and_a.segment();
        let branch_a = validate_in_pipeline(
            &mut store,
            &segment_a,
            &MarkerVerifier,
            pipeline_options,
            UndoRetention::Keep,
        )
        .unwrap();
        disconnect_blocks(
            &mut store,
            &branch_a.outcome.undo_records[self.fork_position..],
        )
        .unwrap();
        let branch_b = validate_in_pipeline(
            &mut store,
            &self.branch_b_segment(),
            &MarkerVerifier,
            pipeline_options,
            UndoRetention::Discard,
        )
        .unwrap();
        (store, branch_b.outcome)
    }
}

/// The equivalence property, on 400 chains drawn from seeds: random length, zero to
/// three faults of any kind at any position, random thread count, window and slicing,
/// and blocks made slow or fast at random so that they finish in a shuffled order.
/// The verdict, the first invalid block, the undo records and the final set are the
/// reference's; and the first invalid block is the earliest fault placed.
#[test]
fn derived_on_400_seeded_chains_the_pipeline_equals_the_reference() {
    for seed in 0..400_u64 {
        assert_seeded_chain_matches_the_reference(seed, OrderedThreadRole::OrderedStagesOnly);
    }
}

/// The same property with the ordered thread taking unordered jobs when idle.
#[test]
fn derived_on_400_seeded_chains_the_helping_pipeline_equals_the_reference() {
    for seed in 0..400_u64 {
        assert_seeded_chain_matches_the_reference(seed, OrderedThreadRole::HelpsWhenIdle);
    }
}

/// One seed of the equivalence property, with the ordered thread in `role`.
fn assert_seeded_chain_matches_the_reference(seed: u64, role: OrderedThreadRole) {
    let SeededCase {
        block_count,
        faults,
        pipeline_options,
        chain,
    } = SeededCase::draw(seed, role);

    let (sequential_store, sequential_outcome) =
        sequential_run(&chain, &MarkerVerifier, UndoRetention::Keep);
    let jitter = JitterVerifier { seed };
    let (store, outcome) = pipeline_run(&chain, &jitter, pipeline_options, UndoRetention::Keep);

    let context =
        format!("seed {seed}, {block_count} blocks, faults {faults:?}, {pipeline_options:?}");
    assert_eq!(outcome, sequential_outcome, "{context}");
    assert_eq!(store, sequential_store, "{context}");
    let earliest_fault = faults
        .iter()
        .map(|(position, _)| *position)
        .filter(|position| *position < block_count)
        .min();
    let first_failure = outcome
        .first_failure
        .as_ref()
        .map(|failure| failure.position);
    assert_eq!(first_failure, earliest_fault, "{context}");
}

/// One seed's chain, faults and options.
struct SeededCase {
    block_count: usize,
    faults: Vec<(usize, PlannedFault)>,
    pipeline_options: PipelineOptions,
    chain: GeneratedChain,
}

impl SeededCase {
    /// Draws the case of `seed`: 0 to 16 blocks, 0 to 3 faults of any kind at any
    /// position, 0 to 7 workers, a window of 1 to 10 blocks, slices of 1 to 6.
    fn draw(seed: u64, role: OrderedThreadRole) -> SeededCase {
        let mut random = SeededRandom::new(seed);
        let block_count = random.below(17);
        let mut faults = Vec::new();
        for _ in 0..random.below(4) {
            let kind = PlannedFault::ALL[random.below(PlannedFault::ALL.len())];
            faults.push((random.below(block_count.max(1)), kind));
        }
        let pipeline_options = PipelineOptions {
            ordered_thread_role: role,
            ..options(random.below(8), 1 + random.below(10), 1 + random.below(6))
        };
        let chain = generate_chain(seed, COINS, block_count, &faults);
        SeededCase {
            block_count,
            faults,
            pipeline_options,
            chain,
        }
    }
}

/// The same property on the prepared set, on the same 400 seeds: on one thread and in the
/// pipeline, it reaches the verdict of the simple set, and exactly its coins.
#[test]
fn derived_on_400_seeded_chains_the_prepared_set_equals_the_simple_set() {
    for seed in 0..400_u64 {
        let case = SeededCase::draw(seed, OrderedThreadRole::HelpsWhenIdle);
        let (reference_store, reference_outcome) =
            sequential_run(&case.chain, &MarkerVerifier, UndoRetention::Discard);
        let segment = case.chain.segment();

        let mut sequential_set = case.chain.initial_prepared_set().unwrap();
        let sequential = validate_sequentially(
            &mut sequential_set,
            &segment,
            &MarkerVerifier,
            UndoRetention::Discard,
        )
        .unwrap();
        let mut pipelined_set = case.chain.initial_prepared_set().unwrap();
        let jitter = JitterVerifier { seed };
        let pipelined = validate_in_pipeline(
            &mut pipelined_set,
            &segment,
            &jitter,
            case.pipeline_options,
            UndoRetention::Discard,
        )
        .unwrap();

        let context = format!(
            "seed {seed}, faults {:?}, {:?}",
            case.faults, case.pipeline_options
        );
        assert_eq!(sequential.outcome, reference_outcome, "{context}");
        assert_eq!(pipelined.outcome, reference_outcome, "{context}");
        assert!(
            sequential_set
                .holds_the_same_coins_as(&reference_store)
                .unwrap(),
            "{context}"
        );
        assert!(
            pipelined_set
                .holds_the_same_coins_as(&reference_store)
                .unwrap(),
            "{context}"
        );
    }
}

/// The 200 reorganisations on the prepared set: branch A connected and disconnected,
/// branch B connected, through the pipeline; same verdict and same coins as the
/// sequential executor on the simple set.
#[test]
fn inverse_reorganisation_on_the_prepared_set_matches_the_simple_set() {
    for seed in 0..200_u64 {
        let reorganisation = Reorganisation::generate(seed);
        let (reference_store, reference_outcome) = reorganisation.run_sequentially();
        let mut random = SeededRandom::new(seed);
        let pipeline_options = helping(options(
            random.below(6),
            1 + random.below(6),
            1 + random.below(4),
        ));
        let initial = reorganisation.common_and_a.initial_prepared_set().unwrap();

        let (set, outcome) = reorganisation.run_in_pipeline_on(initial, pipeline_options);

        assert_eq!(
            outcome, reference_outcome,
            "seed {seed}, {pipeline_options:?}"
        );
        assert!(
            set.holds_the_same_coins_as(&reference_store).unwrap(),
            "seed {seed}"
        );
    }
}

/// The same on a store of anyone's, through `OrderedStore`: what it connects, it takes back.
#[test]
fn inverse_reorganisation_on_any_store_matches_the_simple_set() {
    for seed in 0..20_u64 {
        let reorganisation = Reorganisation::generate(seed);
        let (reference_store, reference_outcome) = reorganisation.run_sequentially();
        let initial = OrderedStore(reorganisation.common_and_a.initial_store().unwrap());

        let (OrderedStore(store), outcome) =
            reorganisation.run_in_pipeline_on(initial, helping(options(2, 4, 2)));

        assert_eq!(outcome, reference_outcome, "seed {seed}");
        assert_eq!(store, reference_store, "seed {seed}");
    }
}

/// With the ordered thread helping, a later check failure still does not hide a slower
/// earlier failure; the slow block's slices may run on the ordered thread itself.
#[test]
fn breaking_with_the_ordered_thread_helping_a_slower_earlier_failure_is_still_reported() {
    let faults = [
        (1, PlannedFault::OutputsExceedInputs),
        (4, PlannedFault::BadMerkleRoot),
    ];
    let chain = generate_chain(32, COINS, 8, &faults);
    let verifier = SlowBlockVerifier {
        slow_height: chain.first_height + 1,
    };
    let (sequential_store, sequential_outcome) =
        sequential_run(&chain, &MarkerVerifier, UndoRetention::Discard);

    for worker_count in [1, 4] {
        let pipeline_options = helping(options(worker_count, 8, 1));
        let (store, outcome) =
            pipeline_run(&chain, &verifier, pipeline_options, UndoRetention::Discard);

        let failure = outcome.first_failure.as_ref().unwrap();
        assert_eq!(failure.position, 1, "{worker_count} workers");
        assert!(matches!(failure.error, BlockError::Verify(_)));
        assert_eq!(outcome, sequential_outcome, "{worker_count} workers");
        assert_eq!(store, sequential_store, "{worker_count} workers");
    }
}

/// Whether the ordered thread helps changes when work is done, never what it gives.
#[test]
fn neutral_the_ordered_thread_role_changes_neither_the_verdict_nor_the_set() {
    let faulty = generate_chain(39, COINS, 12, &[(7, PlannedFault::RejectedByVerifier)]);
    let valid = generate_chain(41, COINS, 12, &[]);
    for chain in [&faulty, &valid] {
        let dedicated = options(3, 4, 2);
        let (dedicated_store, dedicated_outcome) =
            pipeline_run(chain, &MarkerVerifier, dedicated, UndoRetention::Keep);
        let (helping_store, helping_outcome) = pipeline_run(
            chain,
            &MarkerVerifier,
            helping(dedicated),
            UndoRetention::Keep,
        );

        assert_eq!(helping_outcome, dedicated_outcome);
        assert_eq!(helping_store, dedicated_store);
    }
}

/// What the pipeline confirmed, it can disconnect: the undo records it keeps bring the
/// set back to where it started.
#[test]
fn inverse_disconnecting_what_the_pipeline_confirmed_restores_the_initial_set() {
    let chain = generate_chain(38, COINS, 12, &[]);
    let (mut store, outcome) = pipeline_run(
        &chain,
        &MarkerVerifier,
        options(3, 4, 2),
        UndoRetention::Keep,
    );
    assert_ne!(store, chain.initial_store().unwrap());

    disconnect_blocks(&mut store, &outcome.undo_records).unwrap();

    assert_eq!(store, chain.initial_store().unwrap());
}

/// Memory stays bounded: two blocks verified at the same time are always closer than
/// the window, since a block is dispatched only within the window past the last
/// confirmed one.
#[test]
fn derived_blocks_verified_at_the_same_time_lie_closer_than_the_window() {
    let chain = generate_chain(37, COINS, 40, &[]);
    for window_blocks in [1, 3, 6] {
        let verifier = SpreadRecordingVerifier::default();
        let (_, outcome) = pipeline_run(
            &chain,
            &verifier,
            options(6, window_blocks, 1),
            UndoRetention::Discard,
        );

        assert_eq!(outcome.confirmed_block_count, 40);
        let widest = *verifier.widest_spread_blocks.lock().unwrap();
        assert!(
            usize::try_from(widest).unwrap() < window_blocks,
            "window {window_blocks}: blocks {widest} apart"
        );
    }
}
