// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Several faults to a block, at drawn places: both executors, on both sets, reach the verdict and
//! the coins of one thread on the simple set.

use std::num::NonZeroUsize;
use std::thread;
use std::time::Duration;

use bitcoin2050_utxo_store::{ApplyError, ReferenceStore};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlacedFault, SeededRandom, generate_chain_with_placed_faults,
};
use bitcoin2050_validation::verify::{InputToVerify, InputVerdict, InputVerifier};
use bitcoin2050_validation::{
    BlockError, ChainOutcome, OrderedThreadRole, PipelineOptions, UndoRetention,
    validate_in_pipeline, validate_sequentially,
};

const COINS: usize = 64;
/// How long a slow block waits per input.
const SLOW_BLOCK_DELAY_PER_INPUT: Duration = Duration::from_micros(300);

/// Slows down one block in two, chosen from a seed, so that blocks finish out of order.
/// (The same idea as the verifier of `pipeline_equivalence.rs`, whose file is left as it
/// was written.)
struct SlowBlocksVerifier {
    seed: u64,
}

impl InputVerifier for SlowBlocksVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let mut random = SeededRandom::new(self.seed ^ u64::from(input.height));
        if random.one_in(2) {
            thread::sleep(SLOW_BLOCK_DELAY_PER_INPUT);
        }
        MarkerVerifier.verify_input(input)
    }
}

fn sequential_outcome(chain: &GeneratedChain) -> ChainOutcome {
    let mut set = chain.initial_store().unwrap();
    validate_sequentially(
        &mut set,
        &chain.segment(),
        &MarkerVerifier,
        UndoRetention::Discard,
    )
    .unwrap()
    .outcome
}

fn first_error(chain: &GeneratedChain) -> (usize, BlockError) {
    let failure = sequential_outcome(chain).first_failure.unwrap();
    (failure.position, failure.error)
}

#[test]
fn breaking_a_spend_placed_before_its_creation_fails_the_block_on_a_missing_coin() {
    for seed in 0..16 {
        let chain = generate_chain_with_placed_faults(
            seed,
            COINS,
            3,
            &[(1, PlacedFault::SpendCreatedLaterInBlock)],
        );

        let (position, error) = first_error(&chain);

        assert_eq!(position, 1, "seed {seed}");
        assert!(
            matches!(error, BlockError::Connect(ApplyError::MissingCoin { .. })),
            "seed {seed}: {error:?}"
        );
    }
}

#[test]
fn breaking_a_missing_second_input_fails_the_block_on_that_input() {
    for seed in 0..16 {
        let chain = generate_chain_with_placed_faults(
            seed,
            COINS,
            3,
            &[(2, PlacedFault::SecondInputMissing)],
        );

        let (position, error) = first_error(&chain);

        assert_eq!(position, 2, "seed {seed}");
        assert!(
            matches!(error, BlockError::Connect(ApplyError::MissingCoin { .. })),
            "seed {seed}: {error:?}"
        );
    }
}

/// A coinbase repeating the previous block's creates a coin that is still unspent: the
/// duplicate is refused at the coinbase, before any spend; the witnessless block before
/// it is valid.
#[test]
fn breaking_a_repeated_coinbase_fails_its_block_on_a_duplicate_coin() {
    for seed in 0..16 {
        let chain = generate_chain_with_placed_faults(
            seed,
            COINS,
            4,
            &[(2, PlacedFault::RepeatedCoinbase)],
        );

        let outcome = sequential_outcome(&chain);

        let failure = outcome.first_failure.unwrap();
        assert_eq!(failure.position, 2, "seed {seed}");
        assert_eq!(outcome.confirmed_block_count, 2, "seed {seed}");
        assert!(
            matches!(
                failure.error,
                BlockError::Connect(ApplyError::DuplicateCoin {
                    transaction_position: 0,
                    ..
                })
            ),
            "seed {seed}: {:?}",
            failure.error
        );
    }
}

/// With no previous coinbase to repeat, the fault is a missing second input: the block
/// still fails, at the connect stage.
#[test]
fn neutral_a_repeated_coinbase_in_the_first_block_falls_back_to_a_missing_input() {
    let chain =
        generate_chain_with_placed_faults(5, COINS, 2, &[(0, PlacedFault::RepeatedCoinbase)]);

    let (position, error) = first_error(&chain);

    assert_eq!(position, 0);
    assert!(
        matches!(error, BlockError::Connect(ApplyError::MissingCoin { .. })),
        "{error:?}"
    );
}

/// One seed's case: up to five faults of any placed kind at any position, several often
/// in one block, random options, and the ordered thread in either role.
struct SeededCase {
    block_count: usize,
    faults: Vec<(usize, PlacedFault)>,
    pipeline_options: PipelineOptions,
    chain: GeneratedChain,
}

impl SeededCase {
    fn draw(seed: u64) -> SeededCase {
        let mut random = SeededRandom::new(seed ^ 0x9_1ace);
        let block_count = random.below(13);
        let mut faults = Vec::new();
        for _ in 0..random.below(6) {
            let kind = PlacedFault::ALL[random.below(PlacedFault::ALL.len())];
            faults.push((random.below(block_count.max(1)), kind));
        }
        let role = if random.one_in(2) {
            OrderedThreadRole::HelpsWhenIdle
        } else {
            OrderedThreadRole::OrderedStagesOnly
        };
        let pipeline_options = PipelineOptions {
            worker_count: random.below(6),
            window_blocks: NonZeroUsize::new(1 + random.below(8)).unwrap(),
            verify_slice_transactions: NonZeroUsize::new(1 + random.below(4)).unwrap(),
            verify_slice_input_bytes: NonZeroUsize::new(1 + random.below(400)).unwrap(),
            ordered_thread_role: role,
        };
        let chain = generate_chain_with_placed_faults(seed, COINS, block_count, &faults);
        SeededCase {
            block_count,
            faults,
            pipeline_options,
            chain,
        }
    }

    fn earliest_fault_position(&self) -> Option<usize> {
        let positions = self.faults.iter().map(|(position, _)| *position);
        positions
            .filter(|position| *position < self.block_count)
            .min()
    }
}

/// What every executor on every set reached on one case.
struct Results {
    reference: ChainOutcome,
    reference_set: ReferenceStore,
    pipeline_on_reference: (ChainOutcome, ReferenceStore),
    sequential_on_prepared: (ChainOutcome, PreparedSet),
    pipeline_on_prepared: (ChainOutcome, PreparedSet),
}

/// The sequential executor on the simple set (the reference), then the pipeline on
/// it, then both executors on the prepared set; the pipeline with blocks slowed at random.
fn run_every_executor_on_every_set(case: &SeededCase, seed: u64) -> Results {
    let segment = case.chain.segment();
    let slow_blocks = SlowBlocksVerifier { seed };
    let mut reference_set = case.chain.initial_store().unwrap();
    let reference = validate_sequentially(
        &mut reference_set,
        &segment,
        &MarkerVerifier,
        UndoRetention::Keep,
    )
    .unwrap();
    let mut pipeline_reference_set = case.chain.initial_store().unwrap();
    let pipeline_on_reference = validate_in_pipeline(
        &mut pipeline_reference_set,
        &segment,
        &slow_blocks,
        case.pipeline_options,
        UndoRetention::Keep,
    )
    .unwrap();
    let mut sequential_prepared_set = case.chain.initial_prepared_set().unwrap();
    let sequential_on_prepared = validate_sequentially(
        &mut sequential_prepared_set,
        &segment,
        &MarkerVerifier,
        UndoRetention::Keep,
    )
    .unwrap();
    let mut pipeline_prepared_set = case.chain.initial_prepared_set().unwrap();
    let pipeline_on_prepared = validate_in_pipeline(
        &mut pipeline_prepared_set,
        &segment,
        &slow_blocks,
        case.pipeline_options,
        UndoRetention::Keep,
    )
    .unwrap();
    Results {
        reference: reference.outcome,
        reference_set,
        pipeline_on_reference: (pipeline_on_reference.outcome, pipeline_reference_set),
        sequential_on_prepared: (sequential_on_prepared.outcome, sequential_prepared_set),
        pipeline_on_prepared: (pipeline_on_prepared.outcome, pipeline_prepared_set),
    }
}

/// On 400 seeds, with several faults to a block at drawn places, of thirteen kinds: the pipeline
/// and the executor on one thread, on the simple set and on the prepared one, all reach the same
/// verdict and the same coins, and the first invalid block is the earliest fault placed.
#[test]
fn derived_on_400_seeded_chains_with_several_faults_per_block_every_executor_on_every_set_agrees() {
    for seed in 0..400_u64 {
        let case = SeededCase::draw(seed);
        let context = format!(
            "seed {seed}, faults {:?}, {:?}",
            case.faults, case.pipeline_options
        );

        let results = run_every_executor_on_every_set(&case, seed);

        let (pipeline_outcome, pipeline_set) = &results.pipeline_on_reference;
        assert_eq!(*pipeline_outcome, results.reference, "{context}");
        assert_eq!(*pipeline_set, results.reference_set, "{context}");
        for (outcome, prepared_set) in [
            &results.sequential_on_prepared,
            &results.pipeline_on_prepared,
        ] {
            assert_eq!(*outcome, results.reference, "{context}");
            let is_same = prepared_set.holds_the_same_coins_as(&results.reference_set);
            assert!(is_same.unwrap(), "{context}");
        }
        let first_failure = results
            .reference
            .first_failure
            .as_ref()
            .map(|failure| failure.position);
        assert_eq!(first_failure, case.earliest_fault_position(), "{context}");
    }
}
