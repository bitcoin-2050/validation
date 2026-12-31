// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A set in shards takes several blocks at once, on several threads: the verdict, the records and the
//! coins are those of one thread, on the simple set, one block after the other.

use std::num::NonZeroUsize;

use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, ReferenceStore,
    SpentCoins, TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::check::CheckedBlock;
use bitcoin2050_validation::prepared_set::{KeyPreparer, PreparedSet};
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlacedFault, PlannedFault, SeededRandom, generate_chain,
    generate_chain_with_placed_faults,
};
use bitcoin2050_validation::verify::ConnectedBlock;
use bitcoin2050_validation::{
    ChainOutcome, ConnectedTogether, Crew, ExecutionError, OrderedSet, OrderedThreadRole,
    PipelineOptions, UndoRetention, disconnect_blocks, validate_in_pipeline, validate_sequentially,
};

const COINS: usize = 64;
const BLOCKS: usize = 24;
const SEEDS: u64 = 40;

/// A set that takes several blocks at once, however few coins it holds.
fn set_in_shards(coins: &[(OutPoint, Coin)]) -> PreparedSet {
    let mut set = PreparedSet::new_in_shards();
    let created = coins.iter().map(|(outpoint, coin)| CoinCreation {
        outpoint: *outpoint,
        coin: coin.clone(),
        rule: CreationRule::MustBeNew,
    });
    let funding = BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created: created.collect(),
        }],
    };
    set.apply_block(&funding).unwrap();
    set.split_now();
    set
}

fn options(thread_count: usize, window_blocks: usize) -> PipelineOptions {
    PipelineOptions {
        window_blocks: NonZeroUsize::new(window_blocks).unwrap(),
        ordered_thread_role: OrderedThreadRole::HelpsWhenIdle,
        ..PipelineOptions::with_threads(NonZeroUsize::new(thread_count).unwrap())
    }
}

fn one_thread(chain: &GeneratedChain, retention: UndoRetention) -> (ReferenceStore, ChainOutcome) {
    let mut store = chain.initial_store().unwrap();
    let report =
        validate_sequentially(&mut store, &chain.segment(), &MarkerVerifier, retention).unwrap();
    (store, report.outcome)
}

fn several_threads<Set: OrderedSet>(
    set: &mut Set,
    chain: &GeneratedChain,
    pipeline_options: PipelineOptions,
    retention: UndoRetention,
) -> Result<ChainOutcome, ExecutionError> {
    let segment = chain.segment();
    let report = validate_in_pipeline(set, &segment, &MarkerVerifier, pipeline_options, retention)?;
    Ok(report.outcome)
}

/// A set that notes how many blocks it was given at once, and may fail.
struct Watched {
    set: PreparedSet,
    largest_group: usize,
    fails: bool,
}

impl Watched {
    fn over(set: PreparedSet) -> Watched {
        Watched {
            set,
            largest_group: 0,
            fails: false,
        }
    }
}

impl OrderedSet for Watched {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        OrderedSet::key_preparer(&self.set)
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        self.set.connect_checked(block)
    }

    fn connects_together(&self) -> bool {
        self.set.connects_together()
    }

    fn connect_together(
        &mut self,
        blocks: Vec<CheckedBlock>,
        crew: &Crew<'_>,
    ) -> ConnectedTogether {
        assert!(!self.fails, "a fault of the set");
        self.largest_group = self.largest_group.max(blocks.len());
        self.set.connect_together(blocks, crew)
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        self.set.disconnect_connected(block)
    }
}

/// Valid chains: the same records, block by block, and the same coins, whatever the threads and the
/// window.
#[test]
fn passing_blocks_connected_together_end_as_those_of_one_thread() {
    let mut largest_group = 0;
    for seed in 0..SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);
        let (reference, expected) = one_thread(&chain, UndoRetention::Keep);
        for (thread_count, window) in [(1, 8), (2, 64), (4, 3), (8, 64)] {
            let mut watched = Watched::over(set_in_shards(&chain.initial_coins));

            let pipeline_options = options(thread_count, window);
            let outcome =
                several_threads(&mut watched, &chain, pipeline_options, UndoRetention::Keep);

            assert_eq!(outcome.unwrap(), expected, "seed {seed}, {thread_count}");
            let same_coins = watched.set.holds_the_same_coins_as(&reference);
            assert_eq!(same_coins, Ok(true), "seed {seed}, {thread_count} threads");
            largest_group = largest_group.max(watched.largest_group);
        }
    }
    assert!(largest_group > 1, "no two blocks were connected together");
}

/// Up to three faults of any kind, at drawn places of drawn blocks: the first block refused is the
/// same, for the same reason, and the coins are those of the blocks before it.
#[test]
fn breaking_the_first_faulty_block_is_refused_for_the_reason_of_one_thread() {
    let mut random = SeededRandom::new(0x5e7e_7a1b);
    for seed in 0..4 * SEEDS {
        let mut faults = Vec::new();
        for _ in 0..random.between_one_and(3) {
            let kind = PlacedFault::ALL[random.below(PlacedFault::ALL.len())];
            faults.push((random.below(BLOCKS), kind));
        }
        let chain = generate_chain_with_placed_faults(seed, COINS, BLOCKS, &faults);
        let (reference, expected) = one_thread(&chain, UndoRetention::Discard);
        for thread_count in [2, 6] {
            let mut set = set_in_shards(&chain.initial_coins);

            let pipeline_options = options(thread_count, 64);
            let outcome =
                several_threads(&mut set, &chain, pipeline_options, UndoRetention::Discard);

            assert_eq!(outcome.unwrap(), expected, "seed {seed}, {faults:?}");
            assert_eq!(
                set.holds_the_same_coins_as(&reference),
                Ok(true),
                "seed {seed}, {faults:?}"
            );
        }
    }
}

/// A set that fails stops the validation with an internal fault that names a block, and gives no
/// verdict.
#[test]
fn breaking_a_panic_of_the_set_is_an_internal_fault_and_no_verdict() {
    let chain = generate_chain(70, COINS, BLOCKS, &[]);
    let mut watched = Watched::over(set_in_shards(&chain.initial_coins));
    watched.fails = true;

    let outcome = several_threads(&mut watched, &chain, options(4, 16), UndoRetention::Keep);

    assert_eq!(
        outcome,
        Err(ExecutionError::OrderedThreadPanicked { position: 0 })
    );
}

/// The caller that takes a few coins at a time gets as many blocks as when they are connected one by
/// one: the blocks connected together never go past what it asked.
#[test]
fn neutral_what_the_caller_takes_at_once_does_not_depend_on_the_blocks_connected_together() {
    let mut largest_group = 0;
    for seed in 0..SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);
        for spent_bytes in [1, 500, 1_000, 2_000, 5_000, 200_000, 50_000_000] {
            let retention = UndoRetention::KeepUpTo { spent_bytes };
            let mut by_one = PreparedSet::holding(&chain.initial_coins).unwrap();
            let mut by_several = Watched::over(set_in_shards(&chain.initial_coins));

            let expected = several_threads(&mut by_one, &chain, options(1, 64), retention);
            let outcome = several_threads(&mut by_several, &chain, options(4, 64), retention);

            assert_eq!(outcome, expected, "seed {seed}, {spent_bytes} bytes");
            assert_eq!(by_several.set.holds_the_same_coins_as(&by_one), Ok(true));
            largest_group = largest_group.max(by_several.largest_group);
        }
    }
    assert!(largest_group > 1, "no two blocks were connected together");
}

/// Blocks connected together are disconnected one by one, from the records of their connection, and
/// connected again.
#[test]
fn inverse_blocks_connected_together_are_disconnected_then_connected_again() {
    for seed in 0..SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);
        let mut set = set_in_shards(&chain.initial_coins);
        let first = several_threads(&mut set, &chain, options(4, 64), UndoRetention::Keep).unwrap();

        disconnect_blocks(&mut set, &first.undo_records).unwrap();
        let restored = set.holds_the_same_coins_as(&chain.initial_store().unwrap());
        let again = several_threads(&mut set, &chain, options(4, 64), UndoRetention::Keep).unwrap();

        assert_eq!(restored, Ok(true), "seed {seed}");
        assert_eq!(again, first, "seed {seed}");
    }
}

/// Every kind of fault stops the chain at its block, with several threads as with one, wherever the
/// block is: the first, in the middle, the last.
#[test]
fn derived_each_kind_of_fault_is_found_at_each_place() {
    for kind in PlannedFault::ALL {
        for position in [0, 1, BLOCKS / 2, BLOCKS - 1] {
            let chain = generate_chain(77, COINS, BLOCKS, &[(position, kind)]);
            let (reference, expected) = one_thread(&chain, UndoRetention::Discard);
            let mut set = set_in_shards(&chain.initial_coins);

            let outcome = several_threads(&mut set, &chain, options(4, 64), UndoRetention::Discard);

            let outcome = outcome.unwrap();
            assert_eq!(outcome, expected, "{kind:?} at {position}");
            assert_eq!(outcome.confirmed_block_count, position, "{kind:?}");
            assert_eq!(set.holds_the_same_coins_as(&reference), Ok(true));
        }
    }
}
