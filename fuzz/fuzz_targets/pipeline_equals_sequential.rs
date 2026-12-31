// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The pipeline against one thread, on chains the fuzzer chooses: the input draws the seed of a chain,
//! up to six faults of thirteen kinds, several to a block, the number of workers, the window, the
//! slices and the role of the calling thread. On the simple set, on the prepared one, and on one split
//! among the threads, which connect several blocks at once, all must reach the same verdict and the
//! same coins, and the first invalid block must be the earliest fault placed.

#![no_main]

use std::num::NonZeroUsize;

use bitcoin2050_utxo_store::ReferenceStore;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlacedFault, generate_chain_with_placed_faults,
};
use bitcoin2050_validation::{
    ChainOutcome, ExecutionError, OrderedThreadRole, PipelineOptions, UndoRetention,
    validate_in_pipeline, validate_sequentially,
};
use libfuzzer_sys::fuzz_target;

/// Coins of the initial set: enough for the spends of eight blocks.
const INITIAL_COIN_COUNT: usize = 32;
/// Blocks in a chain, at most: small chains keep each run short.
const LARGEST_BLOCK_COUNT: usize = 8;
const LARGEST_FAULT_COUNT: usize = 6;
const LARGEST_WORKER_COUNT: usize = 3;
const LARGEST_WINDOW_BLOCKS: usize = 8;
const LARGEST_SLICE_TRANSACTIONS: usize = 4;
/// The largest slice in bytes of inputs: from one input alone to every one of a small block.
const LARGEST_SLICE_INPUT_BYTES: usize = 1_024;
const SEED_BYTES: usize = 8;

/// Reads the input byte by byte; past its end, every byte reads as zero.
struct InputReader<'input> {
    bytes: &'input [u8],
}

impl InputReader<'_> {
    fn next_byte(&mut self) -> u8 {
        let Some((first, rest)) = self.bytes.split_first() else {
            return 0;
        };
        self.bytes = rest;
        *first
    }

    /// A number in `0..bound`, or 0 when `bound` is 0.
    fn below(&mut self, bound: usize) -> usize {
        let byte = usize::from(self.next_byte());
        byte.checked_rem(bound).unwrap_or(0)
    }

    fn seed(&mut self) -> u64 {
        let mut seed_bytes = [0_u8; SEED_BYTES];
        for byte in &mut seed_bytes {
            *byte = self.next_byte();
        }
        u64::from_le_bytes(seed_bytes)
    }

    fn non_zero_up_to(&mut self, largest: usize) -> NonZeroUsize {
        let drawn = self.below(largest).saturating_add(1);
        NonZeroUsize::new(drawn).unwrap_or(NonZeroUsize::MIN)
    }
}

/// One case drawn from the input.
struct Case {
    faults: Vec<(usize, PlacedFault)>,
    block_count: usize,
    options: PipelineOptions,
    chain: GeneratedChain,
}

fn draw_case(input: &[u8]) -> Case {
    let mut reader = InputReader { bytes: input };
    let seed = reader.seed();
    let block_count = reader.below(LARGEST_BLOCK_COUNT.saturating_add(1));
    let role = if reader.next_byte().is_multiple_of(2) {
        OrderedThreadRole::HelpsWhenIdle
    } else {
        OrderedThreadRole::OrderedStagesOnly
    };
    let options = PipelineOptions {
        worker_count: reader.below(LARGEST_WORKER_COUNT.saturating_add(1)),
        window_blocks: reader.non_zero_up_to(LARGEST_WINDOW_BLOCKS),
        verify_slice_transactions: reader.non_zero_up_to(LARGEST_SLICE_TRANSACTIONS),
        verify_slice_input_bytes: reader.non_zero_up_to(LARGEST_SLICE_INPUT_BYTES),
        ordered_thread_role: role,
    };
    let mut faults = Vec::new();
    for _ in 0..reader.below(LARGEST_FAULT_COUNT.saturating_add(1)) {
        let position = reader.below(block_count.max(1));
        let kind_index = reader.below(PlacedFault::ALL.len());
        let kind = PlacedFault::ALL.get(kind_index).copied();
        faults.extend(kind.map(|placed_fault| (position, placed_fault)));
    }
    let chain = generate_chain_with_placed_faults(seed, INITIAL_COIN_COUNT, block_count, &faults);
    Case {
        faults,
        block_count,
        options,
        chain,
    }
}

/// An outcome and the coins it left, as each executor reports them.
type Run<Set> = Result<(ChainOutcome, Set), ExecutionError>;

fn sequential_on<Set: bitcoin2050_validation::OrderedSet>(mut set: Set, case: &Case) -> Run<Set> {
    let report = validate_sequentially(
        &mut set,
        &case.chain.segment(),
        &MarkerVerifier,
        UndoRetention::Keep,
    )?;
    Ok((report.outcome, set))
}

fn pipeline_on<Set: bitcoin2050_validation::OrderedSet>(mut set: Set, case: &Case) -> Run<Set> {
    let report = validate_in_pipeline(
        &mut set,
        &case.chain.segment(),
        &MarkerVerifier,
        case.options,
        UndoRetention::Keep,
    )?;
    Ok((report.outcome, set))
}

/// The coins of `set` in a set split among the threads, however few they are.
fn split_among_threads(set: PreparedSet) -> PreparedSet {
    let mut split = PreparedSet::new_in_shards();
    split.split_now();
    set.move_all_into(&mut split);
    split
}

/// Whether a prepared-set run reached the reference's outcome and coins.
fn prepared_run_matches(
    run: &Run<PreparedSet>,
    reference: &(ChainOutcome, ReferenceStore),
) -> bool {
    let Ok((outcome, set)) = run else {
        return false;
    };
    let is_same_set = set.holds_the_same_coins_as(&reference.1);
    *outcome == reference.0 && is_same_set == Ok(true)
}

fuzz_target!(|input: &[u8]| {
    let case = draw_case(input);
    // Random txids never collide: an initial set that cannot be built would be a
    // generator fault, and there is then nothing to compare.
    let (Ok(reference_store), Ok(prepared_store)) = (
        case.chain.initial_store(),
        case.chain.initial_prepared_set(),
    ) else {
        return;
    };
    let reference = sequential_on(reference_store.clone(), &case);
    let pipeline_on_reference = pipeline_on(reference_store, &case);
    let sequential_on_prepared = sequential_on(prepared_store.clone(), &case);
    let pipeline_on_split = pipeline_on(split_among_threads(prepared_store.clone()), &case);
    let pipeline_on_prepared = pipeline_on(prepared_store, &case);

    let context = format!("faults {:?}, {:?}", case.faults, case.options);
    assert_eq!(pipeline_on_reference, reference, "{context}");
    let Ok(reference) = reference else {
        return;
    };
    assert!(
        prepared_run_matches(&sequential_on_prepared, &reference),
        "sequential, prepared set, {context}"
    );
    assert!(
        prepared_run_matches(&pipeline_on_prepared, &reference),
        "pipeline, prepared set, {context}"
    );
    assert!(
        prepared_run_matches(&pipeline_on_split, &reference),
        "pipeline, set split among the threads, {context}"
    );
    let earliest_fault = case
        .faults
        .iter()
        .map(|(position, _)| *position)
        .filter(|position| *position < case.block_count)
        .min();
    let first_failure = reference
        .0
        .first_failure
        .as_ref()
        .map(|failure| failure.position);
    assert_eq!(first_failure, earliest_fault, "{context}");
});
