// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blocks handed over decoded: a node that decoded a block when it received it does not decode it
//! again to connect it.
//!
//! Both executors must give the same verdict and the same set as from the bytes, and take every
//! block handed over.

use std::num::NonZeroUsize;

use bitcoin2050_primitives::{Block, IdentifiedBlock};
use bitcoin2050_utxo_store::ReferenceStore;
use bitcoin2050_validation::check::{BlockPlace, DecodedBlocks, HeaderCheck, check_block_at};
use bitcoin2050_validation::pipeline::DEFAULT_VERIFY_SLICE_INPUT_BYTES;
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlacedFault, PlannedFault, generate_chain,
    generate_chain_with_placed_faults,
};
use bitcoin2050_validation::{
    ChainOutcome, ChainSegment, OrderedThreadRole, PipelineOptions, UndoRetention,
    validate_in_pipeline, validate_sequentially,
};

const COINS: usize = 48;
const BLOCKS: usize = 6;
const FAULT_POSITION: usize = 3;
const SEEDS: [u64; 4] = [5, 23, 2_027, 31_337];

type BothOutcomes = [(ReferenceStore, ChainOutcome); 2];

/// Each block decoded with its identifiers, as a node decodes it on receipt.
fn decoded_blocks_of(chain: &GeneratedChain) -> Vec<IdentifiedBlock> {
    let mut decoded = Vec::new();
    for block_bytes in &chain.blocks {
        decoded.push(Block::decode_exact_with_identifiers(block_bytes).unwrap());
    }
    decoded
}

fn options() -> PipelineOptions {
    PipelineOptions {
        worker_count: 3,
        window_blocks: NonZeroUsize::new(4).unwrap(),
        verify_slice_transactions: NonZeroUsize::new(2).unwrap(),
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        ordered_thread_role: OrderedThreadRole::HelpsWhenIdle,
    }
}

/// `chain`'s segment, with `handed_over`.
fn segment_with<'blocks>(
    chain: &'blocks GeneratedChain,
    handed_over: &'blocks DecodedBlocks,
) -> ChainSegment<'blocks> {
    chain.segment().with_decoded_blocks(handed_over)
}

/// Both executors' outcomes on `chain`, each given its own copy of `decoded` when there
/// is one; and how many blocks each left untaken.
fn outcomes_of(
    chain: &GeneratedChain,
    decoded: Option<&[IdentifiedBlock]>,
) -> (BothOutcomes, [usize; 2]) {
    let sequential_blocks = DecodedBlocks::new(decoded.unwrap_or_default().to_vec());
    let pipeline_blocks = DecodedBlocks::new(decoded.unwrap_or_default().to_vec());
    let mut sequential_store = chain.initial_store().unwrap();
    let sequential = validate_sequentially(
        &mut sequential_store,
        &segment_with(chain, &sequential_blocks),
        &MarkerVerifier,
        UndoRetention::Keep,
    )
    .unwrap();
    let mut pipeline_store = chain.initial_store().unwrap();
    let pipelined = validate_in_pipeline(
        &mut pipeline_store,
        &segment_with(chain, &pipeline_blocks),
        &MarkerVerifier,
        options(),
        UndoRetention::Keep,
    )
    .unwrap();
    let outcomes = [
        (sequential_store, sequential.outcome),
        (pipeline_store, pipelined.outcome),
    ];
    let untaken = [
        sequential_blocks.remaining_count(),
        pipeline_blocks.remaining_count(),
    ];
    (outcomes, untaken)
}

/// The outcomes without the blocks decoded, then with them handed over.
fn outcomes_without_and_with(chain: &GeneratedChain) -> (BothOutcomes, BothOutcomes) {
    let decoded = decoded_blocks_of(chain);
    let (without, _) = outcomes_of(chain, None);
    let (with, _) = outcomes_of(chain, Some(&decoded));
    (without, with)
}

#[test]
fn passing_honest_chains_reach_the_same_set_with_the_blocks_handed_over_decoded() {
    for seed in SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);

        let (without, with) = outcomes_without_and_with(&chain);

        assert_eq!(with, without, "seed {seed}");
    }
}

/// Every fault of the corpus, planned or placed, mutations included: the same verdict
/// with the blocks handed over decoded as without them.
#[test]
fn breaking_every_fault_of_the_corpus_gets_the_same_verdict_with_the_blocks_decoded() {
    for seed in SEEDS {
        for fault in PlannedFault::ALL {
            let chain = generate_chain(seed, COINS, BLOCKS, &[(FAULT_POSITION, fault)]);
            let (without, with) = outcomes_without_and_with(&chain);
            assert_eq!(with, without, "{fault:?}, seed {seed}");
        }
        for placed in PlacedFault::ALL {
            let chain =
                generate_chain_with_placed_faults(seed, COINS, BLOCKS, &[(FAULT_POSITION, placed)]);
            let (without, with) = outcomes_without_and_with(&chain);
            assert_eq!(with, without, "{placed:?}, seed {seed}");
        }
    }
}

/// Blocks for another number of blocks than the segment holds are not taken.
#[test]
fn neutral_blocks_for_another_number_of_blocks_are_not_taken() {
    let chain = generate_chain(SEEDS[0], COINS, BLOCKS, &[]);
    let mut decoded = decoded_blocks_of(&chain);
    decoded.pop();
    let handed_over = DecodedBlocks::new(decoded);

    let segment = chain.segment().with_decoded_blocks(&handed_over);

    assert!(segment.decoded_blocks().is_none());
}

/// A block handed over at the wrong place (another block's decoding) is not taken for
/// the bytes there: they are decoded instead, and the verdict and set are those of a
/// segment without blocks handed over.
#[test]
fn inverse_a_block_handed_over_at_the_wrong_place_falls_back_to_the_bytes() {
    let chain = generate_chain(SEEDS[1], COINS, BLOCKS, &[]);
    let mut decoded = decoded_blocks_of(&chain);
    decoded.swap(FAULT_POSITION, FAULT_POSITION + 1);

    let (with_swapped, _) = outcomes_of(&chain, Some(&decoded));

    let (without, _) = outcomes_of(&chain, None);
    assert_eq!(with_swapped, without);
}

/// Both executors take every block handed over: none is decoded a second time.
#[test]
fn derived_every_block_handed_over_is_taken_by_both_executors() {
    let chain = generate_chain(SEEDS[2], COINS, BLOCKS, &[]);
    let decoded = decoded_blocks_of(&chain);

    let (_, untaken) = outcomes_of(&chain, Some(&decoded));

    assert_eq!(untaken, [0, 0]);
}

/// The blocks handed over are counted, and split where a segment ends: each part has its own.
#[test]
fn derived_the_blocks_handed_over_are_counted_and_split() {
    let chain = generate_chain(SEEDS[3], COINS, 5, &[]);
    let decoded = decoded_blocks_of(&chain);
    let mut first = DecodedBlocks::new(decoded.clone());

    let last = first.split_off(3);

    assert!(DecodedBlocks::new(Vec::new()).is_empty());
    for (blocks, expected) in [(&first, 3), (&last, 2)] {
        assert!(!blocks.is_empty());
        assert_eq!(blocks.len(), expected);
        assert_eq!(blocks.remaining_count(), expected);
    }
    assert_eq!(last.spent_by(0), DecodedBlocks::new(decoded).spent_by(3));
    assert_eq!(first.split_off(9).len(), 0);
    assert_eq!(first.len(), 3);
}

/// Whoever checks a block may keep it with the identifiers of its transactions, which are not hashed again.
#[test]
fn inverse_a_block_checked_gives_back_what_was_decoded() {
    let chain = generate_chain(SEEDS[0], COINS, BLOCKS, &[]);
    let segment = chain.segment();
    for (position, decoded_before) in decoded_blocks_of(&chain).iter().enumerate() {
        let place = BlockPlace {
            network: segment.network(),
            height: segment.height_of(position).unwrap(),
            header_check: HeaderCheck::AlreadyValidated,
        };

        let checked = check_block_at(place, &chain.blocks[position], None).unwrap();

        assert_eq!(**checked.identified_block(), *decoded_before);
        assert_eq!(checked.identified_block().block(), checked.block());
    }
}
