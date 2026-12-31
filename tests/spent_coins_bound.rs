// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What the coins spent by the blocks of a segment may take (`UndoRetention::KeepUpTo`): past it,
//! the pipeline ends with the blocks it has, and the caller goes on with the others.

use std::num::NonZeroUsize;

use bitcoin2050_utxo_store::ReferenceStore;
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlannedFault, generate_chain, generated_segment,
};
use bitcoin2050_validation::verify::VerificationTally;
use bitcoin2050_validation::{BlockFailure, PipelineOptions, UndoRetention, validate_in_pipeline};

const COINS: usize = 64;
const BLOCKS: usize = 30;
const THREADS: usize = 4;

/// What a chain validated part by part came to.
struct Parts {
    /// The blocks of each part.
    block_counts: Vec<usize>,
    /// The hash of each block whose record was kept, in order.
    kept_heights: Vec<u32>,
    tally: VerificationTally,
    first_failure: Option<BlockFailure>,
    set: ReferenceStore,
}

fn validated_by_parts(chain: &GeneratedChain, retention: UndoRetention) -> Parts {
    let options = PipelineOptions::with_threads(NonZeroUsize::new(THREADS).unwrap());
    let mut parts = Parts {
        block_counts: Vec::new(),
        kept_heights: Vec::new(),
        tally: VerificationTally::default(),
        first_failure: None,
        set: chain.initial_store().unwrap(),
    };
    let mut done = 0;
    while done < chain.blocks.len() && parts.first_failure.is_none() {
        let first_height = chain.first_height + u32::try_from(done).unwrap();
        let segment = generated_segment(first_height, &chain.blocks[done..]);
        let report = validate_in_pipeline(
            &mut parts.set,
            &segment,
            &MarkerVerifier,
            options,
            retention,
        )
        .unwrap();
        let outcome = report.outcome;
        for record in &outcome.undo_records {
            parts.kept_heights.push(record.block().checked().height());
        }
        parts.block_counts.push(outcome.confirmed_block_count);
        parts.tally = parts.tally.combined_with(outcome.tally);
        parts.first_failure = outcome.first_failure;
        done += outcome.confirmed_block_count;
    }
    parts
}

fn every_height(chain: &GeneratedChain) -> Vec<u32> {
    let block_count = u32::try_from(chain.blocks.len()).unwrap();
    (chain.first_height..chain.first_height + block_count).collect()
}

/// Whatever the bound, the parts add up to the chain validated at once: the same set, the
/// same tally, every block's record once.
#[test]
fn passing_a_chain_validated_by_parts_comes_to_the_same() {
    let chain = generate_chain(5, COINS, BLOCKS, &[]);
    let whole = validated_by_parts(&chain, UndoRetention::Keep);
    for spent_bytes in [1, 500, 3_000] {
        let parts = validated_by_parts(&chain, UndoRetention::KeepUpTo { spent_bytes });

        assert_eq!(parts.set, whole.set, "{spent_bytes} bytes");
        assert_eq!(parts.tally, whole.tally, "{spent_bytes} bytes");
        assert_eq!(parts.kept_heights, every_height(&chain));
    }
    assert_eq!(whole.block_counts, [BLOCKS]);
}

/// A bound of a byte ends the run as soon as a block spent anything: a few blocks a part,
/// one at least, never the whole chain.
#[test]
fn breaking_a_run_past_its_bound_ends_with_the_blocks_it_has() {
    let chain = generate_chain(5, COINS, BLOCKS, &[]);

    let parts = validated_by_parts(&chain, UndoRetention::KeepUpTo { spent_bytes: 1 });

    assert!(parts.block_counts.len() > 1, "{:?}", parts.block_counts);
    assert!(
        parts
            .block_counts
            .iter()
            .all(|block_count| *block_count > 0)
    );
}

#[test]
fn neutral_a_bound_never_reached_changes_nothing() {
    let chain = generate_chain(6, COINS, BLOCKS, &[]);
    let most = UndoRetention::KeepUpTo {
        spent_bytes: usize::MAX,
    };

    assert_eq!(validated_by_parts(&chain, most).block_counts, [BLOCKS]);
}

/// An invalid block past an early end is found by a later run, at its height, with the set
/// of the blocks before it.
#[test]
fn inverse_an_invalid_block_is_found_whatever_the_parts() {
    let faults = [(20, PlannedFault::RejectedByVerifier)];
    let chain = generate_chain(7, COINS, BLOCKS, &faults);
    let whole = validated_by_parts(&chain, UndoRetention::Keep);
    let parts = validated_by_parts(&chain, UndoRetention::KeepUpTo { spent_bytes: 1 });

    let (of_whole, of_parts) = (whole.first_failure.unwrap(), parts.first_failure.unwrap());
    assert_eq!(of_parts.height, of_whole.height);
    assert_eq!(of_parts.error, of_whole.error);
    assert_eq!(parts.set, whole.set);
}

/// What a block's coins take follows their scripts, which nothing else counted.
#[test]
fn derived_the_bytes_of_the_spent_coins_count_their_scripts() {
    let chain = generate_chain(5, COINS, BLOCKS, &[]);
    let mut set = chain.initial_store().unwrap();
    let options = PipelineOptions::with_threads(NonZeroUsize::MIN);
    let report = validate_in_pipeline(
        &mut set,
        &chain.segment(),
        &MarkerVerifier,
        options,
        UndoRetention::Keep,
    )
    .unwrap();
    assert_eq!(report.outcome.undo_records.len(), BLOCKS);
    let mut spent_count = 0;
    for record in &report.outcome.undo_records {
        let coins = &record.block().spent_coins().spent;
        spent_count += coins.len();
        let script_bytes: usize = coins.iter().map(|(_, coin)| coin.script_pubkey.len()).sum();

        assert!(record.block().spent_bytes() >= script_bytes + 44 * coins.len());
    }
    assert_ne!(spent_count, 0);
}
