// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blocks handed over with the rules they already passed: a node that checks a block before it
//! relays it does not check it again before it connects it.
//!
//! Both executors must give the same verdict and the same set with the checked rules as without
//! them, and take them only for the block, the place and the receipt checks they were run for.

use std::num::NonZeroUsize;
use std::sync::Arc;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{
    Block, IdentifiedBlock, SerializedAmount, TransactionEncoding, TransactionOutput,
};
use bitcoin2050_utxo_store::{CoinCreation, ReferenceStore};
use bitcoin2050_validation::check::{
    BlockPlace, CheckedRules, DecodedBlocks, HeaderCheck, ReceiptChecks, check_block_at,
    check_decoded_block,
};
use bitcoin2050_validation::pipeline::DEFAULT_VERIFY_SLICE_INPUT_BYTES;
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlacedFault, PlannedFault, generate_chain,
    generate_chain_with_placed_faults,
};
use bitcoin2050_validation::{
    ChainOutcome, OrderedThreadRole, PipelineOptions, UndoRetention, validate_in_pipeline,
    validate_sequentially,
};

const COINS: usize = 48;
const BLOCKS: usize = 6;
const FAULT_POSITION: usize = 3;
const SEEDS: [u64; 4] = [5, 23, 2_027, 31_337];

type BothOutcomes = [(ReferenceStore, ChainOutcome); 2];

/// A block decoded with its identifiers, and the rules of the check stage it passed,
/// if it passed them.
type HandedOver = (IdentifiedBlock, Option<CheckedRules>);

fn options() -> PipelineOptions {
    PipelineOptions {
        worker_count: 3,
        window_blocks: NonZeroUsize::new(4).unwrap(),
        verify_slice_transactions: NonZeroUsize::new(2).unwrap(),
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        ordered_thread_role: OrderedThreadRole::HelpsWhenIdle,
    }
}

/// Where the segment of a generated chain checks the block at `position`.
fn place_at(chain: &GeneratedChain, position: usize) -> BlockPlace {
    BlockPlace {
        network: Network::Mainnet,
        height: chain.first_height + u32::try_from(position).unwrap(),
        header_check: HeaderCheck::AlreadyValidated,
    }
}

/// Each block decoded, with the rules it passed checked at `place` under
/// `receipt_checks`, as a node checks a block before relaying it.
fn checked_blocks_of(
    chain: &GeneratedChain,
    place: impl Fn(usize) -> BlockPlace,
    receipt_checks: ReceiptChecks,
) -> Vec<HandedOver> {
    let mut handed_over = Vec::new();
    for (position, block_bytes) in chain.blocks.iter().enumerate() {
        let identified = Block::decode_exact_with_identifiers(block_bytes).unwrap();
        let rules = check_decoded_block(
            place(position),
            receipt_checks,
            &identified,
            block_bytes.len(),
        )
        .ok();
        handed_over.push((identified, rules));
    }
    handed_over
}

/// Both executors' outcomes on `chain` with `handed_over`, each its own copy; and how
/// many blocks each took with their checked rules.
fn outcomes_with(chain: &GeneratedChain, handed_over: &[HandedOver]) -> (BothOutcomes, [usize; 2]) {
    let sequential_blocks = DecodedBlocks::with_checked_rules(handed_over.to_vec());
    let pipeline_blocks = DecodedBlocks::with_checked_rules(handed_over.to_vec());
    let mut sequential_store = chain.initial_store().unwrap();
    let sequential = validate_sequentially(
        &mut sequential_store,
        &chain.segment().with_decoded_blocks(&sequential_blocks),
        &MarkerVerifier,
        UndoRetention::Keep,
    )
    .unwrap();
    let mut pipeline_store = chain.initial_store().unwrap();
    let pipelined = validate_in_pipeline(
        &mut pipeline_store,
        &chain.segment().with_decoded_blocks(&pipeline_blocks),
        &MarkerVerifier,
        options(),
        UndoRetention::Keep,
    )
    .unwrap();
    let outcomes = [
        (sequential_store, sequential.outcome),
        (pipeline_store, pipelined.outcome),
    ];
    let reused = [
        sequential_blocks.reused_rules_count(),
        pipeline_blocks.reused_rules_count(),
    ];
    (outcomes, reused)
}

/// The outcomes with the blocks handed over decoded only, then with their checked rules.
fn outcomes_without_and_with_rules(chain: &GeneratedChain) -> (BothOutcomes, BothOutcomes) {
    let checked = checked_blocks_of(
        chain,
        |position| place_at(chain, position),
        ReceiptChecks::None,
    );
    let mut decoded_only = Vec::new();
    for (identified, _rules) in &checked {
        decoded_only.push((identified.clone(), None));
    }
    let (without, _) = outcomes_with(chain, &decoded_only);
    let (with, _) = outcomes_with(chain, &checked);
    (without, with)
}

/// Honest chains: the same set with the checked rules handed over, and both executors
/// take the rules of every block instead of running them again.
#[test]
fn passing_honest_chains_take_every_blocks_checked_rules_and_reach_the_same_set() {
    for seed in SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);
        let checked = checked_blocks_of(
            &chain,
            |position| place_at(&chain, position),
            ReceiptChecks::None,
        );

        let (with, reused) = outcomes_with(&chain, &checked);
        let (without, _) = outcomes_without_and_with_rules(&chain);

        assert_eq!(with, without, "seed {seed}");
        assert_eq!(reused, [BLOCKS, BLOCKS], "seed {seed}");
    }
}

/// Every fault of the corpus, planned or placed: the same verdict with the checked rules
/// handed over as without them (a block breaking a rule of the check stage has none to
/// hand over, and its fault is found where it was).
#[test]
fn breaking_every_fault_of_the_corpus_gets_the_same_verdict_with_the_checked_rules() {
    for seed in SEEDS {
        for fault in PlannedFault::ALL {
            let chain = generate_chain(seed, COINS, BLOCKS, &[(FAULT_POSITION, fault)]);
            let (without, with) = outcomes_without_and_with_rules(&chain);
            assert_eq!(with, without, "{fault:?}, seed {seed}");
        }
        for placed in PlacedFault::ALL {
            let chain =
                generate_chain_with_placed_faults(seed, COINS, BLOCKS, &[(FAULT_POSITION, placed)]);
            let (without, with) = outcomes_without_and_with_rules(&chain);
            assert_eq!(with, without, "{placed:?}, seed {seed}");
        }
    }
}

/// Rules checked at another height, or under other receipt checks, are not the ones the
/// segment asks for: none is taken, and the rules run.
#[test]
fn neutral_rules_checked_at_another_place_or_under_other_receipt_checks_are_not_taken() {
    let chain = generate_chain(SEEDS[0], COINS, BLOCKS, &[]);
    let another_height = |position: usize| BlockPlace {
        height: place_at(&chain, position).height + 1,
        ..place_at(&chain, position)
    };
    let at_another_height = checked_blocks_of(&chain, another_height, ReceiptChecks::None);
    let under_other_receipt_checks = checked_blocks_of(
        &chain,
        |position| place_at(&chain, position),
        ReceiptChecks::MerkleRootAndWitnessCommitment,
    );

    let (_, reused_at_another_height) = outcomes_with(&chain, &at_another_height);
    let (_, reused_under_other_checks) = outcomes_with(&chain, &under_other_receipt_checks);

    assert_eq!(reused_at_another_height, [0, 0]);
    assert_eq!(reused_under_other_checks, [0, 0]);
}

/// The other way: one block's rules handed over with another block are never taken for
/// it; that block's rules run, and the verdict and set are those without handed rules.
#[test]
fn inverse_rules_of_another_block_are_never_taken() {
    let chain = generate_chain(SEEDS[1], COINS, BLOCKS, &[]);
    let mut handed_over = checked_blocks_of(
        &chain,
        |position| place_at(&chain, position),
        ReceiptChecks::None,
    );
    let next_rules = handed_over[FAULT_POSITION + 1].1.clone();
    handed_over[FAULT_POSITION].1 = next_rules;

    let (with_swapped, reused) = outcomes_with(&chain, &handed_over);

    let (without, _) = outcomes_without_and_with_rules(&chain);
    assert_eq!(with_swapped, without);
    assert_eq!(reused, [BLOCKS - 1, BLOCKS - 1]);
}

/// One coin more in a block, and its rules hold the memory of that coin more, its script included.
#[test]
fn derived_the_memory_of_checked_rules_counts_each_coin_and_its_script() {
    const SCRIPT_BYTES: usize = 5_000;
    let chain = generate_chain(SEEDS[0], COINS, BLOCKS, &[]);
    let block = Block::decode_exact(&chain.blocks[0]).unwrap();
    let mut with_one_coin_more = block.clone();
    with_one_coin_more.transactions[0]
        .outputs
        .push(TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![0x51; SCRIPT_BYTES].into(),
        });
    let held_bytes_of = |checked: &Block| {
        let block_bytes = checked.encode(TransactionEncoding::WithWitness);
        let identified = Block::decode_exact_with_identifiers(&block_bytes).unwrap();
        let receipt_checks = ReceiptChecks::MerkleRootAndWitnessCommitment;
        let place = place_at(&chain, 0);
        check_decoded_block(place, receipt_checks, &identified, block_bytes.len())
            .unwrap()
            .held_bytes()
    };

    let added_bytes = held_bytes_of(&with_one_coin_more) - held_bytes_of(&block);

    assert_eq!(added_bytes, SCRIPT_BYTES + size_of::<CoinCreation>());
    assert!(held_bytes_of(&block) > size_of::<CoinCreation>() * block.transactions.len());
}

/// A block decoded before gets the verdict of its bytes, whatever fault it holds.
#[test]
fn derived_a_block_decoded_before_gets_the_verdict_of_its_bytes() {
    for seed in SEEDS {
        for placed in PlacedFault::ALL {
            let chain =
                generate_chain_with_placed_faults(seed, COINS, BLOCKS, &[(FAULT_POSITION, placed)]);
            for (position, block_bytes) in chain.blocks.iter().enumerate() {
                let identified = Block::decode_exact_with_identifiers(block_bytes).unwrap();
                let place = place_at(&chain, position);
                let decoded =
                    check_decoded_block(place, ReceiptChecks::None, &identified, block_bytes.len());
                let from_bytes = check_block_at(place, block_bytes, None);
                assert_eq!(decoded.err(), from_bytes.err(), "{placed:?}, seed {seed}");
            }
        }
    }
}

/// A node that mines reads the blocks while they are validated: given in an `Arc`, each is taken as one owned, and is still
/// the caller's at the end, with no copy of it left behind.
#[test]
fn neutral_a_block_shared_with_the_caller_is_taken_as_one_of_its_own() {
    let chain = generate_chain(SEEDS[1], COINS, BLOCKS, &[]);
    let place = |position| place_at(&chain, position);
    let owned = checked_blocks_of(&chain, place, ReceiptChecks::None);
    let mut shared = Vec::new();
    for (identified, rules) in owned.clone() {
        shared.push((Arc::new(identified), rules));
    }
    let blocks = DecodedBlocks::with_checked_rules(shared.clone());
    let mut store = chain.initial_store().unwrap();

    let validated = validate_sequentially(
        &mut store,
        &chain.segment().with_decoded_blocks(&blocks),
        &MarkerVerifier,
        UndoRetention::Keep,
    )
    .unwrap();

    let ([(owned_store, owned_outcome), _in_pipeline], _reused) = outcomes_with(&chain, &owned);
    assert_eq!(validated.outcome, owned_outcome);
    assert_eq!(store, owned_store);
    assert_eq!(blocks.reused_rules_count(), BLOCKS);
    // What the validation reports keeps the blocks it confirmed.
    drop(validated);
    for ((kept, _), (given, _)) in shared.iter().zip(&owned) {
        assert_eq!(kept.as_ref(), given);
        assert_eq!(Arc::strong_count(kept), 1);
    }
}
