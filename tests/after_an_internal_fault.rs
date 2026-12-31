// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a program does once the validation stopped without judging any block: a thread that failed once, on a machine short of memory for
//! instance. The set holds the blocks before the fault, and the validator goes on right after them.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;

use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_validation::chain::{BlockBatch, ChainError, ChainValidator, ReceivedBatch};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::verify::{InputToVerify, InputVerdict, InputVerifier};
use bitcoin2050_validation::{ExecutionError, ScriptVerifier, UndoRetention};
use support::{
    CoinbaseClaim, FEE_SATS, RegtestChain, SUBSIDY_SATS, coins_of, expected_coins, mature_chain,
    options,
};

/// The calling thread alone, or others beside it.
const THREAD_COUNTS: [usize; 2] = [1, 4];
/// The blocks that spend a coin, one after the other, at the end of the chain.
const SPENDING_BLOCKS: u32 = 4;

/// Verifies the scripts, but for the first input that it is given at one height: there it fails, once.
struct FailsOnce {
    scripts: ScriptVerifier,
    failing_height: u32,
    has_failed: AtomicBool,
    /// Whether it leaves the inputs of the other blocks without a verdict.
    leaves_inputs_unjudged: bool,
}

impl FailsOnce {
    fn at_height(failing_height: u32) -> FailsOnce {
        FailsOnce {
            scripts: ScriptVerifier::new(),
            failing_height,
            has_failed: AtomicBool::new(false),
            leaves_inputs_unjudged: false,
        }
    }
}

impl InputVerifier for FailsOnce {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let is_the_failing_block = input.height == self.failing_height;
        assert!(
            !is_the_failing_block || self.has_failed.swap(true, Ordering::Relaxed),
            "no memory left, this once"
        );
        if self.leaves_inputs_unjudged && !is_the_failing_block {
            return InputVerdict::NotCovered;
        }
        self.scripts.verify_input(input)
    }
}

/// A chain whose last blocks spend a coin each, all of them valid.
fn chain_of_spends() -> RegtestChain {
    let mut chain = mature_chain();
    chain.mine_empty_blocks(SPENDING_BLOCKS);
    for height in 1..=SPENDING_BLOCKS {
        let output = chain.output_to_key(SUBSIDY_SATS - FEE_SATS);
        let payment = chain.spend(&[chain.coinbase_outpoint(height)], vec![output]);
        let block = chain.block_on_tip(vec![payment], CoinbaseClaim::Subsidy);
        chain.blocks.push(block);
    }
    chain
}

fn tip_height(chain: &RegtestChain) -> u32 {
    u32::try_from(chain.blocks.len() - 1).unwrap()
}

fn validator_on<'verifier>(
    chain: &RegtestChain,
    verifier: &'verifier FailsOnce,
    thread_count: usize,
) -> ChainValidator<'verifier> {
    let genesis = bitcoin::consensus::serialize(&chain.blocks[0]);
    let regtest = &ChainParameters::REGTEST;
    let threads = options(thread_count);
    ChainValidator::starting_at_genesis(PreparedSet::new(), &genesis, regtest, verifier, threads)
        .unwrap()
}

/// The blocks of `chain` from `first_height` on, as one batch.
fn batch_from(chain: &RegtestChain, first_height: u32) -> ReceivedBatch {
    let mut batch = BlockBatch::starting_at(first_height);
    for block in &chain.blocks[usize::try_from(first_height).unwrap()..] {
        batch.push(bitcoin::consensus::serialize(block)).unwrap();
    }
    batch.into()
}

/// The height after the last block that `validator` holds.
fn next_height(validator: &ChainValidator<'_>) -> u32 {
    u32::try_from(validator.block_times().len()).unwrap()
}

/// Gives the whole of `chain` to `validator`, whose verifier fails at the last block but one.
fn stop_before_the_end(validator: &mut ChainValidator<'_>, chain: &RegtestChain) {
    let stopped = validator.validate_batch(&batch_from(chain, 1), UndoRetention::Discard);
    let Err(ChainError::Execution(ExecutionError::WorkerPanicked { position })) = stopped else {
        panic!("{stopped:?}");
    };
    assert_eq!(position, chain.blocks.len() - 3);
}

/// The program hands the same batch over again, as after any failure of the machine: every block is good, and none is said to break
/// a rule. Whoever keeps the refused blocks in its records would leave the chain of everybody else.
#[test]
fn breaking_a_batch_given_again_after_a_fault_has_no_block_called_invalid() {
    let chain = chain_of_spends();
    for thread_count in THREAD_COUNTS {
        let verifier = FailsOnce::at_height(tip_height(&chain) - 1);
        let mut validator = validator_on(&chain, &verifier, thread_count);
        stop_before_the_end(&mut validator, &chain);

        let again = validator.validate_batch(&batch_from(&chain, 1), UndoRetention::Discard);

        assert!(
            matches!(again, Err(ChainError::BlockTimes(_))),
            "{thread_count} threads: {again:?}"
        );
    }
}

/// The validator says where it stands, goes on from there, and ends with the coins of the whole chain.
#[test]
fn passing_the_validation_goes_on_right_after_the_blocks_before_the_fault() {
    let chain = chain_of_spends();
    for thread_count in THREAD_COUNTS {
        let verifier = FailsOnce::at_height(tip_height(&chain) - 1);
        let mut validator = validator_on(&chain, &verifier, thread_count);
        stop_before_the_end(&mut validator, &chain);
        let left_from = next_height(&validator);

        let rest = validator.validate_batch(&batch_from(&chain, left_from), UndoRetention::Discard);

        assert!(rest.is_ok(), "{thread_count} threads: {rest:?}");
        assert_eq!(coins_of(validator.set()), expected_coins(&chain.blocks));
    }
}

/// The times known are those of the blocks in the set, no more and no less.
#[test]
fn derived_the_times_and_the_coins_stop_at_the_same_block() {
    let chain = chain_of_spends();
    for thread_count in THREAD_COUNTS {
        let verifier = FailsOnce::at_height(tip_height(&chain) - 1);
        let mut validator = validator_on(&chain, &verifier, thread_count);

        stop_before_the_end(&mut validator, &chain);

        assert_eq!(next_height(&validator), tip_height(&chain) - 1);
        let blocks_in_the_set = &chain.blocks[..validator.block_times().len()];
        assert_eq!(
            coins_of(validator.set()),
            expected_coins(blocks_in_the_set),
            "{thread_count} threads"
        );
    }
}

/// A fault at the first block of a batch changes nothing: the same batch is given again, and is valid.
#[test]
fn neutral_a_fault_at_the_first_block_of_a_batch_changes_nothing() {
    let chain = chain_of_spends();
    let failing_height = tip_height(&chain) - 1;
    let verifier = FailsOnce::at_height(failing_height);
    let mut validator = validator_on(&chain, &verifier, 1);
    let mut before = BlockBatch::starting_at(1);
    for block in &chain.blocks[1..usize::try_from(failing_height).unwrap()] {
        before.push(bitcoin::consensus::serialize(block)).unwrap();
    }
    validator
        .validate_batch(&before.into(), UndoRetention::Discard)
        .unwrap();
    let last_batch = batch_from(&chain, failing_height);

    let stopped = validator.validate_batch(&last_batch, UndoRetention::Discard);
    let again = validator.validate_batch(&last_batch, UndoRetention::Discard);

    let at_the_first = ExecutionError::WorkerPanicked { position: 0 };
    assert_eq!(stopped, Err(ChainError::Execution(at_the_first)));
    assert!(again.is_ok(), "{again:?}");
    assert_eq!(coins_of(validator.set()), expected_coins(&chain.blocks));
}

/// The inputs left without a verdict before the fault are still counted at the end: the chain is not said to be valid.
#[test]
fn inverse_the_inputs_left_unjudged_before_a_fault_are_not_forgotten() {
    let chain = chain_of_spends();
    let failing_height = tip_height(&chain);
    let verifier = FailsOnce {
        leaves_inputs_unjudged: true,
        ..FailsOnce::at_height(failing_height)
    };
    let mut validator = validator_on(&chain, &verifier, 1);
    let stopped = validator.validate_batch(&batch_from(&chain, 1), UndoRetention::Discard);
    assert!(
        matches!(
            stopped,
            Err(ChainError::Execution(ExecutionError::WorkerPanicked { .. }))
        ),
        "{stopped:?}"
    );
    let left_from = next_height(&validator);
    validator
        .validate_batch(&batch_from(&chain, left_from), UndoRetention::Discard)
        .unwrap();

    let ended = validator.finish().map(|validated| validated.tally);

    // Those of the spending blocks before the last one, whose own input was verified.
    let uncovered_inputs = u64::from(SPENDING_BLOCKS - 1);
    assert_eq!(ended, Err(ChainError::UnjudgedInputs { uncovered_inputs }));
}
