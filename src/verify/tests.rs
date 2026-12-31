// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Each rule of the third stage: reached exactly, then broken by the least that breaks it.

use std::sync::Arc;

use bitcoin2050_consensus::NetworkParameters;
use bitcoin2050_primitives::Witness;
use bitcoin2050_utxo_store::{Coin, SpentCoins, UtxoStore};

use super::{
    COINBASE_MATURITY_BLOCKS, ConnectedBlock, InconsistentSpentCoins, InputRange, InputVerifier,
    NoScriptVerification, TransactionVerifyFault, VerificationTally, VerifyError,
    finish_block_verification, verify_transactions,
};
use crate::block_times::BlockTimes;
use crate::check::MAX_MONEY_SATS;
use crate::test_support::blocks::mainnet_subsidy_sats;
use crate::test_support::unit::{
    FIRST_HEIGHT, block_with, coin_of, connected_at, connected_spending, connected_spending_all,
    outpoint_of_byte, pre_segwit_block_with, transaction_spending,
};
use crate::test_support::{
    MarkerVerifier, PlannedFault, REJECTED_INPUT_ERROR, check_generated_block, generate_chain,
    store_holding,
};

const COINS: usize = 32;

fn verify_whole(block: &ConnectedBlock) -> Result<VerificationTally, VerifyError> {
    verify_transactions(block, 0..block.transaction_count(), &MarkerVerifier)
}

fn last_transaction(block: &ConnectedBlock) -> usize {
    block.transaction_count() - 1
}

fn input_count(block: &ConnectedBlock) -> u64 {
    let spending = block.checked().block().transactions.iter().skip(1);
    spending
        .map(|transaction| transaction.inputs.len() as u64)
        .sum()
}

#[test]
fn passing_valid_block_verifies_and_claims_no_more_than_allowed() {
    let chain = generate_chain(3, COINS, 3, &[]);
    let (_, block) = connected_at(&chain, 2);

    let tally = verify_whole(&block).unwrap();

    assert_eq!(tally.verified_inputs, input_count(&block));
    assert_eq!(finish_block_verification(&block, tally), Ok(()));
}

#[test]
fn breaking_outputs_above_inputs_are_refused_with_both_sums() {
    let block = connected_spending(
        coin_of(FIRST_HEIGHT - 10, false, 1_000),
        1_001,
        FIRST_HEIGHT,
    );

    assert_eq!(
        verify_whole(&block),
        Err(VerifyError::Transaction {
            transaction_position: 1,
            fault: TransactionVerifyFault::OutputsExceedInputs {
                input_sats: 1_000,
                output_sats: 1_001
            }
        })
    );
}

#[test]
fn breaking_coinbase_spent_one_block_later_is_refused_as_premature() {
    let chain = generate_chain(4, COINS, 2, &[(1, PlannedFault::PrematureCoinbaseSpend)]);
    let (_, block) = connected_at(&chain, 1);

    assert_eq!(
        verify_whole(&block),
        Err(VerifyError::Transaction {
            transaction_position: last_transaction(&block),
            fault: TransactionVerifyFault::PrematureCoinbaseSpend {
                input_index: 0,
                depth_blocks: 1
            }
        })
    );
}

#[test]
fn breaking_spent_value_above_max_money_is_refused() {
    let block = connected_spending(
        coin_of(FIRST_HEIGHT - 10, false, MAX_MONEY_SATS + 1),
        0,
        FIRST_HEIGHT,
    );

    assert_eq!(
        verify_whole(&block),
        Err(VerifyError::Transaction {
            transaction_position: 1,
            fault: TransactionVerifyFault::InputValueOutOfRange { input_index: 0 }
        })
    );
}

#[test]
fn breaking_input_refused_by_the_verifier_is_reported_with_its_reason() {
    let chain = generate_chain(5, COINS, 1, &[(0, PlannedFault::RejectedByVerifier)]);
    let (_, block) = connected_at(&chain, 0);

    assert_eq!(
        verify_whole(&block),
        Err(VerifyError::Transaction {
            transaction_position: last_transaction(&block),
            fault: TransactionVerifyFault::InputRejected {
                input_index: 0,
                error: REJECTED_INPUT_ERROR
            }
        })
    );
}

#[test]
fn breaking_coinbase_claiming_one_satoshi_too_many_is_refused() {
    let chain = generate_chain(6, COINS, 1, &[(0, PlannedFault::CoinbaseRewardTooHigh)]);
    let (_, block) = connected_at(&chain, 0);
    let tally = verify_whole(&block).unwrap();
    let allowed_sats = mainnet_subsidy_sats(FIRST_HEIGHT) + tally.fees_sats;

    assert_eq!(
        finish_block_verification(&block, tally),
        Err(VerifyError::CoinbaseRewardTooHigh {
            reward_sats: allowed_sats + 1,
            allowed_sats
        })
    );
}

#[test]
fn breaking_fee_total_above_max_money_is_refused() {
    let chain = generate_chain(7, COINS, 1, &[]);
    let (_, block) = connected_at(&chain, 0);
    let tally = VerificationTally {
        fees_sats: MAX_MONEY_SATS + 1,
        ..VerificationTally::default()
    };

    assert_eq!(
        finish_block_verification(&block, tally),
        Err(VerifyError::FeeTotalOutOfRange)
    );
}

#[test]
fn breaking_spent_coins_that_do_not_match_the_inputs_are_refused() {
    let chain = generate_chain(8, COINS, 1, &[]);
    let (_, block) = connected_at(&chain, 0);
    let checked = block.checked().clone();
    let mut spent_coins = block.spent_coins().clone();
    spent_coins.spent.swap(0, 1);

    assert_eq!(
        ConnectedBlock::new(checked.clone(), spent_coins),
        Err(InconsistentSpentCoins {
            transaction_position: 1
        })
    );
    assert_eq!(
        ConnectedBlock::new(checked, SpentCoins::default()),
        Err(InconsistentSpentCoins {
            transaction_position: 0
        })
    );
}

#[test]
fn neutral_without_script_verification_every_input_is_uncovered_and_none_refused() {
    let chain = generate_chain(9, COINS, 1, &[(0, PlannedFault::RejectedByVerifier)]);
    let (_, block) = connected_at(&chain, 0);

    let tally =
        verify_transactions(&block, 0..block.transaction_count(), &NoScriptVerification).unwrap();

    assert_eq!(tally.verified_inputs, 0);
    assert_eq!(tally.uncovered_inputs, input_count(&block));
}

/// The verdict of a block does not depend on how its transactions are sliced.
#[test]
fn neutral_any_slicing_gives_the_verdict_of_the_whole_block() {
    for (seed, fault) in [
        (10, None),
        (11, Some(PlannedFault::OutputsExceedInputs)),
        (12, Some(PlannedFault::RejectedByVerifier)),
    ] {
        let faults: Vec<_> = fault.into_iter().map(|fault| (0, fault)).collect();
        let chain = generate_chain(seed, COINS, 1, &faults);
        let (_, block) = connected_at(&chain, 0);
        let whole = verify_whole(&block);
        for slice_size in 1..=block.transaction_count() {
            let mut sliced: Result<VerificationTally, VerifyError> =
                Ok(VerificationTally::default());
            for start in (0..block.transaction_count()).step_by(slice_size) {
                let slice = verify_transactions(&block, start..start + slice_size, &MarkerVerifier);
                sliced = match (sliced, slice) {
                    (Err(first), _) => Err(first),
                    (Ok(_), Err(slice_fault)) => Err(slice_fault),
                    (Ok(sum), Ok(tally)) => Ok(sum.combined_with(tally)),
                };
            }
            assert_eq!(sliced, whole, "seed {seed}, slices of {slice_size}");
        }
    }
}

/// The running sum of the inputs may reach exactly 21 million bitcoins.
#[test]
fn passing_inputs_totalling_exactly_max_money_are_accepted() {
    let coins = vec![
        coin_of(FIRST_HEIGHT - 10, false, MAX_MONEY_SATS - 1_000),
        coin_of(FIRST_HEIGHT - 10, false, 1_000),
    ];
    let block = connected_spending_all(coins, 0, FIRST_HEIGHT);

    assert_eq!(verify_whole(&block).unwrap().fees_sats, MAX_MONEY_SATS);
}

/// Two coins each in range whose sum is not: the running sum leaves the range at the second input
/// (CVE-2010-5139).
#[test]
fn breaking_two_coins_whose_sum_exceeds_max_money_are_refused_at_the_second_input() {
    let coins = vec![
        coin_of(FIRST_HEIGHT - 10, false, MAX_MONEY_SATS),
        coin_of(FIRST_HEIGHT - 10, false, 1),
    ];
    let block = connected_spending_all(coins, 0, FIRST_HEIGHT);

    assert_eq!(
        verify_whole(&block),
        Err(VerifyError::Transaction {
            transaction_position: 1,
            fault: TransactionVerifyFault::InputValueOutOfRange { input_index: 1 }
        })
    );
}

/// The fees of a block may add up to exactly 21 million bitcoins.
#[test]
fn passing_a_fee_total_of_exactly_max_money_is_accepted() {
    let chain = generate_chain(7, COINS, 1, &[]);
    let (_, block) = connected_at(&chain, 0);
    let tally = VerificationTally {
        fees_sats: MAX_MONEY_SATS,
        ..VerificationTally::default()
    };

    assert_eq!(finish_block_verification(&block, tally), Ok(()));
}

/// A P2WSH coin spent by a witness script of `witness_sigops` `OP_CHECKSIG`s: a cost of
/// one per operation, on top of the block's legacy count × 4.
fn connected_witness_spend(witness_sigops: usize) -> ConnectedBlock {
    let script_hash_program = [vec![0x00, 0x20], vec![0x22; 32]].concat();
    let coin = Coin {
        script_pubkey: script_hash_program.into(),
        ..coin_of(FIRST_HEIGHT - 10, false, 1_000)
    };
    let (outpoint, wire_outpoint) = outpoint_of_byte(0x42);
    let mut store = store_holding(&[(outpoint, coin)]).unwrap();
    let mut transaction = transaction_spending(&[wire_outpoint], 0);
    transaction.inputs[0].witness = Witness::from_items(vec![vec![0xac; witness_sigops]]);
    let block_bytes = block_with(vec![transaction]);
    let checked = check_generated_block(&block_bytes, FIRST_HEIGHT).unwrap();
    let spent_coins = store.apply_block(checked.changes()).unwrap();
    ConnectedBlock::new(checked, spent_coins).unwrap()
}

/// The witness operations that bring a block to `cost`, given its legacy count.
fn witness_sigops_for_cost(cost: u64) -> usize {
    let block = connected_witness_spend(0);
    let legacy_cost: u64 = (0..block.transaction_count())
        .map(|position| u64::from(block.checked().legacy_sigop_count(position)) * 4)
        .sum();
    usize::try_from(cost - legacy_cost).unwrap()
}

fn verify_and_finish(block: &ConnectedBlock) -> Result<(), VerifyError> {
    let tally = verify_whole(block)?;
    finish_block_verification(block, tally)
}

/// The operations of the old scripts, four each, and those of a witness script, one each, may
/// reach exactly 80,000.
#[test]
fn passing_a_block_sigop_cost_of_exactly_80_000_is_accepted() {
    let block = connected_witness_spend(witness_sigops_for_cost(80_000));

    assert_eq!(verify_and_finish(&block), Ok(()));
}

#[test]
fn breaking_a_sigop_cost_one_above_the_limit_is_refused() {
    let block = connected_witness_spend(witness_sigops_for_cost(80_001));

    assert_eq!(
        verify_and_finish(&block),
        Err(VerifyError::SigOpCostTooHigh { sigop_cost: 80_001 })
    );
}

/// The bits of BIP68.
const DISABLE_FLAG: u32 = 1 << 31;
const TYPE_FLAG: u32 = 1 << 22;

/// A block at `height` spending a coin of `coin_height` by a transaction of `version`
/// whose only input has `sequence`, connected; with `block_times` attached if given.
fn connected_sequence_spend(
    height: u32,
    coin_height: u32,
    version: i32,
    sequence: u32,
    block_times: Option<BlockTimes>,
) -> ConnectedBlock {
    let (outpoint, wire_outpoint) = outpoint_of_byte(0x42);
    let mut store = store_holding(&[(outpoint, coin_of(coin_height, false, 1_000))]).unwrap();
    let mut transaction = transaction_spending(&[wire_outpoint], 0);
    transaction.version = version;
    transaction.inputs[0].sequence = sequence;
    let segwit_height = NetworkParameters::MAINNET.segwit_height().value();
    let block_bytes = if height >= segwit_height {
        block_with(vec![transaction])
    } else {
        pre_segwit_block_with(height, vec![transaction])
    };
    let mut checked = check_generated_block(&block_bytes, height).unwrap();
    if let Some(times) = block_times {
        checked.attach_block_times(Arc::new(times));
    }
    let spent_coins = store.apply_block(checked.changes()).unwrap();
    ConnectedBlock::new(checked, spent_coins).unwrap()
}

fn sequence_locked(
    last_locked_height: i64,
    last_locked_time: i64,
) -> Result<VerificationTally, VerifyError> {
    Err(VerifyError::Transaction {
        transaction_position: 1,
        fault: TransactionVerifyFault::SequenceLocked {
            last_locked_height,
            last_locked_time,
        },
    })
}

/// A relative lock of 10 blocks on a coin 10 blocks deep is reached: the last locked height is
/// that of the coin plus the lock minus one.
#[test]
fn passing_a_relative_height_lock_reached_by_the_block_is_accepted() {
    let block = connected_sequence_spend(FIRST_HEIGHT, FIRST_HEIGHT - 10, 2, 10, None);

    assert!(verify_whole(&block).is_ok());
}

/// One block short: `bad-txns-nonfinal`.
#[test]
fn breaking_a_relative_height_lock_one_block_short_is_refused() {
    let block = connected_sequence_spend(FIRST_HEIGHT, FIRST_HEIGHT - 10, 2, 11, None);

    assert_eq!(
        verify_whole(&block),
        sequence_locked(i64::from(FIRST_HEIGHT), -1)
    );
}

/// The disable bit, a version below 2, or a block before CSV's height make the same
/// sequence lock nothing.
#[test]
fn neutral_a_disabled_sequence_a_version_one_and_a_block_before_csv_lock_nothing() {
    let disabled = connected_sequence_spend(
        FIRST_HEIGHT,
        FIRST_HEIGHT - 10,
        2,
        0x000b | DISABLE_FLAG,
        None,
    );
    let version_one = connected_sequence_spend(FIRST_HEIGHT, FIRST_HEIGHT - 10, 1, 11, None);
    let csv_height = NetworkParameters::MAINNET.csv_height().value();
    let before_csv = connected_sequence_spend(csv_height - 1, csv_height - 11, 2, 11, None);
    let at_csv = connected_sequence_spend(csv_height, csv_height - 10, 2, 11, None);

    assert!(verify_whole(&disabled).is_ok());
    assert!(verify_whole(&version_one).is_ok());
    assert!(verify_whole(&before_csv).is_ok());
    assert_eq!(
        verify_whole(&at_csv),
        sequence_locked(i64::from(csv_height), -1)
    );
}

/// A time lock of 3 × 512 s: the coin's reference is the median time past of the block
/// before it, the block's the median time past of its parent. One second short, it is
/// refused; at the time, accepted.
#[test]
fn inverse_a_relative_time_lock_is_refused_one_second_short_and_accepted_at_it() {
    const COIN_TIME: u32 = 1_700_000_000;
    const LOCK_UNITS: u32 = 3;
    let coin_height = FIRST_HEIGHT - 30;
    let times_with_parent_at = |parent_time: u32| {
        let first_height = coin_height - 12;
        let mut times = vec![COIN_TIME; usize::try_from(FIRST_HEIGHT - 15 - first_height).unwrap()];
        times.resize(
            usize::try_from(FIRST_HEIGHT - first_height).unwrap(),
            parent_time,
        );
        BlockTimes::new(first_height, times)
    };
    let unlock_time = COIN_TIME + (LOCK_UNITS << 9);
    let sequence = TYPE_FLAG | LOCK_UNITS;

    let reached = connected_sequence_spend(
        FIRST_HEIGHT,
        coin_height,
        2,
        sequence,
        Some(times_with_parent_at(unlock_time)),
    );
    let short = connected_sequence_spend(
        FIRST_HEIGHT,
        coin_height,
        2,
        sequence,
        Some(times_with_parent_at(unlock_time - 1)),
    );

    assert!(verify_whole(&reached).is_ok());
    assert_eq!(
        verify_whole(&short),
        sequence_locked(-1, i64::from(unlock_time) - 1)
    );
}

/// The version is read unsigned: -1 is the largest one, at least 2, and its sequences lock.
#[test]
fn derived_a_version_read_as_negative_binds_its_sequences() {
    let block = connected_sequence_spend(FIRST_HEIGHT, FIRST_HEIGHT - 10, -1, 11, None);

    assert_eq!(
        verify_whole(&block),
        sequence_locked(i64::from(FIRST_HEIGHT), -1)
    );
}

/// A time lock whose median time is not given is no verdict: the stage says which
/// height it lacks.
#[test]
fn breaking_a_time_lock_without_its_block_times_names_the_height_it_lacks() {
    let coin_height = FIRST_HEIGHT - 30;
    let block = connected_sequence_spend(FIRST_HEIGHT, coin_height, 2, TYPE_FLAG | 0x0001, None);

    assert_eq!(
        verify_whole(&block),
        Err(VerifyError::BlockTimeUnknown {
            transaction_position: 1,
            height: coin_height - 1
        })
    );
}

/// Maturity, from both sides of its boundary.
#[test]
fn inverse_a_coinbase_coin_is_refused_one_block_before_maturity_and_accepted_at_it() {
    let height = FIRST_HEIGHT;
    let immature = connected_spending(
        coin_of(height - COINBASE_MATURITY_BLOCKS + 1, true, 1_000),
        0,
        height,
    );
    let mature = connected_spending(
        coin_of(height - COINBASE_MATURITY_BLOCKS, true, 1_000),
        0,
        height,
    );

    assert_eq!(
        verify_whole(&immature),
        Err(VerifyError::Transaction {
            transaction_position: 1,
            fault: TransactionVerifyFault::PrematureCoinbaseSpend {
                input_index: 0,
                depth_blocks: COINBASE_MATURITY_BLOCKS - 1
            }
        })
    );
    assert_eq!(verify_whole(&mature).unwrap().fees_sats, 1_000);
}

#[test]
fn derived_fees_are_inputs_minus_outputs() {
    let block = connected_spending(
        coin_of(FIRST_HEIGHT - 10, false, 5_000),
        1_234,
        FIRST_HEIGHT,
    );

    assert_eq!(verify_whole(&block).unwrap().fees_sats, 5_000 - 1_234);
}

/// The inputs a thread takes of a transaction are counted, from none to all.
#[test]
fn derived_a_range_of_inputs_counts_those_it_holds() {
    let block = connected_spending(
        coin_of(FIRST_HEIGHT - 10, false, 1_000),
        1_000,
        FIRST_HEIGHT,
    );
    let transaction = &block.checked().block().transactions[last_transaction(&block)];

    assert_eq!(
        InputRange::whole(transaction).count(),
        transaction.inputs.len()
    );
    assert_eq!(InputRange { start: 2, end: 7 }.count(), 5);
    assert_eq!(InputRange { start: 7, end: 7 }.count(), 0);
}

/// A verifier that says nothing of it judges the scripts of every block.
#[test]
fn neutral_a_verifier_judges_the_scripts_of_every_height_by_default() {
    for height in [0, FIRST_HEIGHT, u32::MAX] {
        assert!(MarkerVerifier.judges_scripts_at(height));
    }
}
