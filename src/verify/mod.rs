// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The third stage: what needs the coins a block spends, but nothing else of the set. It runs in any
//! order, on any thread, over any part of the inputs of a block.
//!
//! Each transaction is judged on its amounts, the maturity of the coinbases it spends, its relative
//! locks (BIP68) and its signature operations; then its inputs go to an [`InputVerifier`], which
//! judges their scripts. Once every part of a block is done, the rules on the whole block follow:
//! the total of the fees, that of the signature operations, and what the coinbase claims.
//!
//! A part gives its **first** fault in the order of the transactions, and the rules on the block come
//! after those on its transactions. So the verdict never depends on how a block was cut: threads
//! may share it, and it stays what one thread alone would find.

mod connected_block;
mod error;
mod input_verifier;
mod rules;
mod transaction;

use std::ops::Range;

use bitcoin2050_consensus::{BlockHeight, NetworkParameters, block_subsidy_sats};
use bitcoin2050_primitives::constants::WITNESS_SCALE_FACTOR;
use bitcoin2050_script::sigops::MAX_BLOCK_SIGOPS_COST;

use crate::check::MAX_MONEY_SATS;
use crate::slices::{BlockSlice, HashesOfCutTransactions, InputPlace};
use rules::output_total_sats;
use transaction::{TransactionContext, verify_inputs_of};

pub use connected_block::{ConnectedBlock, InconsistentSpentCoins};
pub use error::{TransactionVerifyFault, VerifyError};
pub use input_verifier::{
    InputCounts, InputRange, InputRejection, InputToVerify, InputVerdict, InputVerifier, LentCoins,
    NoScriptVerification, TransactionToVerify,
};
pub use rules::{COINBASE_MATURITY_BLOCKS, SequenceLocks, SpentCoin, check_amounts};

/// What a slice of a block's transactions adds up to once verified.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VerificationTally {
    /// Fees of the transactions, saturating: an overflow is caught by the fee-total rule.
    pub fees_sats: u64,
    /// Inputs the verifier judged valid.
    pub verified_inputs: u64,
    /// Inputs the verifier does not cover.
    pub uncovered_inputs: u64,
    /// Signature-operation cost of the transactions, saturating: an overflow is caught by
    /// the block's limit.
    pub sigop_cost: u64,
}

impl VerificationTally {
    /// The tally of two slices together.
    #[must_use]
    pub fn combined_with(self, other: VerificationTally) -> VerificationTally {
        VerificationTally {
            fees_sats: self.fees_sats.saturating_add(other.fees_sats),
            verified_inputs: self.verified_inputs.saturating_add(other.verified_inputs),
            uncovered_inputs: self.uncovered_inputs.saturating_add(other.uncovered_inputs),
            sigop_cost: self.sigop_cost.saturating_add(other.sigop_cost),
        }
    }
}

/// Verifies the transactions of `block` in `transaction_positions` (clipped to the
/// block), in order, and stops at the first fault. The coinbase has nothing to verify.
///
/// # Errors
///
/// The first transaction-level fault of the range, in block order.
pub fn verify_transactions(
    block: &ConnectedBlock,
    transaction_positions: Range<usize>,
    verifier: &dyn InputVerifier,
) -> Result<VerificationTally, VerifyError> {
    let slice = BlockSlice {
        start: InputPlace::start_of(transaction_positions.start),
        end: InputPlace::start_of(transaction_positions.end),
    };
    verify_slice(block, &slice, &HashesOfCutTransactions::default(), verifier)
}

/// Verifies the inputs of `slice` (clipped to the block), in order, and stops at the first
/// fault. What the rules ask of a whole transaction is checked with its first input, by the
/// slice that holds it. The coinbase has nothing to verify. `shared_hashes` are those of the
/// block's cut transactions, which its slices make once for all.
///
/// # Errors
///
/// The first fault of the slice, in block order.
pub(crate) fn verify_slice(
    block: &ConnectedBlock,
    slice: &BlockSlice,
    shared_hashes: &HashesOfCutTransactions,
    verifier: &dyn InputVerifier,
) -> Result<VerificationTally, VerifyError> {
    let transactions = &block.checked.block().transactions;
    let csv_height = NetworkParameters::for_network(block.checked.network()).csv_height();
    let enforces_relative_locks = block.checked.height() >= csv_height.value();
    let mut tally = VerificationTally::default();
    let first_position = slice.start.transaction_position.max(1);
    for transaction_position in first_position..=slice.end.transaction_position {
        let Some(transaction) = transactions.get(transaction_position) else {
            break;
        };
        let Some(inputs) = slice.inputs_of(transaction_position, transaction) else {
            continue;
        };
        let context = TransactionContext {
            transaction,
            wtxid: block.checked.wtxid_at(transaction_position),
            spent: block.spent_coins_of(transaction_position),
            height: block.checked.height(),
            script_flags: block.checked.script_flags(),
            enforces_relative_locks,
            legacy_sigop_count: block.checked.legacy_sigop_count(transaction_position),
            block_times: block.checked.block_times(),
            shared_hashes: shared_hashes.of_transaction(transaction_position),
        };
        let transaction_tally = verify_inputs_of(&context, inputs, verifier)
            .map_err(|problem| problem.in_transaction(transaction_position))?;
        tally = tally.combined_with(transaction_tally);
    }
    Ok(tally)
}

/// The block-level rules, once every transaction passed: the fee total in range, then
/// the signature-operation cost of the block (its coinbase's legacy count × 4 added),
/// then the coinbase within the subsidy plus the fees.
///
/// # Errors
///
/// [`VerifyError::FeeTotalOutOfRange`], [`VerifyError::SigOpCostTooHigh`] or
/// [`VerifyError::CoinbaseRewardTooHigh`].
pub fn finish_block_verification(
    block: &ConnectedBlock,
    tally: VerificationTally,
) -> Result<(), VerifyError> {
    if tally.fees_sats > MAX_MONEY_SATS {
        return Err(VerifyError::FeeTotalOutOfRange);
    }
    let coinbase_cost =
        u64::from(block.checked.legacy_sigop_count(0)).saturating_mul(WITNESS_SCALE_FACTOR);
    let sigop_cost = tally.sigop_cost.saturating_add(coinbase_cost);
    if sigop_cost > MAX_BLOCK_SIGOPS_COST {
        return Err(VerifyError::SigOpCostTooHigh { sigop_cost });
    }
    let parameters = NetworkParameters::for_network(block.checked.network());
    let height = BlockHeight::new(block.checked.height());
    let subsidy_sats = block_subsidy_sats(height, parameters);
    let allowed_sats = subsidy_sats.saturating_add(tally.fees_sats);
    let reward_sats = block
        .checked
        .block()
        .transactions
        .first()
        .map_or(0, output_total_sats);
    if reward_sats > allowed_sats {
        return Err(VerifyError::CoinbaseRewardTooHigh {
            reward_sats,
            allowed_sats,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests;
