// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules on one transaction, once its coins are known: their maturity, the amounts, the relative
//! locks of BIP68, the cost of its signature operations, then its scripts.

use bitcoin2050_primitives::{Transaction, Wtxid};
use bitcoin2050_script::ScriptFlags;
use bitcoin2050_script::sighash::TransactionHashes;
use bitcoin2050_script::sigops::transaction_sigop_cost;
use bitcoin2050_utxo_store::{Coin, OutPoint};

use super::rules::{NO_LOCK, SequenceLocks, SpentCoin, check_amounts};
use super::{
    InputRange, InputVerifier, TransactionToVerify, TransactionVerifyFault, VerificationTally,
    VerifyError,
};
use crate::block_times::BlockTimes;

/// A transaction with the coins it spends, and what its block's rules read.
pub(super) struct TransactionContext<'block> {
    pub(super) transaction: &'block Transaction,
    pub(super) wtxid: Option<Wtxid>,
    pub(super) spent: &'block [(OutPoint, Coin)],
    pub(super) height: u32,
    pub(super) script_flags: ScriptFlags,
    /// Whether the chain enforces the relative locks (BIP68) at this height: asked once for all the transactions.
    pub(super) enforces_relative_locks: bool,
    pub(super) legacy_sigop_count: u32,
    pub(super) block_times: Option<&'block BlockTimes>,
    pub(super) shared_hashes: Option<&'block TransactionHashes>,
}

impl TransactionContext<'_> {
    fn spent_coins(&self) -> impl Iterator<Item = SpentCoin> + '_ {
        self.spent.iter().map(|(_, coin)| SpentCoin::from(coin))
    }
}

/// What stops a transaction's verification: a fault of the transaction, or a block time
/// the stage was not given.
pub(super) enum TransactionProblem {
    Fault(TransactionVerifyFault),
    BlockTimeUnknown { height: u32 },
}

impl From<TransactionVerifyFault> for TransactionProblem {
    fn from(fault: TransactionVerifyFault) -> Self {
        TransactionProblem::Fault(fault)
    }
}

impl TransactionProblem {
    pub(super) fn in_transaction(self, transaction_position: usize) -> VerifyError {
        match self {
            TransactionProblem::Fault(fault) => VerifyError::Transaction {
                transaction_position,
                fault,
            },
            TransactionProblem::BlockTimeUnknown { height } => VerifyError::BlockTimeUnknown {
                transaction_position,
                height,
            },
        }
    }
}

/// The rules on the transaction itself, checked with its first input, then each of `inputs`
/// through the verifier, in order.
pub(super) fn verify_inputs_of(
    context: &TransactionContext<'_>,
    inputs: InputRange,
    verifier: &dyn InputVerifier,
) -> Result<VerificationTally, TransactionProblem> {
    let of_transaction = if inputs.start == 0 {
        verify_transaction_rules(context)?
    } else {
        VerificationTally::default()
    };
    let transaction_to_verify = TransactionToVerify {
        transaction: context.transaction,
        spent: context.spent,
        inputs,
        height: context.height,
        rules: context.script_flags,
        wtxid: context.wtxid,
        shared_hashes: context.shared_hashes,
    };
    let counts = verifier
        .verify_inputs(&transaction_to_verify)
        .map_err(|rejection| TransactionVerifyFault::InputRejected {
            input_index: rejection.input_index,
            error: rejection.error,
        })?;
    Ok(VerificationTally {
        verified_inputs: counts.verified_inputs,
        uncovered_inputs: counts.uncovered_inputs,
        ..of_transaction
    })
}

/// What the rules ask of the transaction itself: its amounts, its relative locks, then the cost of
/// its signature operations. Its fees and that cost.
fn verify_transaction_rules(
    context: &TransactionContext<'_>,
) -> Result<VerificationTally, TransactionProblem> {
    let fees_sats = check_amounts(context.transaction, context.spent_coins(), context.height)?;
    check_sequence_locks(context)?;
    let spent_scripts = context
        .spent
        .iter()
        .map(|(_, coin)| coin.script_pubkey.as_slice());
    let sigop_cost = transaction_sigop_cost(
        context.transaction,
        context.legacy_sigop_count,
        spent_scripts,
        context.script_flags,
    )
    .map_err(|error| TransactionVerifyFault::InputRejected {
        input_index: context.spent.len(),
        error,
    })?;
    Ok(VerificationTally {
        fees_sats,
        sigop_cost,
        ..VerificationTally::default()
    })
}

/// The relative locks (BIP68), from the height where the chain enforces them.
fn check_sequence_locks(context: &TransactionContext<'_>) -> Result<(), TransactionProblem> {
    if !context.enforces_relative_locks {
        return Ok(());
    }
    let locks =
        SequenceLocks::for_transaction(context.transaction, context.spent_coins(), |height| {
            median_time_past(context, height)
        })?;
    let parent_median_time_past = if locks.has_time_lock() {
        median_time_past(context, context.height.saturating_sub(1))?
    } else {
        NO_LOCK
    };
    locks.check(context.height, parent_median_time_past)?;
    Ok(())
}

/// The median time past at `height`, from the times the executors attached.
fn median_time_past(
    context: &TransactionContext<'_>,
    height: u32,
) -> Result<i64, TransactionProblem> {
    let known = context
        .block_times
        .and_then(|block_times| block_times.median_time_past(height));
    known.ok_or(TransactionProblem::BlockTimeUnknown { height })
}
