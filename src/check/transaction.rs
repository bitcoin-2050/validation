// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a transaction is asked alone, and what it does to the set of coins.

use std::collections::HashSet;

use bitcoin2050_primitives::{
    IdentifiedBlock, OutPoint as WireOutPoint, Transaction, TransactionIdentifiers,
    TransactionInput, TransactionOutput, constants,
};
use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges, is_unspendable,
};

use super::{CheckError, TransactionFault};

/// No amount, and no sum of amounts, may exceed this (CVE-2010-5139): the constant of the
/// primitives, unsigned as the amounts summed here.
pub const MAX_MONEY_SATS: u64 = constants::MAX_MONEY_SATS.unsigned_abs();
/// The sizes the script of a coinbase may have.
const COINBASE_SCRIPT_MIN_BYTES: usize = 2;
const COINBASE_SCRIPT_MAX_BYTES: usize = 100;

/// Whether a transaction is the coinbase of its block, which its position decides. A coinbase
/// carries what its new coins may do to unspent ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionRole {
    /// The block's coinbase, and what its new coins may do to unspent ones.
    Coinbase(CreationRule),
    /// Any other transaction: it spends outputs.
    Spending,
}

impl TransactionRole {
    fn of_position(transaction_position: usize, coinbase_rule: CreationRule) -> TransactionRole {
        if transaction_position == 0 {
            TransactionRole::Coinbase(coinbase_rule)
        } else {
            TransactionRole::Spending
        }
    }

    fn creation_rule(self) -> CreationRule {
        match self {
            TransactionRole::Coinbase(rule) => rule,
            TransactionRole::Spending => CreationRule::MustBeNew,
        }
    }
}

/// Checks every transaction, in block order, building what each spends and creates.
pub(super) fn check_transactions(
    identified: &IdentifiedBlock,
    height: u32,
    coinbase_rule: CreationRule,
) -> Result<BlockChanges, CheckError> {
    let mut transactions = Vec::with_capacity(identified.identifiers().len());
    for (transaction_position, (transaction, identifiers)) in
        identified.transactions_with_identifiers().enumerate()
    {
        let role = TransactionRole::of_position(transaction_position, coinbase_rule);
        let changes =
            check_transaction(transaction, identifiers, height, role).map_err(|fault| {
                CheckError::Transaction {
                    transaction_position,
                    fault,
                }
            })?;
        transactions.push(changes);
    }
    Ok(BlockChanges { transactions })
}

/// Checks a transaction whatever it spends, and gives what it spends and creates.
///
/// Its size is not checked: in a block, the limit of the block bounds it. For a transaction alone,
/// that is for the caller.
///
/// # Errors
///
/// The first [`TransactionFault`] of the transaction, in order.
pub fn check_transaction(
    transaction: &Transaction,
    identifiers: &TransactionIdentifiers,
    height: u32,
    role: TransactionRole,
) -> Result<TransactionChanges, TransactionFault> {
    if transaction.inputs.is_empty() {
        return Err(TransactionFault::NoInputs);
    }
    if transaction.outputs.is_empty() {
        return Err(TransactionFault::NoOutputs);
    }
    check_output_amounts(transaction)?;
    check_duplicate_inputs(transaction)?;
    let spent = match role {
        TransactionRole::Coinbase(_) => {
            check_coinbase_script(transaction)?;
            Vec::new()
        }
        TransactionRole::Spending => spent_outpoints(transaction)?,
    };
    let created = created_coins(transaction, identifiers, height, role)?;
    Ok(TransactionChanges { spent, created })
}

/// Each output value in `[0, MAX_MONEY]`, and their running sum too.
fn check_output_amounts(transaction: &Transaction) -> Result<(), TransactionFault> {
    let mut total_sats: u64 = 0;
    for (output_index, output) in transaction.outputs.iter().enumerate() {
        let amount_sats = amount_sats_of(output, output_index)?;
        if amount_sats > MAX_MONEY_SATS {
            return Err(TransactionFault::OutputTooLarge { output_index });
        }
        total_sats = total_sats.saturating_add(amount_sats);
        if total_sats > MAX_MONEY_SATS {
            return Err(TransactionFault::OutputTotalTooLarge);
        }
    }
    Ok(())
}

/// The value of `output`, at `output_index`, which must not be negative.
fn amount_sats_of(
    output: &TransactionOutput,
    output_index: usize,
) -> Result<u64, TransactionFault> {
    u64::try_from(output.value.0).map_err(|_| TransactionFault::NegativeOutput { output_index })
}

/// Up to this many inputs, comparing each with those before it takes less time than a table of them: thirty
/// times less for the one or two that most transactions have.
const MOST_INPUTS_COMPARED: usize = 32;

/// No two inputs spend the same output: the check whose absence was CVE-2018-17144.
fn check_duplicate_inputs(transaction: &Transaction) -> Result<(), TransactionFault> {
    let inputs = transaction.inputs.as_slice();
    let duplicate_index = if inputs.len() <= MOST_INPUTS_COMPARED {
        first_duplicate_compared(inputs)
    } else {
        first_duplicate_in_a_table(inputs)
    };
    match duplicate_index {
        Some(input_index) => Err(TransactionFault::DuplicateInput { input_index }),
        None => Ok(()),
    }
}

/// The first of `inputs` that spends what one before it spends, each compared with all of those.
fn first_duplicate_compared(inputs: &[TransactionInput]) -> Option<usize> {
    inputs.iter().enumerate().position(|(input_index, input)| {
        let mut before = inputs.iter().take(input_index);
        before.any(|other| other.previous_output == input.previous_output)
    })
}

/// The same, those before it looked up in a table.
fn first_duplicate_in_a_table(inputs: &[TransactionInput]) -> Option<usize> {
    let mut seen = HashSet::with_capacity(inputs.len());
    inputs
        .iter()
        .position(|input| !seen.insert(input.previous_output))
}

fn check_coinbase_script(coinbase: &Transaction) -> Result<(), TransactionFault> {
    let size_bytes = coinbase
        .inputs
        .first()
        .map_or(0, |input| input.script_sig.len());
    let allowed_sizes = COINBASE_SCRIPT_MIN_BYTES..=COINBASE_SCRIPT_MAX_BYTES;
    if !allowed_sizes.contains(&size_bytes) {
        return Err(TransactionFault::CoinbaseScriptSize { size_bytes });
    }
    Ok(())
}

/// The outputs a non-coinbase transaction spends, none of them the null outpoint.
fn spent_outpoints(transaction: &Transaction) -> Result<Vec<OutPoint>, TransactionFault> {
    let mut spent = Vec::with_capacity(transaction.inputs.len());
    for (input_index, input) in transaction.inputs.iter().enumerate() {
        if input.previous_output == WireOutPoint::NULL {
            return Err(TransactionFault::NullPreviousOutput { input_index });
        }
        spent.push(OutPoint::from(input.previous_output));
    }
    Ok(spent)
}

/// The coins a transaction creates: every output but those that can never be spent, which never
/// enter the set.
fn created_coins(
    transaction: &Transaction,
    identifiers: &TransactionIdentifiers,
    height: u32,
    role: TransactionRole,
) -> Result<Vec<CoinCreation>, TransactionFault> {
    let txid = *identifiers.txid.as_hash().as_bytes();
    let is_coinbase = role != TransactionRole::Spending;
    let creation_rule = role.creation_rule();
    let mut created = Vec::with_capacity(transaction.outputs.len());
    for (output_index, (place, output)) in (0_u32..).zip(transaction.outputs.iter().enumerate()) {
        if is_unspendable(&output.script_pubkey) {
            continue;
        }
        created.push(CoinCreation {
            outpoint: OutPoint { txid, output_index },
            coin: Coin {
                height,
                is_coinbase,
                amount_sats: amount_sats_of(output, place)?,
                script_pubkey: output.script_pubkey.clone(),
            },
            rule: creation_rule,
        });
    }
    Ok(created)
}
