// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A block connected to the set: with the coins it spent, input by input.

use std::fmt;

use bitcoin2050_utxo_store::{Coin, OutPoint, SpentCoins};

use crate::check::CheckedBlock;

/// The spent coins of a connected block do not match its inputs: the UTXO store broke
/// its contract. An internal fault, never a verdict on the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InconsistentSpentCoins {
    /// The first transaction whose spent coins do not match its inputs.
    pub transaction_position: usize,
}

impl fmt::Display for InconsistentSpentCoins {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "spent coins do not match the inputs of transaction {}",
            self.transaction_position
        )
    }
}

impl std::error::Error for InconsistentSpentCoins {}

/// A checked block whose spent coins the ordered stage has attached, input by input.
#[derive(Debug, PartialEq, Eq)]
pub struct ConnectedBlock {
    pub(super) checked: CheckedBlock,
    spent_coins: SpentCoins,
    /// `spent_offsets[t]..spent_offsets[t + 1]` are the spent coins of transaction `t`.
    spent_offsets: Vec<usize>,
}

impl ConnectedBlock {
    /// Attaches to `checked` the coins its connection spent, in spending order.
    ///
    /// # Errors
    ///
    /// The coins do not match the inputs one to one, outpoint by outpoint.
    pub fn new(
        checked: CheckedBlock,
        spent_coins: SpentCoins,
    ) -> Result<ConnectedBlock, InconsistentSpentCoins> {
        let spent_offsets = offsets_of_spent_coins(&checked);
        check_spent_coins_match_inputs(&checked, &spent_coins, &spent_offsets)?;
        Ok(ConnectedBlock {
            checked,
            spent_coins,
            spent_offsets,
        })
    }

    /// The checked block.
    #[must_use]
    pub fn checked(&self) -> &CheckedBlock {
        &self.checked
    }

    /// What the connection spent and replaced: what undoing the block needs.
    #[must_use]
    pub fn spent_coins(&self) -> &SpentCoins {
        &self.spent_coins
    }

    /// The memory its spent coins take: their scripts, up to 10,000 bytes each, may weigh
    /// hundreds of times the block.
    #[must_use]
    pub fn spent_bytes(&self) -> usize {
        let coins = self.spent_coins.spent.iter();
        let mut bytes: usize = 0;
        for (_, coin) in coins.chain(&self.spent_coins.replaced) {
            bytes = bytes
                .saturating_add(size_of::<(OutPoint, Coin)>())
                .saturating_add(coin.script_pubkey.bytes_apart());
        }
        bytes
    }

    /// Number of transactions in the block.
    #[must_use]
    pub fn transaction_count(&self) -> usize {
        self.checked.block().transactions.len()
    }

    /// The coins spent by transaction `transaction_position`, in input order; empty for the
    /// coinbase. Empty past the last transaction too, though never asked for: a spending
    /// transaction would then have no input value, and be refused, never accepted.
    pub(crate) fn spent_coins_of(&self, transaction_position: usize) -> &[(OutPoint, Coin)] {
        let start = self.spent_offsets.get(transaction_position).copied();
        let end = self.spent_offsets.get(transaction_position + 1).copied();
        let (Some(start), Some(end)) = (start, end) else {
            return &[];
        };
        self.spent_coins.spent.get(start..end).unwrap_or_default()
    }
}

/// Where each transaction's spent coins start: the coinbase spends none, every other
/// transaction one per input.
fn offsets_of_spent_coins(checked: &CheckedBlock) -> Vec<usize> {
    let transactions = &checked.changes().transactions;
    let mut offsets = Vec::with_capacity(transactions.len() + 1);
    let mut next_offset = 0_usize;
    offsets.push(next_offset);
    for transaction in transactions {
        next_offset = next_offset.saturating_add(transaction.spent.len());
        offsets.push(next_offset);
    }
    offsets
}

fn check_spent_coins_match_inputs(
    checked: &CheckedBlock,
    spent_coins: &SpentCoins,
    spent_offsets: &[usize],
) -> Result<(), InconsistentSpentCoins> {
    let total_spent = spent_offsets.last().copied().unwrap_or_default();
    if spent_coins.spent.len() != total_spent {
        return Err(InconsistentSpentCoins {
            transaction_position: 0,
        });
    }
    let mut spent = spent_coins.spent.iter();
    for (transaction_position, transaction) in checked.changes().transactions.iter().enumerate() {
        for expected_outpoint in &transaction.spent {
            let matches = spent
                .next()
                .is_some_and(|(outpoint, _)| outpoint == expected_outpoint);
            if !matches {
                return Err(InconsistentSpentCoins {
                    transaction_position,
                });
            }
        }
    }
    Ok(())
}
