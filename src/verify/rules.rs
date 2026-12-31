// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules on a transaction and the coins it spends, whoever asks: a block, or a mempool that
//! decides whether to take it.

use bitcoin2050_primitives::Transaction;
use bitcoin2050_utxo_store::Coin;

use super::TransactionVerifyFault;
use crate::check::MAX_MONEY_SATS;

/// A coinbase output can be spent this many blocks after its own, not before.
pub const COINBASE_MATURITY_BLOCKS: u32 = 100;
/// BIP68 binds only the transactions of this version or more, read unsigned.
const RELATIVE_LOCK_MIN_VERSION: u32 = 2;
/// The bits of a sequence (BIP68): the highest says there is no lock; the type says a time, in
/// units of 512 seconds, rather than blocks; the low 16 are the value.
const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;
const SEQUENCE_LOCKTIME_TYPE_FLAG: u32 = 1 << 22;
const SEQUENCE_LOCKTIME_MASK: u32 = 0x0000_ffff;
const SEQUENCE_LOCKTIME_GRANULARITY_BITS: u32 = 9;
/// Below every height and every time: nothing is locked.
pub(super) const NO_LOCK: i64 = -1;

/// What these rules read of a coin: all of it but its script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpentCoin {
    /// Height of the block that created it. For the output of a transaction that waits in a mempool,
    /// the height of the next block.
    pub height: u32,
    /// Whether a coinbase created it.
    pub is_coinbase: bool,
    /// Its value, in satoshis.
    pub amount_sats: u64,
}

impl From<&Coin> for SpentCoin {
    fn from(coin: &Coin) -> SpentCoin {
        SpentCoin {
            height: coin.height,
            is_coinbase: coin.is_coinbase,
            amount_sats: coin.amount_sats,
        }
    }
}

/// Checks the maturity and the amounts of `transaction`, which spends `spent_coins`, one per input
/// in order, in a block at `height`, and gives its fee in satoshis. Its outputs passed
/// [`check_transaction`](crate::check::check_transaction) before.
///
/// # Errors
///
/// [`TransactionVerifyFault::PrematureCoinbaseSpend`],
/// [`TransactionVerifyFault::InputValueOutOfRange`] or
/// [`TransactionVerifyFault::OutputsExceedInputs`].
pub fn check_amounts(
    transaction: &Transaction,
    spent_coins: impl IntoIterator<Item = SpentCoin>,
    height: u32,
) -> Result<u64, TransactionVerifyFault> {
    let mut input_sats: u64 = 0;
    for (input_index, coin) in spent_coins.into_iter().enumerate() {
        let depth_blocks = height.saturating_sub(coin.height);
        if coin.is_coinbase && depth_blocks < COINBASE_MATURITY_BLOCKS {
            return Err(TransactionVerifyFault::PrematureCoinbaseSpend {
                input_index,
                depth_blocks,
            });
        }
        input_sats = input_sats.saturating_add(coin.amount_sats);
        let is_out_of_range = coin.amount_sats > MAX_MONEY_SATS || input_sats > MAX_MONEY_SATS;
        if is_out_of_range {
            return Err(TransactionVerifyFault::InputValueOutOfRange { input_index });
        }
    }
    let output_sats = output_total_sats(transaction);
    input_sats
        .checked_sub(output_sats)
        .ok_or(TransactionVerifyFault::OutputsExceedInputs {
            input_sats,
            output_sats,
        })
}

/// The sum of a transaction's outputs. The check stage has kept every value and the sum
/// in `[0, MAX_MONEY]`; a negative value could only come from a skipped check, and is
/// then counted as the largest amount, so that the transaction is refused, never
/// accepted.
pub(super) fn output_total_sats(transaction: &Transaction) -> u64 {
    let mut output_sats: u64 = 0;
    for output in &transaction.outputs {
        let amount_sats = u64::try_from(output.value.0).unwrap_or(u64::MAX);
        output_sats = output_sats.saturating_add(amount_sats);
    }
    output_sats
}

/// The relative locks of a transaction (BIP68): the last height, and the last median time past, at
/// which it is still locked; -1 when no lock of that kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SequenceLocks {
    /// The last locked height.
    pub last_locked_height: i64,
    /// The last locked median time past.
    pub last_locked_time: i64,
}

impl SequenceLocks {
    /// The locks of `transaction`, which spends `spent_coins`, one per input in order. Networks
    /// enforce them from the height of CSV on: the caller knows whether they apply.
    ///
    /// A lock in time counts from the median time past of the block before the coin's:
    /// `median_time_past_at` gives it for a height.
    ///
    /// # Errors
    ///
    /// Those of `median_time_past_at`.
    pub fn for_transaction<TimeError>(
        transaction: &Transaction,
        spent_coins: impl IntoIterator<Item = SpentCoin>,
        median_time_past_at: impl Fn(u32) -> Result<i64, TimeError>,
    ) -> Result<SequenceLocks, TimeError> {
        let mut locks = SequenceLocks {
            last_locked_height: NO_LOCK,
            last_locked_time: NO_LOCK,
        };
        if transaction.version.cast_unsigned() < RELATIVE_LOCK_MIN_VERSION {
            return Ok(locks);
        }
        for (input, coin) in transaction.inputs.iter().zip(spent_coins) {
            let sequence = input.sequence;
            if sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
                continue;
            }
            let lock_value = i64::from(sequence & SEQUENCE_LOCKTIME_MASK);
            if sequence & SEQUENCE_LOCKTIME_TYPE_FLAG == 0 {
                let last_height = i64::from(coin.height) + lock_value - 1;
                locks.last_locked_height = locks.last_locked_height.max(last_height);
                continue;
            }
            let coin_time = median_time_past_at(coin.height.saturating_sub(1))?;
            let lock_seconds = lock_value << SEQUENCE_LOCKTIME_GRANULARITY_BITS;
            let last_time = coin_time.saturating_add(lock_seconds).saturating_sub(1);
            locks.last_locked_time = locks.last_locked_time.max(last_time);
        }
        Ok(locks)
    }

    /// Whether one of the locks is in time.
    pub(super) fn has_time_lock(self) -> bool {
        self.last_locked_time > NO_LOCK
    }

    /// Checks that a block at `height`, whose parent has the median time past
    /// `parent_median_time_past`, is past the locks.
    ///
    /// # Errors
    ///
    /// [`TransactionVerifyFault::SequenceLocked`].
    pub fn check(
        self,
        height: u32,
        parent_median_time_past: i64,
    ) -> Result<(), TransactionVerifyFault> {
        let is_height_locked = self.last_locked_height >= i64::from(height);
        let is_time_locked =
            self.has_time_lock() && self.last_locked_time >= parent_median_time_past;
        if is_height_locked || is_time_locked {
            return Err(TransactionVerifyFault::SequenceLocked {
                last_locked_height: self.last_locked_height,
                last_locked_time: self.last_locked_time,
            });
        }
        Ok(())
    }
}
