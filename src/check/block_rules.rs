// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a block is asked as a whole: its Merkle root, its sizes, its one coinbase, its signature
//! operations.

use bitcoin2050_primitives::constants::{MAX_BLOCK_WEIGHT_UNITS, WITNESS_SCALE_FACTOR};
use bitcoin2050_primitives::{Block, BlockHeader, TransactionIdentifiers, compute_merkle_root};

use bitcoin2050_script::sigops::{MAX_BLOCK_SIGOPS_COST, legacy_sigop_count};

use super::CheckError;

/// The root first, then whether the tree holds two equal siblings (CVE-2012-2459).
pub(super) fn check_merkle_root(
    header: &BlockHeader,
    identifiers: &[TransactionIdentifiers],
) -> Result<(), CheckError> {
    let txids: Vec<_> = identifiers
        .iter()
        .map(|identifiers| identifiers.txid)
        .collect();
    let computed = compute_merkle_root(&txids);
    if computed.root() != header.merkle_root {
        return Err(CheckError::MerkleRootMismatch);
    }
    if computed.is_mutated() {
        return Err(CheckError::MutatedMerkleTree);
    }
    Ok(())
}

/// The two sizes the size rules need, counted once.
#[derive(Debug, Clone, Copy)]
pub(super) struct BlockSizes {
    /// Without witnesses: one counting pass over the decoded block.
    pub(super) base_size_bytes: usize,
    /// With witnesses: the received length, since bytes that decode encode back to themselves.
    pub(super) total_size_bytes: usize,
}

/// At least one transaction, and both their count and their size without witnesses within the
/// weight limit once scaled.
pub(super) fn check_size_limits(block: &Block, sizes: BlockSizes) -> Result<(), CheckError> {
    let transaction_count = u64::try_from(block.transactions.len()).unwrap_or(u64::MAX);
    let base_size_bytes = u64::try_from(sizes.base_size_bytes).unwrap_or(u64::MAX);
    let is_empty = transaction_count == 0;
    let is_count_too_high =
        transaction_count.saturating_mul(WITNESS_SCALE_FACTOR) > MAX_BLOCK_WEIGHT_UNITS;
    let is_base_too_large =
        base_size_bytes.saturating_mul(WITNESS_SCALE_FACTOR) > MAX_BLOCK_WEIGHT_UNITS;
    if is_empty || is_count_too_high || is_base_too_large {
        return Err(CheckError::SizeLimits);
    }
    Ok(())
}

/// The coinbase comes first, and no other transaction is one.
pub(super) fn check_coinbase_positions(block: &Block) -> Result<(), CheckError> {
    let Some((first, others)) = block.transactions.split_first() else {
        return Err(CheckError::FirstTransactionNotCoinbase);
    };
    if !first.is_coinbase() {
        return Err(CheckError::FirstTransactionNotCoinbase);
    }
    for (offset, transaction) in others.iter().enumerate() {
        if transaction.is_coinbase() {
            return Err(CheckError::SecondCoinbase {
                transaction_position: offset + 1,
            });
        }
    }
    Ok(())
}

/// The limit on signature operations, counted in every script without running it, each multisig at
/// its maximum. Gives the count of each transaction.
pub(super) fn check_legacy_sigops(block: &Block) -> Result<Vec<u32>, CheckError> {
    let mut counts = Vec::with_capacity(block.transactions.len());
    let mut sigop_count: u64 = 0;
    for transaction in &block.transactions {
        let transaction_count = legacy_sigop_count(transaction);
        sigop_count = sigop_count.saturating_add(u64::from(transaction_count));
        counts.push(transaction_count);
    }
    if sigop_count.saturating_mul(WITNESS_SCALE_FACTOR) > MAX_BLOCK_SIGOPS_COST {
        return Err(CheckError::LegacySigOpsTooMany { sigop_count });
    }
    Ok(counts)
}

/// Weight of a byte outside the witness on top of its one unit (BIP141).
const BASE_BYTE_EXTRA_WEIGHT_UNITS: u64 = WITNESS_SCALE_FACTOR - 1;

/// The weight is the size without witnesses times three, plus the whole size (BIP141). It
/// saturates, so that a block too heavy to count stays too heavy.
pub(super) fn check_weight(sizes: BlockSizes) -> Result<(), CheckError> {
    let base_size_bytes = u64::try_from(sizes.base_size_bytes).unwrap_or(u64::MAX);
    let total_size_bytes = u64::try_from(sizes.total_size_bytes).unwrap_or(u64::MAX);
    let weight_units = base_size_bytes
        .saturating_mul(BASE_BYTE_EXTRA_WEIGHT_UNITS)
        .saturating_add(total_size_bytes);
    if weight_units > MAX_BLOCK_WEIGHT_UNITS {
        return Err(CheckError::WeightTooHigh { weight_units });
    }
    Ok(())
}
