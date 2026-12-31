// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Chains generated from a seed, for the tests of this crate and of the programs built on it: real
//! encoded blocks, with spends within a block and across blocks, outputs that can never be spent,
//! witnesses, and faults at chosen places. Nothing here is stable: do not use it for anything else.
//!
//! Their headers carry no proof of work and their inputs no signature: a segment of theirs is taken
//! as one whose headers were validated, and [`MarkerVerifier`] judges their inputs.

pub(crate) mod blocks;
mod faults;
mod generator;
mod marker_verifier;
mod placed_faults;
mod random;
#[cfg(test)]
pub(crate) mod unit;

use bitcoin2050_consensus::Network;
use bitcoin2050_utxo_store::{ApplyError, Coin, OutPoint, ReferenceStore, UtxoStore};

use crate::check::{BlockPlace, CheckError, CheckedBlock, HeaderCheck, check_block_at};
use crate::prepared_set::{KeyPreparer, funding_changes};
use crate::segment::ChainSegment;

pub use blocks::{seal_block, set_merkle_root};
pub use faults::{PlacedFault, PlannedFault};
pub use generator::{ChainGenerator, GeneratedChain, fault_at, generate_chain};
pub use marker_verifier::{MarkerVerifier, REJECTED_INPUT_ERROR, REJECTED_INPUT_MARKER};
pub use placed_faults::generate_chain_with_placed_faults;
pub use random::SeededRandom;

/// Height of the first generated block, on mainnet: past taproot, so every rule applies.
pub const GENERATED_FIRST_HEIGHT: u32 = 900_000;

/// Generated blocks as a segment, the first at `first_height`: their proof of work is not checked.
#[must_use]
pub fn generated_segment(first_height: u32, blocks: &[Vec<u8>]) -> ChainSegment<'_> {
    ChainSegment::new(Network::Mainnet, first_height, blocks).with_validated_headers()
}

/// Checks one generated block at `height`.
///
/// # Errors
///
/// The first rule it breaks.
pub fn check_generated_block(block_bytes: &[u8], height: u32) -> Result<CheckedBlock, CheckError> {
    check_generated_block_preparing(block_bytes, height, None)
}

/// The same, its outpoints hashed by `key_preparer`.
///
/// # Errors
///
/// The first rule it breaks.
pub fn check_generated_block_preparing(
    block_bytes: &[u8],
    height: u32,
    key_preparer: Option<&KeyPreparer>,
) -> Result<CheckedBlock, CheckError> {
    let place = BlockPlace {
        network: Network::Mainnet,
        height,
        header_check: HeaderCheck::AlreadyValidated,
    };
    check_block_at(place, block_bytes, key_preparer)
}

/// A reference store holding `coins`, created as if by one transaction.
///
/// # Errors
///
/// Two coins share an outpoint.
pub fn store_holding(coins: &[(OutPoint, Coin)]) -> Result<ReferenceStore, ApplyError> {
    let funding = funding_changes(coins);
    let mut store = ReferenceStore::new();
    store.apply_block(&funding)?;
    Ok(store)
}
