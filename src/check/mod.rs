// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The first stage: what a block can be judged on alone, without the coins it spends. It runs in
//! any order, on any thread.
//!
//! The block is decoded, its txids and wtxids hashed from the bytes received, then checked in this
//! order, the one nodes follow:
//!
//! 1. the proof of work of its header, if the place asks for it;
//! 2. the Merkle root, then whether the tree repeats transactions (CVE-2012-2459);
//! 3. the size limits;
//! 4. the coinbase first, and only there;
//! 5. each transaction alone, which also lists what it spends and creates;
//! 6. the signature operations, counted without running the scripts;
//! 7. the witness commitment (BIP141);
//! 8. the weight.

mod block_rules;
mod checked_block;
mod decoded_blocks;
mod error;
mod mutation;
mod transaction;
mod witness;

use std::sync::Arc;

use bitcoin2050_consensus::{
    BlockHeight, Network, NetworkParameters, check_proof_of_work_of_hash, is_bip30_repeat,
};
use bitcoin2050_primitives::{Block, BlockHash, BlockView, IdentifiedBlock};
use bitcoin2050_utxo_store::CreationRule;

use crate::prepared_set::KeyPreparer;
use block_rules::{
    BlockSizes, check_coinbase_positions, check_legacy_sigops, check_merkle_root,
    check_size_limits, check_weight,
};
use checked_block::BlockFindings;
use transaction::check_transactions;
use witness::{CommitmentFacts, check_witness_after_receipt, check_witness_commitment};

pub use checked_block::CheckedBlock;
pub(crate) use decoded_blocks::check_in_segment;
pub use decoded_blocks::{CheckedRules, DecodedBlocks};
pub use error::{CheckError, TransactionFault};
pub use mutation::{check_block_mutation, check_view_mutation};
pub use transaction::{MAX_MONEY_SATS, TransactionRole, check_transaction};
pub use witness::{WITNESS_COMMITMENT_HEADER, WITNESS_RESERVED_VALUE_BYTES, witness_commitment_of};

/// Whether the proof of work of the header is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderCheck {
    /// It is checked.
    ProofOfWork,
    /// Whoever hands the block over validated its header before: it is not checked again.
    AlreadyValidated,
}

/// Where a block is, which some rules depend on, and whether its header is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockPlace {
    /// The network whose rules apply.
    pub network: Network,
    /// The block's height in it.
    pub height: u32,
    /// Whether the header's proof of work is checked.
    pub header_check: HeaderCheck,
}

impl BlockPlace {
    /// At `height` of `network`, the proof of work of its header checked.
    #[must_use]
    pub const fn new(network: Network, height: u32) -> BlockPlace {
        BlockPlace {
            network,
            height,
            header_check: HeaderCheck::ProofOfWork,
        }
    }
}

/// Checks the encoded block at `place`. With a `key_preparer`, that of the set of coins the block
/// will change, its outpoints are hashed here and not when it is connected.
///
/// # Errors
///
/// The first rule the block breaks, in the order of the module documentation.
pub fn check_block_at(
    place: BlockPlace,
    block_bytes: &[u8],
    key_preparer: Option<&KeyPreparer>,
) -> Result<CheckedBlock, CheckError> {
    check_block_after_receipt(place, ReceiptChecks::None, block_bytes, key_preparer)
}

/// What was already checked when the block was received, and need not be computed again: a block
/// that comes from a peer has its Merkle root and its witness commitment checked at once
/// ([`check_view_mutation`] or [`check_block_mutation`]), long before its turn.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReceiptChecks {
    /// Nothing: the Merkle root and the witness commitment are computed.
    #[default]
    None,
    /// The Merkle root, its duplication (CVE-2012-2459) and the witness commitment, where the
    /// block has one, passed. A block without a commitment is still scanned for witnesses.
    MerkleRootAndWitnessCommitment,
}

/// Checks the encoded block at `place`, as [`check_block_at`] does, except for what
/// `receipt_checks` says was checked when the block was received.
///
/// # Errors
///
/// The first rule the block breaks, in the order of the module documentation,
/// among those not checked on receipt.
pub fn check_block_after_receipt(
    place: BlockPlace,
    receipt_checks: ReceiptChecks,
    block_bytes: &[u8],
    key_preparer: Option<&KeyPreparer>,
) -> Result<CheckedBlock, CheckError> {
    let identified =
        Block::decode_exact_with_identifiers(block_bytes).map_err(CheckError::Decode)?;
    check_identified_block(
        place,
        receipt_checks,
        Arc::new(identified),
        block_bytes.len(),
        key_preparer,
    )
}

/// Checks a block already decoded, `total_size_bytes` long as received, that the caller keeps. The
/// verdict is that of [`check_block_after_receipt`]; what the rules found is given back, so that a
/// node that checks a block before it relays it does not check it again before it connects it
/// ([`DecodedBlocks::with_checked_rules`]).
///
/// # Errors
///
/// The first rule the block breaks, among those not checked on receipt.
pub fn check_decoded_block(
    place: BlockPlace,
    receipt_checks: ReceiptChecks,
    identified: &IdentifiedBlock,
    total_size_bytes: usize,
) -> Result<CheckedRules, CheckError> {
    let findings = check_rules(place, receipt_checks, identified, total_size_bytes)?;
    Ok(CheckedRules {
        place,
        receipt_checks,
        total_size_bytes,
        header: identified.block().header,
        identifiers: identified.identifiers().to_vec(),
        findings,
    })
}

/// Checks a decoded block, `total_size_bytes` long as received.
fn check_identified_block(
    place: BlockPlace,
    receipt_checks: ReceiptChecks,
    identified: Arc<IdentifiedBlock>,
    total_size_bytes: usize,
    key_preparer: Option<&KeyPreparer>,
) -> Result<CheckedBlock, CheckError> {
    let findings = check_rules(place, receipt_checks, &identified, total_size_bytes)?;
    Ok(CheckedBlock::new(place, identified, findings, key_preparer))
}

/// The rules on `identified`, in the order of the module documentation.
fn check_rules(
    place: BlockPlace,
    receipt_checks: ReceiptChecks,
    identified: &IdentifiedBlock,
    total_size_bytes: usize,
) -> Result<BlockFindings, CheckError> {
    let sizes = BlockSizes {
        base_size_bytes: identified.block().base_size_bytes(),
        total_size_bytes,
    };
    let findings = check_rules_of_its_own(place, receipt_checks, identified, sizes)?;
    match receipt_checks {
        ReceiptChecks::None => {
            check_witness_commitment(CommitmentFacts::of_block(identified), place)?;
        }
        ReceiptChecks::MerkleRootAndWitnessCommitment => {
            check_witness_after_receipt(identified.block(), place)?;
        }
    }
    check_weight(sizes)?;
    Ok(findings)
}

/// The rules that a block follows wherever it stands, which nodes check before those of its place.
fn check_rules_of_its_own(
    place: BlockPlace,
    receipt_checks: ReceiptChecks,
    identified: &IdentifiedBlock,
    sizes: BlockSizes,
) -> Result<BlockFindings, CheckError> {
    let block_hash = identified.block().header.block_hash();
    check_header(place, &block_hash, identified.block().header.bits)?;
    match receipt_checks {
        ReceiptChecks::None => {
            check_merkle_root(&identified.block().header, identified.identifiers())?;
        }
        ReceiptChecks::MerkleRootAndWitnessCommitment => {}
    }
    check_size_limits(identified.block(), sizes)?;
    check_coinbase_positions(identified.block())?;
    let coinbase_rule = coinbase_creation_rule(place, &block_hash);
    let changes = check_transactions(identified, place.height, coinbase_rule)?;
    let legacy_sigop_counts = check_legacy_sigops(identified.block())?;
    Ok(BlockFindings {
        changes,
        legacy_sigop_counts,
    })
}

/// Whether `block`, `total_size_bytes` long as received, breaks a rule that it follows wherever it
/// stands: that rule is then the one nodes name, before any rule of its place.
pub(crate) fn is_refused_wherever_it_stands(
    place: BlockPlace,
    block: &BlockView<'_>,
    total_size_bytes: usize,
) -> bool {
    let identified = block.to_identified_block();
    let sizes = BlockSizes {
        base_size_bytes: identified.block().base_size_bytes(),
        total_size_bytes,
    };
    check_rules_of_its_own(place, ReceiptChecks::None, &identified, sizes).is_err()
}

/// The proof of work, before anything else, when the place asks for it.
fn check_header(place: BlockPlace, block_hash: &BlockHash, bits: u32) -> Result<(), CheckError> {
    match place.header_check {
        HeaderCheck::ProofOfWork => {
            let parameters = NetworkParameters::for_network(place.network);
            check_proof_of_work_of_hash(*block_hash, bits, parameters)
                .map_err(CheckError::ProofOfWork)
        }
        HeaderCheck::AlreadyValidated => Ok(()),
    }
}

/// What the new coins of a coinbase may do to unspent ones: replace them in the two blocks of
/// mainnet that did, nothing anywhere else (BIP30).
#[must_use]
pub fn coinbase_creation_rule(place: BlockPlace, block_hash: &BlockHash) -> CreationRule {
    let parameters = NetworkParameters::for_network(place.network);
    if is_bip30_repeat(BlockHeight::new(place.height), block_hash, parameters) {
        return CreationRule::MayReplaceExisting;
    }
    CreationRule::MustBeNew
}

#[cfg(test)]
mod tests;
