// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The witness commitment (BIP141): the header commits to the transactions without their witnesses,
//! an output of the coinbase to the witnesses.

use bitcoin2050_consensus::NetworkParameters;
use bitcoin2050_primitives::{
    Block, Hash256, IdentifiedBlock, Transaction, TransactionIdentifiers,
    compute_witness_merkle_root,
};

use super::{BlockPlace, CheckError};

/// How the output that commits to the witnesses starts: `OP_RETURN`, a push of 36 bytes, then
/// `0xaa21a9ed` (BIP141).
pub const WITNESS_COMMITMENT_HEADER: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
/// The hash of 32 bytes that follows.
const WITNESS_COMMITMENT_HASH_BYTES: usize = 32;
/// The size of the only item the witness of the coinbase holds (BIP141, the reserved value).
pub const WITNESS_RESERVED_VALUE_BYTES: usize = 32;

/// What the commitment is checked on, in whatever form the block was decoded.
#[derive(Debug, Clone, Copy)]
pub(super) struct CommitmentFacts<'block> {
    /// The coinbase, if the block has any transaction.
    pub(super) first_transaction: Option<&'block Transaction>,
    /// The identifiers of the transactions, in block order.
    pub(super) identifiers: &'block [TransactionIdentifiers],
    /// Whether any transaction carries a witness.
    pub(super) has_any_witness: bool,
}

impl<'block> CommitmentFacts<'block> {
    pub(super) fn of_block(identified: &'block IdentifiedBlock) -> CommitmentFacts<'block> {
        CommitmentFacts {
            first_transaction: identified.block().transactions.first(),
            identifiers: identified.identifiers(),
            has_any_witness: has_any_witness(identified.block()),
        }
    }
}

/// From segwit on, a block that commits to its witnesses must commit to the right root; any other
/// block carries no witness at all.
pub(super) fn check_witness_commitment(
    facts: CommitmentFacts<'_>,
    place: BlockPlace,
) -> Result<(), CheckError> {
    let commitment = facts.first_transaction.and_then(|coinbase| {
        let committed_hash = witness_commitment_hash(coinbase)?;
        Some((coinbase, committed_hash))
    });
    if is_segwit_active(place)
        && let Some((coinbase, committed_hash)) = commitment
    {
        return check_committed_root(coinbase, facts.identifiers, committed_hash);
    }
    refuse_a_witness(facts.has_any_witness)
}

/// The same once the commitment passed on receipt: only a block without one is scanned again.
pub(super) fn check_witness_after_receipt(
    block: &Block,
    place: BlockPlace,
) -> Result<(), CheckError> {
    let expects_commitment = is_segwit_active(place);
    let coinbase = block.transactions.first();
    let has_commitment = coinbase.and_then(witness_commitment_hash).is_some();
    if expects_commitment && has_commitment {
        return Ok(());
    }
    refuse_a_witness(has_any_witness(block))
}

/// Whether the witness rules apply to a block at `place`.
fn is_segwit_active(place: BlockPlace) -> bool {
    let parameters = NetworkParameters::for_network(place.network);
    place.height >= parameters.segwit_height().value()
}

fn has_any_witness(block: &Block) -> bool {
    block.transactions.iter().any(Transaction::has_witness)
}

/// No witness at all, in a block that does not commit to its witnesses.
fn refuse_a_witness(has_any_witness: bool) -> Result<(), CheckError> {
    if has_any_witness {
        return Err(CheckError::UnexpectedWitness);
    }
    Ok(())
}

/// The hash of the last output of the coinbase that looks like a commitment, if any.
fn witness_commitment_hash(coinbase: &Transaction) -> Option<&[u8]> {
    let mut commitment = None;
    for output in &coinbase.outputs {
        let script = output.script_pubkey.as_slice();
        if let Some(after_header) = script.strip_prefix(WITNESS_COMMITMENT_HEADER.as_slice()) {
            commitment = after_header
                .get(..WITNESS_COMMITMENT_HASH_BYTES)
                .or(commitment);
        }
    }
    commitment
}

/// The coinbase witness is one 32-byte reserved value, and the commitment is the double
/// SHA-256 of the witness root followed by it.
fn check_committed_root(
    coinbase: &Transaction,
    identifiers: &[TransactionIdentifiers],
    committed_hash: &[u8],
) -> Result<(), CheckError> {
    let coinbase_input = coinbase.inputs.first();
    let Some(reserved_value) = coinbase_input.and_then(|input| input.witness.only_item()) else {
        return Err(CheckError::WitnessReservedValueSize);
    };
    if reserved_value.len() != WITNESS_RESERVED_VALUE_BYTES {
        return Err(CheckError::WitnessReservedValueSize);
    }
    let expected_hash = witness_commitment_of(identifiers, reserved_value);
    if expected_hash.as_bytes().as_slice() != committed_hash {
        return Err(CheckError::WitnessCommitmentMismatch);
    }
    Ok(())
}

/// What a block commits to: the double SHA-256 of its witness root (the coinbase's
/// wtxid counted as zero) followed by the reserved value.
#[must_use]
pub fn witness_commitment_of(
    identifiers: &[TransactionIdentifiers],
    reserved_value: &[u8],
) -> Hash256 {
    let wtxids: Vec<_> = identifiers
        .iter()
        .map(|identifiers| identifiers.wtxid)
        .collect();
    let witness_root = compute_witness_merkle_root(&wtxids);
    let mut preimage = Vec::with_capacity(2 * WITNESS_COMMITMENT_HASH_BYTES);
    preimage.extend_from_slice(witness_root.as_hash().as_bytes());
    preimage.extend_from_slice(reserved_value);
    Hash256::double_sha256(&preimage)
}
