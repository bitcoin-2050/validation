// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The coinbase, the commitment and the Merkle root of a generated block, right or wrong.

use bitcoin2050_consensus::{BlockHeight, NetworkParameters, block_subsidy_sats, height_push};
use bitcoin2050_primitives::{
    Block, Hash256, MerkleRoot, OutPoint as WireOutPoint, ScriptBytes, SerializedAmount,
    Transaction, TransactionInput, TransactionOutput, Witness,
};

use super::faults::PlannedFault;
use crate::check::{
    WITNESS_COMMITMENT_HEADER, WITNESS_RESERVED_VALUE_BYTES, witness_commitment_of,
};

/// `OP_TRUE`: the simplest spendable script.
pub(super) const OP_TRUE_SCRIPT: [u8; 1] = [0x51];
pub(super) const TRANSACTION_VERSION: i32 = 2;
pub(super) const FINAL_SEQUENCE: u32 = u32::MAX;

pub(super) fn output_of(amount_sats: u64, script_pubkey: Vec<u8>) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(i64::try_from(amount_sats).unwrap_or(i64::MAX)),
        script_pubkey: script_pubkey.into(),
    }
}

/// The subsidy of a block of mainnet.
pub(crate) fn mainnet_subsidy_sats(height: u32) -> u64 {
    block_subsidy_sats(BlockHeight::new(height), &NetworkParameters::MAINNET)
}

/// The subsidy plus the fees, plus one satoshi when the fault is an excessive reward.
pub(super) fn coinbase_reward_sats(
    height: u32,
    fees_sats: u64,
    fault: Option<PlannedFault>,
) -> u64 {
    let allowed_sats = mainnet_subsidy_sats(height) + fees_sats;
    if fault == Some(PlannedFault::CoinbaseRewardTooHigh) {
        return allowed_sats + 1;
    }
    allowed_sats
}

/// A coinbase: the height in its script (BIP34), the reward in its first output, a witness
/// commitment still empty in its second, and the reserved value as its witness.
pub(super) fn coinbase_transaction(height: u32, reward_sats: u64) -> Transaction {
    let input = TransactionInput {
        previous_output: WireOutPoint::NULL,
        script_sig: height_push(BlockHeight::new(height)),
        sequence: FINAL_SEQUENCE,
        witness: Witness::from_items(vec![vec![0; WITNESS_RESERVED_VALUE_BYTES]]),
    };
    let mut commitment_script = WITNESS_COMMITMENT_HEADER.to_vec();
    commitment_script.extend_from_slice(&[0; 32]);
    Transaction {
        version: TRANSACTION_VERSION,
        inputs: vec![input],
        outputs: vec![
            output_of(reward_sats, OP_TRUE_SCRIPT.to_vec()),
            output_of(0, commitment_script),
        ],
        lock_time: 0,
    }
}

/// Makes `block` consistent after its transactions changed: the witness commitment in
/// every commitment output of the coinbase, then the Merkle root in the header.
pub fn seal_block(block: &mut Block) {
    commit_to_witnesses(&mut block.transactions);
    set_merkle_root(block);
}

/// Writes the Merkle root of the block's transactions into its header.
pub fn set_merkle_root(block: &mut Block) {
    block.header.merkle_root = block.compute_merkle_root().root();
}

/// Breaks a sealed block when the fault is in its header or its commitment.
pub(super) fn damage_block(block: &mut Block, fault: Option<PlannedFault>) {
    match fault {
        Some(PlannedFault::BadMerkleRoot) => {
            let mut root_bytes = *block.header.merkle_root.as_hash().as_bytes();
            root_bytes[0] ^= 1;
            block.header.merkle_root = MerkleRoot::from_hash(Hash256::from_bytes(root_bytes));
        }
        Some(PlannedFault::BadWitnessCommitment) => {
            for script in commitment_scripts(block) {
                if let Some(first_hash_byte) = script.get_mut(WITNESS_COMMITMENT_HEADER.len()) {
                    *first_hash_byte ^= 1;
                }
            }
            set_merkle_root(block);
        }
        Some(
            PlannedFault::MissingCoin
            | PlannedFault::DoubleSpendAcrossBlocks
            | PlannedFault::DoubleSpendInBlock
            | PlannedFault::DuplicateInputInTransaction
            | PlannedFault::OutputsExceedInputs
            | PlannedFault::PrematureCoinbaseSpend
            | PlannedFault::CoinbaseRewardTooHigh
            | PlannedFault::RejectedByVerifier,
        )
        | None => {}
    }
}

/// The scripts of the coinbase outputs that start with the commitment header.
fn commitment_scripts(block: &mut Block) -> Vec<&mut ScriptBytes> {
    let Some(coinbase) = block.transactions.first_mut() else {
        return Vec::new();
    };
    coinbase
        .outputs
        .iter_mut()
        .map(|output| &mut output.script_pubkey)
        .filter(|script| script.starts_with(&WITNESS_COMMITMENT_HEADER))
        .collect()
}

/// Writes the right commitment into every commitment output of the coinbase, from the
/// coinbase's reserved value (zeros if it has none of the right size).
fn commit_to_witnesses(transactions: &mut [Transaction]) {
    let identifiers: Vec<_> = transactions.iter().map(Transaction::identifiers).collect();
    let reserved_value = transactions
        .first()
        .and_then(|coinbase| coinbase.inputs.first())
        .and_then(|input| input.witness.items().next())
        .filter(|item| item.len() == WITNESS_RESERVED_VALUE_BYTES)
        .map_or_else(|| vec![0; WITNESS_RESERVED_VALUE_BYTES], <[u8]>::to_vec);
    let commitment = witness_commitment_of(&identifiers, &reserved_value);
    let Some(coinbase) = transactions.first_mut() else {
        return;
    };
    for output in &mut coinbase.outputs {
        if output.script_pubkey.starts_with(&WITNESS_COMMITMENT_HEADER) {
            let mut script = WITNESS_COMMITMENT_HEADER.to_vec();
            script.extend_from_slice(commitment.as_bytes());
            output.script_pubkey = script.into();
        }
    }
}
