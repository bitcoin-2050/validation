// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A refused block is named by its own hash, whatever the caller put beside it in the batch: naming
//! another one would make the caller refuse a good block for ever.

use std::num::NonZeroUsize;

use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, DecodeErrorKind};
use bitcoin2050_validation::chain::{BlockBatch, ChainError, ChainValidator};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{PipelineOptions, ScriptVerifier, UndoRetention};

/// The genesis block of mainnet.
const GENESIS_BLOCK: &str = "\
    0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27a\
    c72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c01010000000100000000\
    00000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d01044554686520\
    54696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f\
    6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe55482719\
    67f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b\
    8d578a4c702b6bf11d5fac00000000";

/// Block 1 of mainnet.
const BLOCK_1: &str = "\
    010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bb\
    be680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e3629901010000000100000000\
    00000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffffff01\
    00f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c52da75\
    89379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000";

/// Bytes that are no block: too few for a header.
const GARBAGE: [u8; 12] = [0; 12];
const HEADER_SIZE_BYTES: usize = 80;

const HEXADECIMAL_RADIX: u32 = 16;
const DIGITS_PER_BYTE: usize = 2;

fn from_hexadecimal(text: &str) -> Vec<u8> {
    let byte_at = |position: usize| {
        let digits = &text[position..position + DIGITS_PER_BYTE];
        u8::from_str_radix(digits, HEXADECIMAL_RADIX).unwrap()
    };
    (0..text.len())
        .step_by(DIGITS_PER_BYTE)
        .map(byte_at)
        .collect()
}

fn hash_of(block_bytes: &[u8]) -> BlockHash {
    BlockHeader::decode(&mut ByteReader::new(block_bytes))
        .unwrap()
        .block_hash()
}

/// What the validation says of the chain made of the genesis block, then `batch`.
fn verdict_on(batch: BlockBatch) -> Result<(), ChainError> {
    let verifier = ScriptVerifier::new();
    let mut validator = ChainValidator::starting_at_genesis(
        PreparedSet::new(),
        &from_hexadecimal(GENESIS_BLOCK),
        &ChainParameters::MAINNET,
        &verifier,
        PipelineOptions::with_threads(NonZeroUsize::MIN),
    )
    .unwrap();
    validator
        .validate_batch(&batch.into(), UndoRetention::Discard)
        .map(|_undo_records| ())
}

/// A caller that skips the bytes it could not read keeps blocks and hashes in step.
#[test]
fn breaking_bytes_too_few_for_a_header_do_not_enter_a_batch() {
    let true_block = from_hexadecimal(BLOCK_1);
    let true_hash = hash_of(&true_block);
    let mut batch = BlockBatch::starting_at(1);

    let refusal = batch.push(GARBAGE.to_vec()).unwrap_err();

    assert!(matches!(
        refusal.kind,
        DecodeErrorKind::UnexpectedEnd { .. }
    ));
    assert!(batch.is_empty());
    assert_eq!(batch.push(true_block.clone()), Ok(true_hash));
    assert_eq!(batch.len(), 1);
    assert_eq!(batch.blocks(), [true_block]);
    assert_eq!(batch.block_hashes(), [true_hash]);
    assert_eq!(verdict_on(batch), Ok(()));
}

/// A header alone is no block: it is refused, and the good block after it is not named.
#[test]
fn breaking_the_block_at_fault_is_named_and_not_the_next_one() {
    let true_block = from_hexadecimal(BLOCK_1);
    let header_alone = true_block[..HEADER_SIZE_BYTES].to_vec();
    let mut other_header = header_alone.clone();
    other_header[0] = 2;
    let mut batch = BlockBatch::starting_at(1);
    let other_hash = batch.push(other_header).unwrap();
    let true_hash = batch.push(true_block).unwrap();

    let Err(ChainError::InvalidBlock(refused)) = verdict_on(batch) else {
        panic!("a header alone was accepted as a block");
    };

    assert_eq!(refused.height, 1);
    assert_eq!(refused.block_hash, other_hash);
    assert_ne!(refused.block_hash, true_hash);
}

/// Block 1 again after itself, under another version: its coinbase would create the same output
/// twice. The second block is at fault, and it is the one named.
#[test]
fn derived_the_name_of_a_refused_block_follows_its_position() {
    let true_block = from_hexadecimal(BLOCK_1);
    let mut repeated_block = true_block.clone();
    repeated_block[0] = 3;
    let mut batch = BlockBatch::starting_at(1);
    batch.push(true_block).unwrap();
    let repeated_hash = batch.push(repeated_block).unwrap();

    let Err(ChainError::InvalidBlock(refused)) = verdict_on(batch) else {
        panic!("the same coinbase was accepted twice");
    };

    assert_eq!(refused.height, 2);
    assert_eq!(refused.block_hash, repeated_hash);
}
