// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The four blocks of the main network that break a rule every other block follows, by the way a
//! block goes: their real headers, and the exception found for them alone.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{
    Block, BlockHeader, ByteReader, OutPoint, SerializedAmount, Transaction, TransactionEncoding,
    TransactionInput, TransactionOutput, Witness,
};
use bitcoin2050_script::{ScriptFlags, ScriptRule};
use bitcoin2050_utxo_store::CreationRule;
use bitcoin2050_validation::check::{
    BlockPlace, CheckError, CheckedBlock, ReceiptChecks, check_block_after_receipt, check_block_at,
};

/// A block of the main network: its height and its header, as every node holds it.
#[derive(Debug, Clone, Copy)]
struct MainnetBlock {
    height: u32,
    header: &'static str,
}

/// The two blocks whose coinbase has the txid of an earlier one (BIP30).
const FIRST_REPEATED_COINBASE: MainnetBlock = MainnetBlock {
    height: 91_842,
    header: "0100000020114beba985ecbf1351bf5f4d5495105dc2ca94f5bdbcac921e0a00000000009985d82954e10f2233a08905dc7b490eb444660c8759e324c7dfa3d28779d2d5f34ee04c56720e1b021838e1",
};
const SECOND_REPEATED_COINBASE: MainnetBlock = MainnetBlock {
    height: 91_880,
    header: "01000000f3f32d77f94d5e971e202afa4a633056b2b14dda3f4abf569609040000000000e90f74856c0ed42ab7eea359487079e3f76e4076f91250fab8431f6241f56b2f8380e04c56720e1b1c467e89",
};
/// The block that spends a script hash against the rule that came with it (BIP16).
const BEFORE_SCRIPT_HASH: MainnetBlock = MainnetBlock {
    height: 170_060,
    header: "01000000d62ad381b32886ece7e9b98a1d642aa578387fb92491f52bbd030000000000009bd068bf7b83b212f4bd41379c924a2a7c785e371866778a53c93c25ff8696bebf8d574f0c350b1af3c64121",
};
/// The block that spends a taproot output against the rules that came with it (BIP341).
const BEFORE_TAPROOT: MainnetBlock = MainnetBlock {
    height: 692_261,
    header: "04e0ff375da237f10a988fca56d35ab14199c277fd0f4c7ab167000000000000000000007ac1d6fbe97e8899471097a3de8ca068bd04d52d243ffc72007247e4448dec77b47cfa6024961417403d1911",
};

const HEXADECIMAL_RADIX: u32 = 16;
const DIGITS_PER_BYTE: usize = 2;
const COINBASE_SATS: i64 = 1;
const OP_TRUE: u8 = 0x51;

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

/// The signature script of a coinbase at `height`: the height first, as blocks write it since
/// BIP34.
fn coinbase_script_at(height: u32) -> Vec<u8> {
    let height_bytes = height.to_le_bytes();
    vec![
        3,
        height_bytes[0],
        height_bytes[1],
        height_bytes[2],
        OP_TRUE,
    ]
}

/// The real header of `named`, over a body made here, a coinbase alone, checked at `height` once
/// its Merkle root passed on receipt: the transactions of these blocks are not needed for the
/// exceptions, which their hash alone decides.
fn checked_at(named: MainnetBlock, height: u32) -> CheckedBlock {
    let header_bytes = from_hexadecimal(named.header);
    let header = BlockHeader::decode(&mut ByteReader::new(&header_bytes)).unwrap();
    let coinbase = Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: coinbase_script_at(height),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(COINBASE_SATS),
            script_pubkey: vec![OP_TRUE].into(),
        }],
        lock_time: 0,
    };
    let block = Block {
        header,
        transactions: vec![coinbase],
    };
    let block_bytes = block.encode(TransactionEncoding::WithWitness);
    let place = BlockPlace::new(Network::Mainnet, height);
    let merkle_root_passed = ReceiptChecks::MerkleRootAndWitnessCommitment;
    check_block_after_receipt(place, merkle_root_passed, &block_bytes, None).unwrap()
}

fn checked(named: MainnetBlock) -> CheckedBlock {
    checked_at(named, named.height)
}

/// What the coins of the coinbase of `block` may do to unspent ones.
fn coinbase_rule_of(block: &CheckedBlock) -> CreationRule {
    block.changes().transactions[0].created[0].rule
}

/// The coins of the two coinbases that repeat an earlier one replace its coins: refused, these
/// blocks would cut the chain at height 91,842.
#[test]
fn passing_the_two_repeated_coinbases_may_replace_the_coins_they_repeat() {
    for repeated in [FIRST_REPEATED_COINBASE, SECOND_REPEATED_COINBASE] {
        let block = checked(repeated);

        assert_eq!(
            coinbase_rule_of(&block),
            CreationRule::MayReplaceExisting,
            "{repeated:?}"
        );
    }
}

/// The exception is for these two blocks at their height, and for no other: the same block one
/// block higher, and another block at the same height, create coins that must be new.
#[test]
fn breaking_a_block_that_is_not_one_of_the_two_must_create_new_coins() {
    let one_block_higher = checked_at(FIRST_REPEATED_COINBASE, FIRST_REPEATED_COINBASE.height + 1);
    let another_block = checked_at(BEFORE_SCRIPT_HASH, FIRST_REPEATED_COINBASE.height);

    assert_eq!(coinbase_rule_of(&one_block_higher), CreationRule::MustBeNew);
    assert_eq!(coinbase_rule_of(&another_block), CreationRule::MustBeNew);
}

/// Block 170,060 runs under no script rule at all, and block 692,261 under every rule but
/// taproot: with the rules of their neighbours, both would be refused, and the chain cut there.
#[test]
fn passing_the_two_blocks_before_their_rule_run_without_it() {
    let before_script_hash = checked(BEFORE_SCRIPT_HASH);
    let before_taproot = checked(BEFORE_TAPROOT);

    assert_eq!(before_script_hash.script_flags(), ScriptFlags::NONE);
    let rules = before_taproot.script_flags();
    assert!(!rules.enforces(ScriptRule::Taproot), "{rules:?}");
    assert!(rules.enforces(ScriptRule::Witness), "{rules:?}");
    assert!(rules.enforces(ScriptRule::PayToScriptHash), "{rules:?}");
}

/// Any other block at these two heights follows the rule: the exceptions are named by their hash.
#[test]
fn neutral_another_block_at_the_same_height_follows_the_rule() {
    let at_the_first = checked_at(FIRST_REPEATED_COINBASE, BEFORE_SCRIPT_HASH.height);
    let at_the_second = checked_at(SECOND_REPEATED_COINBASE, BEFORE_TAPROOT.height);

    assert!(
        at_the_first
            .script_flags()
            .enforces(ScriptRule::PayToScriptHash)
    );
    assert!(at_the_second.script_flags().enforces(ScriptRule::Taproot));
}

/// Each header above is the one of the chain: its hash is the one the exception is written for.
#[test]
fn derived_each_header_has_the_hash_that_names_its_exception() {
    let expected_hashes = [
        (
            FIRST_REPEATED_COINBASE,
            "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
        ),
        (
            SECOND_REPEATED_COINBASE,
            "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
        ),
        (
            BEFORE_SCRIPT_HASH,
            "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22",
        ),
        (
            BEFORE_TAPROOT,
            "0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad",
        ),
    ];
    for (named, expected_hash) in expected_hashes {
        let block = checked(named);

        let block_hash = block.block().header.block_hash();
        assert_eq!(block_hash.to_string(), expected_hash, "{named:?}");
    }
}

/// The body under these headers is made here: looked at, its Merkle root is not the one of the
/// header, and the block is refused for it and nothing else.
#[test]
fn inverse_the_body_made_here_is_refused_once_its_merkle_root_is_looked_at() {
    let header_bytes = from_hexadecimal(BEFORE_SCRIPT_HASH.header);
    let block_bytes = [header_bytes, vec![0]].concat();
    let place = BlockPlace::new(Network::Mainnet, BEFORE_SCRIPT_HASH.height);

    let refusal = check_block_at(place, &block_bytes, None).unwrap_err();

    assert_eq!(refusal, CheckError::MerkleRootMismatch);
}
