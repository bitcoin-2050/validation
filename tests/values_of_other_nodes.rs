// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The cases that nodes write in the code of their own tests: what a transaction may spend, until when it waits, what a solution of signet
//! holds, and which copies of a block were tampered with. Where they come from is in the `NOTICE` file at the root.

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::constants::{COIN_SATS, MAX_MONEY_SATS};
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, IdentifiedBlock, MerkleRoot, OutPoint,
    SerializedAmount, Sha256, Transaction, TransactionEncoding, TransactionInput,
    TransactionOutput, Txid, Witness, Wtxid, compute_witness_merkle_root,
};
use bitcoin2050_validation::check::{CheckError, check_block_mutation};
use bitcoin2050_validation::signet::{SignetSolutionError, check_signet_block_solution};
use bitcoin2050_validation::verify::{SequenceLocks, SpentCoin, check_amounts};

const OP_TRUE: u8 = 0x51;
const OP_RETURN: u8 = 0x6a;
/// Thirty-six bytes pushed: the mark of the commitment to the witnesses (BIP141), then a hash.
const COMMITMENT_START: [u8; 6] = [OP_RETURN, 0x24, 0xaa, 0x21, 0xa9, 0xed];
/// On the main network, a block before the witnesses, and one after.
const BEFORE_WITNESSES: u32 = 100_000;
const WITH_WITNESSES: u32 = 900_000;
const RESERVED_VALUE: [u8; 32] = [0; 32];

fn output(value_sats: i64, script_pubkey: &[u8]) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(value_sats),
        script_pubkey: script_pubkey.into(),
    }
}

fn input(previous_output: OutPoint, sequence: u32) -> TransactionInput {
    TransactionInput {
        previous_output,
        script_sig: Vec::new(),
        sequence,
        witness: Witness::default(),
    }
}

fn some_coin() -> OutPoint {
    OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
        output_index: 0,
    }
}

fn spending(value_sats: i64) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![input(some_coin(), u32::MAX)],
        outputs: vec![output(value_sats, &[OP_TRUE])],
        lock_time: 0,
    }
}

/// The coin and the output, in satoshis, whether a coinbase of block 1 made the coin, the height, and the reason of the refusal.
const REFUSED_SPENDS: [(i64, i64, bool, u32, &str); 3] = [
    (
        MAX_MONEY_SATS + 1,
        0,
        false,
        2,
        "bad-txns-inputvalues-outofrange",
    ),
    (COIN_SATS, 2 * COIN_SATS, false, 2, "bad-txns-in-belowout"),
    (
        COIN_SATS,
        0,
        true,
        100,
        "bad-txns-premature-spend-of-coinbase",
    ),
];

#[test]
fn breaking_every_known_wrong_spend_is_refused_with_its_reason() {
    for (coin_sats, spent_sats, is_coinbase, height, reason) in REFUSED_SPENDS {
        let coin = SpentCoin {
            height: 1,
            is_coinbase,
            amount_sats: u64::try_from(coin_sats).unwrap(),
        };
        let refusal = check_amounts(&spending(spent_sats), [coin], height).unwrap_err();
        assert_eq!(refusal.reject_reason(), reason);
    }
}

/// BIP68 counts from the second version on: one block after a coin of block 100.
#[test]
fn neutral_a_version_before_the_second_has_no_relative_lock() {
    let coin = SpentCoin {
        height: 100,
        is_coinbase: false,
        amount_sats: 0,
    };
    for (version, last_locked_height) in [(0, -1), (1, -1), (2, 100), (-1, 100)] {
        let mut transaction = spending(0);
        transaction.version = version;
        transaction.inputs[0].sequence = 1;
        let no_time = |_height: u32| -> Result<i64, ()> { Err(()) };
        let locks = SequenceLocks::for_transaction(&transaction, [coin], no_time);
        let expected = SequenceLocks {
            last_locked_height,
            last_locked_time: -1,
        };
        assert_eq!(locks, Ok(expected), "{version}");
    }
}

fn header_of(transactions: &[Transaction]) -> BlockHeader {
    BlockHeader {
        version: 1,
        previous_block_hash: BlockHash::default(),
        merkle_root: root_of(transactions),
        time: 0,
        bits: 0,
        nonce: 0,
    }
}

fn root_of(transactions: &[Transaction]) -> MerkleRoot {
    let txids: Vec<Txid> = transactions.iter().map(Transaction::txid).collect();
    bitcoin2050_primitives::compute_merkle_root(&txids).root()
}

/// A block of signet whose coinbase ends with these pushes after the mark of the witnesses.
fn signet_block(coinbase_script: &[u8]) -> Block {
    let coinbase = Transaction {
        version: 2,
        inputs: Vec::new(),
        outputs: vec![output(0, coinbase_script)],
        lock_time: 0,
    };
    let transactions = vec![coinbase.clone(), coinbase];
    Block {
        header: header_of(&transactions),
        transactions,
    }
}

/// The challenge is `OP_TRUE`: whatever is read as a solution opens it, and what is not read is refused.
#[test]
fn breaking_a_solution_of_signet_is_whole_and_ends_where_it_says() {
    let verdict = |block: &Block| {
        let block_hash = block.header.block_hash();
        let genesis_hash = BlockHash::from_hash(Hash256::from_bytes([1; 32]));
        check_signet_block_solution(block, block_hash, genesis_hash, &[OP_TRUE])
    };
    let mut empty = signet_block(&[]);
    empty.transactions.clear();
    assert_eq!(verdict(&empty), Err(SignetSolutionError::NoCoinbase));
    let without_commitment = verdict(&signet_block(&[]));
    assert_eq!(
        without_commitment,
        Err(SignetSolutionError::NoWitnessCommitment)
    );

    let commitment = [&COMMITMENT_START, [0xff; 32].as_slice()].concat();
    assert_eq!(verdict(&signet_block(&commitment)), Ok(()));
    let known: [(&[u8], bool); 4] = [
        (&[], true),
        // The length of a script and its byte, and no witness after them.
        (&[0x01, OP_TRUE], false),
        (&[0x01, OP_TRUE, 0x00], true),
        // One byte too many.
        (&[0x01, OP_TRUE, 0x00, 0x00], false),
    ];
    for (solution, is_whole) in known {
        let mark = [0xec, 0xc7, 0xda, 0xa2];
        let size_bytes = u8::try_from(mark.len() + solution.len()).unwrap();
        let push = [&[size_bytes], mark.as_slice(), solution].concat();
        let read = verdict(&signet_block(&[commitment.as_slice(), &push].concat()));
        let is_unread = matches!(read, Err(SignetSolutionError::UndecodableSolution(_)));
        assert_eq!(
            (read == Ok(()), is_unread),
            (is_whole, !is_whole),
            "{solution:?}"
        );
    }
}

/// Whether the copy of `transactions` under `merkle_root` is the block itself, at `height` of the main network.
fn verdict_on(
    transactions: &[Transaction],
    merkle_root: MerkleRoot,
    height: u32,
) -> Result<(), CheckError> {
    let mut identified = Vec::new();
    for transaction in transactions {
        identified.push((transaction.clone(), transaction.identifiers()));
    }
    let header = BlockHeader {
        merkle_root,
        ..header_of(&[])
    };
    let block = IdentifiedBlock::from_identified_transactions(header, identified);
    check_block_mutation(&block, Network::Mainnet, height)
}

/// The verdict on `transactions` under their own root.
fn verdict_on_whole(transactions: &[Transaction], height: u32) -> Result<(), CheckError> {
    verdict_on(transactions, root_of(transactions), height)
}

fn coinbase_with(script_pubkey: &[u8], witness_items: Vec<Vec<u8>>) -> Transaction {
    let mut coinbase = Transaction {
        version: 2,
        inputs: vec![input(OutPoint::NULL, u32::MAX)],
        outputs: vec![output(-1, script_pubkey)],
        lock_time: 0,
    };
    coinbase.inputs[0].witness = Witness::from_items(witness_items);
    coinbase
}

fn commitment_to(witness_root: &[u8; 32]) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(witness_root);
    hasher.update(&RESERVED_VALUE);
    let commitment = Sha256::digest(&hasher.finalize());
    [&COMMITMENT_START, commitment.as_slice()].concat()
}

#[test]
fn breaking_a_copy_whose_root_is_not_that_of_its_transactions_was_tampered_with() {
    let another_root = MerkleRoot::from_hash(Hash256::from_bytes([1; 32]));
    let no_root = MerkleRoot::from_hash(Hash256::ZERO);
    let wrong_root = Err(CheckError::MerkleRootMismatch);
    assert_eq!(verdict_on(&[], another_root, BEFORE_WITNESSES), wrong_root);
    assert_eq!(verdict_on(&[], no_root, BEFORE_WITNESSES), Ok(()));

    let coinbase = coinbase_with(
        &[&COMMITMENT_START, [0; 32].as_slice()].concat(),
        Vec::new(),
    );
    let mut transactions = vec![coinbase.clone()];
    assert_eq!(
        verdict_on(&transactions, no_root, BEFORE_WITNESSES),
        wrong_root
    );
    assert_eq!(verdict_on_whole(&transactions, BEFORE_WITNESSES), Ok(()));
    let root_before = root_of(&transactions);
    transactions.push(spending(0));
    assert_eq!(
        verdict_on(&transactions, root_before, BEFORE_WITNESSES),
        wrong_root
    );
    assert_eq!(verdict_on_whole(&transactions, BEFORE_WITNESSES), Ok(()));
    transactions[1] = coinbase;
    let twice_the_same = verdict_on_whole(&transactions, BEFORE_WITNESSES);
    assert_eq!(twice_the_same, Err(CheckError::MutatedMerkleTree));
}

fn bytes_of(digits: &str) -> Vec<u8> {
    let pairs = digits.as_bytes().chunks(2);
    pairs
        .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// A transaction that spends nothing: its version, and each value with its script.
fn without_inputs(version: &str, outputs: &[(&str, &str)], lock_time: &str) -> Transaction {
    let four_bytes = |digits: &str| <[u8; 4]>::try_from(bytes_of(digits)).unwrap();
    let mut transaction = Transaction {
        version: i32::from_le_bytes(four_bytes(version)),
        inputs: Vec::new(),
        outputs: Vec::new(),
        lock_time: u32::from_le_bytes(four_bytes(lock_time)),
    };
    for (value, script) in outputs {
        let value_sats = i64::from_le_bytes(bytes_of(value).try_into().unwrap());
        transaction
            .outputs
            .push(output(value_sats, &bytes_of(script)));
    }
    transaction
}

/// Two transactions, and one whose 64 bytes are their two identifiers: both blocks have the same root.
#[test]
fn breaking_a_transaction_of_64_bytes_does_not_stand_for_two_others() {
    let two = ["ff204bd0", "8ae53c92"].map(|version| without_inputs(version, &[], "00000000"));
    let outputs = [
        ("c6a7f848f8ae4d30", "4e61dcf330"),
        (
            "3d6fe01d28216334",
            "06feecc10032b3160fcab87bdfe3ecfb769206ef2d991b92f8a268e423a6ef",
        ),
    ];
    let one = without_inputs("cdaf22d0", &outputs, "4d485f06");
    assert_eq!(
        one.encoded_size_bytes(TransactionEncoding::WithoutWitness),
        64
    );
    assert_eq!(root_of(&two), root_of(std::slice::from_ref(&one)));

    assert_eq!(verdict_on_whole(&two, BEFORE_WITNESSES), Ok(()));
    let stands_for_two = CheckError::SixtyFourByteTransaction {
        transaction_position: 0,
    };
    assert_eq!(
        verdict_on_whole(&[one], BEFORE_WITNESSES),
        Err(stands_for_two)
    );

    // A coinbase of the same size is one, and hides nothing.
    let coinbase = coinbase_with(&[0; 4], Vec::new());
    assert_eq!(
        coinbase.encoded_size_bytes(TransactionEncoding::WithoutWitness),
        64
    );
    assert_eq!(verdict_on_whole(&[coinbase], BEFORE_WITNESSES), Ok(()));
}

/// The coinbase of a block of `spend` that commits to its witnesses.
fn committing_coinbase(spend: &Transaction) -> Transaction {
    let no_commitment = coinbase_with(&[], Vec::new());
    let wtxids = [Wtxid::default(), spend.wtxid()];
    assert!(no_commitment.is_coinbase());
    let witness_root = compute_witness_merkle_root(&wtxids);
    let script = commitment_to(witness_root.as_hash().as_bytes());
    coinbase_with(&script, vec![RESERVED_VALUE.to_vec()])
}

#[test]
fn inverse_a_witness_changed_is_seen_until_the_coinbase_commits_to_it() {
    let mut spend = spending(0);
    spend.inputs[0].witness = Witness::from_items(vec![vec![0]]);
    let committed_to_nothing = [&COMMITMENT_START, [0; 32].as_slice()].concat();
    let wrong_commitment = coinbase_with(&committed_to_nothing, vec![RESERVED_VALUE.to_vec()]);
    let copy = [wrong_commitment, spend.clone()];
    let mismatch = Err(CheckError::WitnessCommitmentMismatch);
    assert_eq!(
        verdict_on_whole(&copy, BEFORE_WITNESSES),
        Err(CheckError::UnexpectedWitness)
    );
    assert_eq!(verdict_on_whole(&copy, WITH_WITNESSES), mismatch);

    let mut block = [committing_coinbase(&spend), spend.clone()];
    assert_eq!(verdict_on_whole(&block, WITH_WITNESSES), Ok(()));

    let root = root_of(&block);
    spend.inputs[0].witness = Witness::from_items(vec![vec![1]]);
    block[1] = spend.clone();
    assert_eq!(root_of(&block), root);
    assert_eq!(verdict_on_whole(&block, WITH_WITNESSES), mismatch);
    block[0] = committing_coinbase(&spend);
    assert_eq!(verdict_on_whole(&block, WITH_WITNESSES), Ok(()));

    block[0].inputs[0].witness = Witness::default();
    let without_reserved_value = verdict_on_whole(&block, WITH_WITNESSES);
    assert_eq!(
        without_reserved_value,
        Err(CheckError::WitnessReservedValueSize)
    );
}
