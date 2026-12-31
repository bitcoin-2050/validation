// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of the first stage, each broken alone in a block otherwise valid.

use bitcoin2050_consensus::{Network, NetworkParameters};
use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;
use bitcoin2050_primitives::{
    Block, BlockHash, Hash256, MerkleRoot, OutPoint as WireOutPoint, SerializedAmount, Transaction,
    TransactionEncoding, TransactionOutput, Witness,
};
use bitcoin2050_script::sigops::legacy_sigop_count;
use bitcoin2050_utxo_store::{CreationRule, is_unspendable};

use super::block_rules::{BlockSizes, check_weight};
use super::witness::check_witness_after_receipt;
use super::{
    BlockPlace, CheckError, CheckedBlock, HeaderCheck, MAX_MONEY_SATS, ReceiptChecks,
    TransactionFault, TransactionRole, check_block_at, check_decoded_block, check_transaction,
    coinbase_creation_rule,
};
use crate::test_support::unit::pre_segwit_block_with;
use crate::test_support::{
    GENERATED_FIRST_HEIGHT, check_generated_block, generate_chain, seal_block, set_merkle_root,
};

const SEED: u64 = 6;
const COINS: usize = 32;

/// A valid generated block with at least two spending transactions, decoded.
fn generated_block() -> Block {
    for seed in SEED.. {
        let chain = generate_chain(seed, COINS, 1, &[]);
        let block = Block::decode_exact(&chain.blocks[0]).unwrap();
        if block.transactions.len() >= 3 {
            return block;
        }
    }
    unreachable!("some seed gives three transactions")
}

fn check_sealed(mut block: Block) -> Result<CheckedBlock, CheckError> {
    seal_block(&mut block);
    check_unsealed(&block)
}

fn check_unsealed(block: &Block) -> Result<CheckedBlock, CheckError> {
    check_generated_block(
        &block.encode(TransactionEncoding::WithWitness),
        GENERATED_FIRST_HEIGHT,
    )
}

fn transaction_fault(position: usize, fault: TransactionFault) -> Result<CheckedBlock, CheckError> {
    Err(CheckError::Transaction {
        transaction_position: position,
        fault,
    })
}

#[test]
fn passing_generated_block_passes_with_one_change_list_per_transaction() {
    let block = generated_block();
    let checked = check_unsealed(&block).unwrap();

    assert_eq!(checked.height(), GENERATED_FIRST_HEIGHT);
    assert_eq!(checked.block(), &block);
    assert_eq!(
        checked.changes().transactions.len(),
        block.transactions.len()
    );
    assert!(
        checked.changes().transactions[0].spent.is_empty(),
        "a coinbase spends nothing"
    );
}

#[test]
fn breaking_truncated_bytes_are_refused_with_the_decoder_error() {
    let encoded = generated_block().encode(TransactionEncoding::WithWitness);
    let truncated = &encoded[..encoded.len() - 1];
    let decoder_error = Block::decode_exact(truncated).unwrap_err();

    assert_eq!(
        check_generated_block(truncated, GENERATED_FIRST_HEIGHT),
        Err(CheckError::Decode(decoder_error))
    );
}

#[test]
fn breaking_wrong_merkle_root_is_refused() {
    let mut block = generated_block();
    let mut root = *block.header.merkle_root.as_hash().as_bytes();
    root[31] ^= 0x80;
    block.header.merkle_root = MerkleRoot::from_hash(Hash256::from_bytes(root));

    assert_eq!(check_unsealed(&block), Err(CheckError::MerkleRootMismatch));
}

/// CVE-2012-2459: the last transaction repeated keeps the root of an odd list.
#[test]
fn breaking_repeated_last_transaction_is_refused_as_mutated_with_the_same_root() {
    let mut block = generated_block();
    if block.transactions.len().is_multiple_of(2) {
        block.transactions.pop();
    }
    seal_block(&mut block);
    let last = block.transactions.last().unwrap().clone();
    block.transactions.push(last);

    assert_eq!(check_unsealed(&block), Err(CheckError::MutatedMerkleTree));
}

#[test]
fn breaking_block_without_transactions_is_refused_on_size_limits() {
    let mut block = generated_block();
    block.transactions.clear();
    set_merkle_root(&mut block);

    assert_eq!(check_unsealed(&block), Err(CheckError::SizeLimits));
}

#[test]
fn breaking_block_too_large_without_witnesses_is_refused_on_size_limits() {
    let mut block = generated_block();
    block.transactions[1].inputs[0].script_sig = vec![0x51; 1_000_000];

    assert_eq!(check_sealed(block), Err(CheckError::SizeLimits));
}

#[test]
fn breaking_block_without_coinbase_first_is_refused() {
    let mut block = generated_block();
    block.transactions.remove(0);

    assert_eq!(
        check_sealed(block),
        Err(CheckError::FirstTransactionNotCoinbase)
    );
}

#[test]
fn breaking_second_coinbase_is_refused_with_its_position() {
    let mut block = generated_block();
    let mut second_coinbase = block.transactions[0].clone();
    second_coinbase.inputs[0].script_sig.push(0x00);
    block.transactions.insert(2, second_coinbase);

    assert_eq!(
        check_sealed(block),
        Err(CheckError::SecondCoinbase {
            transaction_position: 2
        })
    );
}

/// A transaction without input cannot be encoded so that it decodes back (its empty
/// input list reads as the BIP144 marker), so this rule is reached directly.
#[test]
fn breaking_transaction_without_input_is_refused() {
    let block = generated_block();
    let mut transaction = block.transactions[1].clone();
    transaction.inputs.clear();
    let identifiers = transaction.identifiers();

    let result = check_transaction(&transaction, &identifiers, 0, TransactionRole::Spending);

    assert_eq!(result, Err(TransactionFault::NoInputs));
}

#[test]
fn breaking_transaction_without_output_is_refused() {
    let mut block = generated_block();
    block.transactions[1].outputs.clear();

    assert_eq!(
        check_sealed(block),
        transaction_fault(1, TransactionFault::NoOutputs)
    );
}

/// CVE-2010-5139: values are bounded one by one and in sum.
#[test]
fn breaking_output_values_out_of_range_are_refused_each_with_its_rule() {
    let max_money = i64::try_from(MAX_MONEY_SATS).unwrap();
    let cases = [
        (
            vec![-1],
            TransactionFault::NegativeOutput { output_index: 0 },
        ),
        (
            vec![0, max_money + 1],
            TransactionFault::OutputTooLarge { output_index: 1 },
        ),
        (vec![max_money, 1], TransactionFault::OutputTotalTooLarge),
    ];
    for (values, expected_fault) in cases {
        let mut block = generated_block();
        let template = block.transactions[1].outputs[0].clone();
        block.transactions[1].outputs = values
            .iter()
            .map(|value| TransactionOutput {
                value: SerializedAmount(*value),
                ..template.clone()
            })
            .collect();

        assert_eq!(check_sealed(block), transaction_fault(1, expected_fault));
    }
}

/// CVE-2018-17144: the same input twice in one transaction.
#[test]
fn breaking_duplicate_input_is_refused_at_its_second_occurrence() {
    let mut block = generated_block();
    let repeated = block.transactions[1].inputs[0].clone();
    block.transactions[1].inputs.push(repeated);
    let second_occurrence = block.transactions[1].inputs.len() - 1;

    assert_eq!(
        check_sealed(block),
        transaction_fault(
            1,
            TransactionFault::DuplicateInput {
                input_index: second_occurrence
            }
        )
    );
}

/// A transaction whose inputs all spend outputs of one transaction, none twice.
fn transaction_of_inputs(input_count: u32) -> Transaction {
    let mut transaction = generated_block().transactions[1].clone();
    let model = transaction.inputs[0].clone();
    transaction.inputs.clear();
    for output_index in 0..input_count {
        let mut input = model.clone();
        input.previous_output.output_index = output_index;
        transaction.inputs.push(input);
    }
    transaction
}

fn verdict_alone(transaction: &Transaction) -> Result<(), TransactionFault> {
    let identifiers = transaction.identifiers();
    check_transaction(transaction, &identifiers, 0, TransactionRole::Spending).map(|_changes| ())
}

/// Few inputs are compared with each other, more are looked up in a table: both name the second of the
/// two, wherever they are.
#[test]
fn breaking_a_duplicate_input_is_named_whatever_the_number_of_inputs() {
    for input_count in [2, 3, 31, 32, 33, 34, 70] {
        let distinct = transaction_of_inputs(input_count);
        let last = distinct.inputs.len() - 1;
        for (first, second) in [(0, 1), (0, last), (last / 2, last), (last - 1, last)] {
            if first == second {
                continue;
            }
            let mut repeated = distinct.clone();
            repeated.inputs[second].previous_output = repeated.inputs[first].previous_output;

            let named = TransactionFault::DuplicateInput {
                input_index: second,
            };
            assert_eq!(verdict_alone(&repeated), Err(named), "{input_count} inputs");
        }
    }
}

/// Outputs of one transaction differ by their index alone.
#[test]
fn neutral_the_outputs_of_one_transaction_are_not_duplicates_of_each_other() {
    for input_count in [1, 2, 32, 33, 70] {
        let distinct = transaction_of_inputs(input_count);
        assert_eq!(verdict_alone(&distinct), Ok(()), "{input_count} inputs");
    }
}

#[test]
fn breaking_coinbase_script_outside_two_to_a_hundred_bytes_is_refused() {
    for size_bytes in [1, 101] {
        let mut block = generated_block();
        block.transactions[0].inputs[0].script_sig = vec![0x01; size_bytes];

        assert_eq!(
            check_sealed(block),
            transaction_fault(0, TransactionFault::CoinbaseScriptSize { size_bytes })
        );
    }
}

#[test]
fn passing_coinbase_scripts_of_exactly_two_and_a_hundred_bytes_are_accepted() {
    for size_bytes in [2, 100] {
        let mut block = generated_block();
        block.transactions[0].inputs[0].script_sig = vec![0x01; size_bytes];

        assert!(check_sealed(block).is_ok(), "{size_bytes} bytes");
    }
}

#[test]
fn breaking_null_previous_output_outside_the_coinbase_is_refused() {
    let mut block = generated_block();
    let mut null_input = block.transactions[1].inputs[0].clone();
    null_input.previous_output = WireOutPoint::NULL;
    block.transactions[1].inputs.push(null_input);
    let null_index = block.transactions[1].inputs.len() - 1;

    assert_eq!(
        check_sealed(block),
        transaction_fault(
            1,
            TransactionFault::NullPreviousOutput {
                input_index: null_index
            }
        )
    );
}

#[test]
fn breaking_wrong_witness_commitment_is_refused() {
    let mut block = generated_block();
    let commitment = &mut block.transactions[0].outputs[1].script_pubkey;
    commitment[10] ^= 1;
    set_merkle_root(&mut block);

    assert_eq!(
        check_unsealed(&block),
        Err(CheckError::WitnessCommitmentMismatch)
    );
}

#[test]
fn breaking_reserved_value_of_the_wrong_size_is_refused() {
    let mut block = generated_block();
    block.transactions[0].inputs[0].witness = Witness::from_items(vec![vec![0; 31]]);

    assert_eq!(
        check_sealed(block),
        Err(CheckError::WitnessReservedValueSize)
    );
}

#[test]
fn breaking_witness_without_commitment_is_refused() {
    let mut block = generated_block();
    block.transactions[0].outputs.truncate(1);
    block.transactions[1].inputs[0].witness = Witness::from_items(vec![vec![1]]);

    assert_eq!(check_sealed(block), Err(CheckError::UnexpectedWitness));
}

/// A witness weighs one unit a byte: under the base-size limit, over the weight.
#[test]
fn breaking_block_over_the_weight_limit_is_refused_with_its_weight() {
    let mut block = generated_block();
    block.transactions[1].inputs[0].witness = Witness::from_items(vec![vec![0; 4_000_000]]);
    seal_block(&mut block);
    let weight_units = block.weight_units();

    assert_eq!(
        check_unsealed(&block),
        Err(CheckError::WeightTooHigh { weight_units })
    );
}

/// Before segwit, no commitment is needed, and one that is there is not read; from
/// segwit on, the same block lacks the coinbase's reserved value, checked first.
#[test]
fn neutral_before_segwit_a_block_without_witness_needs_no_commitment() {
    let mut block = generated_block();
    for transaction in &mut block.transactions {
        for input in &mut transaction.inputs {
            input.witness = Witness::default();
        }
    }
    block.transactions[0].outputs[1].script_pubkey[10] ^= 1;
    set_merkle_root(&mut block);
    let encoded = block.encode(TransactionEncoding::WithWitness);
    let segwit_height = NetworkParameters::MAINNET.segwit_height().value();

    assert!(check_generated_block(&encoded, segwit_height - 1).is_ok());
    assert_eq!(
        check_generated_block(&encoded, segwit_height),
        Err(CheckError::WitnessReservedValueSize)
    );
}

/// A block whose coinbase carries two commitments, the right one and a wrong one.
fn block_with_two_commitments(is_last_right: bool) -> Block {
    let mut block = generated_block();
    seal_block(&mut block);
    let right = block.transactions[0].outputs[1].clone();
    let mut wrong = right.clone();
    wrong.script_pubkey[10] ^= 1;
    let commitments = if is_last_right {
        [wrong, right]
    } else {
        [right, wrong]
    };
    block.transactions[0].outputs.truncate(1);
    block.transactions[0].outputs.extend(commitments);
    set_merkle_root(&mut block);
    block
}

/// BIP141: of several outputs that look like a commitment, the last one is it.
#[test]
fn passing_the_last_of_two_commitments_counts() {
    assert!(check_unsealed(&block_with_two_commitments(true)).is_ok());
}

#[test]
fn breaking_a_right_commitment_before_a_wrong_one_does_not_count() {
    assert_eq!(
        check_unsealed(&block_with_two_commitments(false)),
        Err(CheckError::WitnessCommitmentMismatch)
    );
}

/// An output that starts as a commitment does and ends before its hash does is none: the one before it still counts, right
/// or wrong.
#[test]
fn breaking_an_output_cut_short_of_a_commitment_takes_nothing_from_the_one_before() {
    for is_right in [true, false] {
        let mut block = block_with_two_commitments(is_right);
        let outputs = &mut block.transactions[0].outputs;
        let mut cut_short = outputs.last().unwrap().clone();
        cut_short.script_pubkey = cut_short.script_pubkey[..37].into();
        outputs.push(cut_short);
        set_merkle_root(&mut block);

        let verdict = check_unsealed(&block);

        assert_eq!(verdict.is_ok(), is_right, "{verdict:?}");
    }
}

/// Before segwit a commitment covers nothing: a witness has no place in the block.
#[test]
fn breaking_a_witness_before_segwit_is_refused_though_committed() {
    let mut block = generated_block();
    seal_block(&mut block);
    let encoded = block.encode(TransactionEncoding::WithWitness);
    let place = BlockPlace {
        network: Network::Mainnet,
        height: NetworkParameters::MAINNET.segwit_height().value() - 1,
        header_check: HeaderCheck::AlreadyValidated,
    };

    assert_eq!(
        check_generated_block(&encoded, place.height),
        Err(CheckError::UnexpectedWitness)
    );
    assert_eq!(
        check_witness_after_receipt(&block, place),
        Err(CheckError::UnexpectedWitness)
    );
}

#[test]
fn neutral_unspendable_outputs_never_enter_the_changes() {
    let mut block = generated_block();
    let unspendable = TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: vec![0x6a, 0x01, 0x02].into(),
    };
    let spendable_count = block.transactions[1]
        .outputs
        .iter()
        .filter(|output| !is_unspendable(&output.script_pubkey))
        .count();
    block.transactions[1].outputs.push(unspendable);

    let checked = check_sealed(block).unwrap();

    assert_eq!(
        checked.changes().transactions[1].created.len(),
        spendable_count
    );
}

#[test]
fn inverse_resealing_a_damaged_block_makes_it_pass_again() {
    let mut block = generated_block();
    block.transactions[1].outputs[0].value = SerializedAmount(1);
    assert_eq!(check_unsealed(&block), Err(CheckError::MerkleRootMismatch));

    assert!(check_sealed(block).is_ok());
}

#[test]
fn derived_changes_hold_one_spend_per_input_and_one_creation_per_spendable_output() {
    let block = generated_block();
    let checked = check_unsealed(&block).unwrap();

    for (position, (transaction, changes)) in block
        .transactions
        .iter()
        .zip(&checked.changes().transactions)
        .enumerate()
        .skip(1)
    {
        assert_eq!(
            changes.spent.len(),
            transaction.inputs.len(),
            "transaction {position}"
        );
        let spendable = transaction
            .outputs
            .iter()
            .filter(|output| !is_unspendable(&output.script_pubkey))
            .count();
        assert_eq!(changes.created.len(), spendable, "transaction {position}");
        for creation in &changes.created {
            assert_eq!(creation.coin.height, GENERATED_FIRST_HEIGHT);
            assert!(!creation.coin.is_coinbase);
        }
    }
    assert!(
        checked.changes().transactions[0]
            .created
            .iter()
            .all(|creation| creation.coin.is_coinbase)
    );
}

/// The weight counted from the bytes received is that of the block decoded.
#[test]
fn derived_weight_from_the_received_length_is_the_decoded_blocks_weight() {
    for seed in 0..16 {
        let chain = generate_chain(seed, COINS, 1, &[]);
        let block = Block::decode_exact(&chain.blocks[0]).unwrap();
        let sizes = BlockSizes {
            base_size_bytes: block.base_size_bytes(),
            total_size_bytes: chain.blocks[0].len(),
        };
        assert_eq!(
            sizes.total_size_bytes,
            block.total_size_bytes(),
            "seed {seed}"
        );
        let mut heavy = block.clone();
        heavy.transactions[0].inputs[0].witness = Witness::from_items(vec![vec![0; 32]; 1]);
        heavy.transactions[1].inputs[0].witness = Witness::from_items(vec![vec![0; 4_000_000]]);
        seal_block(&mut heavy);
        let heavy_bytes = heavy.encode(TransactionEncoding::WithWitness);
        let heavy_sizes = BlockSizes {
            base_size_bytes: heavy.base_size_bytes(),
            total_size_bytes: heavy_bytes.len(),
        };
        assert_eq!(
            check_weight(heavy_sizes),
            Err(CheckError::WeightTooHigh {
                weight_units: heavy.weight_units()
            })
        );
        assert_eq!(check_weight(sizes), Ok(()));
    }
}

/// The largest base size, in bytes: the weight limit over the scale factor.
const MAX_BASE_SIZE_BYTES: usize = 1_000_000;

/// The generated block without any witness nor commitment: its size is its base
/// size, and it is valid past segwit since it commits to nothing and carries nothing.
fn witnessless_block() -> Block {
    let mut block = generated_block();
    block.transactions[0].outputs.truncate(1);
    for transaction in &mut block.transactions {
        for input in &mut transaction.inputs {
            input.witness = Witness::default();
        }
    }
    block
}

/// `block`, sealed, with the signature script of transaction 1's first input grown or
/// shrunk until the base size is exactly `size_bytes`.
fn with_base_size(mut block: Block, size_bytes: usize) -> Block {
    loop {
        seal_block(&mut block);
        let current_bytes = block.base_size_bytes();
        if current_bytes == size_bytes {
            return block;
        }
        let script_sig = &mut block.transactions[1].inputs[0].script_sig;
        let new_length = script_sig.len() + size_bytes - current_bytes;
        script_sig.resize(new_length, 0x51);
    }
}

/// `block`, sealed, with one witness item of transaction 1's first input grown or
/// shrunk until the weight is exactly `weight_units`: a witness byte weighs one unit.
fn with_weight(mut block: Block, weight_units: u64) -> Block {
    loop {
        seal_block(&mut block);
        let current_units = block.weight_units();
        if current_units == weight_units {
            return block;
        }
        block.transactions[1].inputs[0].witness.edit(|stack_items| {
            if stack_items.is_empty() {
                stack_items.push(Vec::new());
            }
            let item = &mut stack_items[0];
            let new_length = u64::try_from(item.len()).unwrap() + weight_units - current_units;
            item.resize(usize::try_from(new_length).unwrap(), 0);
        });
    }
}

/// The limits are refused only once passed: a block of exactly 1,000,000 base bytes, so of exactly
/// 4,000,000 weight units, is valid.
#[test]
fn passing_a_block_of_exactly_1_000_000_base_bytes_and_4_000_000_weight_units_is_accepted() {
    let block = with_base_size(witnessless_block(), MAX_BASE_SIZE_BYTES);
    assert_eq!(block.weight_units(), MAX_BLOCK_WEIGHT_UNITS);

    assert!(check_unsealed(&block).is_ok());
}

/// The same block one byte larger breaks the base-size limit, judged before the weight.
#[test]
fn breaking_one_byte_more_is_refused_on_size_limits() {
    let block = with_base_size(witnessless_block(), MAX_BASE_SIZE_BYTES + 1);

    assert_eq!(check_unsealed(&block), Err(CheckError::SizeLimits));
}

/// The same at exactly 4,000,000 weight units, most of them witness bytes.
#[test]
fn passing_a_block_of_exactly_4_000_000_weight_units_with_witnesses_is_accepted() {
    let block = with_weight(generated_block(), MAX_BLOCK_WEIGHT_UNITS);

    assert!(check_unsealed(&block).is_ok());
}

#[test]
fn breaking_one_weight_unit_more_is_refused_with_its_weight() {
    let weight_units = MAX_BLOCK_WEIGHT_UNITS + 1;
    let block = with_weight(generated_block(), weight_units);

    assert_eq!(
        check_unsealed(&block),
        Err(CheckError::WeightTooHigh { weight_units })
    );
}

/// The outputs of a transaction may add up to exactly 21 million bitcoins.
#[test]
fn passing_outputs_totalling_exactly_max_money_are_accepted() {
    let mut block = generated_block();
    let template = block.transactions[1].outputs[0].clone();
    let max_money = i64::try_from(MAX_MONEY_SATS).unwrap();
    block.transactions[1].outputs = [max_money - 1, 1]
        .iter()
        .map(|value| TransactionOutput {
            value: SerializedAmount(*value),
            ..template.clone()
        })
        .collect();

    let checked = check_sealed(block).unwrap();

    let created = &checked.changes().transactions[1].created;
    let total_sats: u64 = created
        .iter()
        .map(|creation| creation.coin.amount_sats)
        .sum();
    assert_eq!(total_sats, MAX_MONEY_SATS);
}

/// The block hash shown as `display_hex`: its bytes reversed.
fn hash_from_display_hex(display_hex: &str) -> BlockHash {
    let mut bytes = [0_u8; 32];
    for (position, byte) in bytes.iter_mut().rev().enumerate() {
        let pair = &display_hex[position * 2..position * 2 + 2];
        *byte = u8::from_str_radix(pair, 16).unwrap();
    }
    BlockHash::from_hash(Hash256::from_bytes(bytes))
}

/// The coinbases of the two blocks that repeated an earlier one may replace its coins; at any
/// other height, or with any other hash, the coins of a coinbase must be new.
#[test]
fn neutral_the_two_bip30_exception_coinbases_replace_their_earlier_coin() {
    let first_repeat =
        hash_from_display_hex("00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec");
    let second_repeat =
        hash_from_display_hex("00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721");
    let mainnet_at = |height| BlockPlace {
        network: Network::Mainnet,
        height,
        header_check: HeaderCheck::AlreadyValidated,
    };

    assert_eq!(
        coinbase_creation_rule(mainnet_at(91_842), &first_repeat),
        CreationRule::MayReplaceExisting
    );
    assert_eq!(
        coinbase_creation_rule(mainnet_at(91_880), &second_repeat),
        CreationRule::MayReplaceExisting
    );
    assert_eq!(
        coinbase_creation_rule(mainnet_at(91_843), &first_repeat),
        CreationRule::MustBeNew
    );
    let block_bytes = pre_segwit_block_with(91_842, Vec::new());
    let checked = check_generated_block(&block_bytes, 91_842).unwrap();
    let coinbase_creations = &checked.changes().transactions[0].created;
    assert_ne!(coinbase_creations.len(), 0);
    for creation in coinbase_creations {
        assert_eq!(creation.rule, CreationRule::MustBeNew);
    }
}

/// The largest legacy count of a block: the sigop cost limit over the scale factor.
const MAX_LEGACY_SIGOPS: u32 = 20_000;

/// `block` with one more output, worth nothing, whose script is `OP_CHECKSIG`s enough
/// to bring the block's legacy count to `sigop_count`, sealed.
fn with_legacy_sigops(mut block: Block, sigop_count: u32) -> Block {
    let current_count: u32 = block.transactions.iter().map(legacy_sigop_count).sum();
    let missing_count = usize::try_from(sigop_count - current_count).unwrap();
    block.transactions[1].outputs.push(TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: vec![0xac; missing_count].into(),
    });
    seal_block(&mut block);
    block
}

/// A signature operation of an old script costs four: exactly 20,000 of them reach the limit of
/// 80,000, and are valid.
#[test]
fn passing_a_block_of_exactly_20_000_legacy_sigops_is_accepted() {
    let block = with_legacy_sigops(generated_block(), MAX_LEGACY_SIGOPS);

    assert!(check_unsealed(&block).is_ok());
}

#[test]
fn breaking_one_legacy_sigop_more_is_refused_with_the_count() {
    let block = with_legacy_sigops(generated_block(), MAX_LEGACY_SIGOPS + 1);

    assert_eq!(
        check_unsealed(&block),
        Err(CheckError::LegacySigOpsTooMany {
            sigop_count: u64::from(MAX_LEGACY_SIGOPS) + 1
        })
    );
}

/// Several rules broken at once: the Merkle root is judged before the place of the coinbase.
#[test]
fn derived_the_first_rule_broken_is_the_one_reported() {
    let mut block = generated_block();
    block.transactions.remove(0);
    set_merkle_root(&mut block);
    let mut root = *block.header.merkle_root.as_hash().as_bytes();
    root[0] ^= 1;
    block.header.merkle_root = MerkleRoot::from_hash(Hash256::from_bytes(root));

    assert_eq!(check_unsealed(&block), Err(CheckError::MerkleRootMismatch));
}

/// Each fault added is judged before those already there, and is the one named.
#[test]
fn derived_a_transaction_with_several_faults_is_refused_for_the_first_one_judged() {
    let mut transaction = generated_block().transactions[1].clone();
    let verdict_on = |judged: &Transaction| {
        let identifiers = judged.identifiers();
        check_transaction(judged, &identifiers, 0, TransactionRole::Spending)
    };

    transaction.inputs[0].previous_output = WireOutPoint::NULL;
    let repeated = transaction.inputs[0].clone();
    transaction.inputs.insert(1, repeated);
    let duplicate = TransactionFault::DuplicateInput { input_index: 1 };
    assert_eq!(verdict_on(&transaction), Err(duplicate));

    transaction.outputs[0].value = SerializedAmount(-1);
    let negative = TransactionFault::NegativeOutput { output_index: 0 };
    assert_eq!(verdict_on(&transaction), Err(negative));

    transaction.outputs.clear();
    assert_eq!(verdict_on(&transaction), Err(TransactionFault::NoOutputs));

    transaction.inputs.clear();
    assert_eq!(verdict_on(&transaction), Err(TransactionFault::NoInputs));
}

/// The same for a block, from its witness commitment back to its coinbase.
#[test]
fn derived_a_block_with_several_faults_is_refused_for_the_first_one_judged() {
    let mut block = with_legacy_sigops(generated_block(), MAX_LEGACY_SIGOPS + 1);
    block.transactions[0].outputs[1].script_pubkey[10] ^= 1;
    set_merkle_root(&mut block);
    let too_many = CheckError::LegacySigOpsTooMany {
        sigop_count: u64::from(MAX_LEGACY_SIGOPS) + 1,
    };
    assert_eq!(check_unsealed(&block), Err(too_many));

    block.transactions[1].outputs[0].value = SerializedAmount(-1);
    set_merkle_root(&mut block);
    let negative = TransactionFault::NegativeOutput { output_index: 0 };
    assert_eq!(check_unsealed(&block), transaction_fault(1, negative));

    block.transactions.remove(0);
    set_merkle_root(&mut block);
    let no_coinbase = CheckError::FirstTransactionNotCoinbase;
    assert_eq!(check_unsealed(&block), Err(no_coinbase));
}
/// A node checks a block it decoded before it relays it, then its bytes before it connects it:
/// both must agree, on a valid block and on one with the same input twice.
#[test]
fn derived_a_decoded_block_gets_the_verdict_of_its_bytes() {
    let valid = generated_block();
    let mut faulty = generated_block();
    let repeated = faulty.transactions[1].inputs[0].clone();
    faulty.transactions[1].inputs.push(repeated);
    seal_block(&mut faulty);
    let place = BlockPlace {
        network: Network::Mainnet,
        height: GENERATED_FIRST_HEIGHT,
        header_check: HeaderCheck::AlreadyValidated,
    };

    let mut verdicts = Vec::new();
    for block in [valid, faulty] {
        let bytes = block.encode(TransactionEncoding::WithWitness);
        let identified = Block::decode_exact_with_identifiers(&bytes).unwrap();
        let decoded = check_decoded_block(place, ReceiptChecks::None, &identified, bytes.len());
        let whole = check_generated_block(&bytes, GENERATED_FIRST_HEIGHT);
        let verdict = decoded.map(|_rules| ());
        assert_eq!(verdict, whole.map(|_checked| ()));
        verdicts.push(verdict);
    }
    assert_eq!(verdicts[0], Ok(()));
    assert!(matches!(
        verdicts[1],
        Err(CheckError::Transaction {
            transaction_position: 1,
            fault: TransactionFault::DuplicateInput { .. }
        })
    ));
}

/// Two checked blocks are the same block at the same height of the same network, or are not equal.
#[test]
fn neutral_checked_blocks_are_equal_only_at_the_same_place() {
    let block = generated_block();
    let encoded = block.encode(TransactionEncoding::WithWitness);
    let mut other_block = block;
    other_block.header.nonce = other_block.header.nonce.wrapping_add(1);
    let other_encoded = other_block.encode(TransactionEncoding::WithWitness);
    let checked_at = |network: Network, height: u32, block_bytes: &[u8]| {
        let place = BlockPlace {
            network,
            height,
            header_check: HeaderCheck::AlreadyValidated,
        };
        check_block_at(place, block_bytes, None).unwrap()
    };
    let height = GENERATED_FIRST_HEIGHT;
    let checked = checked_at(Network::Mainnet, height, &encoded);

    assert_eq!(checked, checked_at(Network::Mainnet, height, &encoded));
    assert_ne!(checked, checked_at(Network::Regtest, height, &encoded));
    assert_ne!(checked, checked_at(Network::Mainnet, height + 1, &encoded));
    assert_ne!(
        checked,
        checked_at(Network::Mainnet, height, &other_encoded)
    );
}

/// The stage that verifies reads the count of each transaction as this one made it.
#[test]
fn derived_the_signature_operations_of_each_transaction_are_kept() {
    let mut block = generated_block();
    // Three OP_CHECKSIG in an output, whatever the others count.
    block.transactions[1].outputs[0].script_pubkey = vec![0xac; 3].into();

    let checked = check_sealed(block).unwrap();

    for (position, transaction) in checked.block().transactions.iter().enumerate() {
        assert_eq!(
            checked.legacy_sigop_count(position),
            legacy_sigop_count(transaction),
            "transaction {position}"
        );
    }
    assert!(checked.legacy_sigop_count(1) >= 3);
    let past_the_last = checked.block().transactions.len();
    assert_eq!(checked.legacy_sigop_count(past_the_last), 0);
}
