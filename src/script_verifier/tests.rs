// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Spends signed by rust-bitcoin, judged by the verifier alone, then through both executors.

use std::num::NonZeroUsize;

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{CompressedPublicKey, ScriptBuf};
use bitcoin2050_consensus::NetworkParameters;
use bitcoin2050_primitives::{SerializedAmount, Transaction};
use bitcoin2050_script::{InputError, ScriptError, ScriptFlags};
use bitcoin2050_utxo_store::{Coin, OutPoint};

use super::{ScriptVerifier, VerifierCounts};
use crate::outcome::{BlockError, ChainOutcome, UndoRetention};
use crate::pipeline::{PipelineOptions, validate_in_pipeline};
use crate::sequential::validate_sequentially;
use crate::test_support::unit::{FIRST_HEIGHT, block_with, pre_segwit_block_with};
use crate::test_support::{generated_segment, store_holding};
use crate::verify::{
    InputCounts, InputRange, InputRejection, InputToVerify, InputVerdict, InputVerifier,
    TransactionToVerify, TransactionVerifyFault, VerifyError,
};

const SPENT_SATS: u64 = 50_000;
const FEE_SATS: u64 = 1_000;

/// A P2WPKH coin and a transaction spending it, signed by rust-bitcoin.
struct SignedSpend {
    outpoint: OutPoint,
    coin: Coin,
    transaction: Transaction,
}

fn signed_spend(key_byte: u8) -> SignedSpend {
    let secp = Secp256k1::new();
    let secret = SecretKey::from_slice(&[key_byte; 32]).unwrap();
    let public_key = CompressedPublicKey(secret.public_key(&secp));
    let script_pubkey = ScriptBuf::new_p2wpkh(&public_key.wpubkey_hash());
    let txid = [key_byte; 32];
    let mut transaction = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array(txid),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(SPENT_SATS - FEE_SATS),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let sighash = SighashCache::new(&transaction)
        .p2wpkh_signature_hash(
            0,
            &script_pubkey,
            bitcoin::Amount::from_sat(SPENT_SATS),
            EcdsaSighashType::All,
        )
        .unwrap();
    let signature = secp.sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), &secret);
    let mut signature_bytes = signature.serialize_der().to_vec();
    signature_bytes.push(EcdsaSighashType::All.to_u32().try_into().unwrap());
    transaction.input[0].witness =
        bitcoin::Witness::from_slice(&[signature_bytes, public_key.to_bytes().to_vec()]);
    let encoded = bitcoin::consensus::serialize(&transaction);
    SignedSpend {
        outpoint: OutPoint {
            txid,
            output_index: 0,
        },
        coin: Coin {
            height: FIRST_HEIGHT - 10,
            is_coinbase: false,
            amount_sats: SPENT_SATS,
            script_pubkey: script_pubkey.to_bytes().into(),
        },
        transaction: Transaction::decode_exact(&encoded).unwrap(),
    }
}

/// The same spend with one satoshi less in its output: the signature no longer
/// signs it.
fn tampered(spend: &SignedSpend) -> Transaction {
    let mut transaction = spend.transaction.clone();
    transaction.outputs[0].value = SerializedAmount(transaction.outputs[0].value.0 - 1);
    transaction
}

fn verify_with(
    verifier: &ScriptVerifier,
    transaction: &Transaction,
    spend: &SignedSpend,
) -> Result<InputCounts, InputRejection> {
    let spent_coins = [(spend.outpoint, spend.coin.clone())];
    let to_verify = TransactionToVerify {
        transaction,
        spent: &spent_coins,
        inputs: InputRange::whole(transaction),
        height: FIRST_HEIGHT,
        rules: ScriptFlags::POST_TAPROOT,
        wtxid: None,
        shared_hashes: None,
    };
    verifier.verify_inputs(&to_verify)
}

fn evaluates_false() -> InputRejection {
    InputRejection {
        input_index: 0,
        error: InputError::Script(ScriptError::EvalFalse),
    }
}

#[test]
fn passing_a_signed_p2wpkh_spend_verifies() {
    let spend = signed_spend(7);
    let verifier = ScriptVerifier::new();

    let counts = verify_with(&verifier, &spend.transaction, &spend).unwrap();

    assert_eq!(
        counts,
        InputCounts {
            verified_inputs: 1,
            uncovered_inputs: 0
        }
    );
    let expected_counts = VerifierCounts {
        direct_inputs: 1,
        interpreted_inputs: 0,
    };
    assert_eq!(verifier.counts(), expected_counts);
}

#[test]
fn breaking_a_tampered_spend_is_refused_with_its_script_error() {
    let spend = signed_spend(8);
    let transaction = tampered(&spend);

    assert_eq!(
        verify_with(&ScriptVerifier::new(), &transaction, &spend),
        Err(evaluates_false())
    );
}

/// BIP143 signs the spent amount: the right signature over the wrong coin fails.
#[test]
fn breaking_the_wrong_spent_amount_is_refused() {
    let mut spend = signed_spend(9);
    spend.coin.amount_sats += 1;

    assert_eq!(
        verify_with(&ScriptVerifier::new(), &spend.transaction, &spend),
        Err(evaluates_false())
    );
}

/// An input judged alone gets the verdict it gets with its transaction, valid or not.
#[test]
fn inverse_an_input_alone_gets_the_verdict_of_its_transaction() {
    let spend = signed_spend(10);
    let spent_coins = [(spend.outpoint, spend.coin.clone())];
    let verifier = ScriptVerifier::new();
    for transaction in [spend.transaction.clone(), tampered(&spend)] {
        let with_its_transaction = verify_with(&verifier, &transaction, &spend);
        let alone = verifier.verify_input(&InputToVerify {
            transaction: &transaction,
            input_index: 0,
            spent: &spent_coins,
            height: FIRST_HEIGHT,
            rules: ScriptFlags::POST_TAPROOT,
        });

        let expected = match with_its_transaction {
            Ok(_counts) => InputVerdict::Valid,
            Err(rejection) => InputVerdict::Invalid {
                error: rejection.error,
            },
        };
        assert_eq!(alone, expected);
    }
}

/// A P2PKH coin and a spend of it whose signature carries a needless zero byte in
/// front of R: not strict DER, still read in the blocks before BIP66.
fn lax_der_pay_to_key_hash_spend() -> SignedSpend {
    let secp = Secp256k1::new();
    let secret = SecretKey::from_slice(&[0x31; 32]).unwrap();
    let public_key = CompressedPublicKey(secret.public_key(&secp));
    let script_pubkey = ScriptBuf::new_p2pkh(&public_key.pubkey_hash());
    let txid = [0x31; 32];
    let mut transaction = bitcoin::Transaction {
        version: bitcoin::transaction::Version::ONE,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array(txid),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: bitcoin::Witness::new(),
        }],
        output: vec![bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(SPENT_SATS - FEE_SATS),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    };
    let sighash = SighashCache::new(&transaction)
        .legacy_signature_hash(0, &script_pubkey, EcdsaSighashType::All.to_u32())
        .unwrap();
    let signature = secp.sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), &secret);
    let mut signature_bytes = signature.serialize_der().to_vec();
    let r_length = signature_bytes[3];
    signature_bytes[1] += 1;
    signature_bytes[3] = r_length + 1;
    signature_bytes.insert(4, 0x00);
    signature_bytes.push(EcdsaSighashType::All.to_u32().try_into().unwrap());
    let mut script_sig = vec![u8::try_from(signature_bytes.len()).unwrap()];
    script_sig.extend_from_slice(&signature_bytes);
    let public_key_bytes = public_key.to_bytes();
    script_sig.push(u8::try_from(public_key_bytes.len()).unwrap());
    script_sig.extend_from_slice(&public_key_bytes);
    transaction.input[0].script_sig = ScriptBuf::from_bytes(script_sig);
    let encoded = bitcoin::consensus::serialize(&transaction);
    SignedSpend {
        outpoint: OutPoint {
            txid,
            output_index: 0,
        },
        coin: Coin {
            height: bip66_height() - 1_000,
            is_coinbase: false,
            amount_sats: SPENT_SATS,
            script_pubkey: script_pubkey.to_bytes().into(),
        },
        transaction: Transaction::decode_exact(&encoded).unwrap(),
    }
}

fn bip66_height() -> u32 {
    NetworkParameters::MAINNET.bip66_height().value()
}

/// The verdict of one thread on a block at `height` holding only `spend`.
fn sequential_verdict_at(height: u32, spend: &SignedSpend) -> ChainOutcome {
    let blocks = vec![pre_segwit_block_with(
        height,
        vec![spend.transaction.clone()],
    )];
    let mut store = store_holding(&[(spend.outpoint, spend.coin.clone())]).unwrap();
    validate_sequentially(
        &mut store,
        &generated_segment(height, &blocks),
        &ScriptVerifier::new(),
        UndoRetention::Discard,
    )
    .unwrap()
    .outcome
}

/// Each input is verified under the script rules of its block: a signature that is not strict DER
/// is valid in the last block before BIP66, and refused from it on.
#[test]
fn passing_the_script_rules_follow_the_height_of_the_block() {
    let spend = lax_der_pay_to_key_hash_spend();

    let before_bip66 = sequential_verdict_at(bip66_height() - 1, &spend);
    let from_bip66 = sequential_verdict_at(bip66_height(), &spend);

    assert_eq!(before_bip66.first_failure, None);
    assert_eq!(before_bip66.tally.verified_inputs, 1);
    let expected = BlockError::Verify(VerifyError::Transaction {
        transaction_position: 1,
        fault: TransactionVerifyFault::InputRejected {
            input_index: 0,
            error: InputError::Script(ScriptError::SignatureDer),
        },
    });
    assert_eq!(from_bip66.first_failure.unwrap().error, expected);
}

/// Through both executors: the signed spend confirms with one verified input; the
/// tampered one fails its block with the same error in both.
#[test]
fn derived_both_executors_verify_real_signatures_alike() {
    for key_byte in [11, 12] {
        let spend = signed_spend(key_byte);
        let is_tampered = key_byte == 12;
        let transaction = if is_tampered {
            tampered(&spend)
        } else {
            spend.transaction.clone()
        };
        let blocks = vec![block_with(vec![transaction])];
        let segment = generated_segment(FIRST_HEIGHT, &blocks);
        let initial = store_holding(&[(spend.outpoint, spend.coin.clone())]).unwrap();

        let mut sequential_store = initial.clone();
        let sequential = validate_sequentially(
            &mut sequential_store,
            &segment,
            &ScriptVerifier::new(),
            UndoRetention::Discard,
        )
        .unwrap();
        let mut pipeline_store = initial.clone();
        let options = PipelineOptions::with_threads(NonZeroUsize::new(3).unwrap());
        let pipelined = validate_in_pipeline(
            &mut pipeline_store,
            &segment,
            &ScriptVerifier::new(),
            options,
            UndoRetention::Discard,
        )
        .unwrap();

        assert_eq!(pipelined.outcome, sequential.outcome);
        assert_eq!(pipeline_store, sequential_store);
        if is_tampered {
            let expected = BlockError::Verify(VerifyError::Transaction {
                transaction_position: 1,
                fault: TransactionVerifyFault::InputRejected {
                    input_index: 0,
                    error: InputError::Script(ScriptError::EvalFalse),
                },
            });
            assert_eq!(sequential.outcome.first_failure.unwrap().error, expected);
        } else {
            assert_eq!(sequential.outcome.tally.verified_inputs, 1);
            assert_eq!(sequential.outcome.first_failure, None);
        }
    }
}
