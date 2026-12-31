// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How many signatures the scripts of an input may check, counted without running them, and
//! whether what is left to verify of a block is worth the other threads.
//!
//! The number of inputs says little: a script may check a signature every three bytes, and an old
//! one hashes the whole transaction at each. A block of a few such inputs keeps one thread busy for
//! seconds.

use bitcoin2050_primitives::{Transaction, TransactionEncoding, TransactionInput};
use bitcoin2050_script::sigops::{MultisigCounting, redeem_script_sigop_count, script_sigop_count};
use bitcoin2050_utxo_store::{Coin, OutPoint};

use crate::slices::{HASHED_BYTES_PER_SIGNATURE_BYTE, SCRIPT_BYTES_PER_CHECK};
use crate::verify::ConnectedBlock;

/// The signature checks one thread makes in about the time the others take to wake and share the
/// work.
const MOST_CHECKS_FOR_ONE_THREAD: usize = 64;
/// The bytes hashed in the time one signature check takes.
const HASHED_BYTES_PER_CHECK: usize = HASHED_BYTES_PER_SIGNATURE_BYTE * SCRIPT_BYTES_PER_CHECK;

/// A witness program of 32 bytes is two bytes, its version and its length, then the program
/// (BIP141).
const PROGRAM_OF_32_BYTES_LENGTH: usize = 34;
const PROGRAM_LENGTH_BYTE: u8 = 0x20;
/// The versions as the script writes them (BIP141, BIP341): `OP_0` and `OP_1`.
const VERSION_0: u8 = 0x00;
const VERSION_1: u8 = 0x51;
/// The push of a program of 32 bytes, alone in the signature script of an input that spends it
/// inside a script hash (BIP141).
const PUSH_OF_PROGRAM_OF_32_BYTES: u8 = 0x22;
/// What a signature check takes from the budget of a tapscript, and what the budget starts with
/// beside the bytes of the witness (BIP342).
const TAPSCRIPT_BUDGET_PER_CHECK: usize = 50;

/// The witness program an input spends, when it has 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProgramOf32Bytes {
    /// Version 0: the hash of the witness script.
    ScriptHash,
    /// Version 1: a taproot output key.
    Taproot,
}

/// The program of 32 bytes that `script` is, if it is one.
fn program_of_32_bytes(script: &[u8]) -> Option<ProgramOf32Bytes> {
    if script.len() != PROGRAM_OF_32_BYTES_LENGTH {
        return None;
    }
    match script {
        [VERSION_0, PROGRAM_LENGTH_BYTE, ..] => Some(ProgramOf32Bytes::ScriptHash),
        [VERSION_1, PROGRAM_LENGTH_BYTE, ..] => Some(ProgramOf32Bytes::Taproot),
        _ => None,
    }
}

/// The program of 32 bytes an input with a witness spends: the spent script itself, or the one its
/// signature script pushes alone.
fn program_spent_by(input: &TransactionInput, spent_script: &[u8]) -> Option<ProgramOf32Bytes> {
    let direct = program_of_32_bytes(spent_script);
    if direct.is_some() {
        return direct;
    }
    match input.script_sig.as_slice() {
        [PUSH_OF_PROGRAM_OF_32_BYTES, pushed @ ..] => {
            program_of_32_bytes(pushed).filter(|program| *program == ProgramOf32Bytes::ScriptHash)
        }
        _ => None,
    }
}

fn counted(sigop_count: u32) -> usize {
    usize::try_from(sigop_count).unwrap_or(usize::MAX)
}

/// The signature operations written in the scripts `input` runs to spend `spent_script`: those of
/// its signature script, of the spent script and of a redeem script without a witness, those of
/// the witness script with one. Zero for a key hash and for taproot, whose checks are not written
/// in a script of version 0.
pub(crate) fn written_signature_checks(input: &TransactionInput, spent_script: &[u8]) -> usize {
    if input.witness.is_empty() {
        let in_signature_script =
            script_sigop_count(&input.script_sig, MultisigCounting::Announced);
        let in_spent_script = script_sigop_count(spent_script, MultisigCounting::Announced);
        let in_redeem_script = redeem_script_sigop_count(spent_script, &input.script_sig);
        return counted(in_signature_script)
            .saturating_add(counted(in_spent_script))
            .saturating_add(counted(in_redeem_script));
    }
    if program_spent_by(input, spent_script) != Some(ProgramOf32Bytes::ScriptHash) {
        return 0;
    }
    let witness_script = input.witness.items().last().unwrap_or_default();
    counted(script_sigop_count(
        witness_script,
        MultisigCounting::Announced,
    ))
}

/// The signature checks `input` may run, at the most, one at the least: the written ones, or what
/// the budget of a tapscript allows, which grows with the bytes of the witness.
fn most_signature_checks(input: &TransactionInput, spent_script: &[u8]) -> usize {
    let is_script_path = input.witness.item_count() > 1
        && program_spent_by(input, spent_script) == Some(ProgramOf32Bytes::Taproot);
    if is_script_path {
        let witness_bytes: usize = input.witness.items().map(<[u8]>::len).sum();
        return (witness_bytes / TAPSCRIPT_BUDGET_PER_CHECK).saturating_add(1);
    }
    written_signature_checks(input, spent_script).max(1)
}

/// What verifying some inputs takes: the signatures checked, and the bytes hashed for those of
/// before segwit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct WorkToVerify {
    checks: usize,
    hashed_bytes: usize,
}

impl WorkToVerify {
    fn add_transaction(&mut self, transaction: &Transaction, spent: &[(OutPoint, Coin)]) {
        let transaction_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
        for (input_index, input) in transaction.inputs.iter().enumerate() {
            let spent_script = spent
                .get(input_index)
                .map_or(&[][..], |(_, coin)| &coin.script_pubkey[..]);
            let checks = most_signature_checks(input, spent_script);
            self.checks = self.checks.saturating_add(checks);
            if input.witness.is_empty() {
                let hashed_bytes = checks.saturating_mul(transaction_bytes);
                self.hashed_bytes = self.hashed_bytes.saturating_add(hashed_bytes);
            }
        }
    }

    /// Whether it is more than one thread does while the others wake.
    fn is_worth_other_threads(&self) -> bool {
        let checks_of_hashes = self.hashed_bytes / HASHED_BYTES_PER_CHECK;
        self.checks.saturating_add(checks_of_hashes) > MOST_CHECKS_FOR_ONE_THREAD
    }
}

/// Whether the scripts left to verify of `block` are worth waking the other threads: a matter of
/// speed alone. `scripts_left` are the positions of the transactions whose scripts did not pass
/// before; without them, every transaction counts.
#[must_use]
pub(crate) fn is_dear_to_verify(block: &ConnectedBlock, scripts_left: Option<&[usize]>) -> bool {
    let Some(positions_left) = scripts_left else {
        let transaction_count = block.checked().block().transactions.len();
        return is_dear_at(block, 1..transaction_count);
    };
    is_dear_at(block, positions_left.iter().copied())
}

/// Whether the scripts of the transactions of `block` at `positions` are more than one thread
/// verifies while the others wake.
fn is_dear_at(block: &ConnectedBlock, positions: impl Iterator<Item = usize>) -> bool {
    let transactions = &block.checked().block().transactions;
    let mut work = WorkToVerify::default();
    for transaction_position in positions {
        // The coinbase spends nothing, and a position past the end names nothing.
        let transaction = transactions
            .get(transaction_position)
            .filter(|_| transaction_position > 0);
        let Some(transaction) = transaction else {
            continue;
        };
        work.add_transaction(transaction, block.spent_coins_of(transaction_position));
        if work.is_worth_other_threads() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{
        SerializedAmount, Transaction, TransactionInput, TransactionOutput, Witness,
    };
    use bitcoin2050_utxo_store::{Coin, OutPoint};

    use super::{
        MOST_CHECKS_FOR_ONE_THREAD, WorkToVerify, is_dear_to_verify, written_signature_checks,
    };
    use crate::test_support::unit::{FIRST_HEIGHT, connected_spending_all, outpoint_of_byte};

    const OP_2DUP: u8 = 0x6e;
    const OP_CHECKSIG: u8 = 0xac;
    const OP_DROP: u8 = 0x75;
    const COIN_SATS: u64 = 1_000;
    const SIGNATURE: [u8; 72] = [0x30; 72];
    const PUBLIC_KEY: [u8; 33] = [0x02; 33];

    /// A script that checks `check_count` signatures, three bytes for each.
    fn script_of_checks(check_count: usize) -> Vec<u8> {
        [OP_2DUP, OP_CHECKSIG, OP_DROP].repeat(check_count)
    }

    fn coin_locked_by(script_pubkey: Vec<u8>) -> Coin {
        Coin {
            height: FIRST_HEIGHT - 10,
            is_coinbase: false,
            amount_sats: COIN_SATS,
            script_pubkey: script_pubkey.into(),
        }
    }

    fn input_with(script_sig: Vec<u8>, witness_items: &[&[u8]]) -> TransactionInput {
        TransactionInput {
            previous_output: outpoint_of_byte(1).1,
            script_sig,
            sequence: u32::MAX,
            witness: Witness::from_items(witness_items),
        }
    }

    /// `bytes` behind the opcode that pushes them: fewer than 76.
    fn push_of(bytes: &[u8]) -> Vec<u8> {
        let mut push = vec![u8::try_from(bytes.len()).unwrap()];
        push.extend_from_slice(bytes);
        push
    }

    /// The script of a key hash of before segwit, and the signature script that spends it.
    fn key_hash_spend() -> (Vec<u8>, TransactionInput) {
        let mut spent_script = vec![0x76, 0xa9, 0x14];
        spent_script.extend_from_slice(&[0x11; 20]);
        spent_script.extend_from_slice(&[0x88, OP_CHECKSIG]);
        let script_sig = [push_of(&SIGNATURE), push_of(&PUBLIC_KEY)].concat();
        (spent_script, input_with(script_sig, &[]))
    }

    /// Two signatures of three keys: `OP_2 <key> <key> <key> OP_3 OP_CHECKMULTISIG`.
    fn two_of_three_script() -> Vec<u8> {
        let key = push_of(&PUBLIC_KEY);
        [vec![0x52], key.clone(), key.clone(), key, vec![0x53, 0xae]].concat()
    }

    fn witness_program(version: u8) -> Vec<u8> {
        let mut program = vec![version, 0x20];
        program.extend_from_slice(&[0x22; 32]);
        program
    }

    /// One transaction of `input_count` inputs with a signature and a key in their witness, and
    /// the key hashes they spend.
    fn spend_of_witness_key_hashes(input_count: usize) -> (Transaction, Vec<(OutPoint, Coin)>) {
        let mut key_hash = vec![0x00, 0x14];
        key_hash.extend_from_slice(&[0x11; 20]);
        let inputs = (0..input_count).map(|_| input_with(Vec::new(), &[&SIGNATURE, &PUBLIC_KEY]));
        let transaction = transaction_of(inputs.collect(), 1);
        let spent =
            (0..input_count).map(|_| (outpoint_of_byte(1).0, coin_locked_by(key_hash.clone())));
        (transaction, spent.collect())
    }

    fn transaction_of(inputs: Vec<TransactionInput>, output_script_bytes: usize) -> Transaction {
        Transaction {
            version: 2,
            inputs,
            outputs: vec![TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: vec![0x6a; output_script_bytes].into(),
            }],
            lock_time: 0,
        }
    }

    fn work_of(transaction: &Transaction, spent: &[(OutPoint, Coin)]) -> WorkToVerify {
        let mut work = WorkToVerify::default();
        work.add_transaction(transaction, spent);
        work
    }

    /// Two inputs are enough when each checks 33 signatures in a hundred bytes: the number of
    /// inputs said nothing.
    #[test]
    fn passing_two_inputs_of_many_signatures_in_few_bytes_are_dear() {
        let dear_coin = || coin_locked_by(script_of_checks(33));
        let one_input = connected_spending_all(vec![dear_coin()], COIN_SATS, FIRST_HEIGHT);
        let two_inputs =
            connected_spending_all(vec![dear_coin(), dear_coin()], COIN_SATS, FIRST_HEIGHT);

        assert!(!is_dear_to_verify(&one_input, None));
        assert!(is_dear_to_verify(&two_inputs, None));
    }

    /// One input of before segwit hashes the whole transaction at each check: four checks of a
    /// megabyte take one thread as long as eighty signatures.
    #[test]
    fn passing_one_input_that_hashes_a_megabyte_at_each_check_is_dear() {
        let megabyte = 1_000_000;
        let spend_with = |check_count: usize| {
            let transaction = transaction_of(vec![input_with(Vec::new(), &[])], megabyte);
            let spent = [(
                outpoint_of_byte(1).0,
                coin_locked_by(script_of_checks(check_count)),
            )];
            work_of(&transaction, &spent)
        };

        assert!(!spend_with(2).is_worth_other_threads());
        assert!(spend_with(4).is_worth_other_threads());
    }

    /// A tapscript checks a signature for every fifty bytes of its witness, written or not as an
    /// operation this crate counts: 3,200 bytes allow 65.
    #[test]
    fn breaking_a_tapscript_is_weighed_by_the_budget_its_witness_gives() {
        let large_script = vec![0x00; 3_200];
        let key_path = input_with(Vec::new(), &[&SIGNATURE[..64]]);
        let script_path = input_with(Vec::new(), &[&large_script, &[0xc0; 33]]);
        let spent = [(outpoint_of_byte(1).0, coin_locked_by(witness_program(0x51)))];

        let by_key = work_of(&transaction_of(vec![key_path], 1), &spent);
        let by_script = work_of(&transaction_of(vec![script_path], 1), &spent);

        assert_eq!(by_key.checks, 1);
        assert_eq!(by_script.checks, 3_233 / 50 + 1);
        assert!(by_script.is_worth_other_threads());
    }

    /// The bound of before for the inputs everybody writes: one signature each, 64 on one thread.
    #[test]
    fn neutral_sixty_four_signatures_of_key_hashes_stay_on_one_thread() {
        let (at_the_bound, spent_at_the_bound) =
            spend_of_witness_key_hashes(MOST_CHECKS_FOR_ONE_THREAD);
        let (past_the_bound, spent_past_the_bound) =
            spend_of_witness_key_hashes(MOST_CHECKS_FOR_ONE_THREAD + 1);

        let at_the_bound = work_of(&at_the_bound, &spent_at_the_bound);
        let past_the_bound = work_of(&past_the_bound, &spent_past_the_bound);

        assert_eq!(at_the_bound.checks, MOST_CHECKS_FOR_ONE_THREAD);
        assert_eq!(at_the_bound.hashed_bytes, 0);
        assert!(!at_the_bound.is_worth_other_threads());
        assert!(past_the_bound.is_worth_other_threads());
    }

    /// Scripts that passed before cost nothing: only the transactions named count, and a name
    /// that is the coinbase or past the end names nothing.
    #[test]
    fn inverse_the_scripts_that_passed_before_count_for_nothing() {
        let coins = vec![coin_locked_by(script_of_checks(40)); 2];
        let block = connected_spending_all(coins, COIN_SATS, FIRST_HEIGHT);

        assert!(is_dear_to_verify(&block, None));
        assert!(is_dear_to_verify(&block, Some(&[1])));
        assert!(!is_dear_to_verify(&block, Some(&[])));
        assert!(!is_dear_to_verify(&block, Some(&[0, 7])));
    }

    /// The checks written in the scripts everybody writes: one for a key hash, as many as keys for
    /// a multisig, wherever its script is, and none in the witness of a key hash or of taproot.
    #[test]
    fn derived_the_checks_of_common_scripts_are_those_they_write() {
        let (key_hash_script, key_hash_input) = key_hash_spend();
        let multisig = two_of_three_script();
        let mut script_hash = vec![0xa9, 0x14];
        script_hash.extend_from_slice(&[0x33; 20]);
        script_hash.push(0x87);
        let pushed_multisig = [vec![0x4c], push_of(&multisig)].concat();
        let redeeming = input_with([vec![0x00], pushed_multisig].concat(), &[]);
        let witness_multisig = input_with(Vec::new(), &[&[], &SIGNATURE, &SIGNATURE, &multisig]);
        let nested_program = push_of(&witness_program(0x00));
        let nested_multisig = input_with(nested_program, &[&[], &SIGNATURE, &multisig]);
        let witness_key = input_with(Vec::new(), &[&SIGNATURE, &PUBLIC_KEY]);
        let taproot_key = input_with(Vec::new(), &[&SIGNATURE[..64]]);

        assert_eq!(
            written_signature_checks(&key_hash_input, &key_hash_script),
            1
        );
        assert_eq!(written_signature_checks(&redeeming, &script_hash), 3);
        assert_eq!(
            written_signature_checks(&witness_multisig, &witness_program(0x00)),
            3
        );
        assert_eq!(written_signature_checks(&nested_multisig, &script_hash), 3);
        assert_eq!(
            written_signature_checks(&witness_key, &[0x00, 0x14, 0x11]),
            0
        );
        assert_eq!(
            written_signature_checks(&taproot_key, &witness_program(0x51)),
            0
        );
    }
}
