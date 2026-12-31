// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Nine transactions that every node refuses before it runs a script, each for one fault.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

use bitcoin2050_primitives::Transaction;
use bitcoin2050_utxo_store::CreationRule;
use bitcoin2050_validation::check::{TransactionFault, TransactionRole, check_transaction};

const BAD_TRANSACTIONS: &str = include_str!("data/bad_transactions.txt");
/// Any height: none of these faults depends on it.
const HEIGHT: u32 = 700_000;

/// What is wrong with each of the nine, in the order of the file.
const FAULTS: [TransactionFault; 9] = [
    TransactionFault::NoOutputs,
    TransactionFault::NegativeOutput { output_index: 0 },
    TransactionFault::OutputTooLarge { output_index: 0 },
    TransactionFault::OutputTotalTooLarge,
    TransactionFault::DuplicateInput { input_index: 1 },
    TransactionFault::CoinbaseScriptSize { size_bytes: 1 },
    TransactionFault::CoinbaseScriptSize { size_bytes: 101 },
    TransactionFault::NullPreviousOutput { input_index: 0 },
    TransactionFault::NullPreviousOutput { input_index: 1 },
];

fn transaction_of(hex: &str) -> Transaction {
    let mut bytes = Vec::new();
    for pair in hex.as_bytes().chunks(2) {
        let digits = std::str::from_utf8(pair).unwrap();
        bytes.push(u8::from_str_radix(digits, 16).unwrap());
    }
    Transaction::decode_exact(&bytes).unwrap()
}

#[test]
fn breaking_the_nine_known_bad_transactions_are_refused_each_for_its_fault() {
    assert_eq!(BAD_TRANSACTIONS.lines().count(), FAULTS.len());
    for (hex, fault) in BAD_TRANSACTIONS.lines().zip(FAULTS) {
        let transaction = transaction_of(hex);
        let role = if transaction.is_coinbase() {
            TransactionRole::Coinbase(CreationRule::MustBeNew)
        } else {
            TransactionRole::Spending
        };
        let identifiers = transaction.identifiers();
        let refusal = check_transaction(&transaction, &identifiers, HEIGHT, role).unwrap_err();
        assert_eq!(refusal, fault);
    }
}
