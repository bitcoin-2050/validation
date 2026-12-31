// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why a block is invalid whatever the coins it spends.

use std::fmt;

use bitcoin2050_consensus::HeaderRuleViolation;
use bitcoin2050_primitives::DecodeError;

/// Why a transaction is invalid whatever it spends. Each variant names the reason nodes give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionFault {
    /// No input (`bad-txns-vin-empty`).
    NoInputs,
    /// No output (`bad-txns-vout-empty`).
    NoOutputs,
    /// An output value below zero (`bad-txns-vout-negative`).
    NegativeOutput {
        /// Position of the output.
        output_index: usize,
    },
    /// An output value above `MAX_MONEY` (`bad-txns-vout-toolarge`).
    OutputTooLarge {
        /// Position of the output.
        output_index: usize,
    },
    /// The outputs together exceed `MAX_MONEY` (`bad-txns-txouttotal-toolarge`).
    OutputTotalTooLarge,
    /// Two inputs spend the same output (`bad-txns-inputs-duplicate`, CVE-2018-17144).
    DuplicateInput {
        /// Position of the second input spending it.
        input_index: usize,
    },
    /// The coinbase's script is shorter than 2 or longer than 100 bytes (`bad-cb-length`).
    CoinbaseScriptSize {
        /// Its size.
        size_bytes: usize,
    },
    /// An input of a non-coinbase transaction spends the null outpoint
    /// (`bad-txns-prevout-null`).
    NullPreviousOutput {
        /// Position of the input.
        input_index: usize,
    },
}

impl TransactionFault {
    /// The reason nodes give when they refuse a transaction for this rule.
    #[must_use]
    pub const fn reject_reason(self) -> &'static str {
        match self {
            TransactionFault::NoInputs => "bad-txns-vin-empty",
            TransactionFault::NoOutputs => "bad-txns-vout-empty",
            TransactionFault::NegativeOutput { .. } => "bad-txns-vout-negative",
            TransactionFault::OutputTooLarge { .. } => "bad-txns-vout-toolarge",
            TransactionFault::OutputTotalTooLarge => "bad-txns-txouttotal-toolarge",
            TransactionFault::DuplicateInput { .. } => "bad-txns-inputs-duplicate",
            TransactionFault::CoinbaseScriptSize { .. } => "bad-cb-length",
            TransactionFault::NullPreviousOutput { .. } => "bad-txns-prevout-null",
        }
    }
}

impl fmt::Display for TransactionFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransactionFault::NoInputs => write!(formatter, "it has no input"),
            TransactionFault::NoOutputs => write!(formatter, "it has no output"),
            TransactionFault::NegativeOutput { output_index } => {
                write!(formatter, "output {output_index} has a negative value")
            }
            TransactionFault::OutputTooLarge { output_index } => {
                write!(
                    formatter,
                    "output {output_index} is worth more than 21 million bitcoins"
                )
            }
            TransactionFault::OutputTotalTooLarge => write!(
                formatter,
                "its outputs are worth more than 21 million bitcoins together"
            ),
            TransactionFault::DuplicateInput { input_index } => write!(
                formatter,
                "input {input_index} spends an output that an earlier one spends"
            ),
            TransactionFault::CoinbaseScriptSize { size_bytes } => {
                write!(
                    formatter,
                    "the script of the coinbase has {size_bytes} bytes"
                )
            }
            TransactionFault::NullPreviousOutput { input_index } => {
                write!(formatter, "input {input_index} names no output")
            }
        }
    }
}

impl std::error::Error for TransactionFault {}

/// Why a block is invalid whatever the coins it spends. Each variant names the reason nodes give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckError {
    /// The bytes are not a block.
    Decode(DecodeError),
    /// The proof of work of the header fails (`high-hash`).
    ProofOfWork(HeaderRuleViolation),
    /// The signature operations of the scripts of the block, counted without running them, exceed
    /// the limit once scaled (`bad-blk-sigops`).
    LegacySigOpsTooMany {
        /// The block's legacy count.
        sigop_count: u64,
    },
    /// The header's Merkle root is not the transactions' (`bad-txnmrklroot`).
    MerkleRootMismatch,
    /// Two identical siblings in the Merkle tree (`bad-txns-duplicate`, CVE-2012-2459).
    MutatedMerkleTree,
    /// No transaction, or too large without witnesses (`bad-blk-length`).
    SizeLimits,
    /// The first transaction is not a coinbase (`bad-cb-missing`).
    FirstTransactionNotCoinbase,
    /// A coinbase after the first position (`bad-cb-multiple`).
    SecondCoinbase {
        /// Its position in the block.
        transaction_position: usize,
    },
    /// A transaction is invalid by itself.
    Transaction {
        /// Its position in the block.
        transaction_position: usize,
        /// The rule it breaks.
        fault: TransactionFault,
    },
    /// The coinbase witness is not one 32-byte item (`bad-witness-nonce-size`).
    WitnessReservedValueSize,
    /// The committed witness root is not the transactions' (`bad-witness-merkle-match`).
    WitnessCommitmentMismatch,
    /// Witness data in a block without witness commitment (`unexpected-witness`).
    UnexpectedWitness,
    /// No coinbase first, and a transaction the size of an inner node of the Merkle tree: the copy
    /// is mutated, whatever the block. Only [`check_block_mutation`](super::check_block_mutation)
    /// gives it.
    SixtyFourByteTransaction {
        /// The transaction's position in the block.
        transaction_position: usize,
    },
    /// Heavier than `MAX_BLOCK_WEIGHT` (`bad-blk-weight`).
    WeightTooHigh {
        /// The block's weight.
        weight_units: u64,
    },
}

impl CheckError {
    /// The reason nodes give when they refuse a block for this rule. `None` for bytes that are not
    /// a block, and for the rule on transactions of 64 bytes: nodes name neither.
    #[must_use]
    pub const fn reject_reason(self) -> Option<&'static str> {
        let reason = match self {
            CheckError::Decode(_) | CheckError::SixtyFourByteTransaction { .. } => return None,
            CheckError::ProofOfWork(_) => "high-hash",
            CheckError::LegacySigOpsTooMany { .. } => "bad-blk-sigops",
            CheckError::MerkleRootMismatch => "bad-txnmrklroot",
            CheckError::MutatedMerkleTree => "bad-txns-duplicate",
            CheckError::SizeLimits => "bad-blk-length",
            CheckError::FirstTransactionNotCoinbase => "bad-cb-missing",
            CheckError::SecondCoinbase { .. } => "bad-cb-multiple",
            CheckError::Transaction { fault, .. } => fault.reject_reason(),
            CheckError::WitnessReservedValueSize => "bad-witness-nonce-size",
            CheckError::WitnessCommitmentMismatch => "bad-witness-merkle-match",
            CheckError::UnexpectedWitness => "unexpected-witness",
            CheckError::WeightTooHigh { .. } => "bad-blk-weight",
        };
        Some(reason)
    }
}

impl fmt::Display for CheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckError::Decode(error) => write!(formatter, "not a block: {error}"),
            CheckError::ProofOfWork(violation) => formatter.write_str(&violation.explanation()),
            CheckError::LegacySigOpsTooMany { sigop_count } => {
                write!(
                    formatter,
                    "{sigop_count} signature operations in its scripts"
                )
            }
            CheckError::MerkleRootMismatch => {
                write!(formatter, "the Merkle root is not that of the transactions")
            }
            CheckError::MutatedMerkleTree => {
                write!(formatter, "the Merkle tree repeats transactions")
            }
            CheckError::SizeLimits => write!(formatter, "no transaction, or too large"),
            CheckError::FirstTransactionNotCoinbase => {
                write!(formatter, "the first transaction is not a coinbase")
            }
            CheckError::SecondCoinbase {
                transaction_position,
            } => write!(
                formatter,
                "transaction {transaction_position} is a second coinbase"
            ),
            CheckError::Transaction {
                transaction_position,
                fault,
            } => write!(formatter, "transaction {transaction_position}: {fault}"),
            CheckError::WitnessReservedValueSize => write!(
                formatter,
                "the witness of the coinbase is not one item of 32 bytes"
            ),
            CheckError::WitnessCommitmentMismatch => write!(
                formatter,
                "the witnesses are not those the coinbase commits to"
            ),
            CheckError::UnexpectedWitness => {
                write!(formatter, "witnesses in a block that commits to none")
            }
            CheckError::SixtyFourByteTransaction {
                transaction_position,
            } => write!(
                formatter,
                "no coinbase first, and transaction {transaction_position} has 64 bytes, the size \
                 of a node of the Merkle tree"
            ),
            CheckError::WeightTooHigh { weight_units } => {
                write!(formatter, "it weighs {weight_units} units")
            }
        }
    }
}

impl std::error::Error for CheckError {}
