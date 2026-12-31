// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why a block is invalid once the coins it spends are known.

use std::fmt;

use bitcoin2050_script::InputError;

/// Why a transaction fails the verify stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionVerifyFault {
    /// A coinbase output spent before maturity (`bad-txns-premature-spend-of-coinbase`).
    PrematureCoinbaseSpend {
        /// The spending input.
        input_index: usize,
        /// Blocks between the coin's creation and its spending.
        depth_blocks: u32,
    },
    /// A spent value, or the running sum of them, above `MAX_MONEY`
    /// (`bad-txns-inputvalues-outofrange`).
    InputValueOutOfRange {
        /// The input where the range was left.
        input_index: usize,
    },
    /// The outputs are worth more than the inputs (`bad-txns-in-belowout`).
    OutputsExceedInputs {
        /// Sum of the spent coins.
        input_sats: u64,
        /// Sum of the outputs.
        output_sats: u64,
    },
    /// A relative lock of BIP68 is not reached (`bad-txns-nonfinal`): the block is at or
    /// below the last height, or its parent's median time at or below the last time, at
    /// which the transaction is still locked; -1 when no lock of that kind.
    SequenceLocked {
        /// The last height at which the transaction is locked.
        last_locked_height: i64,
        /// The last median time past at which it is locked.
        last_locked_time: i64,
    },
    /// The [`InputVerifier`](super::InputVerifier) refused an input.
    InputRejected {
        /// The refused input.
        input_index: usize,
        /// The rule it breaks.
        error: InputError,
    },
}

impl TransactionVerifyFault {
    /// The reason nodes give when they refuse a block for this rule.
    #[must_use]
    pub const fn reject_reason(&self) -> &'static str {
        match self {
            TransactionVerifyFault::PrematureCoinbaseSpend { .. } => {
                "bad-txns-premature-spend-of-coinbase"
            }
            TransactionVerifyFault::InputValueOutOfRange { .. } => {
                "bad-txns-inputvalues-outofrange"
            }
            TransactionVerifyFault::OutputsExceedInputs { .. } => "bad-txns-in-belowout",
            TransactionVerifyFault::SequenceLocked { .. } => "bad-txns-nonfinal",
            TransactionVerifyFault::InputRejected { .. } => "block-script-verify-flag-failed",
        }
    }
}

impl fmt::Display for TransactionVerifyFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransactionVerifyFault::PrematureCoinbaseSpend {
                input_index,
                depth_blocks,
            } => write!(
                formatter,
                "input {input_index} spends a coinbase after {depth_blocks} blocks"
            ),
            TransactionVerifyFault::InputValueOutOfRange { input_index } => write!(
                formatter,
                "up to input {input_index}, it spends more than 21 million bitcoins"
            ),
            TransactionVerifyFault::OutputsExceedInputs {
                input_sats,
                output_sats,
            } => write!(
                formatter,
                "it spends {input_sats} satoshis and creates {output_sats}"
            ),
            TransactionVerifyFault::SequenceLocked {
                last_locked_height,
                last_locked_time,
            } => write!(
                formatter,
                "locked up to height {last_locked_height} and median time {last_locked_time}"
            ),
            TransactionVerifyFault::InputRejected { input_index, error } => {
                write!(formatter, "input {input_index}: {error}")
            }
        }
    }
}

impl std::error::Error for TransactionVerifyFault {}

/// Why a block fails the verify stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// A transaction fails; the first one in block order is reported.
    Transaction {
        /// Its position in the block.
        transaction_position: usize,
        /// The rule it breaks.
        fault: TransactionVerifyFault,
    },
    /// The fees together exceed `MAX_MONEY` (`bad-txns-accumulated-fee-outofrange`).
    FeeTotalOutOfRange,
    /// The signature operations of the block cost more than `MAX_BLOCK_SIGOPS_COST`
    /// (`bad-blk-sigops`).
    SigOpCostTooHigh {
        /// The block's cost: legacy × 4, P2SH × 4, witness × 1.
        sigop_cost: u64,
    },
    /// **Not a verdict**: a time-based relative lock needs the median time past of a
    /// height whose block times were not given. The executors report it as
    /// `ExecutionError::BlockTimeUnknown`, never as an invalid block.
    BlockTimeUnknown {
        /// The transaction whose lock needs it.
        transaction_position: usize,
        /// The height whose median time past is unknown.
        height: u32,
    },
    /// The coinbase claims more than the subsidy plus the fees (`bad-cb-amount`).
    CoinbaseRewardTooHigh {
        /// What the coinbase outputs are worth.
        reward_sats: u64,
        /// The subsidy plus the fees.
        allowed_sats: u64,
    },
}

impl VerifyError {
    /// The reason nodes give when they refuse a block for this rule; `None` for
    /// [`VerifyError::BlockTimeUnknown`], which is not a verdict.
    #[must_use]
    pub const fn reject_reason(&self) -> Option<&'static str> {
        match self {
            VerifyError::Transaction { fault, .. } => Some(fault.reject_reason()),
            VerifyError::FeeTotalOutOfRange => Some("bad-txns-accumulated-fee-outofrange"),
            VerifyError::SigOpCostTooHigh { .. } => Some("bad-blk-sigops"),
            VerifyError::CoinbaseRewardTooHigh { .. } => Some("bad-cb-amount"),
            VerifyError::BlockTimeUnknown { .. } => None,
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Transaction {
                transaction_position,
                fault,
            } => write!(formatter, "transaction {transaction_position}: {fault}"),
            VerifyError::FeeTotalOutOfRange => {
                write!(formatter, "its fees exceed 21 million bitcoins")
            }
            VerifyError::SigOpCostTooHigh { sigop_cost } => {
                write!(formatter, "its signature operations cost {sigop_cost}")
            }
            VerifyError::BlockTimeUnknown {
                transaction_position,
                height,
            } => write!(
                formatter,
                "transaction {transaction_position} needs the median time past of height {height}, \
                 not given"
            ),
            VerifyError::CoinbaseRewardTooHigh {
                reward_sats,
                allowed_sats,
            } => write!(
                formatter,
                "the coinbase claims {reward_sats} satoshis, {allowed_sats} are allowed"
            ),
        }
    }
}

impl std::error::Error for VerifyError {}
