// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The verdict on the blocks of a segment.

use std::fmt;
use std::sync::Arc;

use bitcoin2050_utxo_store::ApplyError;

use crate::check::CheckError;
use crate::execution_error::{ExecutionError, OrderedCount};
use crate::stage_times::StageTimes;
use crate::verify::{ConnectedBlock, VerificationTally, VerifyError};

/// The verdict of an execution and where its time went.
#[derive(Debug, Clone)]
pub struct ExecutionReport {
    /// The verdict, identical whatever the executor.
    pub outcome: ChainOutcome,
    /// Where the time went.
    pub times: StageTimes,
}

/// The verdict on a segment: how many blocks were confirmed, and the first invalid one.
/// The UTXO set then holds exactly the confirmed blocks' changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChainOutcome {
    /// Blocks confirmed, from the first one of the segment.
    pub confirmed_block_count: usize,
    /// The first invalid block in chain order, if any; nothing after it was kept.
    pub first_failure: Option<BlockFailure>,
    /// What the confirmed blocks' verification adds up to.
    pub tally: VerificationTally,
    /// One record per confirmed block, in chain order, when they are kept.
    pub undo_records: Vec<UndoRecord>,
}

impl ChainOutcome {
    /// Counts a block as confirmed, keeping its undo record if asked to. A block not
    /// kept is handed back, so that the caller chooses the thread that frees it.
    ///
    /// # Errors
    ///
    /// [`ExecutionError::CountOutOfRange`] past `usize::MAX` confirmed blocks.
    pub(crate) fn record_confirmed(
        &mut self,
        position: usize,
        block: Arc<ConnectedBlock>,
        tally: VerificationTally,
        retention: UndoRetention,
    ) -> Result<Option<Arc<ConnectedBlock>>, ExecutionError> {
        self.confirmed_block_count =
            self.confirmed_block_count
                .checked_add(1)
                .ok_or(ExecutionError::CountOutOfRange {
                    count: OrderedCount::ConfirmedBlocks,
                })?;
        self.tally = self.tally.combined_with(tally);
        match retention {
            UndoRetention::Keep | UndoRetention::KeepUpTo { .. } => {
                self.undo_records.push(UndoRecord::new(position, block));
                Ok(None)
            }
            UndoRetention::Discard => Ok(Some(block)),
        }
    }
}

/// An execution that an internal fault stopped, and what was confirmed before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoppedExecution {
    pub(crate) fault: ExecutionError,
    /// The blocks confirmed before the fault. The set holds them and no other, unless the fault comes from the set
    /// itself ([`ExecutionError::leaves_the_set_unknown`]).
    pub(crate) confirmed: ChainOutcome,
}

/// Before the first block.
impl From<ExecutionError> for Box<StoppedExecution> {
    fn from(fault: ExecutionError) -> Box<StoppedExecution> {
        Box::new(StoppedExecution {
            fault,
            confirmed: ChainOutcome::default(),
        })
    }
}

/// The first invalid block in chain order, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockFailure {
    /// Position of the block in the segment.
    pub position: usize,
    /// Its height.
    pub height: u32,
    /// The rule it breaks.
    pub error: BlockError,
}

impl fmt::Display for BlockFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "block {} of the segment, at height {}: {}",
            self.position, self.height, self.error
        )
    }
}

impl std::error::Error for BlockFailure {}

/// Why a block is invalid, by the stage that found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockError {
    /// The block fails a context-free rule.
    Check(CheckError),
    /// The block spends a coin that is not in the set, recreates an unspent one, or creates more
    /// than 21 million coins, which the check stage refuses first.
    Connect(ApplyError),
    /// The block fails an amount, script or signature rule.
    Verify(VerifyError),
}

impl BlockError {
    /// The reason nodes give when they refuse a block for this rule.
    ///
    /// `None` when there is none: for bytes that are not a block, and for a fault of the set, which
    /// is never a verdict. Of a block that breaks several rules, two implementations may name two
    /// different ones.
    #[must_use]
    pub const fn reject_reason(&self) -> Option<&'static str> {
        match self {
            BlockError::Check(error) => error.reject_reason(),
            BlockError::Connect(ApplyError::MissingCoin { .. }) => {
                Some("bad-txns-inputs-missingorspent")
            }
            BlockError::Connect(ApplyError::DuplicateCoin { .. }) => Some("bad-txns-BIP30"),
            BlockError::Connect(ApplyError::AmountAboveMaxMoney { .. }) => {
                Some("bad-txns-vout-toolarge")
            }
            BlockError::Connect(
                ApplyError::UndoMismatch { .. }
                | ApplyError::NotTheLastBlock { .. }
                | ApplyError::Storage { .. },
            ) => None,
            BlockError::Verify(error) => error.reject_reason(),
        }
    }
}

impl fmt::Display for BlockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockError::Check(error) => write!(formatter, "{error}"),
            BlockError::Connect(error) => write!(formatter, "{error}"),
            BlockError::Verify(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for BlockError {}

/// Whether an execution keeps what disconnecting its confirmed blocks needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UndoRetention {
    /// Keep an [`UndoRecord`] for every confirmed block, for a later reorganisation.
    Keep,
    /// The same, but once the coins the kept blocks spent take `spent_bytes`, the pipeline
    /// connects no more block and ends with those it has: the caller takes their records, then
    /// goes on with the blocks after them. A block may spend coins 250 times its own size, 244 MB:
    /// many of them held together would take tens of gigabytes.
    KeepUpTo {
        /// What the coins of the blocks kept may take, reached or not.
        spent_bytes: usize,
    },
    /// Drop each block once confirmed: the replay of a long segment.
    Discard,
}

/// What disconnecting a confirmed block needs: the block and the coins it spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoRecord {
    /// Position of the block in the segment it was validated in.
    pub position: usize,
    block: Arc<ConnectedBlock>,
}

impl UndoRecord {
    pub(crate) fn new(position: usize, block: Arc<ConnectedBlock>) -> UndoRecord {
        UndoRecord { position, block }
    }

    /// The connected block.
    #[must_use]
    pub fn block(&self) -> &ConnectedBlock {
        &self.block
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_utxo_store::OutPoint;

    use super::*;
    use crate::check::TransactionFault;

    fn missing_coin() -> ApplyError {
        ApplyError::MissingCoin {
            outpoint: OutPoint {
                txid: [1; 32],
                output_index: 0,
            },
            transaction_position: 1,
        }
    }

    #[test]
    fn passing_each_stage_names_the_reason_of_its_rule() {
        let of_each_stage = [
            (
                BlockError::Check(CheckError::MutatedMerkleTree),
                "bad-txns-duplicate",
            ),
            (
                BlockError::Connect(missing_coin()),
                "bad-txns-inputs-missingorspent",
            ),
            (
                BlockError::Connect(ApplyError::AmountAboveMaxMoney {
                    outpoint: OutPoint {
                        txid: [1; 32],
                        output_index: 0,
                    },
                    amount_sats: u64::MAX,
                }),
                "bad-txns-vout-toolarge",
            ),
            (
                BlockError::Verify(VerifyError::FeeTotalOutOfRange),
                "bad-txns-accumulated-fee-outofrange",
            ),
        ];

        for (error, reason) in of_each_stage {
            assert_eq!(error.reject_reason(), Some(reason));
        }
    }

    /// A fault of the set is never a verdict on a block.
    #[test]
    fn breaking_an_internal_fault_has_no_reason() {
        let storage = BlockError::Connect(ApplyError::Storage {
            description: "disk".to_owned(),
        });

        assert_eq!(storage.reject_reason(), None);
    }

    #[test]
    fn derived_the_text_of_an_error_says_where_the_block_is_wrong() {
        let error = BlockError::Check(CheckError::Transaction {
            transaction_position: 3,
            fault: TransactionFault::DuplicateInput { input_index: 2 },
        });

        assert_eq!(
            error.to_string(),
            "transaction 3: input 2 spends an output that an earlier one spends"
        );
    }
}
