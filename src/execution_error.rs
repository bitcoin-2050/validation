// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What stops an execution without judging any block: never the sign of an invalid block.

use std::fmt;

use bitcoin2050_utxo_store::ApplyError;

use crate::in_order::ReleaseError;
use crate::stage_times::TimedStage;

/// An internal fault: the execution stops without a verdict. After a fault of the set itself
/// ([`ExecutionError::leaves_the_set_unknown`]), the set must be rebuilt from its last durable
/// state; after any other, it holds exactly the blocks confirmed before the fault. A
/// [`ChainValidator`](crate::chain::ChainValidator) goes on right after them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionError {
    /// A block's height would not fit in 32 bits.
    HeightOverflow {
        /// Position of the block.
        position: usize,
    },
    /// The store failed while connecting a block.
    Store {
        /// Position of the block.
        position: usize,
        /// The store's error.
        error: ApplyError,
    },
    /// Disconnecting a block failed: the set no longer matches its undo record.
    Disconnect {
        /// Position of the block.
        position: usize,
        /// The store's error.
        error: ApplyError,
    },
    /// The store returned spent coins that do not match the block's inputs.
    InconsistentSpentCoins {
        /// Position of the block.
        position: usize,
        /// The first transaction concerned.
        transaction_position: usize,
    },
    /// A thread panicked while working on a block.
    WorkerPanicked {
        /// Position of the block.
        position: usize,
    },
    /// The set panicked while it connected or disconnected a block: it may be half-changed.
    OrderedThreadPanicked {
        /// Position of the block.
        position: usize,
    },
    /// A result arrived where the ordering does not expect one.
    Ordering(ReleaseError),
    /// A verification result for a block that is not waiting for one.
    UnexpectedVerification {
        /// Position of the block named by the result.
        position: usize,
    },
    /// The connection stopped at a block that is not the next one to confirm.
    HaltOutOfOrder {
        /// Position of the block where the connection stopped.
        position: usize,
    },
    /// The pipeline waits for results no thread will send.
    Stalled,
    /// The segment has no block at a position the execution reached.
    MissingBlock {
        /// The position.
        position: usize,
    },
    /// A time-based relative lock needs the median time past of a height whose block
    /// times were not given ([`with_earlier_block_times`](crate::ChainSegment::with_earlier_block_times)): the block can
    /// be judged neither valid nor invalid.
    BlockTimeUnknown {
        /// Position of the block.
        position: usize,
        /// The height whose median time past is unknown.
        height: u32,
    },
    /// More worker threads asked for than
    /// [`LARGEST_WORKER_COUNT`](crate::pipeline::LARGEST_WORKER_COUNT).
    TooManyWorkers {
        /// The count asked for.
        worker_count: usize,
    },
    /// A count left its range: more than `usize::MAX` of something, or a result that no
    /// job was waiting for.
    CountOutOfRange {
        /// The count.
        count: OrderedCount,
    },
}

impl ExecutionError {
    /// Whether the fault comes from the set itself (a store error, a panic in it, spent
    /// coins that do not match, a failed disconnection): its content is then unknown, and
    /// it must be rebuilt rather than undone.
    #[must_use]
    pub fn leaves_the_set_unknown(&self) -> bool {
        match self {
            ExecutionError::Store { .. }
            | ExecutionError::Disconnect { .. }
            | ExecutionError::InconsistentSpentCoins { .. }
            | ExecutionError::OrderedThreadPanicked { .. } => true,
            ExecutionError::HeightOverflow { .. }
            | ExecutionError::WorkerPanicked { .. }
            | ExecutionError::Ordering(_)
            | ExecutionError::UnexpectedVerification { .. }
            | ExecutionError::HaltOutOfOrder { .. }
            | ExecutionError::Stalled
            | ExecutionError::MissingBlock { .. }
            | ExecutionError::BlockTimeUnknown { .. }
            | ExecutionError::TooManyWorkers { .. }
            | ExecutionError::CountOutOfRange { .. } => false,
        }
    }
}

impl fmt::Display for ExecutionError {
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per variant, each a sentence: splitting it would scatter them"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExecutionError::HeightOverflow { position } => {
                write!(formatter, "block {position}: height past 2^32")
            }
            ExecutionError::Store { position, error } => {
                write!(
                    formatter,
                    "block {position}: store failed while connecting: {error}"
                )
            }
            ExecutionError::Disconnect { position, error } => {
                write!(formatter, "block {position}: disconnecting failed: {error}")
            }
            ExecutionError::InconsistentSpentCoins {
                position,
                transaction_position,
            } => write!(
                formatter,
                "block {position}: spent coins do not match the inputs of transaction {transaction_position}"
            ),
            ExecutionError::WorkerPanicked { position } => {
                write!(formatter, "block {position}: a worker thread panicked")
            }
            ExecutionError::OrderedThreadPanicked { position } => {
                write!(
                    formatter,
                    "block {position}: the set panicked on the ordered thread"
                )
            }
            ExecutionError::Ordering(release_error) => {
                write!(formatter, "ordering broken: {release_error}")
            }
            ExecutionError::UnexpectedVerification { position } => {
                write!(
                    formatter,
                    "block {position}: unexpected verification result"
                )
            }
            ExecutionError::HaltOutOfOrder { position } => {
                write!(
                    formatter,
                    "block {position}: connection stopped out of order"
                )
            }
            ExecutionError::Stalled => write!(formatter, "the pipeline waits for nothing"),
            ExecutionError::MissingBlock { position } => {
                write!(formatter, "block {position}: not in the segment")
            }
            ExecutionError::BlockTimeUnknown { position, height } => write!(
                formatter,
                "block {position}: a relative time lock needs the median time past of height {height}, not given"
            ),
            ExecutionError::TooManyWorkers { worker_count } => {
                write!(
                    formatter,
                    "{worker_count} worker threads asked for: too many"
                )
            }
            ExecutionError::CountOutOfRange { count } => {
                write!(formatter, "a count left its range: {count:?}")
            }
        }
    }
}

impl std::error::Error for ExecutionError {}

/// A count the executors keep while they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderedCount {
    /// Blocks handed out for their check.
    DispatchedBlocks,
    /// Jobs whose result is awaited.
    OutstandingJobs,
    /// Blocks confirmed.
    ConfirmedBlocks,
    /// The time of a stage.
    StageTime(TimedStage),
}
