// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Why the validation of a chain stopped.

use std::convert::Infallible;
use std::fmt;

use bitcoin2050_primitives::BlockHash;

use super::place::{OutOfPlace, PlacedError};
use crate::block_times::BlockTimesGap;
use crate::check::CheckError;
use crate::execution_error::ExecutionError;
use crate::outcome::BlockError;

/// A block refused, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidBlock {
    /// Its height.
    pub height: u32,
    /// Its hash.
    pub block_hash: BlockHash,
    /// The rule it breaks; [`BlockError::reject_reason`] gives the name nodes have for it.
    pub error: BlockError,
}

impl fmt::Display for InvalidBlock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let InvalidBlock {
            height,
            block_hash,
            error,
        } = self;
        write!(formatter, "block {block_hash} at height {height}: {error}")?;
        match error.reject_reason() {
            Some(reason) => write!(formatter, " ({reason})"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for InvalidBlock {}

/// Why the validation stopped before the end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// The genesis block breaks a rule.
    GenesisRefused(CheckError),
    /// The block given as the genesis block is another one.
    NotTheGenesisBlock {
        /// The hash of the genesis block.
        expected: BlockHash,
        /// The hash of the block given.
        found: BlockHash,
    },
    /// A block is invalid: a verdict.
    InvalidBlock(InvalidBlock),
    /// An internal fault, without a verdict.
    Execution(ExecutionError),
    /// The batch does not start right after the last block validated.
    BlockTimes(BlockTimesGap),
    /// Fewer blocks confirmed than the batch holds, and none invalid: an internal fault.
    IncompleteBatch {
        /// Height of the batch's first block.
        first_height: u32,
        /// Blocks confirmed.
        confirmed_block_count: usize,
        /// Blocks in the batch.
        block_count: usize,
    },
    /// The verifier left inputs without a verdict.
    UnjudgedInputs {
        /// How many.
        uncovered_inputs: u64,
    },
}

impl fmt::Display for ChainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::GenesisRefused(error) => write!(formatter, "genesis block: {error}"),
            ChainError::NotTheGenesisBlock { expected, found } => write!(
                formatter,
                "block {found} given as the genesis block, which is {expected}"
            ),
            ChainError::InvalidBlock(invalid) => write!(formatter, "invalid {invalid}"),
            ChainError::Execution(error) => write!(formatter, "internal fault: {error}"),
            ChainError::BlockTimes(gap) => write!(
                formatter,
                "the last block validated is right before height {}, the batch starts at {}",
                gap.times_end_height, gap.segment_first_height
            ),
            ChainError::IncompleteBatch {
                first_height,
                confirmed_block_count,
                block_count,
            } => write!(
                formatter,
                "batch at {first_height}: {confirmed_block_count} blocks of {block_count} \
                 confirmed, no verdict on the others"
            ),
            ChainError::UnjudgedInputs { uncovered_inputs } => {
                write!(
                    formatter,
                    "{uncovered_inputs} inputs left without a verdict"
                )
            }
        }
    }
}

impl std::error::Error for ChainError {}

/// Why validating the batches of a source stopped before its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedError<SourceError, StoreError = Infallible> {
    /// The source could not bring a batch.
    Source(SourceError),
    /// The validation refused a block or stopped on a fault.
    Validation(ChainError),
    /// The thread of the source stopped without its batches, or could not start.
    SourceStopped,
    /// The store could not keep a validated batch.
    Store(StoreError),
}

/// The block of a chain that breaks a rule, as a program keeps it in its records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedBlock {
    /// Its height; `None` for a block off the chain.
    pub height: Option<u32>,
    /// Its hash.
    pub block_hash: BlockHash,
    /// The reason that nodes give, `bad-cb-amount` for instance; `None` for bytes that are not a block.
    pub reject_reason: Option<String>,
}

/// What a refusal speaks of: whoever remembers a good block as invalid leaves the chain of everybody else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalScope {
    /// The block: it is never valid. Remember it.
    TheBlock,
    /// The copy that was given, whose bytes may have changed on the way: the block of this hash may be good. Ask
    /// somebody else for it.
    ThisCopy,
    /// The clock of this machine as much as the block: try it again later.
    ThisMoment,
}

/// The reasons that a copy changed on the way gives, while the hash of the block is that of the good one: its
/// transactions, or their witnesses, are not those that its header commits to.
const REASONS_OF_A_COPY: [&str; 5] = [
    "bad-txnmrklroot",
    "bad-txns-duplicate",
    "bad-witness-nonce-size",
    "bad-witness-merkle-match",
    "unexpected-witness",
];
/// The reason of a block more than two hours ahead of the clock.
const REASON_OF_THE_CLOCK: &str = "time-too-new";

impl RefusedBlock {
    /// Whether the block itself is to be remembered as invalid.
    #[must_use]
    pub fn scope(&self) -> RefusalScope {
        match self.reject_reason.as_deref() {
            // A header, whose hash this is, and bytes after it that are no block.
            None => RefusalScope::ThisCopy,
            Some(reason) if REASONS_OF_A_COPY.contains(&reason) => RefusalScope::ThisCopy,
            Some(REASON_OF_THE_CLOCK) => RefusalScope::ThisMoment,
            Some(_) => RefusalScope::TheBlock,
        }
    }
}

impl From<&InvalidBlock> for RefusedBlock {
    fn from(invalid: &InvalidBlock) -> Self {
        RefusedBlock {
            height: Some(invalid.height),
            block_hash: invalid.block_hash,
            reject_reason: invalid.error.reject_reason().map(str::to_owned),
        }
    }
}

impl From<&OutOfPlace> for RefusedBlock {
    fn from(refusal: &OutOfPlace) -> Self {
        RefusedBlock {
            height: Some(refusal.height),
            block_hash: refusal.block_hash,
            reject_reason: refusal.reject_reason(),
        }
    }
}

impl OutOfPlace {
    /// The block refused; `None` when it is not judged: the source skipped a block, or did not say what comes before
    /// this one.
    pub(crate) fn verdict(&self) -> Option<RefusedBlock> {
        self.reject_reason()?;
        Some(self.into())
    }
}

impl<SourceError, StoreError> FeedError<PlacedError<SourceError>, StoreError> {
    /// The block that made the validation stop, whatever your source is; `None` when no block is to blame.
    #[must_use]
    pub fn refused_block(&self) -> Option<RefusedBlock> {
        match self {
            FeedError::Validation(ChainError::InvalidBlock(invalid)) => Some(invalid.into()),
            FeedError::Source(PlacedError::OutOfPlace(refusal)) => refusal.verdict(),
            FeedError::Validation(_)
            | FeedError::Source(PlacedError::Source(_))
            | FeedError::SourceStopped
            | FeedError::Store(_) => None,
        }
    }
}

impl<SourceError: fmt::Display, StoreError: fmt::Display> fmt::Display
    for FeedError<SourceError, StoreError>
{
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FeedError::Source(error) => write!(formatter, "{error}"),
            FeedError::Validation(error) => write!(formatter, "{error}"),
            FeedError::SourceStopped => write!(formatter, "the thread of the source stopped"),
            FeedError::Store(error) => write!(formatter, "store: {error}"),
        }
    }
}

impl<SourceError, StoreError> std::error::Error for FeedError<SourceError, StoreError>
where
    SourceError: fmt::Debug + fmt::Display,
    StoreError: fmt::Debug + fmt::Display,
{
}
