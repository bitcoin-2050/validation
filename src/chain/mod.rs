// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A whole chain, validated batch after batch from its genesis block on, whoever brings the blocks:
//! files ([`crate::from_files`]), or peers.
//!
//! The genesis block is checked but never connected: its coinbase can never be spent, and no node
//! has it in its set. From height 1 on, a thread brings the batches, one ahead, and the pipeline
//! validates each one. The first invalid block stops everything.
//!
//! What one batch leaves to the next is kept here: the set, and the times of every block, which
//! relative locks read (BIP68).

mod batch;
mod error;
mod feed;
mod place;

use bitcoin2050_consensus::{ChainParameters, Network};
use bitcoin2050_primitives::{BlockHeader, ByteReader};
use std::fmt;

use crate::block_times::BlockTimes;
use crate::check::{BlockPlace, CheckError, ReceiptChecks, check_block_at};
use crate::connect::OrderedSet;
use crate::outcome::{BlockFailure, StoppedExecution, UndoRecord, UndoRetention};
use crate::pipeline::{
    PipelineOptions, PipelineRun, ScriptsLeftToVerify, WorkerStart, validate_in_pipeline_run,
};
use crate::prepared_set::PreparedSet;
use crate::segment::ChainSegment;
use crate::stage_times::StageTimes;
use crate::verify::{InputVerifier, VerificationTally};
use feed::{BesideTheValidation, NothingBeside, SetWithWorkBeside};

pub use batch::{BatchLimits, BatchSource, BlockBatch, ChainTip, ReceivedBatch, SourceWaker};
pub use error::{ChainError, FeedError, InvalidBlock, RefusalScope, RefusedBlock};
pub(crate) use feed::NothingStored;
pub use feed::{FeedTimes, ValidatedBatchStore};
pub use place::{OutOfPlace, PlaceFault, PlacedBatches, PlacedError};

/// The height of the genesis block.
const GENESIS_HEIGHT: u32 = 0;

/// Validates a chain batch after batch, on a set of unspent coins.
///
/// The set is a [`PreparedSet`], in memory, unless another is given: any [`OrderedSet`] serves, one
/// on a disk for instance.
pub struct ChainValidator<'verifier, Set = PreparedSet> {
    set: Set,
    verifier: &'verifier dyn InputVerifier,
    options: PipelineOptions,
    chain_so_far: ChainSoFar,
    tally: VerificationTally,
    stage_times: StageTimes,
    batch_count: usize,
}

impl<Set> fmt::Debug for ChainValidator<'_, Set> {
    /// Without the set, and the times of every block.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ChainValidator")
            .field("batch_count", &self.batch_count)
            .field("tally", &self.tally)
            .field("stage_times", &self.stage_times)
            .finish_non_exhaustive()
    }
}

/// What the next batch needs to know of the blocks before it.
struct ChainSoFar {
    network: Network,
    /// The times of every block.
    block_times: BlockTimes,
    /// What every block passed before it was handed over.
    receipt_checks: ReceiptChecks,
}

impl ChainSoFar {
    /// `blocks`, the first at `first_height`, as the segment that comes next.
    fn segment_of<'segment>(
        &'segment self,
        first_height: u32,
        blocks: &'segment [Vec<u8>],
    ) -> Result<ChainSegment<'segment>, ChainError> {
        ChainSegment::new(self.network, first_height, blocks)
            .with_receipt_checks(self.receipt_checks)
            .with_earlier_block_times(&self.block_times)
            .map_err(ChainError::BlockTimes)
    }

    /// The next batch starts right after the first `confirmed_block_count` blocks of `batch`.
    fn go_on_after(
        &mut self,
        batch: &BlockBatch,
        confirmed_block_count: usize,
    ) -> Result<(), ChainError> {
        let confirmed_blocks = batch
            .blocks()
            .get(..confirmed_block_count)
            .unwrap_or(batch.blocks());
        let segment = self.segment_of(batch.first_height(), confirmed_blocks)?;
        self.block_times = segment.block_times();
        Ok(())
    }
}

/// The verdict on a batch: its first blocks, which the set now holds, and the invalid one after them, if any.
struct JudgedBatch {
    /// The valid blocks, from the first of the batch.
    confirmed_block_count: usize,
    /// One record for each of them, in chain order, when they are kept.
    undo_records: Vec<UndoRecord>,
    /// Why the block after them is refused.
    refusal: Option<ChainError>,
}

/// What a chain validated to its last batch holds.
#[derive(Debug)]
pub struct ValidatedChain<Set = PreparedSet> {
    /// The unspent coins after the last block.
    pub set: Set,
    /// What the verification of every block adds up to.
    pub tally: VerificationTally,
    /// Where the time of the pipeline went, every batch added up.
    pub stage_times: StageTimes,
    /// Batches validated.
    pub batch_count: usize,
}

impl<'verifier, Set: OrderedSet> ChainValidator<'verifier, Set> {
    /// Starts at the genesis block of `parameters`, on `empty_set`, which holds no coin. The block is
    /// checked, its proof of work included, but not connected.
    ///
    /// # Errors
    ///
    /// [`ChainError::NotTheGenesisBlock`] when the bytes are another block,
    /// [`ChainError::GenesisRefused`] when they are not a block or break a rule.
    pub fn starting_at_genesis(
        empty_set: Set,
        genesis_bytes: &[u8],
        parameters: &ChainParameters,
        verifier: &'verifier dyn InputVerifier,
        options: PipelineOptions,
    ) -> Result<ChainValidator<'verifier, Set>, ChainError> {
        let genesis_times = check_genesis(genesis_bytes, parameters)?;
        let network = parameters.network();
        Ok(ChainValidator::resuming(
            empty_set,
            genesis_times,
            network,
            verifier,
            options,
        ))
    }

    /// Goes on from a chain already validated: `set` holds the unspent coins after its last block,
    /// and `earlier_times` the times of all its blocks, from the genesis block on. The next batch
    /// must start right after them.
    #[must_use]
    pub fn resuming(
        set: Set,
        earlier_times: BlockTimes,
        network: Network,
        verifier: &'verifier dyn InputVerifier,
        options: PipelineOptions,
    ) -> ChainValidator<'verifier, Set> {
        ChainValidator {
            set,
            verifier,
            options,
            chain_so_far: ChainSoFar {
                network,
                block_times: earlier_times,
                receipt_checks: ReceiptChecks::None,
            },
            tally: VerificationTally::default(),
            stage_times: StageTimes::default(),
            batch_count: 0,
        }
    }

    /// The same validator, for blocks that each passed `receipt_checks` when they were received:
    /// those are not computed again. Every block of every later batch must have passed them.
    #[must_use]
    pub fn with_receipt_checks(
        mut self,
        receipt_checks: ReceiptChecks,
    ) -> ChainValidator<'verifier, Set> {
        self.chain_so_far.receipt_checks = receipt_checks;
        self
    }

    /// The unspent coins after the last block validated.
    #[must_use]
    pub fn set(&self) -> &Set {
        &self.set
    }

    /// The same, for a set that writes to a disk, between two batches, what it holds in memory.
    pub fn set_mut(&mut self) -> &mut Set {
        &mut self.set
    }

    /// The times of the blocks so far, from the genesis block on: a copy shares them, for a validator that resumes
    /// lower once blocks are taken back.
    #[must_use]
    pub fn block_times(&self) -> &BlockTimes {
        &self.chain_so_far.block_times
    }

    /// Validates one batch, which must start right after the last block validated, and gives what
    /// disconnecting its blocks needs, in chain order, when `retention` keeps it.
    ///
    /// Under [`UndoRetention::KeepUpTo`] it may stop before the end of the batch: the blocks
    /// validated are then its first ones, as many as there are records.
    ///
    /// After an invalid block, the blocks before it stay in the set, without records: the next batch starts
    /// with the block that takes its place. So it is after an internal fault that leaves the set known
    /// ([`ExecutionError::leaves_the_set_unknown`](crate::ExecutionError::leaves_the_set_unknown)): the next batch starts at the height
    /// [`ChainValidator::block_times`] stops before, where the fault may have been a passing one.
    ///
    /// # Errors
    ///
    /// [`ChainError::InvalidBlock`] for the first invalid block of the batch;
    /// [`ChainError::BlockTimes`] for a batch that does not follow the last one; an internal fault
    /// otherwise.
    pub fn validate_batch(
        &mut self,
        received: &ReceivedBatch,
        retention: UndoRetention,
    ) -> Result<Vec<UndoRecord>, ChainError> {
        let run = self.run_with_every_thread(retention);
        self.validate_batch_with(run, received, &mut NothingBeside)
    }

    /// [`ChainValidator::validate_batch`] on the calling thread alone, whatever the options say: the
    /// same verdict, records and set. Waking other threads takes longer than the work of one block
    /// whose scripts the verifier already knows.
    ///
    /// # Errors
    ///
    /// Those of [`ChainValidator::validate_batch`].
    pub fn validate_batch_on_this_thread(
        &mut self,
        received: &ReceivedBatch,
        retention: UndoRetention,
    ) -> Result<Vec<UndoRecord>, ChainError> {
        let alone = PipelineOptions {
            worker_count: 0,
            ..self.options
        };
        let run = PipelineRun {
            options: alone,
            retention,
            worker_start: WorkerStart::AtOnce,
        };
        self.validate_batch_with(run, received, &mut NothingBeside)
    }

    /// [`ChainValidator::validate_batch`] on the calling thread alone for as long as the scripts
    /// left to verify are cheap: the other threads of the options start at the first block whose
    /// scripts are worth them. The same verdict, records and set.
    ///
    /// What makes a block dear is counted on the scripts themselves, the signatures they may check
    /// and the bytes they hash, never on the number of inputs: a few inputs made for it keep one
    /// thread busy for seconds. `scripts_left` names the transactions whose scripts the verifier
    /// does not know already, and changes the speed alone.
    ///
    /// # Errors
    ///
    /// Those of [`ChainValidator::validate_batch`].
    pub fn validate_batch_on_this_thread_while_cheap(
        &mut self,
        received: &ReceivedBatch,
        retention: UndoRetention,
        scripts_left: &ScriptsLeftToVerify,
    ) -> Result<Vec<UndoRecord>, ChainError> {
        let run = PipelineRun {
            options: self.options,
            retention,
            worker_start: WorkerStart::AtADearBlock(scripts_left),
        };
        self.validate_batch_with(run, received, &mut NothingBeside)
    }

    /// Judges one batch, `beside` told before each of its blocks is connected.
    fn judge_batch_beside(
        &mut self,
        received: &ReceivedBatch,
        retention: UndoRetention,
        beside: &mut impl BesideTheValidation<Set>,
    ) -> Result<JudgedBatch, ChainError> {
        let run = self.run_with_every_thread(retention);
        self.judge_batch_with(run, received, beside)
    }

    /// The pipeline with the threads of the options from its first block on.
    fn run_with_every_thread(&self, retention: UndoRetention) -> PipelineRun<'static> {
        PipelineRun {
            options: self.options,
            retention,
            worker_start: WorkerStart::AtOnce,
        }
    }

    /// Validates one batch, the pipeline run as `run` says: an invalid block is an error, whatever stands before it.
    fn validate_batch_with(
        &mut self,
        run: PipelineRun<'_>,
        received: &ReceivedBatch,
        beside: &mut impl BesideTheValidation<Set>,
    ) -> Result<Vec<UndoRecord>, ChainError> {
        let judged = self.judge_batch_with(run, received, beside)?;
        match judged.refusal {
            Some(refusal) => Err(refusal),
            None => Ok(judged.undo_records),
        }
    }

    /// [`ChainValidator::judge_batch_beside`], the pipeline run as `run` says.
    fn judge_batch_with(
        &mut self,
        run: PipelineRun<'_>,
        received: &ReceivedBatch,
        beside: &mut impl BesideTheValidation<Set>,
    ) -> Result<JudgedBatch, ChainError> {
        let retention = run.retention;
        let batch = &received.batch;
        let segment = self
            .chain_so_far
            .segment_of(batch.first_height(), batch.blocks())?;
        let segment = match &received.decoded_blocks {
            Some(decoded_blocks) => segment.with_decoded_blocks(decoded_blocks),
            None => segment,
        };
        let block_times = segment.block_times();
        let mut set = SetWithWorkBeside {
            set: &mut self.set,
            beside,
        };
        let report = match validate_in_pipeline_run(&mut set, &segment, self.verifier, run) {
            Ok(report) => report,
            Err(stopped) => return Err(self.go_on_after_a_fault(batch, *stopped)),
        };
        let confirmed_block_count = report.outcome.confirmed_block_count;
        let is_whole = confirmed_block_count == batch.len();
        // Before any refusal: the set holds the blocks confirmed, and the next batch starts right after them.
        if is_whole {
            self.chain_so_far.block_times = block_times;
        } else {
            self.chain_so_far
                .go_on_after(batch, confirmed_block_count)?;
        }
        self.tally = self.tally.combined_with(report.outcome.tally);
        self.stage_times = self.stage_times.plus(report.times);
        if let Some(failure) = report.outcome.first_failure {
            return Ok(JudgedBatch {
                confirmed_block_count,
                undo_records: report.outcome.undo_records,
                refusal: Some(invalid_block(batch, failure)),
            });
        }
        let may_end_early = matches!(retention, UndoRetention::KeepUpTo { .. });
        if !is_whole && (!may_end_early || confirmed_block_count == 0) {
            return Err(incomplete_batch(batch, confirmed_block_count));
        }
        self.batch_count = self.batch_count.saturating_add(1);
        Ok(JudgedBatch {
            confirmed_block_count,
            undo_records: report.outcome.undo_records,
            refusal: None,
        })
    }

    /// An internal fault judges no block. When it leaves the set known, the set holds the blocks confirmed before it: the
    /// next batch starts right after them, and what their verification adds up to is not lost.
    fn go_on_after_a_fault(&mut self, batch: &BlockBatch, stopped: StoppedExecution) -> ChainError {
        let StoppedExecution { fault, confirmed } = stopped;
        if !fault.leaves_the_set_unknown() {
            let confirmed_block_count = confirmed.confirmed_block_count;
            if let Err(error) = self.chain_so_far.go_on_after(batch, confirmed_block_count) {
                return error;
            }
            self.tally = self.tally.combined_with(confirmed.tally);
        }
        ChainError::Execution(fault)
    }

    /// The set, and what the validation added up to, once the last batch is in.
    ///
    /// # Errors
    ///
    /// [`ChainError::UnjudgedInputs`] when the verifier left inputs without a verdict: the chain
    /// would be said valid without all its scripts verified.
    pub fn finish(self) -> Result<ValidatedChain<Set>, ChainError> {
        if self.tally.uncovered_inputs > 0 {
            return Err(ChainError::UnjudgedInputs {
                uncovered_inputs: self.tally.uncovered_inputs,
            });
        }
        Ok(ValidatedChain {
            set: self.set,
            tally: self.tally,
            stage_times: self.stage_times,
            batch_count: self.batch_count,
        })
    }
}

/// Checks the genesis block, its proof of work included, and gives its time, the first of those of
/// the chain.
fn check_genesis(
    genesis_bytes: &[u8],
    parameters: &ChainParameters,
) -> Result<BlockTimes, ChainError> {
    let header = BlockHeader::decode(&mut ByteReader::new(genesis_bytes))
        .map_err(|error| ChainError::GenesisRefused(CheckError::Decode(error)))?;
    let expected = parameters.genesis_block_hash();
    let found = header.block_hash();
    if found != expected {
        return Err(ChainError::NotTheGenesisBlock { expected, found });
    }
    let place = BlockPlace::new(parameters.network(), GENESIS_HEIGHT);
    check_block_at(place, genesis_bytes, None).map_err(ChainError::GenesisRefused)?;
    Ok(BlockTimes::new(GENESIS_HEIGHT, vec![header.time]))
}

/// The refusal of the first invalid block of `batch`.
fn invalid_block(batch: &BlockBatch, failure: BlockFailure) -> ChainError {
    // The pipeline judged the blocks of this very batch: a position outside it is a fault of ours,
    // and no verdict on any block.
    let Some(block_hash) = batch.block_hashes().get(failure.position) else {
        return incomplete_batch(batch, failure.position);
    };
    ChainError::InvalidBlock(InvalidBlock {
        height: failure.height,
        block_hash: *block_hash,
        error: failure.error,
    })
}

/// The internal fault of a batch left without a verdict on all its blocks.
fn incomplete_batch(batch: &BlockBatch, confirmed_block_count: usize) -> ChainError {
    ChainError::IncompleteBatch {
        first_height: batch.first_height(),
        confirmed_block_count,
        block_count: batch.len(),
    }
}
