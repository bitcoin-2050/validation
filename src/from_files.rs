// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The chain a node keeps on disk, read and validated: from the block files (`blk00000.dat`…), the
//! genesis block to the end of the chain with the most work, or to a tip named by its hash.
//!
//! [`validate_block_files`] does it all. The parts are here too, for a program that goes on with
//! something else once the files are read: [`plan_chain`] orders the blocks, and [`BatchReader`] is
//! a [`BatchSource`].
//!
//! Every rule of consensus is applied, those that depend on the blocks before included, and on a signet
//! the signature that its blocks carry.
//!
//! The blocks are ordered by their header links alone: those from the genesis block to a tip fix every
//! block between them.

use std::collections::HashMap;
use std::fmt;
use std::num::NonZeroUsize;
use std::thread;

use bitcoin2050_block_files::{
    BlockDirectory, BlockFileNumber, BlockReader, DeliveryError, FileEnd, FileScan, IndexedBlock,
    ScanError, order_by_header_links,
};
use bitcoin2050_consensus::{
    ChainParameters, HeaderRuleViolation, Network, NetworkParameters, check_proof_of_work_of_hash,
};
use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, DecodeError};

use crate::chain::{
    BatchLimits, BatchSource, BlockBatch, ChainError, ChainValidator, FeedError, FeedTimes,
    NothingStored, OutOfPlace, PlacedBatches, PlacedError, ReceivedBatch, ValidatedBatchStore,
    ValidatedChain,
};
pub use crate::chain::{ChainTip, RefusedBlock};
use crate::connect::OrderedSet;
use crate::outcome::UndoRetention;
use crate::pipeline::PipelineOptions;
use crate::prepared_set::PreparedSet;
use crate::verify::InputVerifier;

/// Height of the first block connected: the genesis block never is.
const FIRST_CONNECTED_HEIGHT: u32 = 1;

/// Why the files do not hold a valid chain up to its tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockFilesError {
    /// A file holds a damaged record.
    DamagedFile(ScanError),
    /// No block of the files is the genesis block.
    GenesisNotFound {
        /// The hash looked for.
        genesis_hash: BlockHash,
    },
    /// The chain from the genesis block never reaches the tip.
    TipNotFound {
        /// The tip looked for.
        tip: ChainTip,
    },
    /// The hash of the tip is on the chain, at another height.
    TipAtOtherHeight {
        /// The tip looked for.
        tip: ChainTip,
        /// The height where its hash stands.
        found_height: u32,
    },
    /// A block could not be read back.
    Delivery(DeliveryError),
    /// The header of a block does not decode.
    HeaderUndecodable {
        /// The block.
        block_hash: BlockHash,
        /// The decoding error.
        decode_error: DecodeError,
    },
    /// A header off the chain fails its proof of work.
    OffChainProofOfWork {
        /// The block.
        block_hash: BlockHash,
        /// The rule it breaks.
        violation: HeaderRuleViolation,
    },
    /// A block is invalid in its place.
    OutOfPlace(OutOfPlace),
    /// More blocks than heights.
    HeightOverflow,
    /// A thread that reads the files stopped.
    ScannerStopped,
}

impl BlockFilesError {
    /// The reason nodes give when they refuse a block for this; `None` when no block is refused.
    #[must_use]
    pub fn reject_reason(&self) -> Option<String> {
        match self {
            BlockFilesError::OutOfPlace(refusal) => refusal.reject_reason(),
            BlockFilesError::OffChainProofOfWork { violation, .. } => {
                Some(violation.reject_reason())
            }
            BlockFilesError::DamagedFile(_)
            | BlockFilesError::GenesisNotFound { .. }
            | BlockFilesError::TipNotFound { .. }
            | BlockFilesError::TipAtOtherHeight { .. }
            | BlockFilesError::Delivery(_)
            | BlockFilesError::HeaderUndecodable { .. }
            | BlockFilesError::HeightOverflow
            | BlockFilesError::ScannerStopped => None,
        }
    }
}

impl fmt::Display for BlockFilesError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockFilesError::DamagedFile(error) => write!(formatter, "damaged file: {error}"),
            BlockFilesError::GenesisNotFound { genesis_hash } => {
                write!(formatter, "genesis block {genesis_hash} not in the files")
            }
            BlockFilesError::TipNotFound { tip } => write!(
                formatter,
                "the chain never reaches {}, at height {}",
                tip.block_hash, tip.height
            ),
            BlockFilesError::TipAtOtherHeight { tip, found_height } => write!(
                formatter,
                "{} is at height {found_height}, not {}",
                tip.block_hash, tip.height
            ),
            BlockFilesError::Delivery(error) => write!(formatter, "{error}"),
            BlockFilesError::HeaderUndecodable {
                block_hash,
                decode_error,
            } => write!(formatter, "header of {block_hash}: {decode_error}"),
            BlockFilesError::OffChainProofOfWork {
                block_hash,
                violation,
            } => write!(
                formatter,
                "header {block_hash}, off the chain: {}",
                violation.explanation()
            ),
            BlockFilesError::OutOfPlace(refusal) => write!(formatter, "{refusal}"),
            BlockFilesError::HeightOverflow => write!(formatter, "more blocks than heights"),
            BlockFilesError::ScannerStopped => {
                write!(formatter, "a thread that reads the files stopped")
            }
        }
    }
}

impl std::error::Error for BlockFilesError {}

/// Where a chain ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainEnd {
    /// At the end of the chain with the most work of those the files hold, by what the headers say:
    /// the chain a node follows if every block of it is valid.
    MostWork,
    /// At this block, whatever else the files hold.
    Named(ChainTip),
}

impl From<ChainTip> for ChainEnd {
    fn from(tip: ChainTip) -> ChainEnd {
        ChainEnd::Named(tip)
    }
}

/// What [`validate_block_files`] is asked.
#[derive(Debug, Clone, Copy)]
pub struct FilesToValidate<'files> {
    /// Where the files are.
    pub directory: &'files BlockDirectory,
    /// The network they are of.
    pub parameters: &'files ChainParameters,
    /// The last block to validate.
    pub end: ChainEnd,
    /// How many blocks are read at once.
    pub batch_limits: BatchLimits,
}

/// What [`validate_block_files`] reached.
#[derive(Debug)]
pub struct ValidatedFiles<Set = PreparedSet> {
    /// The unspent coins at the tip, and what the validation added up to.
    pub chain: ValidatedChain<Set>,
    /// The last block of the chain.
    pub tip: ChainTip,
    /// Blocks of the chain, the genesis block included.
    pub chain_block_count: usize,
    /// Blocks of the files off the chain, whose proof of work was checked.
    pub off_chain_block_count: usize,
    /// Those of them that nothing links to the genesis block: when it is not 0, a block is missing or damaged
    /// after the tip, and the chain may go on after it. The files of a node that is still downloading have some.
    pub unlinked_block_count: usize,
    /// Where the time went, once the blocks were ordered.
    pub times: FeedTimes,
}

/// Validates the chain of `files` from the genesis block to its end, each script judged by
/// `verifier`, and gives the unspent coins it leaves, in memory.
///
/// Each block is checked alone and in its place: the difficulty, the time and the version of its
/// header, the height its coinbase writes, its lock times, and on a signet its signature. No time may be
/// more than two hours ahead of the clock of this machine.
///
/// The proof of work of the blocks off the chain is checked too.
///
/// # Errors
///
/// The first invalid block of the chain, which [`FeedError::refused_block`] gives: [`FeedError::Validation`], or
/// [`FeedError::Source`] with [`BlockFilesError::OutOfPlace`]. Any other [`FeedError::Source`] when the files do
/// not hold the chain.
pub fn validate_block_files(
    files: &FilesToValidate<'_>,
    verifier: &dyn InputVerifier,
    options: PipelineOptions,
) -> Result<ValidatedFiles, FeedError<BlockFilesError>> {
    validate_block_files_into(
        PreparedSet::new(),
        &mut NothingStored,
        files,
        verifier,
        options,
    )
}

/// The same, with the coins in `empty_set`, any [`OrderedSet`] that holds no coin, on a disk for instance: those of
/// the main network do not fit in the memory of most machines. `store` is told of each batch once it is valid
/// ([`ValidatedBatchStore::after_batch_stored`]): it is where a set on a disk is written, and where to say how far
/// the validation is.
///
/// # Errors
///
/// Those of [`validate_block_files`], and [`FeedError::Store`] when `store` fails.
pub fn validate_block_files_into<Set: OrderedSet, Store: ValidatedBatchStore<Set>>(
    empty_set: Set,
    store: &mut Store,
    files: &FilesToValidate<'_>,
    verifier: &dyn InputVerifier,
    options: PipelineOptions,
) -> Result<ValidatedFiles<Set>, FeedError<BlockFilesError, Store::Error>> {
    let FilesToValidate {
        directory,
        parameters,
        end,
        batch_limits,
    } = *files;
    // The files of the main network take minutes to read: what cannot start is refused before.
    options
        .check_worker_count()
        .map_err(|refusal| FeedError::Validation(ChainError::Execution(refusal)))?;
    let genesis_hash = parameters.genesis_block_hash();
    let scan_threads = NonZeroUsize::new(options.thread_count()).unwrap_or(NonZeroUsize::MIN);
    let plan = plan_chain(directory, genesis_hash, end, scan_threads).map_err(FeedError::Source)?;
    let tip = plan
        .tip()
        .ok_or(FeedError::Source(BlockFilesError::HeightOverflow))?;
    check_off_chain_headers(directory, &plan, parameters.network()).map_err(FeedError::Source)?;
    let genesis_bytes = read_genesis(directory, &plan, genesis_hash).map_err(FeedError::Source)?;
    let mut validator = ChainValidator::starting_at_genesis(
        empty_set,
        &genesis_bytes,
        parameters,
        verifier,
        options,
    )
    .map_err(FeedError::Validation)?;
    let after_genesis = plan.chain_blocks().get(1..).unwrap_or_default();
    let reader = BatchReader::new(
        directory,
        after_genesis,
        FIRST_CONNECTED_HEIGHT,
        batch_limits,
    );
    let genesis = decode_header(&genesis_bytes, genesis_hash).map_err(FeedError::Source)?;
    let batches = PlacedBatches::after(&genesis, &[], reader, parameters);
    let times = validator
        .validate_every_batch_into(batches, store, UndoRetention::Discard)
        .map_err(error_of_files)?;
    Ok(ValidatedFiles {
        chain: validator.finish().map_err(FeedError::Validation)?,
        tip,
        chain_block_count: plan.chain_blocks().len(),
        off_chain_block_count: plan.off_chain_blocks().len(),
        unlinked_block_count: plan.unlinked_block_count(),
        times,
    })
}

/// The refusal of a block by its place, as one more reason why the files do not hold a valid chain.
fn error_of_files<StoreError>(
    error: FeedError<PlacedError<BlockFilesError>, StoreError>,
) -> FeedError<BlockFilesError, StoreError> {
    match error {
        FeedError::Source(PlacedError::Source(source_error)) => FeedError::Source(source_error),
        FeedError::Source(PlacedError::OutOfPlace(refusal)) => {
            FeedError::Source(BlockFilesError::OutOfPlace(refusal))
        }
        FeedError::Validation(chain_error) => FeedError::Validation(chain_error),
        FeedError::SourceStopped => FeedError::SourceStopped,
        FeedError::Store(store_error) => FeedError::Store(store_error),
    }
}

impl<StoreError> FeedError<BlockFilesError, StoreError> {
    /// The block that made the validation stop; `None` when no block is to blame: files that are damaged, or that do
    /// not hold the chain.
    #[must_use]
    pub fn refused_block(&self) -> Option<RefusedBlock> {
        match self {
            FeedError::Validation(ChainError::InvalidBlock(invalid)) => Some(invalid.into()),
            FeedError::Source(BlockFilesError::OutOfPlace(refusal)) => refusal.verdict(),
            FeedError::Source(BlockFilesError::OffChainProofOfWork {
                block_hash,
                violation,
            }) => Some(RefusedBlock {
                height: None,
                block_hash: *block_hash,
                reject_reason: Some(violation.reject_reason()),
            }),
            FeedError::Validation(_)
            | FeedError::Source(_)
            | FeedError::SourceStopped
            | FeedError::Store(_) => None,
        }
    }
}

/// The bytes of the genesis block, the first block of the plan.
fn read_genesis(
    directory: &BlockDirectory,
    plan: &ChainPlan,
    genesis_hash: BlockHash,
) -> Result<Vec<u8>, BlockFilesError> {
    let genesis = plan
        .chain_blocks()
        .first()
        .ok_or(BlockFilesError::GenesisNotFound { genesis_hash })?;
    let mut reader = BlockReader::new(directory);
    let delivered = reader
        .read_block(genesis)
        .map_err(BlockFilesError::Delivery)?;
    Ok(delivered.bytes.to_vec())
}

/// The blocks of the chain from the genesis block to the tip, in chain order (the
/// genesis block at position 0, so a block's position is its height), and every other
/// block the files hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainPlan {
    chain_blocks: Vec<IndexedBlock>,
    off_chain_blocks: Vec<IndexedBlock>,
    unlinked_block_count: usize,
}

impl ChainPlan {
    /// The chain's blocks, genesis first, tip last.
    #[must_use]
    pub fn chain_blocks(&self) -> &[IndexedBlock] {
        &self.chain_blocks
    }

    /// The last block of the chain; `None` when there are more blocks than heights.
    #[must_use]
    pub fn tip(&self) -> Option<ChainTip> {
        let last = self.chain_blocks.last()?;
        let height = u32::try_from(self.chain_blocks.len() - 1).ok()?;
        Some(ChainTip {
            height,
            block_hash: last.block_hash,
        })
    }

    /// The blocks of the files off the followed chain: stale branches, blocks past the
    /// tip, other trees. A second copy of a chain block is not one.
    #[must_use]
    pub fn off_chain_blocks(&self) -> &[IndexedBlock] {
        &self.off_chain_blocks
    }

    /// How many of the blocks off the chain nothing links to the genesis block: a block between is
    /// missing from the files.
    #[must_use]
    pub fn unlinked_block_count(&self) -> usize {
        self.unlinked_block_count
    }

    /// The same blocks, the chain now ending at `tip`, on this chain or on a branch.
    fn ending_at(
        self,
        tip: ChainTip,
        genesis_hash: BlockHash,
    ) -> Result<ChainPlan, BlockFilesError> {
        let ChainPlan {
            mut chain_blocks,
            mut off_chain_blocks,
            unlinked_block_count,
        } = self;
        let is_the_tip = |block: &IndexedBlock| block.block_hash == tip.block_hash;
        if !chain_blocks.iter().any(is_the_tip) {
            chain_blocks.append(&mut off_chain_blocks);
            let branch = branch_to(tip.block_hash, genesis_hash, chain_blocks)
                .ok_or(BlockFilesError::TipNotFound { tip })?;
            (chain_blocks, off_chain_blocks) = branch;
        }
        let tip_position = position_of_tip(&chain_blocks, tip)?;
        let past_the_tip = chain_blocks.split_off(tip_position + 1);
        off_chain_blocks.extend(past_the_tip);
        Ok(ChainPlan {
            chain_blocks,
            off_chain_blocks,
            unlinked_block_count,
        })
    }
}

/// Scans every block file of `directory` on `scan_threads` threads, and orders the blocks from the
/// genesis block to `end`: a [`ChainTip`], or [`ChainEnd::MostWork`].
///
/// # Errors
///
/// [`BlockFilesError`]: a damaged file, no genesis block, or a tip that is not on the
/// chain at its height.
pub fn plan_chain(
    directory: &BlockDirectory,
    genesis_hash: BlockHash,
    end: impl Into<ChainEnd>,
    scan_threads: NonZeroUsize,
) -> Result<ChainPlan, BlockFilesError> {
    let indexed_blocks = scan_every_file(directory, scan_threads)?;
    let order = order_by_header_links(indexed_blocks);
    let mut chain_blocks = None;
    let mut off_chain_blocks = order.stale_blocks;
    for segment in order.segments {
        let starts_at_genesis = segment
            .blocks
            .first()
            .is_some_and(|first| first.block_hash == genesis_hash);
        if starts_at_genesis && chain_blocks.is_none() {
            chain_blocks = Some(segment.blocks);
        } else {
            off_chain_blocks.extend(segment.blocks);
        }
    }
    let Some(chain_blocks) = chain_blocks else {
        return Err(BlockFilesError::GenesisNotFound { genesis_hash });
    };
    let with_most_work = ChainPlan {
        unlinked_block_count: count_unlinked(&chain_blocks, &off_chain_blocks),
        chain_blocks,
        off_chain_blocks,
    };
    match end.into() {
        ChainEnd::MostWork => Ok(with_most_work),
        ChainEnd::Named(tip) => with_most_work.ending_at(tip, genesis_hash),
    }
}

/// How many of `off_chain_blocks` lead to no block of the chain, on any branch.
fn count_unlinked(chain_blocks: &[IndexedBlock], off_chain_blocks: &[IndexedBlock]) -> usize {
    let mut children: HashMap<BlockHash, Vec<BlockHash>> = HashMap::new();
    for block in off_chain_blocks {
        let siblings = children.entry(block.previous_block_hash).or_default();
        siblings.push(block.block_hash);
    }
    let mut linked_count = 0;
    let mut waiting = Vec::new();
    for block in chain_blocks {
        waiting.push(block.block_hash);
        while let Some(parent) = waiting.pop() {
            let followers = children.remove(&parent).unwrap_or_default();
            linked_count += followers.len();
            waiting.extend(followers);
        }
    }
    off_chain_blocks.len() - linked_count
}

/// The blocks of `blocks` from the genesis block to `tip_hash`, then the others; `None` when the
/// tip, or a block between the two, is not among them.
fn branch_to(
    tip_hash: BlockHash,
    genesis_hash: BlockHash,
    blocks: Vec<IndexedBlock>,
) -> Option<(Vec<IndexedBlock>, Vec<IndexedBlock>)> {
    let mut left = HashMap::with_capacity(blocks.len());
    for block in blocks {
        left.insert(block.block_hash, block);
    }
    let mut branch = Vec::new();
    let mut wanted_hash = tip_hash;
    loop {
        // Taken out of those left: links that turn in a circle end here.
        let block = left.remove(&wanted_hash)?;
        branch.push(block);
        if block.block_hash == genesis_hash {
            break;
        }
        wanted_hash = block.previous_block_hash;
    }
    branch.reverse();
    Some((branch, left.into_values().collect()))
}

/// Every block of every file, the files shared between `scan_threads` threads; a damaged file is
/// an error. The blocks are sorted later: their order does not matter here.
fn scan_every_file(
    directory: &BlockDirectory,
    scan_threads: NonZeroUsize,
) -> Result<Vec<IndexedBlock>, BlockFilesError> {
    let file_numbers = directory.file_numbers();
    let files_per_thread = file_numbers.len().div_ceil(scan_threads.get()).max(1);
    let scans = thread::scope(|scope| {
        let mut scanners = Vec::new();
        let mut scans = Vec::with_capacity(file_numbers.len());
        for file_share in file_numbers.chunks(files_per_thread) {
            let scan = move || scan_files(directory, file_share);
            // `Scope::spawn` panics when the system gives no thread: the share is read here.
            match thread::Builder::new().spawn_scoped(scope, scan) {
                Ok(scanner) => scanners.push(scanner),
                Err(_no_thread) => scans.extend(scan_files(directory, file_share)),
            }
        }
        for scanner in scanners {
            let share_scans = scanner
                .join()
                .map_err(|_| BlockFilesError::ScannerStopped)?;
            scans.extend(share_scans);
        }
        Ok(scans)
    })?;
    let mut indexed_blocks = Vec::new();
    for scan in directory.without_older_writing(scans) {
        match scan.end {
            FileEnd::Complete | FileEnd::PreallocatedTail { .. } | FileEnd::Leftover { .. } => {}
            FileEnd::Damaged(scan_error) => return Err(BlockFilesError::DamagedFile(scan_error)),
        }
        indexed_blocks.extend(scan.blocks);
    }
    Ok(indexed_blocks)
}

/// The scan of each file of `file_numbers`, in that order.
fn scan_files(directory: &BlockDirectory, file_numbers: &[BlockFileNumber]) -> Vec<FileScan> {
    let mut scans = Vec::with_capacity(file_numbers.len());
    for file_number in file_numbers {
        scans.push(directory.scan_one_file(*file_number));
    }
    scans
}

/// The position of `tip` in `chain_blocks`, which must be its height.
fn position_of_tip(chain_blocks: &[IndexedBlock], tip: ChainTip) -> Result<usize, BlockFilesError> {
    let Some(position) = chain_blocks
        .iter()
        .position(|block| block.block_hash == tip.block_hash)
    else {
        return Err(BlockFilesError::TipNotFound { tip });
    };
    let found_height = u32::try_from(position).map_err(|_| BlockFilesError::HeightOverflow)?;
    if found_height != tip.height {
        return Err(BlockFilesError::TipAtOtherHeight { tip, found_height });
    }
    Ok(position)
}

/// Checks the proof of work of every block of the files off the chain.
///
/// # Errors
///
/// [`BlockFilesError`]: a block unreadable, a header undecodable, or a proof of work
/// that fails.
pub fn check_off_chain_headers(
    directory: &BlockDirectory,
    plan: &ChainPlan,
    network: Network,
) -> Result<(), BlockFilesError> {
    let parameters = NetworkParameters::for_network(network);
    let mut reader = BlockReader::new(directory);
    for indexed_block in plan.off_chain_blocks() {
        let delivered = reader
            .read_block(indexed_block)
            .map_err(BlockFilesError::Delivery)?;
        let header = decode_header(delivered.bytes, indexed_block.block_hash)?;
        let block_hash = indexed_block.block_hash;
        check_proof_of_work_of_hash(block_hash, header.bits, parameters).map_err(|violation| {
            BlockFilesError::OffChainProofOfWork {
                block_hash,
                violation,
            }
        })?;
    }
    Ok(())
}

/// The header at the start of `block_bytes`.
///
/// # Errors
///
/// [`BlockFilesError::HeaderUndecodable`] when fewer than 80 bytes are there.
fn decode_header(
    block_bytes: &[u8],
    block_hash: BlockHash,
) -> Result<BlockHeader, BlockFilesError> {
    let mut reader = ByteReader::new(block_bytes);
    BlockHeader::decode(&mut reader).map_err(|decode_error| BlockFilesError::HeaderUndecodable {
        block_hash,
        decode_error,
    })
}

/// Reads the chain's blocks batch after batch, in chain order.
pub struct BatchReader<'directory, 'plan> {
    reader: BlockReader<'directory>,
    remaining: &'plan [IndexedBlock],
    next_height: u32,
    limits: BatchLimits,
}

impl fmt::Debug for BatchReader<'_, '_> {
    /// Without the blocks to come: a chain has a million.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BatchReader")
            .field("next_height", &self.next_height)
            .field("remaining", &self.remaining.len())
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl<'directory, 'plan> BatchReader<'directory, 'plan> {
    /// A reader of `blocks`, the first at `first_height`.
    #[must_use]
    pub fn new(
        directory: &'directory BlockDirectory,
        blocks: &'plan [IndexedBlock],
        first_height: u32,
        limits: BatchLimits,
    ) -> BatchReader<'directory, 'plan> {
        BatchReader {
            reader: BlockReader::new(directory),
            remaining: blocks,
            next_height: first_height,
            limits,
        }
    }

    /// The next batch, or `None` once every block was read.
    fn next_block_batch(&mut self) -> Option<Result<BlockBatch, BlockFilesError>> {
        if self.remaining.is_empty() {
            return None;
        }
        Some(self.read_one_batch())
    }

    fn read_one_batch(&mut self) -> Result<BlockBatch, BlockFilesError> {
        let mut batch = BlockBatch::starting_at(self.next_height);
        let mut batch_bytes = 0_usize;
        while let Some((indexed_block, rest)) = self.remaining.split_first() {
            let is_full =
                batch_bytes >= self.limits.target_bytes || batch.len() >= self.limits.max_blocks;
            // One block at the least, whatever the limits: the reader always goes on.
            if is_full && !batch.is_empty() {
                break;
            }
            let delivered = self
                .reader
                .read_block(indexed_block)
                .map_err(BlockFilesError::Delivery)?;
            batch_bytes = batch_bytes.saturating_add(delivered.bytes.len());
            batch
                .push(delivered.bytes.to_vec())
                .map_err(|decode_error| BlockFilesError::HeaderUndecodable {
                    block_hash: indexed_block.block_hash,
                    decode_error,
                })?;
            self.remaining = rest;
        }
        let block_count =
            u32::try_from(batch.len()).map_err(|_| BlockFilesError::HeightOverflow)?;
        self.next_height = batch
            .first_height()
            .checked_add(block_count)
            .ok_or(BlockFilesError::HeightOverflow)?;
        Ok(batch)
    }
}

impl BatchSource for BatchReader<'_, '_> {
    type Error = BlockFilesError;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, BlockFilesError>> {
        let batch = self.next_block_batch()?;
        Some(batch.map(ReceivedBatch::from))
    }
}
