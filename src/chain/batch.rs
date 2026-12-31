// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Batches of blocks: how many each holds, and who brings them.

use bitcoin2050_primitives::{BlockHash, BlockHeader, ByteReader, DecodeError};

use crate::check::DecodedBlocks;

/// A block named by its height and its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainTip {
    /// The block's height.
    pub height: u32,
    /// The block's hash.
    pub block_hash: BlockHash,
}

/// Consecutive blocks of a chain, in memory.
///
/// Each block enters with [`Self::push`], which computes its hash from its own header: a block
/// refused later is always named by its own hash, never by that of another block of the batch.
///
/// ```
/// use bitcoin2050_validation::chain::BlockBatch;
///
/// let mut batch = BlockBatch::starting_at(700_000);
/// let too_short_for_a_header = vec![0; 12];
///
/// assert!(batch.push(too_short_for_a_header).is_err());
/// assert!(batch.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockBatch {
    first_height: u32,
    blocks: Vec<Vec<u8>>,
    /// The header and the hash of each block: [`Self::push`] adds to the three lists, or to none.
    headers: Vec<BlockHeader>,
    block_hashes: Vec<BlockHash>,
}

impl BlockBatch {
    /// A batch without a block yet, whose first one will be at `first_height`.
    #[must_use]
    pub const fn starting_at(first_height: u32) -> BlockBatch {
        BlockBatch {
            first_height,
            blocks: Vec::new(),
            headers: Vec::new(),
            block_hashes: Vec::new(),
        }
    }

    /// Adds the next block, encoded, and gives its hash.
    ///
    /// Only its header is read: the validation judges the rest.
    ///
    /// # Errors
    ///
    /// The bytes are too few for a header: they are no block, and have no hash to be named by. The
    /// batch stays as it was.
    pub fn push(&mut self, block_bytes: Vec<u8>) -> Result<BlockHash, DecodeError> {
        let header = BlockHeader::decode(&mut ByteReader::new(&block_bytes))?;
        let block_hash = header.block_hash();
        self.blocks.push(block_bytes);
        self.headers.push(header);
        self.block_hashes.push(block_hash);
        Ok(block_hash)
    }

    /// Height of the first block.
    #[must_use]
    pub const fn first_height(&self) -> u32 {
        self.first_height
    }

    /// The blocks, encoded, in chain order.
    #[must_use]
    pub fn blocks(&self) -> &[Vec<u8>] {
        &self.blocks
    }

    /// The header of each block, in the same order: as many as there are blocks.
    #[must_use]
    pub fn headers(&self) -> &[BlockHeader] {
        &self.headers
    }

    /// The hash of each block, in the same order: as many as there are blocks.
    #[must_use]
    pub fn block_hashes(&self) -> &[BlockHash] {
        &self.block_hashes
    }

    /// How many blocks it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Whether it holds no block.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Splits the batch at `position`: the blocks from it on, as a batch of their own.
    pub(crate) fn split_off(&mut self, position: usize) -> BlockBatch {
        let kept_count = position.min(self.blocks.len());
        let kept_heights = u32::try_from(kept_count).unwrap_or(u32::MAX);
        BlockBatch {
            first_height: self.first_height.saturating_add(kept_heights),
            blocks: self.blocks.split_off(kept_count),
            headers: self.headers.split_off(kept_count),
            block_hashes: self.block_hashes.split_off(kept_count),
        }
    }
}

/// How many blocks a batch holds: blocks are added until either limit is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchLimits {
    /// Bytes of blocks after which a batch is closed.
    pub target_bytes: usize,
    /// Blocks after which a batch is closed, however small.
    pub max_blocks: usize,
}

/// A batch as its source hands it over: with its blocks decoded, if the source did it already. They
/// are then not decoded again.
#[derive(Debug)]
pub struct ReceivedBatch {
    /// The batch.
    pub batch: BlockBatch,
    /// Its blocks, decoded, in the order of the batch.
    pub decoded_blocks: Option<DecodedBlocks>,
}

impl ReceivedBatch {
    /// Splits the batch at `position`: the blocks from it on, as a batch of their own.
    pub(super) fn split_off(&mut self, position: usize) -> ReceivedBatch {
        let kept_count = position.min(self.batch.len());
        ReceivedBatch {
            batch: self.batch.split_off(kept_count),
            decoded_blocks: self
                .decoded_blocks
                .as_mut()
                .map(|decoded_blocks| decoded_blocks.split_off(kept_count)),
        }
    }
}

/// A batch whose blocks were not decoded.
impl From<BlockBatch> for ReceivedBatch {
    fn from(batch: BlockBatch) -> ReceivedBatch {
        ReceivedBatch {
            batch,
            decoded_blocks: None,
        }
    }
}

/// Ends the wait of a source in [`BatchSource::tend`]; called on the thread that validates.
pub type SourceWaker = Box<dyn Fn() + Send>;

/// Who brings the blocks of a chain, in consecutive batches: files, or peers.
/// [`ChainValidator::validate_every_batch_of`](super::ChainValidator::validate_every_batch_of) runs
/// it on a thread of its own, one batch ahead of the validation.
pub trait BatchSource: Send {
    /// Why it could not bring a batch.
    type Error: Send;

    /// The next batch, or `None` once every block was given.
    ///
    /// # Errors
    ///
    /// [`Self::Error`]: the source stops there.
    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, Self::Error>>;

    /// Whether the source has work to do while its next batch waits for the validation
    /// ([`Self::tend`]). By default none: it just waits.
    fn tends_while_waiting(&self) -> bool {
        false
    }

    /// Works for a short while, as the next batch waits for the validation: a source that listens to
    /// peers goes on taking their blocks. Called again and again, so it must wait a little itself
    /// when it has nothing to do. By default nothing.
    fn tend(&mut self) {}

    /// What the validation calls each time it starts a batch, for [`Self::tend`] to end at once and
    /// the source to go on with the next one. Without it, which is the default, the next batch comes
    /// late by what is left of that wait: up to 16 ms on a system whose clock ticks that slowly,
    /// however short the wait asked for.
    ///
    /// It is called once more when the validation stops before the source ends, a block refused for instance: called more
    /// often than [`Self::next_batch`] gave batches, a source that waits for a block to come has nobody to give it to, and
    /// ends. Without that, the refusal is told only once its next batch comes.
    ///
    /// The source may end by itself at the very moment of a call. It is kept until the validation is over: what the waker tells
    /// it, by a channel for instance, is told to somebody.
    fn waker(&self) -> Option<SourceWaker> {
        None
    }
}
