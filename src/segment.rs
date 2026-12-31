// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The blocks to validate, and what is already known of them.

use bitcoin2050_consensus::Network;

use crate::block_times::{BlockTimes, BlockTimesGap};
use crate::check::{BlockPlace, DecodedBlocks, HeaderCheck, ReceiptChecks};
use crate::execution_error::ExecutionError;

/// Encoded blocks that follow one another in a chain, the first at `first_height`.
#[derive(Debug, Clone, Copy)]
pub struct ChainSegment<'blocks> {
    network: Network,
    header_check: HeaderCheck,
    receipt_checks: ReceiptChecks,
    first_height: u32,
    blocks: &'blocks [Vec<u8>],
    earlier_block_times: Option<&'blocks BlockTimes>,
    decoded_blocks: Option<&'blocks DecodedBlocks>,
}

impl<'blocks> ChainSegment<'blocks> {
    /// The blocks `blocks` of `network`, in chain order, the first one at `first_height`; the
    /// proof of work of each header is checked.
    #[must_use]
    pub fn new(
        network: Network,
        first_height: u32,
        blocks: &'blocks [Vec<u8>],
    ) -> ChainSegment<'blocks> {
        ChainSegment {
            network,
            header_check: HeaderCheck::ProofOfWork,
            receipt_checks: ReceiptChecks::None,
            first_height,
            blocks,
            earlier_block_times: None,
            decoded_blocks: None,
        }
    }

    /// The same segment, with the times of the blocks right before it, which BIP68's
    /// time-based locks read. Without them, a time lock on a coin created before the
    /// segment stops the execution with [`ExecutionError::BlockTimeUnknown`].
    ///
    /// # Errors
    ///
    /// [`BlockTimesGap`]: the times do not end right before the segment.
    pub fn with_earlier_block_times(
        self,
        earlier_block_times: &'blocks BlockTimes,
    ) -> Result<ChainSegment<'blocks>, BlockTimesGap> {
        earlier_block_times.check_adjoins(self.first_height)?;
        Ok(ChainSegment {
            earlier_block_times: Some(earlier_block_times),
            ..self
        })
    }

    /// The same segment, whose headers were **validated before**: their proof of work is not checked
    /// again.
    #[must_use]
    pub fn with_validated_headers(self) -> ChainSegment<'blocks> {
        ChainSegment {
            header_check: HeaderCheck::AlreadyValidated,
            ..self
        }
    }

    /// The network whose rules the blocks follow.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// The place of the block at `position`.
    pub(crate) fn place_of(&self, position: usize) -> Result<BlockPlace, ExecutionError> {
        Ok(BlockPlace {
            network: self.network,
            height: self.height_of(position)?,
            header_check: self.header_check,
        })
    }

    /// The same segment, whose blocks passed `receipt_checks` when they were received: those are
    /// not computed again.
    #[must_use]
    pub fn with_receipt_checks(self, receipt_checks: ReceiptChecks) -> ChainSegment<'blocks> {
        ChainSegment {
            receipt_checks,
            ..self
        }
    }

    /// The same segment, whose blocks were decoded when they were received: each is taken from
    /// `decoded_blocks`, in the order of the segment, instead of being decoded again. Those of
    /// another number of blocks are not taken.
    #[must_use]
    pub fn with_decoded_blocks(
        self,
        decoded_blocks: &'blocks DecodedBlocks,
    ) -> ChainSegment<'blocks> {
        if decoded_blocks.len() != self.blocks.len() {
            return self;
        }
        ChainSegment {
            decoded_blocks: Some(decoded_blocks),
            ..self
        }
    }

    /// The blocks decoded on receipt, if the segment carries them.
    #[must_use]
    pub fn decoded_blocks(&self) -> Option<&'blocks DecodedBlocks> {
        self.decoded_blocks
    }

    /// What the blocks passed on receipt: [`ReceiptChecks::None`] unless the segment was
    /// built with [`ChainSegment::with_receipt_checks`].
    #[must_use]
    pub fn receipt_checks(&self) -> ReceiptChecks {
        self.receipt_checks
    }

    /// The times of the blocks before the segment, then of its own, read from their headers. The
    /// earlier times are shared, not copied.
    #[must_use]
    pub fn block_times(&self) -> BlockTimes {
        let no_earlier_times = BlockTimes::default();
        let earlier = self.earlier_block_times.unwrap_or(&no_earlier_times);
        earlier.followed_by_headers_of(self.first_height, self.blocks)
    }

    /// Number of blocks.
    #[must_use]
    pub fn block_count(&self) -> usize {
        self.blocks.len()
    }

    /// The encoded block at `position`, if there is one.
    #[must_use]
    pub fn block_bytes(&self, position: usize) -> Option<&'blocks [u8]> {
        self.blocks.get(position).map(Vec::as_slice)
    }

    /// The height of the block at `position`.
    ///
    /// # Errors
    ///
    /// [`ExecutionError::HeightOverflow`] past the largest height.
    pub fn height_of(&self, position: usize) -> Result<u32, ExecutionError> {
        let offset =
            u32::try_from(position).map_err(|_| ExecutionError::HeightOverflow { position })?;
        self.first_height
            .checked_add(offset)
            .ok_or(ExecutionError::HeightOverflow { position })
    }
}
