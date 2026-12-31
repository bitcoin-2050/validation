// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The times of the blocks of a chain, by height, and their median time past: what a relative lock
//! in time reads (BIP68).
//!
//! A lock may name a coin created anywhere in the chain, so every time is kept, not only the last
//! eleven. They are shared rather than copied: each segment receives the times of every block
//! before it, and copying them each time would cost the square of the length of the chain.

use std::fmt;
use std::sync::Arc;

/// Blocks whose times the median spans (BIP113).
const MEDIAN_TIME_SPAN_BLOCKS: u32 = 11;
/// Where a header's time sits in the block: after the version (4 bytes), the previous
/// hash and the Merkle root (32 bytes each).
const HEADER_TIME_OFFSET_BYTES: usize = 68;
const HEADER_TIME_BYTES: usize = 4;
/// Times per chunk: 16 KiB of times. A copy owns fewer times than this, however long the chain,
/// and shares the others.
const TIMES_PER_CHUNK: usize = 4_096;

/// The times of consecutive blocks, the first at `first_height`.
///
/// The times are cut into chunks from `first_height`. A full chunk is sealed: it never changes
/// again, and every copy shares it. A copy therefore copies the open chunk only. Every sealed
/// chunk holds exactly `TIMES_PER_CHUNK` times and the open one fewer: the same times are always
/// cut the same way, so that the derived equality compares the times themselves.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockTimes {
    first_height: u32,
    /// The full chunks, oldest first, shared by every copy.
    sealed_chunks: Arc<Vec<Arc<[u32]>>>,
    /// The times after the last full chunk, fewer than `TIMES_PER_CHUNK`.
    open_chunk: Vec<u32>,
}

/// Times that do not end where the segment starts: the gap would hide blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockTimesGap {
    /// The height after the last time given.
    pub times_end_height: u32,
    /// The segment's first height.
    pub segment_first_height: u32,
}

impl fmt::Display for BlockTimesGap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the block times end right before height {}, the segment starts at {}",
            self.times_end_height, self.segment_first_height
        )
    }
}

impl std::error::Error for BlockTimesGap {}

impl BlockTimes {
    /// The times of the blocks from `first_height` on, one per block, in chain order.
    #[must_use]
    pub fn new(first_height: u32, times: Vec<u32>) -> BlockTimes {
        let mut block_times = BlockTimes {
            first_height,
            sealed_chunks: Arc::default(),
            open_chunk: Vec::new(),
        };
        for time in times {
            block_times.push(time);
        }
        block_times
    }

    /// Appends the time of the block after the last one known. Copies made before keep
    /// the times they had.
    pub fn push(&mut self, time: u32) {
        self.open_chunk.push(time);
        if self.open_chunk.len() < TIMES_PER_CHUNK {
            return;
        }
        self.seal_open_chunk();
    }

    /// Moves the full open chunk to the sealed ones. When a copy shares the list of
    /// sealed chunks, the list is copied first: its pointers, never the times.
    fn seal_open_chunk(&mut self) {
        let next_open_chunk = Vec::with_capacity(TIMES_PER_CHUNK);
        let full_chunk = std::mem::replace(&mut self.open_chunk, next_open_chunk);
        Arc::make_mut(&mut self.sealed_chunks).push(Arc::from(full_chunk));
    }

    /// Keeps the times of the blocks below `end_height`: those above it left the chain. The chunks before stay
    /// shared; the one that ends there is copied, however long the chain.
    pub fn keep_below(&mut self, end_height: u32) {
        let kept_count = end_height.saturating_sub(self.first_height);
        let kept_count = usize::try_from(kept_count).unwrap_or(usize::MAX);
        if kept_count >= self.len() {
            return;
        }
        let sealed_count = kept_count / TIMES_PER_CHUNK;
        let open_count = kept_count % TIMES_PER_CHUNK;
        if let Some(reopened) = self.sealed_chunks.get(sealed_count) {
            self.open_chunk = reopened.iter().take(open_count).copied().collect();
            Arc::make_mut(&mut self.sealed_chunks).truncate(sealed_count);
        } else {
            self.open_chunk.truncate(open_count);
        }
    }

    /// The height after the last time known.
    fn end_height(&self) -> u32 {
        let count = u32::try_from(self.len()).unwrap_or(u32::MAX);
        self.first_height.saturating_add(count)
    }

    /// Whether these times end right before `segment_first_height`, or are empty.
    ///
    /// # Errors
    ///
    /// [`BlockTimesGap`] when blocks would be missing between them and the segment.
    pub fn check_adjoins(&self, segment_first_height: u32) -> Result<(), BlockTimesGap> {
        let is_adjoining = self.is_empty() || self.end_height() == segment_first_height;
        if is_adjoining {
            return Ok(());
        }
        Err(BlockTimesGap {
            times_end_height: self.end_height(),
            segment_first_height,
        })
    }

    /// How many block times are known.
    #[must_use]
    pub fn len(&self) -> usize {
        let sealed_times = self.sealed_chunks.len().saturating_mul(TIMES_PER_CHUNK);
        sealed_times.saturating_add(self.open_chunk.len())
    }

    /// Whether no block time is known.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The time of the block at `height`, if known.
    #[must_use]
    pub fn time_at(&self, height: u32) -> Option<u32> {
        let offset = height.checked_sub(self.first_height)?;
        let index = usize::try_from(offset).ok()?;
        let chunk_index = index / TIMES_PER_CHUNK;
        let index_in_chunk = index % TIMES_PER_CHUNK;
        if let Some(sealed_chunk) = self.sealed_chunks.get(chunk_index) {
            return sealed_chunk.get(index_in_chunk).copied();
        }
        if chunk_index == self.sealed_chunks.len() {
            return self.open_chunk.get(index_in_chunk).copied();
        }
        None
    }

    /// These times, then those read from the headers of `blocks`, the first at
    /// `first_height`; earlier times that do not adjoin it are left out. The times stop
    /// at the first block too short to hold a header: it fails its check anyway, and no
    /// block after it is ever verified. The earlier times are shared, not copied.
    #[must_use]
    pub(crate) fn followed_by_headers_of(
        &self,
        first_height: u32,
        blocks: &[Vec<u8>],
    ) -> BlockTimes {
        let mut combined = match self.check_adjoins(first_height) {
            Ok(()) if !self.is_empty() => self.clone(),
            Ok(()) | Err(_) => BlockTimes::new(first_height, Vec::new()),
        };
        for block_bytes in blocks {
            let Some(time) = header_time(block_bytes) else {
                break;
            };
            combined.push(time);
        }
        combined
    }

    /// The median time past at `height`: the median of the times from `height − 10` (or the
    /// genesis block) to `height`, or `None` if one of them is not known.
    #[must_use]
    pub fn median_time_past(&self, height: u32) -> Option<i64> {
        let lowest_height = height.saturating_sub(MEDIAN_TIME_SPAN_BLOCKS - 1);
        let mut times = Vec::with_capacity(usize::try_from(MEDIAN_TIME_SPAN_BLOCKS).ok()?);
        for spanned_height in lowest_height..=height {
            times.push(self.time_at(spanned_height)?);
        }
        times.sort_unstable();
        let median = times.get(times.len() / 2)?;
        Some(i64::from(*median))
    }
}

/// The time field of a block's header, read from its bytes.
fn header_time(block_bytes: &[u8]) -> Option<u32> {
    let end = HEADER_TIME_OFFSET_BYTES.checked_add(HEADER_TIME_BYTES)?;
    let time_bytes = block_bytes.get(HEADER_TIME_OFFSET_BYTES..end)?;
    let time_bytes: [u8; HEADER_TIME_BYTES] = time_bytes.try_into().ok()?;
    Some(u32::from_le_bytes(time_bytes))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::{Block, TransactionEncoding};

    use super::{BlockTimes, BlockTimesGap};
    use crate::test_support::generate_chain;

    #[test]
    fn passing_the_median_of_eleven_times_is_their_sixth_in_order() {
        let times = vec![10, 30, 20, 50, 40, 60, 110, 70, 90, 80, 100];
        let block_times = BlockTimes::new(500, times);

        assert_eq!(block_times.median_time_past(510), Some(60));
    }

    /// A time missing from the span makes the median unknown, never guessed.
    #[test]
    fn breaking_a_median_reaching_before_the_known_times_is_unknown() {
        let block_times = BlockTimes::new(500, vec![1_000; 11]);

        assert_eq!(block_times.median_time_past(509), None);
        assert_eq!(block_times.median_time_past(511), None);
        assert_eq!(block_times.median_time_past(510), Some(1_000));
    }

    /// Near the genesis block, there are fewer times to take the median of.
    #[test]
    fn neutral_near_the_genesis_block_fewer_times_make_the_median() {
        let block_times = BlockTimes::new(0, vec![5, 1, 3]);

        assert_eq!(block_times.median_time_past(0), Some(5));
        assert_eq!(block_times.median_time_past(2), Some(3));
    }

    /// The segment's own times are read from its headers, after the earlier times when
    /// they adjoin it; a gap is reported, and the earlier times then left out.
    #[test]
    fn inverse_the_times_of_a_segment_are_read_back_from_its_headers() {
        let chain = generate_chain(93, 16, 3, &[]);
        let earlier = BlockTimes::new(chain.first_height - 2, vec![7, 8]);
        let expected_times: Vec<u32> = chain
            .blocks
            .iter()
            .map(|bytes| Block::decode_exact(bytes).unwrap().header.time)
            .collect();

        let combined = earlier.followed_by_headers_of(chain.first_height, &chain.blocks);

        assert_eq!(combined.time_at(chain.first_height - 2), Some(7));
        for (offset, expected) in (0_u32..).zip(&expected_times) {
            assert_eq!(
                combined.time_at(chain.first_height + offset),
                Some(*expected)
            );
        }
        let distant = BlockTimes::new(chain.first_height - 20, vec![7]);
        assert_eq!(
            distant.check_adjoins(chain.first_height),
            Err(BlockTimesGap {
                times_end_height: chain.first_height - 19,
                segment_first_height: chain.first_height
            })
        );
        let without_distant = distant.followed_by_headers_of(chain.first_height, &chain.blocks);
        assert_eq!(without_distant.time_at(chain.first_height - 20), None);
    }

    /// A block too short for a header ends the times: nothing after it is invented.
    #[test]
    fn derived_the_times_stop_at_a_block_without_a_header() {
        let chain = generate_chain(94, 16, 2, &[]);
        let short_block = chain.blocks[0][..40].to_vec();
        let reencoded = Block::decode_exact(&chain.blocks[1])
            .unwrap()
            .encode(TransactionEncoding::WithWitness);
        let blocks = vec![short_block, reencoded];

        let times = BlockTimes::default().followed_by_headers_of(chain.first_height, &blocks);

        assert_eq!(times.time_at(chain.first_height), None);
        assert_eq!(times.time_at(chain.first_height + 1), None);
    }
}

#[cfg(test)]
mod shared_chunk_tests;
