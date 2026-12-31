// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The chunks the copies share: the times read back, refused and kept apart are those of a plain
//! vector of times.

use std::sync::Arc;

use bitcoin2050_primitives::{BlockHash, BlockHeader, MerkleRoot};

use super::{BlockTimes, BlockTimesGap, MEDIAN_TIME_SPAN_BLOCKS, TIMES_PER_CHUNK};
use crate::test_support::{SeededRandom, generated_segment};

/// The longest segment of the tests that build times segment by segment: long
/// enough to cross a chunk's edge in one segment, short enough to end in many.
const LONGEST_TEST_SEGMENT_BLOCKS: usize = 600;
/// A height far from the genesis block, where a chain of tests may start.
const MAINNET_LIKE_FIRST_HEIGHT: u32 = 899_990;

/// `count` pseudorandom block times of `seed`, in no order: miners' times go back as
/// well as forward.
fn random_times(seed: u64, count: usize) -> Vec<u32> {
    let mut random = SeededRandom::new(seed);
    let mut times = Vec::with_capacity(count);
    for _ in 0..count {
        let high_bits = random.next_u64() >> 32;
        times.push(u32::try_from(high_bits).unwrap());
    }
    times
}

/// Blocks reduced to their encoded header, one per time: all the times read of them.
fn header_only_blocks(times: &[u32]) -> Vec<Vec<u8>> {
    let mut blocks = Vec::with_capacity(times.len());
    for time in times {
        let header = BlockHeader {
            version: 1,
            previous_block_hash: BlockHash::default(),
            merkle_root: MerkleRoot::default(),
            time: *time,
            bits: 0,
            nonce: 0,
        };
        blocks.push(header.encode());
    }
    blocks
}

/// `times`, the first at `first_height`, built as the executors build them: each segment adds its
/// own to those before it. The lengths of the segments are drawn from `seed`.
fn times_built_segment_by_segment(seed: u64, first_height: u32, times: &[u32]) -> BlockTimes {
    let mut random = SeededRandom::new(seed);
    let mut built = BlockTimes::default();
    let mut next_position = 0;
    while next_position < times.len() {
        let remaining = times.len() - next_position;
        let length = random
            .between_one_and(LONGEST_TEST_SEGMENT_BLOCKS)
            .min(remaining);
        let blocks = header_only_blocks(&times[next_position..next_position + length]);
        let segment_first_height = first_height + u32::try_from(next_position).unwrap();
        let segment = generated_segment(segment_first_height, &blocks)
            .with_earlier_block_times(&built)
            .unwrap();
        built = segment.block_times();
        next_position += length;
    }
    built
}

/// The time at `height` in a plain vector of times.
fn flat_time_at(times: &[u32], first_height: u32, height: u32) -> Option<u32> {
    let offset = height.checked_sub(first_height)?;
    times.get(usize::try_from(offset).ok()?).copied()
}

/// The median time past, over a plain vector of times.
fn flat_median_time_past(times: &[u32], first_height: u32, height: u32) -> Option<i64> {
    let lowest_height = height.saturating_sub(MEDIAN_TIME_SPAN_BLOCKS - 1);
    let mut spanned_times = Vec::new();
    for spanned_height in lowest_height..=height {
        spanned_times.push(flat_time_at(times, first_height, spanned_height)?);
    }
    spanned_times.sort_unstable();
    let median = spanned_times.get(spanned_times.len() / 2)?;
    Some(i64::from(*median))
}

/// Whether `copy` holds every sealed chunk of `original` as the same allocation.
fn shares_every_sealed_chunk(original: &BlockTimes, copy: &BlockTimes) -> bool {
    if copy.sealed_chunks.len() < original.sealed_chunks.len() {
        return false;
    }
    let mut chunk_pairs = original.sealed_chunks.iter().zip(copy.sealed_chunks.iter());
    chunk_pairs.all(|(kept, shared)| Arc::ptr_eq(kept, shared))
}

/// Times pushed one by one are read back at every height, across the chunks' edges,
/// and a median spanning an edge is the median of its eleven times.
#[test]
fn passing_times_pushed_one_by_one_are_read_back_across_the_chunk_edges() {
    let first_height = 100;
    let times = random_times(1, 2 * TIMES_PER_CHUNK + 3);
    let mut block_times = BlockTimes::new(first_height, Vec::new());

    for time in &times {
        block_times.push(*time);
    }

    assert_eq!(block_times.len(), times.len());
    for (height, expected) in (first_height..).zip(&times) {
        assert_eq!(block_times.time_at(height), Some(*expected));
    }
    let height_across_edge = first_height + u32::try_from(TIMES_PER_CHUNK).unwrap() + 4;
    let expected_median = flat_median_time_past(&times, first_height, height_across_edge);
    assert!(expected_median.is_some());
    assert_eq!(
        block_times.median_time_past(height_across_edge),
        expected_median
    );
}

/// Times that end one block before a segment are refused with the exact gap, their
/// end counted over the sealed chunks and the open one.
#[test]
fn breaking_times_ending_before_the_segment_are_refused_with_their_end_across_chunks() {
    let first_height = 7;
    let time_count = 2 * TIMES_PER_CHUNK + 5;
    let block_times = BlockTimes::new(first_height, random_times(2, time_count));
    let times_end_height = first_height + u32::try_from(time_count).unwrap();
    let blocks = header_only_blocks(&[1_000]);
    let segment = generated_segment(times_end_height + 1, &blocks);

    let refused = segment.with_earlier_block_times(&block_times);

    assert_eq!(
        refused.err(),
        Some(BlockTimesGap {
            times_end_height,
            segment_first_height: times_end_height + 1,
        })
    );
    assert_eq!(block_times.check_adjoins(times_end_height), Ok(()));
}

/// Times pushed to the original after a copy, sealing a chunk, leave the copy as it
/// was; and times pushed to a copy leave the original as it was.
#[test]
fn neutral_times_pushed_after_a_copy_leave_the_other_copies_unchanged() {
    let times = random_times(3, TIMES_PER_CHUNK - 2);
    let as_copied = BlockTimes::new(0, times.clone());
    let mut original = as_copied.clone();
    let copy = original.clone();
    let mut pushing_copy = original.clone();

    for time in random_times(4, 10) {
        original.push(time);
    }
    pushing_copy.push(9);

    assert_eq!(copy, as_copied);
    assert_eq!(original.len(), TIMES_PER_CHUNK + 8);
    assert_eq!(pushing_copy.len(), TIMES_PER_CHUNK - 1);
    let first_pushed_height = u32::try_from(times.len()).unwrap();
    assert_eq!(copy.time_at(first_pushed_height), None);
    assert_eq!(pushing_copy.time_at(first_pushed_height), Some(9));
    assert_ne!(original.time_at(first_pushed_height), None);
}

/// Times given at once and the same times read from headers segment by segment are
/// the same times, and reading them back gives the times given.
#[test]
fn inverse_times_given_at_once_or_segment_by_segment_read_back_to_the_times_given() {
    let first_height = MAINNET_LIKE_FIRST_HEIGHT;
    let times = random_times(5, 3 * TIMES_PER_CHUNK + 17);
    let given_at_once = BlockTimes::new(first_height, times.clone());

    let built = times_built_segment_by_segment(6, first_height, &times);

    assert_eq!(built, given_at_once);
    let mut read_back = Vec::with_capacity(times.len());
    for height in (first_height..).take(times.len()) {
        read_back.push(built.time_at(height).unwrap());
    }
    assert_eq!(read_back, times);
}

/// A copy of the times and those of a segment share every sealed chunk, however long the chain: a
/// segment copies fewer times than a chunk. After 4,090 blocks, a segment of 16 seals a chunk.
#[test]
fn derived_a_segment_shares_every_earlier_chunk_and_owns_less_than_a_chunk() {
    for history_length in [10, 4_090, 1_000_000] {
        let history = BlockTimes::new(0, random_times(7, history_length));
        let job_copy = history.clone();
        let blocks = header_only_blocks(&random_times(8, 16));
        let segment = generated_segment(u32::try_from(history_length).unwrap(), &blocks)
            .with_earlier_block_times(&job_copy)
            .unwrap();

        let segment_times = segment.block_times();

        assert!(shares_every_sealed_chunk(&history, &job_copy));
        assert!(shares_every_sealed_chunk(&history, &segment_times));
        assert!(segment_times.open_chunk.len() < TIMES_PER_CHUNK);
        assert_eq!(segment_times.len(), history_length + blocks.len());
    }
}

/// Over a long pseudorandom chain built segment by segment, as the executors build it, every time
/// and every median is that of the plain vector: before the times, near the genesis block, far
/// from it, and past the end.
#[test]
fn derived_the_median_time_past_is_that_of_a_plain_vector_over_a_long_random_chain() {
    for (seed, first_height) in [(11, 0), (12, MAINNET_LIKE_FIRST_HEIGHT)] {
        let times = random_times(seed, 12 * TIMES_PER_CHUNK + 1_234);
        let built = times_built_segment_by_segment(seed + 100, first_height, &times);
        let end_height = first_height + u32::try_from(times.len()).unwrap();

        for height in first_height.saturating_sub(2)..=end_height + 1 {
            let expected_time = flat_time_at(&times, first_height, height);
            let expected_median = flat_median_time_past(&times, first_height, height);
            assert_eq!(built.time_at(height), expected_time, "time at {height}");
            assert_eq!(
                built.median_time_past(height),
                expected_median,
                "median at {height}"
            );
        }
    }
}

/// The lengths a chain goes back to in the tests: on each side of the edges of the chunks, and nothing left.
const LENGTHS_KEPT: [usize; 8] = [
    0,
    1,
    TIMES_PER_CHUNK - 1,
    TIMES_PER_CHUNK,
    TIMES_PER_CHUNK + 1,
    2 * TIMES_PER_CHUNK,
    2 * TIMES_PER_CHUNK + 2,
    2 * TIMES_PER_CHUNK + 3,
];

/// A chain that goes back, then forward on the same blocks, has the times of one that never moved.
#[test]
fn inverse_times_kept_below_a_height_then_pushed_again_are_those_there_were() {
    let first_height = MAINNET_LIKE_FIRST_HEIGHT;
    let times = random_times(9, 2 * TIMES_PER_CHUNK + 3);
    let whole = BlockTimes::new(first_height, times.clone());
    for kept_count in LENGTHS_KEPT {
        let mut gone_back = whole.clone();

        gone_back.keep_below(first_height + u32::try_from(kept_count).unwrap());

        let shorter = BlockTimes::new(first_height, times[..kept_count].to_vec());
        assert_eq!(gone_back, shorter, "{kept_count} kept");
        for time in &times[kept_count..] {
            gone_back.push(*time);
        }
        assert_eq!(gone_back, whole, "{kept_count} kept");
    }
}

#[test]
fn neutral_going_back_changes_no_other_copy_and_nothing_past_the_end() {
    let times = random_times(10, TIMES_PER_CHUNK + 7);
    let as_given = BlockTimes::new(0, times.clone());
    let kept_apart = as_given.clone();
    let mut gone_back = as_given.clone();

    gone_back.keep_below(u32::try_from(times.len()).unwrap());
    assert_eq!(gone_back, as_given);
    gone_back.keep_below(u32::MAX);
    assert_eq!(gone_back, as_given);
    gone_back.keep_below(3);

    assert_eq!(gone_back.len(), 3);
    assert_eq!(kept_apart, BlockTimes::new(0, times));
}

/// Below the first height known, nothing is left, and what comes next starts there.
#[test]
fn breaking_going_back_below_the_first_height_leaves_nothing() {
    let mut block_times = BlockTimes::new(500, random_times(11, TIMES_PER_CHUNK + 7));

    block_times.keep_below(400);

    assert!(block_times.is_empty());
    assert_eq!(block_times.time_at(500), None);
    assert_eq!(block_times.median_time_past(500), None);
    assert_eq!(block_times.check_adjoins(500), Ok(()));
}

/// A block taken back from a chain of a million copies fewer times than a chunk.
#[test]
fn derived_going_back_one_block_shares_every_chunk_but_the_last() {
    for history_length in [4_097, 1_000_000, 244 * TIMES_PER_CHUNK] {
        let history = BlockTimes::new(0, random_times(12, history_length));
        let mut gone_back = history.clone();

        gone_back.keep_below(u32::try_from(history_length - 1).unwrap());

        assert!(shares_every_sealed_chunk(&gone_back, &history));
        assert!(gone_back.open_chunk.len() < TIMES_PER_CHUNK);
        assert_eq!(gone_back.len(), history_length - 1);
    }
}
