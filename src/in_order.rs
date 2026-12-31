// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Results that arrive in any order, given back in chain order, with no gap and no repeat.
//!
//! A result waits until every one before it is out. It is refused when it is too far ahead of the
//! next one: a slow block then never lets the memory grow while the blocks after it keep finishing.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

/// Why a result cannot enter the buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseError {
    /// The result's position was already released: it would be confirmed twice.
    AlreadyReleased {
        /// The position of the refused result.
        sequence: u64,
        /// The next position the buffer will release.
        next_sequence: u64,
    },
    /// A result for this position is already waiting.
    Duplicate {
        /// The position of the refused result.
        sequence: u64,
    },
    /// The result is too far ahead: accepting it would let the buffer grow past its
    /// window. The producer waits until the confirmation stage catches up.
    BeyondWindow {
        /// The position of the refused result.
        sequence: u64,
        /// The next position the buffer will release.
        next_sequence: u64,
        /// How many positions, from the next one, the buffer accepts.
        window: u64,
    },
}

impl std::fmt::Display for ReleaseError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReleaseError::AlreadyReleased {
                sequence,
                next_sequence,
            } => write!(
                formatter,
                "result {sequence} already released (next to release: {next_sequence})"
            ),
            ReleaseError::Duplicate { sequence } => {
                write!(formatter, "a result for {sequence} is already waiting")
            }
            ReleaseError::BeyondWindow {
                sequence,
                next_sequence,
                window,
            } => write!(
                formatter,
                "result {sequence} beyond the window of {window} from {next_sequence}"
            ),
        }
    }
}

impl std::error::Error for ReleaseError {}

/// Results waiting to be released in order of their position.
#[derive(Debug)]
pub(crate) struct InOrderRelease<Outcome> {
    next_sequence: u64,
    window: NonZeroU64,
    waiting: BTreeMap<u64, Outcome>,
}

impl<Outcome> InOrderRelease<Outcome> {
    /// An empty buffer whose first released position is `first_sequence`, accepting
    /// positions from `first_sequence` up to `first_sequence + window − 1`.
    pub(crate) fn new(first_sequence: u64, window: NonZeroU64) -> Self {
        Self {
            next_sequence: first_sequence,
            window,
            waiting: BTreeMap::new(),
        }
    }

    /// Keeps a result until every position before it has been released.
    ///
    /// # Errors
    ///
    /// [`ReleaseError::AlreadyReleased`] for a position already released,
    /// [`ReleaseError::Duplicate`] for a position already waiting, and
    /// [`ReleaseError::BeyondWindow`] for a position past the window. A refused
    /// result leaves the buffer unchanged.
    pub(crate) fn insert(&mut self, sequence: u64, outcome: Outcome) -> Result<(), ReleaseError> {
        if sequence < self.next_sequence {
            return Err(ReleaseError::AlreadyReleased {
                sequence,
                next_sequence: self.next_sequence,
            });
        }
        if !self.is_within_window(sequence) {
            return Err(ReleaseError::BeyondWindow {
                sequence,
                next_sequence: self.next_sequence,
                window: self.window.get(),
            });
        }
        if self.waiting.contains_key(&sequence) {
            return Err(ReleaseError::Duplicate { sequence });
        }
        self.waiting.insert(sequence, outcome);
        Ok(())
    }

    /// Releases the result at the next position, if it has arrived.
    pub(crate) fn release_next(&mut self) -> Option<(u64, Outcome)> {
        let released_sequence = self.next_sequence;
        let outcome = self.waiting.remove(&released_sequence)?;
        self.next_sequence = released_sequence.saturating_add(1);
        Some((released_sequence, outcome))
    }

    /// The result waiting for `sequence`.
    pub(crate) fn waiting_at(&self, sequence: u64) -> Option<&Outcome> {
        self.waiting.get(&sequence)
    }

    /// The result [`InOrderRelease::release_next`] would release.
    pub(crate) fn peek_next(&self) -> Option<&Outcome> {
        self.waiting.get(&self.next_sequence)
    }

    /// The next position the buffer will release.
    pub(crate) fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// How many results are waiting.
    #[cfg(test)]
    pub(crate) fn waiting_count(&self) -> usize {
        self.waiting.len()
    }

    /// Whether `sequence` lies in `[next_sequence, next_sequence + window)`. A window
    /// that would end past `u64::MAX` reaches to the end of the positions.
    fn is_within_window(&self, sequence: u64) -> bool {
        let distance_ahead = sequence.saturating_sub(self.next_sequence);
        distance_ahead < self.window.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_WINDOW: NonZeroU64 = NonZeroU64::new(16).unwrap();

    fn release_everything(buffer: &mut InOrderRelease<u64>) -> Vec<u64> {
        let mut released = Vec::new();
        while let Some((sequence, result)) = buffer.release_next() {
            assert_eq!(sequence, result, "a result is released at its own position");
            released.push(result);
        }
        released
    }

    /// A permutation of `0..count`, different for each seed, without a random-number
    /// dependency: Fisher-Yates driven by a 64-bit linear congruential generator.
    fn seeded_permutation(count: u64, seed: u64) -> Vec<u64> {
        const MULTIPLIER: u64 = 6_364_136_223_846_793_005;
        const INCREMENT: u64 = 1_442_695_040_888_963_407;
        let mut state = seed;
        let mut order: Vec<u64> = (0..count).collect();
        for upper in (1..order.len()).rev() {
            state = state.wrapping_mul(MULTIPLIER).wrapping_add(INCREMENT);
            let bound = u64::try_from(upper + 1).unwrap();
            let chosen = usize::try_from((state >> 33) % bound).unwrap();
            order.swap(upper, chosen);
        }
        order
    }

    #[test]
    fn passing_results_arriving_in_order_are_released_at_once() {
        let mut buffer = InOrderRelease::new(0, TEST_WINDOW);

        buffer.insert(0, 0).unwrap();
        assert_eq!(buffer.release_next(), Some((0, 0)));
        buffer.insert(1, 1).unwrap();
        assert_eq!(buffer.release_next(), Some((1, 1)));
        assert_eq!(buffer.next_sequence(), 2);
    }

    #[test]
    fn breaking_result_already_released_is_refused_with_the_next_position() {
        let mut buffer = InOrderRelease::new(0, TEST_WINDOW);
        buffer.insert(0, 0).unwrap();
        buffer.release_next();

        assert_eq!(
            buffer.insert(0, 0),
            Err(ReleaseError::AlreadyReleased {
                sequence: 0,
                next_sequence: 1
            })
        );
        assert_eq!(buffer.waiting_count(), 0);
    }

    #[test]
    fn breaking_duplicate_result_is_refused_and_the_first_one_kept() {
        let mut buffer = InOrderRelease::new(0, TEST_WINDOW);
        buffer.insert(3, 3).unwrap();

        assert_eq!(
            buffer.insert(3, 99),
            Err(ReleaseError::Duplicate { sequence: 3 })
        );
        for sequence in 0..3 {
            buffer.insert(sequence, sequence).unwrap();
        }
        assert_eq!(release_everything(&mut buffer), vec![0, 1, 2, 3]);
    }

    #[test]
    fn breaking_result_beyond_the_window_is_refused_so_memory_stays_bounded() {
        let mut buffer = InOrderRelease::new(10, TEST_WINDOW);

        assert_eq!(buffer.insert(25, 25), Ok(()));
        assert_eq!(
            buffer.insert(26, 26),
            Err(ReleaseError::BeyondWindow {
                sequence: 26,
                next_sequence: 10,
                window: TEST_WINDOW.get()
            })
        );
    }

    #[test]
    fn neutral_arrival_order_does_not_change_the_release_order() {
        let count = TEST_WINDOW.get();
        for seed in 0..64 {
            let mut buffer = InOrderRelease::new(0, TEST_WINDOW);
            for sequence in seeded_permutation(count, seed) {
                buffer.insert(sequence, sequence).unwrap();
            }

            let released = release_everything(&mut buffer);

            let expected: Vec<u64> = (0..count).collect();
            assert_eq!(released, expected, "seed {seed}");
        }
    }

    #[test]
    fn inverse_a_gap_holds_everything_back_until_it_is_filled() {
        let mut buffer = InOrderRelease::new(0, TEST_WINDOW);
        for sequence in 1..5 {
            buffer.insert(sequence, sequence).unwrap();
        }
        assert_eq!(buffer.release_next(), None);
        assert_eq!(buffer.waiting_count(), 4);

        buffer.insert(0, 0).unwrap();

        assert_eq!(release_everything(&mut buffer), vec![0, 1, 2, 3, 4]);
        assert_eq!(buffer.waiting_count(), 0);
    }

    #[test]
    fn derived_waiting_results_never_exceed_the_window() {
        let window_size = usize::try_from(TEST_WINDOW.get()).unwrap();
        for seed in 0..64 {
            let mut buffer = InOrderRelease::new(0, TEST_WINDOW);
            let mut pending = seeded_permutation(200, seed);
            let mut released = Vec::new();
            while !pending.is_empty() {
                pending.retain(|&sequence| buffer.insert(sequence, sequence).is_err());
                assert!(buffer.waiting_count() <= window_size, "seed {seed}");
                released.extend(release_everything(&mut buffer));
            }

            let expected: Vec<u64> = (0..200).collect();
            assert_eq!(released, expected, "seed {seed}");
        }
    }
}
