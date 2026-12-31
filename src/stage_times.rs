// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Where the time of an execution goes.

use std::time::Duration;

use crate::execution_error::{ExecutionError, OrderedCount};

/// Where the time of an execution went, stage by stage. With several threads, the check
/// and verify times add up the busy time of every thread.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StageTimes {
    /// Decoding and context-free rules.
    pub check: Duration,
    /// Applying blocks to the set (ordered).
    pub connect: Duration,
    /// Amount rules and the input verifier.
    pub verify: Duration,
    /// Block-level rules, confirmation and roll-back (ordered).
    pub confirm: Duration,
    /// Confirmed blocks freed by the ordered thread while it had nothing else to do.
    pub freeing: Duration,
    /// Time the ordered thread spent on unordered jobs (check, verify, release) while it
    /// had no ordered work; already counted in the check and verify times.
    pub ordered_thread_helping: Duration,
    /// Time the ordered thread waited for the other threads.
    pub ordered_thread_waiting: Duration,
}

/// A stage whose time [`StageTimes`] adds up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimedStage {
    /// [`StageTimes::check`].
    Check,
    /// [`StageTimes::connect`].
    Connect,
    /// [`StageTimes::verify`].
    Verify,
    /// [`StageTimes::confirm`].
    Confirm,
    /// [`StageTimes::freeing`].
    Freeing,
    /// [`StageTimes::ordered_thread_helping`].
    OrderedThreadHelping,
    /// [`StageTimes::ordered_thread_waiting`].
    OrderedThreadWaiting,
}

impl StageTimes {
    /// Adds `elapsed` to the time of `stage`.
    ///
    /// # Errors
    ///
    /// [`ExecutionError::CountOutOfRange`] past the largest [`Duration`]: never in practice, but
    /// the ordered thread never panics.
    pub(crate) fn add(
        &mut self,
        stage: TimedStage,
        elapsed: Duration,
    ) -> Result<(), ExecutionError> {
        let total = match stage {
            TimedStage::Check => &mut self.check,
            TimedStage::Connect => &mut self.connect,
            TimedStage::Verify => &mut self.verify,
            TimedStage::Confirm => &mut self.confirm,
            TimedStage::Freeing => &mut self.freeing,
            TimedStage::OrderedThreadHelping => &mut self.ordered_thread_helping,
            TimedStage::OrderedThreadWaiting => &mut self.ordered_thread_waiting,
        };
        *total = total
            .checked_add(elapsed)
            .ok_or(ExecutionError::CountOutOfRange {
                count: OrderedCount::StageTime(stage),
            })?;
        Ok(())
    }

    /// These times and those of `other`, stage by stage; a sum past the largest duration
    /// saturates (statistics only).
    #[must_use]
    pub fn plus(self, other: StageTimes) -> StageTimes {
        StageTimes {
            check: self.check.saturating_add(other.check),
            connect: self.connect.saturating_add(other.connect),
            verify: self.verify.saturating_add(other.verify),
            confirm: self.confirm.saturating_add(other.confirm),
            freeing: self.freeing.saturating_add(other.freeing),
            ordered_thread_helping: self
                .ordered_thread_helping
                .saturating_add(other.ordered_thread_helping),
            ordered_thread_waiting: self
                .ordered_thread_waiting
                .saturating_add(other.ordered_thread_waiting),
        }
    }

    /// What these times added to `earlier`, an earlier reading of the same totals.
    #[must_use]
    pub fn since(self, earlier: StageTimes) -> StageTimes {
        StageTimes {
            check: self.check.saturating_sub(earlier.check),
            connect: self.connect.saturating_sub(earlier.connect),
            verify: self.verify.saturating_sub(earlier.verify),
            confirm: self.confirm.saturating_sub(earlier.confirm),
            freeing: self.freeing.saturating_sub(earlier.freeing),
            ordered_thread_helping: self
                .ordered_thread_helping
                .saturating_sub(earlier.ordered_thread_helping),
            ordered_thread_waiting: self
                .ordered_thread_waiting
                .saturating_sub(earlier.ordered_thread_waiting),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{StageTimes, TimedStage};
    use crate::execution_error::{ExecutionError, OrderedCount};

    const STAGES: [TimedStage; 7] = [
        TimedStage::Check,
        TimedStage::Connect,
        TimedStage::Verify,
        TimedStage::Confirm,
        TimedStage::Freeing,
        TimedStage::OrderedThreadHelping,
        TimedStage::OrderedThreadWaiting,
    ];

    fn seconds(count: u64) -> Duration {
        Duration::from_secs(count)
    }

    /// A time of its own for each stage: `first`, then one second more each.
    fn times_from(first: u64) -> StageTimes {
        let mut times = StageTimes::default();
        for (stage, count) in STAGES.into_iter().zip(first..) {
            times.add(stage, seconds(count)).unwrap();
        }
        times
    }

    #[test]
    fn passing_each_time_goes_to_its_own_stage() {
        let expected = StageTimes {
            check: seconds(1),
            connect: seconds(2),
            verify: seconds(3),
            confirm: seconds(4),
            freeing: seconds(5),
            ordered_thread_helping: seconds(6),
            ordered_thread_waiting: seconds(7),
        };

        assert_eq!(times_from(1), expected);
    }

    /// Past the largest duration, the stage is named, and its time stays.
    #[test]
    fn breaking_a_time_too_large_to_be_counted_is_refused_and_changes_nothing() {
        let mut times = StageTimes::default();
        times.add(TimedStage::Verify, Duration::MAX).unwrap();
        let before = times;

        let refused = times.add(TimedStage::Verify, seconds(1));

        let count = OrderedCount::StageTime(TimedStage::Verify);
        assert_eq!(refused, Err(ExecutionError::CountOutOfRange { count }));
        assert_eq!(times, before);
    }

    #[test]
    fn neutral_no_time_added_changes_nothing() {
        let times = times_from(1);

        assert_eq!(times.plus(StageTimes::default()), times);
        assert_eq!(times.since(StageTimes::default()), times);
    }

    #[test]
    fn inverse_the_times_since_a_reading_are_those_added_after_it() {
        let earlier = times_from(10);
        let added = times_from(1);

        assert_eq!(earlier.plus(added).since(earlier), added);
    }

    /// Two readings added stage by stage are the reading of both.
    #[test]
    fn derived_two_readings_add_up_stage_by_stage() {
        let mut both = times_from(10);
        for (stage, count) in STAGES.into_iter().zip(1..) {
            both.add(stage, seconds(count)).unwrap();
        }

        assert_eq!(times_from(10).plus(times_from(1)), both);
    }
}
