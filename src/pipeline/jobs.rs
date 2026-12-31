// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The work the pipeline's threads do in any order: checking a block, and verifying a
//! slice of a connected block's inputs. Each job runs the same stage functions as
//! the sequential executor; only the thread and the moment differ.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use crate::block_times::BlockTimes;
use crate::check::{BlockPlace, CheckError, CheckedBlock, check_in_segment};
use crate::crew::HelpWanted;
use crate::job_queue::{JobPriority, JobQueue};
use crate::prepared_set::KeyPreparer;
use crate::segment::ChainSegment;
use crate::slices::{BlockSlice, HashesOfCutTransactions};
use crate::verify::{ConnectedBlock, InputVerifier, VerificationTally, VerifyError, verify_slice};

/// Checks run before verifications of the same block; a confirmed block is released
/// last, though always before any work on a later block.
const CHECK_STAGE_RANK: u8 = 0;
/// The thread that connects the blocks waits for its helpers: nothing goes before them.
const HELP_PRIORITY: JobPriority = JobPriority {
    block_position: 0,
    stage_rank: CHECK_STAGE_RANK,
    slice_index: 0,
};
const VERIFY_STAGE_RANK: u8 = 1;
const RELEASE_STAGE_RANK: u8 = 2;

/// One unit of unordered work.
pub(crate) enum Job {
    /// Run the check stage on a block.
    Check { position: usize, place: BlockPlace },
    /// Verify some inputs of a connected block.
    Verify {
        position: usize,
        slice_index: usize,
        block: Arc<ConnectedBlock>,
        slice: BlockSlice,
        shared_hashes: Arc<HashesOfCutTransactions>,
    },
    /// Free a confirmed block: no result is expected.
    Release {
        position: usize,
        block: Arc<ConnectedBlock>,
    },
    /// Help the thread that connects the blocks ([`crate::Crew`]): no result is expected, the
    /// tasks hand in their own.
    Help(Arc<dyn HelpWanted>),
}

impl Job {
    pub(crate) fn priority(&self) -> JobPriority {
        match self {
            Job::Check { position, .. } => JobPriority {
                block_position: *position,
                stage_rank: CHECK_STAGE_RANK,
                slice_index: 0,
            },
            Job::Verify {
                position,
                slice_index,
                ..
            } => JobPriority {
                block_position: *position,
                stage_rank: VERIFY_STAGE_RANK,
                slice_index: *slice_index,
            },
            Job::Release { position, .. } => JobPriority {
                block_position: *position,
                stage_rank: RELEASE_STAGE_RANK,
                slice_index: 0,
            },
            Job::Help(_) => HELP_PRIORITY,
        }
    }

    fn block_position(&self) -> usize {
        self.priority().block_position
    }
}

/// What a thread sends back to the ordered stage after a job.
pub(crate) enum Report {
    /// Boxed: a checked block is much larger than the other reports.
    Checked {
        position: usize,
        result: Result<Box<CheckedBlock>, CheckError>,
        busy: Duration,
    },
    Verified {
        position: usize,
        result: Result<VerificationTally, VerifyError>,
        busy: Duration,
    },
    /// The job panicked: the execution stops without a verdict.
    Panicked { position: usize },
    /// The block to check is not in the segment: an internal fault, never a verdict.
    MissingBlock { position: usize },
}

/// What every job reads: the blocks, the verifier, the salt of the set's keys, and the
/// times of the chain's blocks.
pub(crate) struct JobContext<'run> {
    pub(crate) segment: ChainSegment<'run>,
    pub(crate) verifier: &'run dyn InputVerifier,
    pub(crate) key_preparer: Option<KeyPreparer>,
    pub(crate) block_times: Arc<BlockTimes>,
}

/// Runs one job; a release has nothing to report. A panic is caught and reported, so
/// that the ordered stage stops with an error instead of waiting forever for a result
/// that will never come. Nothing a panicking job touched is read afterwards: its result
/// is discarded and the execution ends, which is why asserting unwind safety is sound.
pub(crate) fn execute_job(job: Job, context: &JobContext<'_>) -> Option<Report> {
    let position = job.block_position();
    let run = AssertUnwindSafe(|| run_job(job, context));
    match catch_unwind(run) {
        Ok(report) => report,
        Err(_panic_payload) => Some(Report::Panicked { position }),
    }
}

/// The job itself. The block it verifies is released before the report is sent, so
/// that the ordered stage holds the last reference once every slice is reported.
fn run_job(job: Job, context: &JobContext<'_>) -> Option<Report> {
    let started = Instant::now();
    match job {
        Job::Check { position, place } => {
            let Some(block_bytes) = context.segment.block_bytes(position) else {
                return Some(Report::MissingBlock { position });
            };
            let mut result = check_in_segment(
                &context.segment,
                place,
                position,
                block_bytes,
                context.key_preparer.as_ref(),
            );
            if let Ok(checked) = &mut result {
                checked.attach_block_times(Arc::clone(&context.block_times));
            }
            Some(Report::Checked {
                position,
                result: result.map(Box::new),
                busy: started.elapsed(),
            })
        }
        Job::Verify {
            position,
            block,
            slice,
            shared_hashes,
            ..
        } => {
            let result = verify_slice(&block, &slice, &shared_hashes, context.verifier);
            drop(block);
            Some(Report::Verified {
                position,
                result,
                busy: started.elapsed(),
            })
        }
        Job::Release { block, .. } => {
            drop(block);
            None
        }
        Job::Help(work) => {
            work.help();
            None
        }
    }
}

/// A worker thread: takes jobs until the queue is closed and empty.
pub(crate) fn run_worker(
    queue: &JobQueue<Job>,
    context: &JobContext<'_>,
    reports: &Sender<Report>,
) {
    while let Some(job) = queue.pop_blocking() {
        let Some(report) = execute_job(job, context) else {
            continue;
        };
        let unheard_report = reports.send(report).err();
        // Once it has its verdict the ordered stage no longer listens: what is left in
        // the queue are releases, which report nothing, so an unheard report is dropped.
        drop(unheard_report);
    }
}

/// Whether a job is still worth doing once the verdict is known: freeing memory is.
pub(crate) fn is_worth_doing_after_the_verdict(job: &Job) -> bool {
    match job {
        Job::Release { .. } => true,
        Job::Check { .. } | Job::Verify { .. } | Job::Help(_) => false,
    }
}
