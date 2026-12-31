// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Many threads: blocks are checked and verified in any order, connected and confirmed in chain
//! order by the thread that called.
//!
//! - **check** (any order, any thread): the block alone;
//! - **connect** (chain order, calling thread): the coins it spends leave the set, those it creates
//!   enter it. A set may take the blocks that are ready together, and share the work with the other
//!   threads ([`OrderedSet::connect_together`]);
//! - **verify** (any order, any thread, several to a block): the amounts and the scripts;
//! - **confirm** (chain order, calling thread): the rules on the whole block, then it is final. At
//!   the first failure in chain order, everything connected from it on is disconnected.
//!
//! The stages are the functions of the executor on one thread: the pipeline changes when and where
//! they run, never what they compute. Validating out of order and confirming in order is an idea of
//! libbitcoin's.
//!
//! When it has nothing to connect or confirm, the calling thread works with the others
//! ([`OrderedThreadRole`]): the number of threads is that of the threads that work, this one
//! included.

#[cfg(test)]
mod dear_block_tests;
mod jobs;
mod ordered_stage;

pub(crate) use jobs::Job;

use std::num::NonZeroUsize;
use std::sync::mpsc::Sender;
use std::sync::{Arc, mpsc};
use std::thread::{self, Scope, ScopedJoinHandle};

use bitcoin2050_utxo_store::start_up_to;

use crate::connect::OrderedSet;
use crate::execution_error::ExecutionError;
use crate::job_queue::JobQueue;
use crate::outcome::{ExecutionReport, StoppedExecution, UndoRetention};
use crate::segment::ChainSegment;
use crate::verify::InputVerifier;
use jobs::{JobContext, Report, is_worth_doing_after_the_verdict, run_worker};
use ordered_stage::{OrderedStage, SleepingWorkers};

/// Blocks in flight past the last confirmed one, by default: enough for eight threads
/// to always find work while a slow block is verified.
const DEFAULT_WINDOW_BLOCK_COUNT: usize = 64;
/// Transactions per verification slice, at most, by default.
const DEFAULT_SLICE_TRANSACTION_COUNT: usize = 256;
/// Bytes of the inputs of a verification slice, by default: about a hundred signatures, so
/// that a full block is cut into some tens of slices, and a slice takes a few milliseconds.
const DEFAULT_SLICE_INPUT_BYTES: usize = 16 * 1_024;
// A zero would fail to compile here, rather than become one in `non_zero`.
const _: () = assert!(
    DEFAULT_WINDOW_BLOCK_COUNT > 0
        && DEFAULT_SLICE_TRANSACTION_COUNT > 0
        && DEFAULT_SLICE_INPUT_BYTES > 0
);

/// Blocks in flight past the last confirmed one, by default: 64, as the options take it.
pub const DEFAULT_WINDOW_BLOCKS: NonZeroUsize = non_zero(DEFAULT_WINDOW_BLOCK_COUNT);
/// Transactions per verification slice, by default: 256, as the options take it.
pub const DEFAULT_VERIFY_SLICE_TRANSACTIONS: NonZeroUsize =
    non_zero(DEFAULT_SLICE_TRANSACTION_COUNT);

/// Bytes of the inputs of a verification slice, by default: 16 KiB, as the options take it.
pub const DEFAULT_VERIFY_SLICE_INPUT_BYTES: NonZeroUsize = non_zero(DEFAULT_SLICE_INPUT_BYTES);

/// Worker threads a pipeline may ask for: far more than any machine has cores, and few enough for
/// the system to survive a wrong number.
pub const LARGEST_WORKER_COUNT: usize = 1_024;

/// A non-zero constant. The assertion above makes the fallback unreachable.
const fn non_zero(value: usize) -> NonZeroUsize {
    match NonZeroUsize::new(value) {
        Some(non_zero_value) => non_zero_value,
        None => NonZeroUsize::MIN,
    }
}

/// What the calling thread does besides the ordered stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderedThreadRole {
    /// The ordered stages only, and freeing confirmed blocks while it would wait: the
    /// workers do every unordered job.
    OrderedStagesOnly,
    /// Also any other job whenever it has nothing to connect or confirm. A verifier must then
    /// never wait for the verification of another block: the thread it would hold is the one that
    /// connects blocks.
    HelpsWhenIdle,
}

/// How the pipeline runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipelineOptions {
    /// Threads for the unordered stages, besides the calling thread, which runs the
    /// ordered stages. With none, the calling thread runs everything.
    pub worker_count: usize,
    /// Blocks handed out past the last confirmed one, at most. With the confirmed blocks that wait
    /// to be freed, up to another window, it bounds the blocks held in memory.
    pub window_blocks: NonZeroUsize,
    /// Transactions per verification job, at most.
    pub verify_slice_transactions: NonZeroUsize,
    /// Bytes of the inputs of a verification job, reached or not.
    pub verify_slice_input_bytes: NonZeroUsize,
    /// What the calling thread does when it has no ordered work.
    pub ordered_thread_role: OrderedThreadRole,
}

impl PipelineOptions {
    /// `thread_count` threads in all: the calling thread and `thread_count − 1` workers,
    /// with the default window and slices, the calling thread helping when idle.
    #[must_use]
    pub fn with_threads(thread_count: NonZeroUsize) -> PipelineOptions {
        PipelineOptions {
            worker_count: thread_count.get() - 1,
            window_blocks: DEFAULT_WINDOW_BLOCKS,
            verify_slice_transactions: DEFAULT_VERIFY_SLICE_TRANSACTIONS,
            verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
            ordered_thread_role: OrderedThreadRole::HelpsWhenIdle,
        }
    }

    /// Threads in all, the calling one included.
    #[must_use]
    pub fn thread_count(&self) -> usize {
        self.worker_count + 1
    }

    /// Refuses more workers than [`LARGEST_WORKER_COUNT`].
    pub(crate) fn check_worker_count(&self) -> Result<(), ExecutionError> {
        if self.worker_count > LARGEST_WORKER_COUNT {
            return Err(ExecutionError::TooManyWorkers {
                worker_count: self.worker_count,
            });
        }
        Ok(())
    }
}

/// Closes the job queue when dropped, however the calling thread ends, a panic included: the
/// workers then finish the jobs still worth doing and stop, and `thread::scope` hands the panic to
/// the caller instead of waiting forever for them.
struct QueueCloser<'queue> {
    queue: &'queue JobQueue<Job>,
}

impl Drop for QueueCloser<'_> {
    fn drop(&mut self) {
        self.queue.close_keeping(is_worth_doing_after_the_verdict);
    }
}

/// The transactions whose scripts are left to verify, for a caller whose verifier remembers those
/// that passed before: what the other threads are woken for
/// ([`ChainValidator::validate_batch_on_this_thread_while_cheap`](crate::chain::ChainValidator::validate_batch_on_this_thread_while_cheap)).
/// It changes the speed alone, never a verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptsLeftToVerify {
    transaction_positions: Vec<usize>,
}

impl ScriptsLeftToVerify {
    /// Those of the first block of a batch, at `transaction_positions` in that block. Every
    /// transaction of the blocks after it counts as left.
    #[must_use]
    pub fn of_first_block(transaction_positions: Vec<usize>) -> ScriptsLeftToVerify {
        ScriptsLeftToVerify {
            transaction_positions,
        }
    }

    /// Those of the block at `block_position` in the batch; `None` when all of them are.
    pub(crate) fn of_block(&self, block_position: usize) -> Option<&[usize]> {
        (block_position == 0).then_some(self.transaction_positions.as_slice())
    }
}

/// When the worker threads of a pipeline start.
#[derive(Debug, Clone, Copy)]
pub(crate) enum WorkerStart<'batch> {
    /// With the pipeline.
    AtOnce,
    /// At the first block whose scripts left to verify are worth them; never, when none is.
    AtADearBlock(&'batch ScriptsLeftToVerify),
}

/// Starts worker threads.
pub(crate) trait StartWorkers {
    /// Starts `wanted` of them, or as many as the system gives, and says how many.
    fn start(&mut self, wanted: usize) -> usize;
}

/// The worker threads of one pipeline: started once, at the beginning or later, and joined at the
/// end.
struct WorkerThreads<'scope, 'env> {
    scope: &'scope Scope<'scope, 'env>,
    queue: &'env JobQueue<Job>,
    context: &'env JobContext<'env>,
    /// Given to every worker, then dropped: only the workers send, and once they are all gone,
    /// waiting is pointless.
    report_sender: Option<Sender<Report>>,
    handles: Vec<ScopedJoinHandle<'scope, ()>>,
}

impl StartWorkers for WorkerThreads<'_, '_> {
    fn start(&mut self, wanted: usize) -> usize {
        let Some(report_sender) = self.report_sender.take() else {
            return 0;
        };
        let (scope, queue, context) = (self.scope, self.queue, self.context);
        let started = start_up_to(wanted, || {
            let worker_reports = report_sender.clone();
            thread::Builder::new().spawn_scoped(scope, move || {
                run_worker(queue, context, &worker_reports);
            })
        });
        let started_count = started.len();
        self.handles.extend(started);
        started_count
    }
}

impl WorkerThreads<'_, '_> {
    /// Waits for every worker, and says whether none of them panicked.
    fn join_all(self) -> bool {
        drop(self.report_sender);
        let mut have_ended_cleanly = true;
        for worker in self.handles {
            have_ended_cleanly &= worker.join().is_ok();
        }
        have_ended_cleanly
    }
}

/// Validates `segment` on `store` with the pipeline. The verdict and the final set are
/// those of [`crate::validate_sequentially`] on the same input.
///
/// # Errors
///
/// An internal fault (store, a thread's panic, broken ordering); invalid blocks are a
/// verdict, in the outcome.
pub fn validate_in_pipeline<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    segment: &ChainSegment<'_>,
    verifier: &dyn InputVerifier,
    options: PipelineOptions,
    retention: UndoRetention,
) -> Result<ExecutionReport, ExecutionError> {
    let run = PipelineRun {
        options,
        retention,
        worker_start: WorkerStart::AtOnce,
    };
    validate_in_pipeline_run(store, segment, verifier, run).map_err(|stopped| stopped.fault)
}

/// How one pipeline runs, and when its workers start.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PipelineRun<'batch> {
    pub(crate) options: PipelineOptions,
    pub(crate) retention: UndoRetention,
    pub(crate) worker_start: WorkerStart<'batch>,
}

/// [`validate_in_pipeline`], the workers started when `run` says; an internal fault comes with what was confirmed
/// before it.
pub(crate) fn validate_in_pipeline_run<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    segment: &ChainSegment<'_>,
    verifier: &dyn InputVerifier,
    run: PipelineRun<'_>,
) -> Result<ExecutionReport, Box<StoppedExecution>> {
    let PipelineRun {
        options,
        retention,
        worker_start,
    } = run;
    options.check_worker_count()?;
    let context = JobContext {
        segment: *segment,
        verifier,
        key_preparer: store.key_preparer(),
        block_times: Arc::new(segment.block_times()),
    };
    let queue = JobQueue::new();
    let (report_sender, report_receiver) = mpsc::channel();
    thread::scope(|scope| {
        let mut workers = WorkerThreads {
            scope,
            queue: &queue,
            context: &context,
            report_sender: Some(report_sender),
            handles: Vec::new(),
        };
        let (awake_count, sleeping_workers) = match worker_start {
            WorkerStart::AtOnce => (workers.start(options.worker_count), None),
            WorkerStart::AtADearBlock(scripts_left) => {
                let sleeping_workers = SleepingWorkers {
                    starter: &mut workers,
                    worker_count: options.worker_count,
                    scripts_left,
                };
                (0, Some(sleeping_workers))
            }
        };
        let options = PipelineOptions {
            worker_count: awake_count,
            ..options
        };
        let queue_closer = QueueCloser { queue: &queue };
        let ordered_stage = OrderedStage::new(store, &context, &queue, options, retention)
            .with_sleeping_workers(sleeping_workers);
        let verdict = ordered_stage.run(&report_receiver);
        drop(queue_closer);
        drop(report_receiver);
        let workers_ended_cleanly = workers.join_all();
        let report = verdict?;
        if !workers_ended_cleanly {
            return Err(Box::new(StoppedExecution {
                fault: ExecutionError::Stalled,
                confirmed: report.outcome,
            }));
        }
        Ok(report)
    })
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use std::num::NonZeroUsize;

    use super::{OrderedThreadRole, PipelineOptions, QueueCloser, start_up_to};
    use crate::job_queue::JobQueue;

    /// The calling thread is one of those asked for: alone, it does everything.
    #[test]
    fn passing_the_calling_thread_counts_among_those_asked_for() {
        for (asked_threads, workers) in [(1, 0), (2, 1), (14, 13)] {
            let options = PipelineOptions::with_threads(NonZeroUsize::new(asked_threads).unwrap());

            assert_eq!(options.worker_count, workers);
            assert_eq!(options.thread_count(), asked_threads);
            assert_eq!(
                options.ordered_thread_role,
                OrderedThreadRole::HelpsWhenIdle
            );
        }
    }

    /// The system gives two threads of the four wanted: they are kept, and no other asked.
    #[test]
    fn breaking_a_refused_thread_leaves_the_pipeline_those_it_has() {
        let mut asked_count = 0;

        let started = start_up_to(4, || {
            asked_count += 1;
            if asked_count > 2 {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            Ok(asked_count)
        });

        assert_eq!(started, [1, 2]);
        assert_eq!(asked_count, 3);
    }

    /// A panic of the calling thread, outside the set (which `connect_block` catches), still
    /// closes the queue: the waiting worker stops, and the panic reaches the caller instead of a
    /// hang.
    #[test]
    fn breaking_a_panic_of_the_ordered_stage_still_closes_the_queue_and_frees_the_workers() {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            let queue = JobQueue::new();
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                thread::scope(|scope| {
                    scope.spawn(|| queue.pop_blocking());
                    let _queue_closer = QueueCloser { queue: &queue };
                    std::panic::panic_any("a fault of the ordered stage");
                });
            }));
            let panic_message = outcome.err().and_then(|payload| {
                payload
                    .downcast_ref::<&str>()
                    .map(|text| (*text).to_owned())
            });
            sender.send(panic_message).unwrap();
        });

        let panic_reaching_the_caller = receiver.recv_timeout(Duration::from_secs(10));

        assert_eq!(
            panic_reaching_the_caller,
            Ok(Some("a fault of the ordered stage".to_owned()))
        );
    }
}
