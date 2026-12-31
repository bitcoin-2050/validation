// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The ordered stage of the pipeline, on the calling thread: it hands out work, connects
//! checked blocks in chain order, and confirms verified blocks in chain order.
//!
//! The rule that makes the pipeline equal to the sequential executor: a block is
//! confirmed only when every block before it is confirmed and its own verification is
//! complete. A failure found out of order (a later block failing first in time) only
//! stops new work past it; the verdict waits until every earlier block has its own.
//! When the first failure in chain order is known, everything connected from it on is
//! disconnected, newest first.

use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Instant;

use bitcoin2050_utxo_store::{Coin, OutPoint};

use super::jobs::{Job, JobContext, Report, execute_job};
use super::{OrderedThreadRole, PipelineOptions, ScriptsLeftToVerify, StartWorkers};
use crate::check::{CheckError, CheckedBlock};
use crate::connect::{
    Connection, OrderedSet, announce_waiting_block, announce_waiting_blocks, connect_block,
    connect_blocks, disconnect_block,
};
use crate::crew::Crew;
use crate::execution_error::{ExecutionError, OrderedCount};
use crate::in_order::InOrderRelease;
use crate::input_checks::is_dear_to_verify;
use crate::job_queue::JobQueue;
use crate::outcome::{
    BlockError, BlockFailure, ChainOutcome, ExecutionReport, StoppedExecution, UndoRetention,
};
use crate::slices::{HashesOfCutTransactions, SliceBounds, slices_of, whole_of};
use crate::stage_times::{StageTimes, TimedStage};
use crate::verify::{
    ConnectedBlock, TransactionVerifyFault, VerificationTally, VerifyError,
    finish_block_verification,
};

/// What the spent coins of the blocks connected and not confirmed may take: past it, the next
/// block waits for a confirmation. An ordinary block spends coins of about a megabyte: only blocks
/// made for it ever wait. One block always goes through, whatever it spends.
const MOST_SPENT_BYTES_IN_FLIGHT: usize = 256 << 20;

/// The changes of the blocks connected at once, at most, when the set takes several: a few
/// milliseconds of work, so that the results that come meanwhile do not wait long.
const MOST_CHANGES_CONNECTED_TOGETHER: usize = 32_768;
/// The most a spent coin may take: itself, and the longest script that can be spent.
const LARGEST_SPENT_COIN_BYTES: usize =
    size_of::<(OutPoint, Coin)>() + bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;

/// A connected block waiting for its verification slices.
struct PendingBlock {
    position: usize,
    block: Arc<ConnectedBlock>,
    /// What its spent coins take.
    spent_bytes: usize,
    remaining_slices: usize,
    tally: VerificationTally,
    /// The earliest fault, in block order, among the slices reported so far.
    first_fault: Option<VerifyError>,
}

impl PendingBlock {
    /// Counts one slice's result in.
    ///
    /// # Errors
    ///
    /// [`ExecutionError::UnexpectedVerification`] for a slice more than the block has.
    fn add_slice_result(
        &mut self,
        result: Result<VerificationTally, VerifyError>,
    ) -> Result<(), ExecutionError> {
        self.remaining_slices =
            self.remaining_slices
                .checked_sub(1)
                .ok_or(ExecutionError::UnexpectedVerification {
                    position: self.position,
                })?;
        match result {
            Ok(tally) => self.tally = self.tally.combined_with(tally),
            Err(fault) => {
                let is_earlier = self
                    .first_fault
                    .as_ref()
                    .is_none_or(|kept| place_of(&fault) < place_of(kept));
                if is_earlier {
                    self.first_fault = Some(fault);
                }
            }
        }
        Ok(())
    }
}

/// Where a slice's fault is, in the order the rules are checked: a transaction's own rules,
/// `None`, come before its inputs. Faults of the whole block never come from a slice.
fn place_of(fault: &VerifyError) -> (usize, Option<usize>) {
    match fault {
        VerifyError::Transaction {
            transaction_position,
            fault: TransactionVerifyFault::InputRejected { input_index, .. },
        } => (*transaction_position, Some(*input_index)),
        VerifyError::Transaction {
            transaction_position,
            ..
        }
        | VerifyError::BlockTimeUnknown {
            transaction_position,
            ..
        } => (*transaction_position, None),
        VerifyError::FeeTotalOutOfRange
        | VerifyError::SigOpCostTooHigh { .. }
        | VerifyError::CoinbaseRewardTooHigh { .. } => (usize::MAX, None),
    }
}

/// A position as the in-order buffer counts it; positions always fit in 64 bits.
fn sequence_of(position: usize) -> u64 {
    u64::try_from(position).unwrap_or(u64::MAX)
}

fn position_of(sequence: u64) -> usize {
    usize::try_from(sequence).unwrap_or(usize::MAX)
}

pub(crate) struct OrderedStage<'run, Store: ?Sized> {
    store: &'run mut Store,
    context: &'run JobContext<'run>,
    queue: &'run JobQueue<Job>,
    options: PipelineOptions,
    retention: UndoRetention,
    next_dispatch_position: usize,
    checked_in_order: InOrderRelease<Result<CheckedBlock, CheckError>>,
    /// The blocks checked since the set was last told of those that wait, when it takes several at
    /// a time.
    to_announce: Vec<usize>,
    unconfirmed: VecDeque<PendingBlock>,
    /// The check or connect failure that stopped the connection, if any.
    connect_halt: Option<BlockFailure>,
    /// The earliest block known to fail, in whatever stage: nothing past it is useful.
    earliest_known_failure: Option<usize>,
    /// The earliest block whose job panicked: the internal fault, once every block before
    /// it is confirmed.
    earliest_panic: Option<usize>,
    outstanding_jobs: usize,
    /// What the spent coins of the unconfirmed blocks take, and what they may.
    spent_bytes_in_flight: usize,
    most_spent_bytes_in_flight: usize,
    /// What the spent coins of the blocks kept take ([`UndoRetention::KeepUpTo`]).
    spent_bytes_kept: usize,
    /// Confirmed blocks not kept, freed by this thread while it would otherwise wait.
    blocks_to_free: VecDeque<(usize, Arc<ConnectedBlock>)>,
    /// The workers not started yet, when they wait for a block that is worth them.
    sleeping_workers: Option<SleepingWorkers<'run>>,
    is_done: bool,
    outcome: ChainOutcome,
    times: StageTimes,
}

/// The worker threads a pipeline holds back, and what tells the block they start for.
pub(crate) struct SleepingWorkers<'run> {
    pub(crate) starter: &'run mut dyn StartWorkers,
    /// How many to start.
    pub(crate) worker_count: usize,
    pub(crate) scripts_left: &'run ScriptsLeftToVerify,
}

impl<'run, Store: OrderedSet + ?Sized> OrderedStage<'run, Store> {
    pub(crate) fn new(
        store: &'run mut Store,
        context: &'run JobContext<'run>,
        queue: &'run JobQueue<Job>,
        options: PipelineOptions,
        retention: UndoRetention,
    ) -> Self {
        let window =
            NonZeroU64::new(sequence_of(options.window_blocks.get())).unwrap_or(NonZeroU64::MIN);
        OrderedStage {
            store,
            context,
            queue,
            options,
            retention,
            next_dispatch_position: 0,
            checked_in_order: InOrderRelease::new(0, window),
            to_announce: Vec::new(),
            unconfirmed: VecDeque::new(),
            connect_halt: None,
            earliest_known_failure: None,
            earliest_panic: None,
            outstanding_jobs: 0,
            spent_bytes_in_flight: 0,
            most_spent_bytes_in_flight: MOST_SPENT_BYTES_IN_FLIGHT,
            spent_bytes_kept: 0,
            blocks_to_free: VecDeque::new(),
            sleeping_workers: None,
            is_done: false,
            outcome: ChainOutcome::default(),
            times: StageTimes::default(),
        }
    }

    /// The same stage, with `sleeping_workers` to start at the first block worth them.
    pub(crate) fn with_sleeping_workers(
        mut self,
        sleeping_workers: Option<SleepingWorkers<'run>>,
    ) -> Self {
        self.sleeping_workers = sleeping_workers;
        self
    }

    /// Hands out work and handles results until the verdict is known. After an internal
    /// fault, the blocks connected but not confirmed are taken back first.
    pub(crate) fn run(
        mut self,
        reports: &Receiver<Report>,
    ) -> Result<ExecutionReport, Box<StoppedExecution>> {
        if let Err(fault) = self.work_until_the_verdict(reports) {
            return Err(Box::new(StoppedExecution {
                fault: self.take_back_unconfirmed_blocks_after(fault),
                confirmed: self.outcome,
            }));
        }
        self.hand_remaining_blocks_to_workers();
        Ok(ExecutionReport {
            outcome: self.outcome,
            times: self.times,
        })
    }

    fn work_until_the_verdict(&mut self, reports: &Receiver<Report>) -> Result<(), ExecutionError> {
        loop {
            self.dispatch_checks()?;
            if self.is_finished() {
                return Ok(());
            }
            let report = self.next_report(reports)?;
            self.handle_report(report, reports)?;
            if let Some(position) = self.panic_reached_in_chain_order() {
                return Err(ExecutionError::WorkerPanicked { position });
            }
        }
    }

    /// The panic of a job is the outcome only once every block before its block is confirmed, as a
    /// verdict waits for the blocks before it. The fault then names the first block that panicked
    /// in chain order, whatever the order the panics came in, and the verdict on an earlier
    /// invalid block wins, as on one thread.
    fn panic_reached_in_chain_order(&self) -> Option<usize> {
        let position = self.earliest_panic?;
        let is_reached = !self.is_done && self.outcome.confirmed_block_count >= position;
        is_reached.then_some(position)
    }

    /// Notes a job's panic; nothing past the earliest one is dispatched any more.
    fn note_panic(&mut self, position: usize) {
        let earliest = match self.earliest_panic {
            Some(known) => known.min(position),
            None => position,
        };
        self.earliest_panic = Some(earliest);
        self.note_failure(position);
    }

    /// After an internal fault that did not touch the set, the blocks connected past the last
    /// confirmed one are disconnected, newest first: the set then holds exactly the confirmed
    /// blocks, whatever the timing. A fault of the set itself leaves it as it is, to be rebuilt.
    /// If a disconnection fails, its fault is the one reported: the set is then unknown.
    fn take_back_unconfirmed_blocks_after(&mut self, fault: ExecutionError) -> ExecutionError {
        if fault.leaves_the_set_unknown() {
            return fault;
        }
        while let Some(later) = self.unconfirmed.pop_back() {
            let disconnected = disconnect_block(self.store, &later.block, later.position);
            if let Err(disconnect_fault) = disconnected {
                return disconnect_fault;
            }
        }
        fault
    }

    /// The confirmed blocks still waiting to be freed go to the workers, which finish them before
    /// they stop: many threads free them sooner than one.
    fn hand_remaining_blocks_to_workers(&mut self) {
        while let Some((position, block)) = self.blocks_to_free.pop_front() {
            let job = Job::Release { position, block };
            self.queue.push(job.priority(), job);
        }
    }

    fn is_finished(&self) -> bool {
        self.is_done || self.outcome.confirmed_block_count == self.context.segment.block_count()
    }

    /// Queues checks up to the window past the last confirmed block, never past a block
    /// known to fail.
    fn dispatch_checks(&mut self) -> Result<(), ExecutionError> {
        let window_end = self
            .outcome
            .confirmed_block_count
            .saturating_add(self.options.window_blocks.get());
        let mut dispatch_end = window_end.min(self.context.segment.block_count());
        if let Some(failure_position) = self.earliest_known_failure {
            dispatch_end = dispatch_end.min(failure_position.saturating_add(1));
        }
        while self.next_dispatch_position < dispatch_end {
            let position = self.next_dispatch_position;
            let place = self.context.segment.place_of(position)?;
            self.push_job(Job::Check { position, place })?;
            self.next_dispatch_position =
                position
                    .checked_add(1)
                    .ok_or(ExecutionError::CountOutOfRange {
                        count: OrderedCount::DispatchedBlocks,
                    })?;
        }
        Ok(())
    }

    fn push_job(&mut self, job: Job) -> Result<(), ExecutionError> {
        self.outstanding_jobs =
            self.outstanding_jobs
                .checked_add(1)
                .ok_or(ExecutionError::CountOutOfRange {
                    count: OrderedCount::OutstandingJobs,
                })?;
        self.queue.push(job.priority(), job);
        Ok(())
    }

    /// The next result: run a job here when there is no worker, otherwise wait for one.
    fn next_report(&mut self, reports: &Receiver<Report>) -> Result<Report, ExecutionError> {
        if self.outstanding_jobs == 0 {
            return Err(ExecutionError::Stalled);
        }
        if self.options.worker_count == 0 {
            // Without workers, no release is ever queued: every job here reports.
            let job = self.queue.try_pop().ok_or(ExecutionError::Stalled)?;
            return execute_job(job, self.context).ok_or(ExecutionError::Stalled);
        }
        if let Some(report) = self.work_until_a_report(reports)? {
            return Ok(report);
        }
        let waiting_started = Instant::now();
        let report = reports.recv().map_err(|_| ExecutionError::Stalled);
        self.times
            .add(TimedStage::OrderedThreadWaiting, waiting_started.elapsed())?;
        report
    }

    /// As long as no result is waiting, the calling thread works too: it frees a confirmed block
    /// or, when its role allows, takes a job from the queue. Idle, it would be one thread less of
    /// those asked for: at two threads, half of them. It waits only when it has nothing to do.
    fn work_until_a_report(
        &mut self,
        reports: &Receiver<Report>,
    ) -> Result<Option<Report>, ExecutionError> {
        loop {
            match reports.try_recv() {
                Ok(report) => return Ok(Some(report)),
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => return Err(ExecutionError::Stalled),
            }
            if let Some((_, block)) = self.blocks_to_free.pop_front() {
                let freeing_started = Instant::now();
                drop(block);
                self.times
                    .add(TimedStage::Freeing, freeing_started.elapsed())?;
                continue;
            }
            let job = match self.options.ordered_thread_role {
                OrderedThreadRole::OrderedStagesOnly => None,
                OrderedThreadRole::HelpsWhenIdle => self.queue.try_pop(),
            };
            let Some(job) = job else {
                return Ok(None);
            };
            let helping_started = Instant::now();
            let report = execute_job(job, self.context);
            self.times
                .add(TimedStage::OrderedThreadHelping, helping_started.elapsed())?;
            if let Some(report) = report {
                return Ok(Some(report));
            }
        }
    }

    /// Takes `report`, and every other already waiting among `reports`, then connects the
    /// blocks whose turn has come.
    fn handle_report(
        &mut self,
        report: Report,
        reports: &Receiver<Report>,
    ) -> Result<(), ExecutionError> {
        self.accept_report(report)?;
        self.accept_reports_at_hand(reports)?;
        self.connect_released_blocks(reports)?;
        self.finish_at_halt_if_reached()
    }

    /// Takes every result already waiting: the set is told of the blocks checked meanwhile
    /// ([`OrderedSet::read_ahead`]) before the next one is connected.
    fn accept_reports_at_hand(&mut self, reports: &Receiver<Report>) -> Result<(), ExecutionError> {
        while !self.is_done
            && let Ok(report) = reports.try_recv()
        {
            self.accept_report(report)?;
        }
        self.announce_several()
    }

    /// Tells the set of the blocks checked meanwhile, but those whose turn has come.
    fn announce_several(&mut self) -> Result<(), ExecutionError> {
        let positions = std::mem::take(&mut self.to_announce);
        let mut waiting = Vec::with_capacity(positions.len());
        for position in &positions {
            let result = self.checked_in_order.waiting_at(sequence_of(*position));
            if let Some(Ok(block)) = result {
                waiting.push(block);
            }
        }
        let Some(first_position) = positions.first().filter(|_| !waiting.is_empty()) else {
            return Ok(());
        };
        let crew = Crew::with_workers(self.queue, self.options.worker_count);
        announce_waiting_blocks(self.store, &waiting, *first_position, &crew)
    }

    fn accept_report(&mut self, report: Report) -> Result<(), ExecutionError> {
        self.outstanding_jobs =
            self.outstanding_jobs
                .checked_sub(1)
                .ok_or(ExecutionError::CountOutOfRange {
                    count: OrderedCount::OutstandingJobs,
                })?;
        match report {
            Report::Checked {
                position,
                result,
                busy,
            } => {
                self.times.add(TimedStage::Check, busy)?;
                let unboxed = result.map(|checked| *checked);
                self.accept_checked(position, unboxed)
            }
            Report::Verified {
                position,
                result,
                busy,
            } => {
                self.times.add(TimedStage::Verify, busy)?;
                self.accept_verified(position, result)?;
                self.confirm_ready_blocks()
            }
            Report::Panicked { position } => {
                self.note_panic(position);
                Ok(())
            }
            Report::MissingBlock { position } => Err(ExecutionError::MissingBlock { position }),
        }
    }

    fn note_failure(&mut self, position: usize) {
        let earliest = match self.earliest_known_failure {
            Some(known) => known.min(position),
            None => position,
        };
        self.earliest_known_failure = Some(earliest);
    }

    /// Keeps a check result until its turn to be connected; a result past a known
    /// failure is useless and dropped.
    fn accept_checked(
        &mut self,
        position: usize,
        result: Result<CheckedBlock, CheckError>,
    ) -> Result<(), ExecutionError> {
        if result.is_err() {
            self.note_failure(position);
        }
        let is_past_known_failure = self
            .earliest_known_failure
            .is_some_and(|failure| position > failure);
        if self.connect_halt.is_some() || is_past_known_failure {
            return Ok(());
        }
        let is_next = sequence_of(position) == self.checked_in_order.next_sequence();
        if !is_next && let Ok(waiting) = &result {
            if self.store.connects_together() {
                self.to_announce.push(position);
            } else {
                announce_waiting_block(self.store, waiting, position)?;
            }
        }
        self.checked_in_order
            .insert(sequence_of(position), result)
            .map_err(ExecutionError::Ordering)
    }

    /// Connects, in chain order, every checked block whose turn has come, the results that
    /// come meanwhile taken between two blocks.
    fn connect_released_blocks(
        &mut self,
        reports: &Receiver<Report>,
    ) -> Result<(), ExecutionError> {
        while !self.is_done && self.connect_halt.is_none() && self.has_room_for_spent_coins() {
            let next_position = position_of(self.checked_in_order.next_sequence());
            let is_past_known_failure = self
                .earliest_known_failure
                .is_some_and(|failure| next_position > failure);
            if is_past_known_failure {
                return Ok(());
            }
            let Some((sequence, result)) = self.checked_in_order.release_next() else {
                return Ok(());
            };
            let position = position_of(sequence);
            match result {
                Ok(checked) if self.store.connects_together() => {
                    let blocks = self.with_those_that_follow(checked);
                    self.connect_several(position, blocks)?;
                }
                result => self.connect_one(position, result)?,
            }
            self.accept_reports_at_hand(reports)?;
            // Blocks were confirmed meanwhile, and the window moved: the workers go on.
            self.dispatch_checks()?;
        }
        Ok(())
    }

    /// Whether the coins of one block more may be held beside those already.
    fn has_room_for_spent_coins(&self) -> bool {
        let is_alone = self.unconfirmed.is_empty();
        let is_within_flight = self.spent_bytes_in_flight < self.most_spent_bytes_in_flight;
        (is_alone || is_within_flight) && !self.has_kept_enough()
    }

    /// Whether the blocks kept hold as many coins as the caller takes at once. Those that wait for
    /// their verification count too: they are kept as soon as it comes.
    fn has_kept_enough(&self) -> bool {
        match self.retention {
            UndoRetention::KeepUpTo { spent_bytes } => {
                let has_a_block =
                    self.outcome.confirmed_block_count > 0 || !self.unconfirmed.is_empty();
                let taken = self
                    .spent_bytes_kept
                    .saturating_add(self.spent_bytes_in_flight);
                has_a_block && taken >= spent_bytes
            }
            UndoRetention::Keep | UndoRetention::Discard => false,
        }
    }

    fn connect_one(
        &mut self,
        position: usize,
        result: Result<CheckedBlock, CheckError>,
    ) -> Result<(), ExecutionError> {
        let checked = match result {
            Ok(checked) => checked,
            Err(error) => return self.halt_connection(position, BlockError::Check(error)),
        };
        let connect_started = Instant::now();
        let connection = connect_block(self.store, checked, position);
        self.times
            .add(TimedStage::Connect, connect_started.elapsed())?;
        match connection? {
            Connection::Connected(connected) => self.start_verification(position, *connected),
            Connection::Rejected(error) => {
                self.halt_connection(position, BlockError::Connect(error))
            }
        }
    }

    /// `first`, released, and the checked blocks after it whose turn has come too, released with
    /// it: as many as are worth connecting at once, and as would all have been connected one after
    /// the other whatever their coins weigh.
    fn with_those_that_follow(&mut self, first: CheckedBlock) -> Vec<CheckedBlock> {
        let mut size = GroupSize::default().with(&first);
        let mut blocks = vec![first];
        while let Some(Ok(next)) = self.checked_in_order.peek_next() {
            size = size.with(next);
            let is_past_known_failure = self.earliest_known_failure.is_some_and(|failure| {
                position_of(self.checked_in_order.next_sequence()) > failure
            });
            let is_too_large = size.change_count > MOST_CHANGES_CONNECTED_TOGETHER;
            if is_past_known_failure || is_too_large || !self.has_room_for_coins_of(size) {
                break;
            }
            let Some((_, Ok(released))) = self.checked_in_order.release_next() else {
                break;
            };
            blocks.push(released);
        }
        blocks
    }

    /// Whether the largest coins there can be, in the number of `size`, would leave room for one
    /// block more.
    fn has_room_for_coins_of(&self, size: GroupSize) -> bool {
        let coins_bytes = size.spent_count.saturating_mul(LARGEST_SPENT_COIN_BYTES);
        let in_flight = self.spent_bytes_in_flight.saturating_add(coins_bytes);
        let has_room_to_keep = match self.retention {
            UndoRetention::KeepUpTo { spent_bytes } => {
                self.spent_bytes_kept.saturating_add(in_flight) < spent_bytes
            }
            UndoRetention::Keep | UndoRetention::Discard => true,
        };
        in_flight < self.most_spent_bytes_in_flight && has_room_to_keep
    }

    /// Connects `blocks`, the first at `first_position`, as [`OrderedStage::connect_one`] would,
    /// one after the other.
    fn connect_several(
        &mut self,
        first_position: usize,
        blocks: Vec<CheckedBlock>,
    ) -> Result<(), ExecutionError> {
        let crew = Crew::with_workers(self.queue, self.options.worker_count);
        let connect_started = Instant::now();
        let in_turn = connect_blocks(self.store, blocks, first_position, &crew);
        self.times
            .add(TimedStage::Connect, connect_started.elapsed())?;
        let in_turn = in_turn?;
        let mut position = first_position;
        for connected in in_turn.connected {
            self.start_verification(position, connected)?;
            position = position.saturating_add(1);
        }
        match in_turn.rejection {
            Some(rejection) => self.halt_connection(position, BlockError::Connect(rejection)),
            None => Ok(()),
        }
    }

    fn halt_connection(
        &mut self,
        position: usize,
        error: BlockError,
    ) -> Result<(), ExecutionError> {
        let height = self.context.segment.height_of(position)?;
        self.note_failure(position);
        self.connect_halt = Some(BlockFailure {
            position,
            height,
            error,
        });
        Ok(())
    }

    /// Cuts a connected block into slices of inputs and queues their verification.
    fn start_verification(
        &mut self,
        position: usize,
        connected: ConnectedBlock,
    ) -> Result<(), ExecutionError> {
        let block = Arc::new(connected);
        let height = self.context.segment.height_of(position)?;
        let slices = if self.context.verifier.judges_scripts_at(height) {
            self.wake_workers_for_dear_scripts(position, &block);
            let bounds = SliceBounds {
                transactions: self.options.verify_slice_transactions,
                input_bytes: self.options.verify_slice_input_bytes,
            };
            slices_of(&block, bounds)
        } else {
            vec![whole_of(&block)]
        };
        let slice_count = slices.len();
        let shared_hashes = Arc::new(HashesOfCutTransactions::between(&slices));
        for (slice_index, slice) in slices.into_iter().enumerate() {
            self.push_job(Job::Verify {
                position,
                slice_index,
                block: Arc::clone(&block),
                slice,
                shared_hashes: Arc::clone(&shared_hashes),
            })?;
        }
        let spent_bytes = block.spent_bytes();
        self.spent_bytes_in_flight = self.spent_bytes_in_flight.saturating_add(spent_bytes);
        self.unconfirmed.push_back(PendingBlock {
            position,
            block,
            spent_bytes,
            remaining_slices: slice_count,
            tally: VerificationTally::default(),
            first_fault: None,
        });
        Ok(())
    }

    /// Starts the workers held back when the scripts left to verify of `block` are worth them:
    /// alone, the calling thread would be at it for as long as the block was made to take.
    fn wake_workers_for_dear_scripts(&mut self, position: usize, block: &ConnectedBlock) {
        let is_dear = self.sleeping_workers.as_ref().is_some_and(|held_back| {
            is_dear_to_verify(block, held_back.scripts_left.of_block(position))
        });
        if !is_dear {
            return;
        }
        let Some(sleeping_workers) = self.sleeping_workers.take() else {
            return;
        };
        self.options.worker_count = sleeping_workers
            .starter
            .start(sleeping_workers.worker_count);
    }

    fn accept_verified(
        &mut self,
        position: usize,
        result: Result<VerificationTally, VerifyError>,
    ) -> Result<(), ExecutionError> {
        if result.is_err() {
            self.note_failure(position);
        }
        let index = position.checked_sub(self.outcome.confirmed_block_count);
        let pending = index.and_then(|index| self.unconfirmed.get_mut(index));
        let Some(pending) = pending else {
            return Err(ExecutionError::UnexpectedVerification { position });
        };
        if pending.position != position {
            return Err(ExecutionError::UnexpectedVerification { position });
        }
        pending.add_slice_result(result)
    }

    /// Confirms, in chain order, every block whose verification is complete; stops at
    /// the first failure and rolls back.
    fn confirm_ready_blocks(&mut self) -> Result<(), ExecutionError> {
        let confirm_started = Instant::now();
        let confirmed = self.confirm_in_order();
        self.times
            .add(TimedStage::Confirm, confirm_started.elapsed())?;
        confirmed?;
        self.finish_at_halt_if_reached()
    }

    fn confirm_in_order(&mut self) -> Result<(), ExecutionError> {
        while !self.is_done {
            let is_front_complete = self
                .unconfirmed
                .front()
                .is_some_and(|front| front.remaining_slices == 0);
            if !is_front_complete {
                return Ok(());
            }
            let Some(front) = self.unconfirmed.pop_front() else {
                return Ok(());
            };
            match block_verdict(&front) {
                Ok(()) => self.confirm(front)?,
                Err(VerifyError::BlockTimeUnknown { height, .. }) => {
                    let position = front.position;
                    // Not a verdict: the block goes back with the unconfirmed ones, which
                    // the fault's handling takes back out of the set.
                    self.unconfirmed.push_front(front);
                    return Err(ExecutionError::BlockTimeUnknown { position, height });
                }
                Err(error) => self.reject_and_roll_back(&front, error)?,
            }
            if self.has_kept_enough() && self.unconfirmed.is_empty() {
                // No verdict on the blocks after: the caller goes on with them.
                self.is_done = true;
            }
        }
        Ok(())
    }

    /// Counts a block as final. Freeing its transactions and its coins takes time: the calling
    /// thread does it when it has nothing else to do, and past a window of blocks, a worker does.
    ///
    /// One whose coins take more than its share of the window's is freed at once: a window
    /// of them would hold gigabytes.
    fn confirm(&mut self, confirmed: PendingBlock) -> Result<(), ExecutionError> {
        let spent_bytes = confirmed.spent_bytes;
        self.spent_bytes_in_flight = self.spent_bytes_in_flight.saturating_sub(spent_bytes);
        self.spent_bytes_kept = self.spent_bytes_kept.saturating_add(spent_bytes);
        let released = self.outcome.record_confirmed(
            confirmed.position,
            confirmed.block,
            confirmed.tally,
            self.retention,
        )?;
        let Some(block) = released else {
            return Ok(());
        };
        let window_blocks = self.options.window_blocks.get();
        let is_large = spent_bytes > self.most_spent_bytes_in_flight / window_blocks;
        if self.options.worker_count == 0 || is_large {
            drop(block);
            return Ok(());
        }
        self.blocks_to_free.push_back((confirmed.position, block));
        if self.blocks_to_free.len() <= window_blocks {
            return Ok(());
        }
        let Some((position, oldest)) = self.blocks_to_free.pop_front() else {
            return Ok(());
        };
        let job = Job::Release {
            position,
            block: oldest,
        };
        self.queue.push(job.priority(), job);
        Ok(())
    }

    /// The first failure in chain order: every block connected after it is
    /// disconnected, newest first, then the block itself.
    fn reject_and_roll_back(
        &mut self,
        rejected: &PendingBlock,
        error: VerifyError,
    ) -> Result<(), ExecutionError> {
        while let Some(later) = self.unconfirmed.pop_back() {
            disconnect_block(self.store, &later.block, later.position)?;
        }
        disconnect_block(self.store, &rejected.block, rejected.position)?;
        let height = self.context.segment.height_of(rejected.position)?;
        self.outcome.first_failure = Some(BlockFailure {
            position: rejected.position,
            height,
            error: BlockError::Verify(error),
        });
        self.is_done = true;
        Ok(())
    }

    /// Once every block before a check or connect failure is confirmed, that failure is
    /// the first in chain order: the verdict.
    fn finish_at_halt_if_reached(&mut self) -> Result<(), ExecutionError> {
        if self.is_done || !self.unconfirmed.is_empty() {
            return Ok(());
        }
        let Some(halt) = self.connect_halt.take() else {
            return Ok(());
        };
        if halt.position != self.outcome.confirmed_block_count {
            return Err(ExecutionError::HaltOutOfOrder {
                position: halt.position,
            });
        }
        self.outcome.first_failure = Some(halt);
        self.is_done = true;
        Ok(())
    }
}

/// What blocks connected at once add up to.
#[derive(Debug, Clone, Copy, Default)]
struct GroupSize {
    change_count: usize,
    spent_count: usize,
}

impl GroupSize {
    /// The same, with `block`.
    fn with(self, block: &CheckedBlock) -> GroupSize {
        let mut size = self;
        for transaction in &block.changes().transactions {
            let spent_count = transaction.spent.len();
            let change_count = spent_count.saturating_add(transaction.created.len());
            size.spent_count = size.spent_count.saturating_add(spent_count);
            size.change_count = size.change_count.saturating_add(change_count);
        }
        size
    }
}

/// A complete block's verdict: its first transaction fault, or the block-level rules.
fn block_verdict(pending: &PendingBlock) -> Result<(), VerifyError> {
    if let Some(fault) = &pending.first_fault {
        return Err(fault.clone());
    }
    finish_block_verification(&pending.block, pending.tally)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::sync::mpsc;
    use std::time::Duration;

    use bitcoin2050_utxo_store::{ApplyError, ReferenceStore, SpentCoins};

    use super::{OrderedStage, PendingBlock};
    use crate::check::{CheckError, CheckedBlock};
    use crate::connect::OrderedSet;
    use crate::job_queue::JobQueue;
    use crate::outcome::{ChainOutcome, UndoRetention};
    use crate::pipeline::jobs::{Job, JobContext, Report, execute_job};
    use crate::pipeline::{OrderedThreadRole, PipelineOptions};
    use crate::prepared_set::KeyPreparer;
    use crate::test_support::unit::{FIRST_HEIGHT, coin_of, connected_spending};
    use crate::test_support::{
        GeneratedChain, MarkerVerifier, PlannedFault, REJECTED_INPUT_ERROR, generate_chain,
    };
    use crate::verify::{
        ConnectedBlock, InputToVerify, InputVerdict, InputVerifier, TransactionVerifyFault,
        VerificationTally, VerifyError,
    };

    const WINDOW_BLOCKS: usize = 4;

    /// The refusal of the input `input_index` of the transaction at position 1.
    fn refused_input(input_index: usize) -> VerifyError {
        VerifyError::Transaction {
            transaction_position: 1,
            fault: TransactionVerifyFault::InputRejected {
                input_index,
                error: REJECTED_INPUT_ERROR,
            },
        }
    }

    /// The slices of a cut transaction report in any order: the fault kept is that of its earlier
    /// input, as one thread finds it, whether its slice reports first or last.
    #[test]
    fn derived_the_fault_kept_of_a_cut_transaction_is_that_of_its_earlier_input() {
        for reported_in_this_order in [[2, 5], [5, 2]] {
            let block = connected_spending(
                coin_of(FIRST_HEIGHT - 10, false, 1_000),
                1_000,
                FIRST_HEIGHT,
            );
            let mut pending = PendingBlock {
                position: 0,
                block: std::sync::Arc::new(block),
                spent_bytes: 0,
                remaining_slices: 2,
                tally: VerificationTally::default(),
                first_fault: None,
            };

            for input_index in reported_in_this_order {
                pending
                    .add_slice_result(Err(refused_input(input_index)))
                    .unwrap();
            }

            assert_eq!(pending.first_fault, Some(refused_input(2)));
            assert_eq!(pending.remaining_slices, 0);
        }
    }

    fn check_failure(position: usize) -> Report {
        Report::Checked {
            position,
            result: Err(CheckError::MerkleRootMismatch),
            busy: Duration::ZERO,
        }
    }

    /// Once block 2 is known to fail its check, no check is handed out past it, even when the
    /// window moves on; and a result past it is dropped, not kept for a connection that will never
    /// come.
    #[test]
    fn derived_no_check_is_dispatched_past_a_known_failure() {
        let chain = generate_chain(90, 16, 10, &[]);
        let mut store = chain.initial_store().unwrap();
        let context = JobContext {
            segment: chain.segment(),
            verifier: &MarkerVerifier,
            key_preparer: None,
            block_times: std::sync::Arc::new(chain.segment().block_times()),
        };
        let queue = JobQueue::new();
        let options = PipelineOptions {
            worker_count: 0,
            window_blocks: NonZeroUsize::new(WINDOW_BLOCKS).unwrap(),
            verify_slice_transactions: NonZeroUsize::MIN,
            verify_slice_input_bytes: NonZeroUsize::MIN,
            ordered_thread_role: OrderedThreadRole::OrderedStagesOnly,
        };
        let mut ordered_stage = OrderedStage::new(
            &mut store,
            &context,
            &queue,
            options,
            UndoRetention::Discard,
        );
        ordered_stage.dispatch_checks().unwrap();
        assert_eq!(ordered_stage.next_dispatch_position, WINDOW_BLOCKS);

        let (_sender, none_waiting) = mpsc::channel();
        for position in [2, 3] {
            ordered_stage
                .handle_report(check_failure(position), &none_waiting)
                .unwrap();
        }
        ordered_stage.outcome.confirmed_block_count = 2;
        ordered_stage.dispatch_checks().unwrap();

        assert_eq!(ordered_stage.next_dispatch_position, WINDOW_BLOCKS);
        assert_eq!(ordered_stage.checked_in_order.waiting_count(), 1);
    }

    /// Blocks whose spent coins fill what may be in flight are connected one at a time, and the
    /// chain still ends confirmed whole.
    #[test]
    fn breaking_blocks_that_spend_large_coins_are_connected_one_at_a_time() {
        let chain = generate_chain(91, 16, 10, &[]);
        let mut store = chain.initial_store().unwrap();
        let context = JobContext {
            segment: chain.segment(),
            verifier: &MarkerVerifier,
            key_preparer: None,
            block_times: std::sync::Arc::new(chain.segment().block_times()),
        };
        let queue = JobQueue::new();
        let options = PipelineOptions {
            worker_count: 0,
            ..PipelineOptions::with_threads(NonZeroUsize::MIN)
        };
        let mut ordered_stage = OrderedStage::new(
            &mut store,
            &context,
            &queue,
            options,
            UndoRetention::Discard,
        );
        ordered_stage.most_spent_bytes_in_flight = 1;
        let (_sender, none_waiting) = mpsc::channel();
        let mut most_unconfirmed = 0;
        ordered_stage.dispatch_checks().unwrap();
        while !ordered_stage.is_finished() {
            let job = queue.try_pop().unwrap();
            let report = execute_job(job, &context).unwrap();
            ordered_stage.handle_report(report, &none_waiting).unwrap();
            ordered_stage.dispatch_checks().unwrap();
            most_unconfirmed = most_unconfirmed.max(ordered_stage.unconfirmed.len());
        }

        assert_eq!(ordered_stage.outcome.confirmed_block_count, 10);
        assert_eq!(ordered_stage.spent_bytes_in_flight, 0);
        assert!(most_unconfirmed <= 2, "{most_unconfirmed}");
    }

    /// However late the verifications come, the coins of the blocks that wait for one count in what
    /// the caller takes at once: nothing is connected past it.
    #[test]
    fn breaking_the_coins_of_the_blocks_not_verified_yet_count_in_what_is_kept() {
        let chain = generate_chain(93, 16, 10, &[]);
        let mut store = chain.initial_store().unwrap();
        let context = JobContext {
            segment: chain.segment(),
            verifier: &MarkerVerifier,
            key_preparer: None,
            block_times: std::sync::Arc::new(chain.segment().block_times()),
        };
        let queue = JobQueue::new();
        let options = PipelineOptions {
            worker_count: 0,
            ..PipelineOptions::with_threads(NonZeroUsize::MIN)
        };
        let retention = UndoRetention::KeepUpTo { spent_bytes: 1 };
        let mut ordered_stage = OrderedStage::new(&mut store, &context, &queue, options, retention);
        let (_sender, none_waiting) = mpsc::channel();
        ordered_stage.dispatch_checks().unwrap();
        while let Some(job) = queue.try_pop() {
            if matches!(job, Job::Verify { .. }) {
                continue;
            }
            let report = execute_job(job, &context).unwrap();
            ordered_stage.handle_report(report, &none_waiting).unwrap();
            ordered_stage.dispatch_checks().unwrap();
        }

        let mut unconfirmed = ordered_stage.unconfirmed.iter();
        let last = unconfirmed.next_back().unwrap();
        assert!(last.spent_bytes > 0);
        assert!(unconfirmed.all(|earlier| earlier.spent_bytes == 0));
        assert!(!ordered_stage.is_finished());
    }

    /// A verifier that judges no script, or every one.
    struct JudgesScripts(bool);

    impl InputVerifier for JudgesScripts {
        fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
            if self.0 {
                return MarkerVerifier.verify_input(input);
            }
            InputVerdict::Valid
        }

        fn judges_scripts_at(&self, _height: u32) -> bool {
            self.0
        }
    }

    /// The verification jobs the blocks of a chain are cut into, one input each at most, and how
    /// many blocks end confirmed.
    fn verification_jobs(chain: &GeneratedChain, verifier: &JudgesScripts) -> (usize, usize) {
        let (job_count, outcome) = jobs_and_outcome(chain, verifier);
        (job_count, outcome.confirmed_block_count)
    }

    fn jobs_and_outcome(chain: &GeneratedChain, verifier: &JudgesScripts) -> (usize, ChainOutcome) {
        let mut store = chain.initial_store().unwrap();
        let context = JobContext {
            segment: chain.segment(),
            verifier,
            key_preparer: None,
            block_times: std::sync::Arc::new(chain.segment().block_times()),
        };
        let queue = JobQueue::new();
        let options = PipelineOptions {
            worker_count: 0,
            verify_slice_input_bytes: NonZeroUsize::MIN,
            ..PipelineOptions::with_threads(NonZeroUsize::MIN)
        };
        let mut ordered_stage = OrderedStage::new(
            &mut store,
            &context,
            &queue,
            options,
            UndoRetention::Discard,
        );
        let (_sender, none_waiting) = mpsc::channel();
        let mut job_count = 0;
        ordered_stage.dispatch_checks().unwrap();
        while !ordered_stage.is_finished() {
            let job = queue.try_pop().unwrap();
            if matches!(job, Job::Verify { .. }) {
                job_count += 1;
            }
            let report = execute_job(job, &context).unwrap();
            ordered_stage.handle_report(report, &none_waiting).unwrap();
            ordered_stage.dispatch_checks().unwrap();
        }
        (job_count, ordered_stage.outcome)
    }

    /// Without its scripts, a block is one job: what is left to check takes less time than waking
    /// the threads that would share it.
    #[test]
    fn derived_a_block_whose_scripts_are_not_judged_is_one_job() {
        const BLOCKS: usize = 10;
        let chain = generate_chain(92, 16, BLOCKS, &[]);

        let (jobs_judged, confirmed_judged) = verification_jobs(&chain, &JudgesScripts(true));
        let (jobs, confirmed) = verification_jobs(&chain, &JudgesScripts(false));

        assert_eq!((jobs, confirmed), (BLOCKS, BLOCKS));
        assert!(jobs_judged > 2 * BLOCKS, "{jobs_judged}");
        assert_eq!(confirmed_judged, BLOCKS);
    }

    /// One job or many, the rules that are no script are judged: here, a block that spends more
    /// than its coins hold.
    #[test]
    fn breaking_an_amount_above_the_coins_spent_is_refused_in_one_job_too() {
        let faults = [(3, PlannedFault::OutputsExceedInputs)];
        let chain = generate_chain(93, 16, 6, &faults);

        let (_, outcome) = jobs_and_outcome(&chain, &JudgesScripts(false));

        assert_eq!(outcome.confirmed_block_count, 3);
        let refused = outcome.first_failure.unwrap();
        assert_eq!(refused.position, 3);
        assert_eq!(refused.error.reject_reason(), Some("bad-txns-in-belowout"));
    }

    /// A set that notes the heights it is told of, and those connected, in their order.
    struct NotingSet {
        set: ReferenceStore,
        notes: Vec<(&'static str, u32)>,
    }

    impl OrderedSet for NotingSet {
        fn key_preparer(&self) -> Option<KeyPreparer> {
            None
        }

        fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
            self.notes.push(("connected", block.height()));
            self.set.connect_checked(block)
        }

        fn read_ahead(&mut self, waiting: &CheckedBlock) {
            self.notes.push(("told", waiting.height()));
        }

        fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
            self.set.disconnect_connected(block)
        }
    }

    /// Four blocks checked, their results waiting in chain order: the three that wait behind the
    /// first are told to the set before it is connected, each once, the first never.
    #[test]
    fn derived_the_blocks_that_wait_are_told_to_the_set_before_the_first_is_connected() {
        let chain = generate_chain(17, 16, 4, &[]);
        let mut store = NotingSet {
            set: chain.initial_store().unwrap(),
            notes: Vec::new(),
        };
        let context = JobContext {
            segment: chain.segment(),
            verifier: &MarkerVerifier,
            key_preparer: None,
            block_times: std::sync::Arc::new(chain.segment().block_times()),
        };
        let queue = JobQueue::new();
        let options = PipelineOptions {
            worker_count: 1,
            ..PipelineOptions::with_threads(NonZeroUsize::MIN)
        };
        let mut ordered_stage = OrderedStage::new(
            &mut store,
            &context,
            &queue,
            options,
            UndoRetention::Discard,
        );
        ordered_stage.dispatch_checks().unwrap();
        let (sender, reports) = mpsc::channel();
        while let Some(job) = queue.try_pop() {
            sender.send(execute_job(job, &context).unwrap()).unwrap();
        }

        let first = reports.recv().unwrap();
        ordered_stage.handle_report(first, &reports).unwrap();

        let height = chain.first_height;
        let told_then_connected = vec![
            ("told", height + 1),
            ("told", height + 2),
            ("told", height + 3),
            ("connected", height),
            ("connected", height + 1),
            ("connected", height + 2),
            ("connected", height + 3),
        ];
        assert_eq!(store.notes, told_then_connected);
    }

    /// A set during whose connections the workers do every job queued.
    struct SetBesideWorkers<'run> {
        set: ReferenceStore,
        queue: &'run JobQueue<Job>,
        context: &'run JobContext<'run>,
        reports: mpsc::Sender<Report>,
    }

    impl OrderedSet for SetBesideWorkers<'_> {
        fn key_preparer(&self) -> Option<KeyPreparer> {
            None
        }

        fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
            while let Some(job) = self.queue.try_pop() {
                if let Some(report) = execute_job(job, self.context) {
                    self.reports.send(report).unwrap();
                }
            }
            self.set.connect_checked(block)
        }

        fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
            self.set.disconnect_connected(block)
        }
    }

    /// The window moves as blocks are confirmed, even while the ordered thread goes from one
    /// connection to the next: the workers never wait for it to have none left.
    #[test]
    fn passing_the_next_blocks_are_checked_while_others_are_connected() {
        let chain = generate_chain(23, 16, 9, &[]);
        let context = JobContext {
            segment: chain.segment(),
            verifier: &MarkerVerifier,
            key_preparer: None,
            block_times: std::sync::Arc::new(chain.segment().block_times()),
        };
        let queue = JobQueue::new();
        let (sender, reports) = mpsc::channel();
        let mut store = SetBesideWorkers {
            set: chain.initial_store().unwrap(),
            queue: &queue,
            context: &context,
            reports: sender,
        };
        let options = PipelineOptions {
            worker_count: 1,
            window_blocks: NonZeroUsize::new(3).unwrap(),
            ..PipelineOptions::with_threads(NonZeroUsize::MIN)
        };
        let mut ordered_stage = OrderedStage::new(
            &mut store,
            &context,
            &queue,
            options,
            UndoRetention::Discard,
        );
        ordered_stage.dispatch_checks().unwrap();
        let first = execute_job(queue.try_pop().unwrap(), &context).unwrap();

        ordered_stage.handle_report(first, &reports).unwrap();

        assert_eq!(ordered_stage.next_dispatch_position, 9);
    }
}
