// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The batches of a source, validated one after the other while the next one is brought, on a thread
//! of its own.

use std::convert::Infallible;
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, Sender, SyncSender, TryRecvError, channel, sync_channel,
};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin2050_utxo_store::{ApplyError, OutPoint, SpentCoins};

use super::{BatchSource, BlockBatch, ChainValidator, FeedError, ReceivedBatch, SourceWaker};
use crate::check::CheckedBlock;
use crate::connect::{ConnectedTogether, OrderedSet};
use crate::crew::Crew;
use crate::outcome::{UndoRecord, UndoRetention};
use crate::prepared_set::KeyPreparer;
use crate::stage_times::StageTimes;
use crate::verify::ConnectedBlock;

/// Batches waiting between the source and the validation: one. The source brings it while the one
/// before is validated, and no other until its validation starts ([`BatchStart`]): two batches at
/// most are in memory.
const BATCHES_READ_AHEAD: usize = 1;
/// The blocks of the next batch whose coins are looked up while the batch before it is validated.
/// The check stage tells the set of the others, once they are checked; without these, the first
/// blocks of every batch would wait for their coins with nothing else to do.
const BLOCKS_ANNOUNCED_OF_THE_NEXT_BATCH: usize = 8;

/// Where each validated batch goes. Called on the thread that validates, after a batch and before the
/// next one.
pub trait ValidatedBatchStore<Set> {
    /// Why it could not keep a batch.
    type Error;

    /// Told how long the validation waited for the batch it now has, before it validates it: a
    /// store that says where the time goes counts it. By default nothing.
    fn after_waiting_for_a_batch(&mut self, _waited: Duration) {}

    /// Runs while the validation waits for its next batch, with the set as it stands after the last
    /// block validated: a store that is asked about the set answers there. How long the wait may go
    /// on before the next call; `None`, the default, for no other call.
    ///
    /// # Errors
    ///
    /// [`Self::Error`]: the validation stops there.
    fn while_waiting_for_a_batch(
        &mut self,
        _set: &mut Set,
    ) -> Result<Option<Duration>, Self::Error> {
        Ok(None)
    }

    /// Keeps `batch`, validated, and `undo_records`, one per block in chain order when they are kept
    /// ([`UndoRetention`]). Both are given away: a store may hand them to another thread.
    ///
    /// # Errors
    ///
    /// [`Self::Error`]: the validation stops there.
    fn store_validated_batch(
        &mut self,
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
    ) -> Result<(), Self::Error>;

    /// Runs once the batch is stored, with the set as it stands after its last block: a set kept on a
    /// disk writes there what it holds in memory. By default nothing.
    ///
    /// # Errors
    ///
    /// [`Self::Error`]: the validation stops there.
    fn after_batch_stored(&mut self, _set: &mut Set) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// The store that keeps nothing.
pub(crate) struct NothingStored;

impl<Set> ValidatedBatchStore<Set> for NothingStored {
    type Error = Infallible;

    fn store_validated_batch(
        &mut self,
        _batch: BlockBatch,
        _undo_records: Vec<UndoRecord>,
    ) -> Result<(), Infallible> {
        Ok(())
    }
}

/// Where the wall time of validating a source went, as the validating thread saw it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FeedTimes {
    /// Waiting for the source's next batch.
    pub waiting_for_batches: Duration,
    /// Inside the validation, every batch added up.
    pub validating: Duration,
    /// Inside the store, every batch added up.
    pub storing: Duration,
    /// After each batch stored ([`ValidatedBatchStore::after_batch_stored`]), every batch added up.
    pub after_batches: Duration,
    /// Where the validation's time went, stage by stage, every batch added up.
    pub stages: StageTimes,
}

impl<Set: OrderedSet> ChainValidator<'_, Set> {
    /// Validates every batch `source` brings, read on a thread of its own: the source brings the
    /// next batch while the current one is validated.
    ///
    /// # Errors
    ///
    /// [`FeedError`]: the source's first error, the validation's first refusal, or a
    /// source thread that stopped without its batches.
    pub fn validate_every_batch_of<Source: BatchSource>(
        &mut self,
        source: Source,
    ) -> Result<FeedTimes, FeedError<Source::Error>> {
        self.validate_every_batch_into(source, &mut NothingStored, UndoRetention::Discard)
    }

    /// The same, each validated batch handed to `store`, with the undo record of each block when
    /// `retention` keeps them.
    ///
    /// A batch with an invalid block is handed over up to it, before the refusal is told: `store` then holds the blocks
    /// that the set holds, and the chain goes on from there with the block that takes the place of the refused one.
    ///
    /// # Errors
    ///
    /// [`FeedError`]: the source's first error, the validation's first refusal, the
    /// store's first error, or a source thread that stopped without its batches.
    pub fn validate_every_batch_into<Source: BatchSource, Store: ValidatedBatchStore<Set>>(
        &mut self,
        mut source: Source,
        store: &mut Store,
        retention: UndoRetention,
    ) -> Result<FeedTimes, FeedError<Source::Error, Store::Error>> {
        let (batch_sender, batch_receiver) = sync_channel(BATCHES_READ_AHEAD);
        let (start_sender, start_receiver) = channel();
        let waker = source.waker();
        // Lent to its thread, and not given: the source may end at the very moment it is woken, and what its waker tells
        // would be gone with it.
        let source = &mut source;
        thread::scope(|scope| {
            // `Scope::spawn` panics when the system gives no thread: this is an error here.
            let reader = thread::Builder::new()
                .spawn_scoped(scope, move || {
                    send_every_batch(source, &batch_sender, &start_receiver);
                })
                .map_err(|_refusal| FeedError::SourceStopped)?;
            let mut batches = ReceivedBatches {
                receiver: batch_receiver,
                starts: start_sender,
                waker,
                next: None,
            };
            let validated = self.validate_received_batches(&mut batches, store, retention);
            // One that ended by itself has nobody left to wake.
            let has_source_ended = matches!(validated, Ok(_) | Err(FeedError::Source(_)));
            let wake_the_source = batches.waker.take().filter(|_wake| !has_source_ended);
            // Hanging up stops the source at its next batch if validation stopped early.
            drop(batches);
            // The next block of a network may be minutes away: a refusal is not told so late.
            if let Some(wake) = wake_the_source {
                wake();
            }
            let reader_ended_cleanly = reader.join().is_ok();
            let feed_times = validated?;
            if !reader_ended_cleanly {
                return Err(FeedError::SourceStopped);
            }
            Ok(feed_times)
        })
    }

    fn validate_received_batches<SourceError, Store: ValidatedBatchStore<Set>>(
        &mut self,
        batches: &mut ReceivedBatches<SourceError>,
        store: &mut Store,
        retention: UndoRetention,
    ) -> Result<FeedTimes, FeedError<SourceError, Store::Error>> {
        let mut feed_times = FeedTimes::default();
        loop {
            let waiting_start = Instant::now();
            batches
                .wait_beside(&mut || store.while_waiting_for_a_batch(&mut self.set))
                .map_err(FeedError::Store)?;
            let Some(next_batch) = batches.start_next() else {
                return Ok(feed_times);
            };
            let waited = waiting_start.elapsed();
            feed_times.waiting_for_batches = feed_times.waiting_for_batches.saturating_add(waited);
            store.after_waiting_for_a_batch(waited);
            let mut received = next_batch.map_err(FeedError::Source)?;
            // Once, but for a batch whose spent coins are too large to be held together.
            while !received.batch.is_empty() {
                let duties = FeedDuties {
                    store: &mut *store,
                    batches: &mut *batches,
                    feed_times: &mut feed_times,
                };
                received = self.validate_and_store_first_part(received, retention, duties)?;
            }
        }
    }

    /// Validates the blocks of `received` whose records `retention` lets be held together,
    /// all of them unless it says otherwise, and stores them; the blocks left. Those before an invalid block are stored too.
    fn validate_and_store_first_part<SourceError, Store: ValidatedBatchStore<Set>>(
        &mut self,
        mut received: ReceivedBatch,
        retention: UndoRetention,
        duties: FeedDuties<'_, Store, SourceError>,
    ) -> Result<ReceivedBatch, FeedError<SourceError, Store::Error>> {
        let FeedDuties {
            store,
            batches,
            feed_times,
        } = duties;
        let stages_before = self.stage_times;
        let validating_start = Instant::now();
        let judged = self
            .judge_batch_beside(&received, retention, batches)
            .map_err(FeedError::Validation)?;
        let validating = validating_start.elapsed();
        feed_times.validating = feed_times.validating.saturating_add(validating);
        let batch_stages = self.stage_times.since(stages_before);
        feed_times.stages = feed_times.stages.plus(batch_stages);
        let rest = received.split_off(judged.confirmed_block_count);
        if !received.batch.is_empty() {
            self.store_then_run_after(store, received.batch, judged.undo_records, feed_times)
                .map_err(FeedError::Store)?;
        }
        match judged.refusal {
            Some(refusal) => Err(FeedError::Validation(refusal)),
            None => Ok(rest),
        }
    }

    /// Hands the validated `batch` to `store`, then runs the store's step after a batch
    /// with the set, each timed into `feed_times`.
    fn store_then_run_after<Store: ValidatedBatchStore<Set>>(
        &mut self,
        store: &mut Store,
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
        feed_times: &mut FeedTimes,
    ) -> Result<(), Store::Error> {
        let storing_start = Instant::now();
        store.store_validated_batch(batch, undo_records)?;
        feed_times.storing = feed_times.storing.saturating_add(storing_start.elapsed());
        let after_batch_start = Instant::now();
        store.after_batch_stored(&mut self.set)?;
        feed_times.after_batches = feed_times
            .after_batches
            .saturating_add(after_batch_start.elapsed());
        Ok(())
    }
}

/// What validating a part of a batch goes with: the store its blocks go to, the batches after
/// it, and the times.
struct FeedDuties<'feed, Store, SourceError> {
    store: &'feed mut Store,
    batches: &'feed mut ReceivedBatches<SourceError>,
    feed_times: &'feed mut FeedTimes,
}

/// What the validating thread does besides the validation, told before each block is
/// connected.
pub(super) trait BesideTheValidation<Set> {
    fn before_a_block(&mut self, set: &mut Set) {
        self.before_several_blocks(set, &Crew::alone());
    }

    /// The same before blocks connected together, the work perhaps shared with `crew`.
    fn before_several_blocks(&mut self, set: &mut Set, crew: &Crew<'_>);
}

/// Nothing: a batch validated alone.
pub(super) struct NothingBeside;

impl<Set> BesideTheValidation<Set> for NothingBeside {
    fn before_several_blocks(&mut self, _set: &mut Set, _crew: &Crew<'_>) {}
}

/// The set of the validation, with what goes on beside it.
pub(super) struct SetWithWorkBeside<'validation, Set, Beside> {
    pub(super) set: &'validation mut Set,
    pub(super) beside: &'validation mut Beside,
}

impl<Set: OrderedSet, Beside: BesideTheValidation<Set>> OrderedSet
    for SetWithWorkBeside<'_, Set, Beside>
{
    fn key_preparer(&self) -> Option<KeyPreparer> {
        self.set.key_preparer()
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        self.beside.before_a_block(self.set);
        self.set.connect_checked(block)
    }

    fn connects_together(&self) -> bool {
        self.set.connects_together()
    }

    fn connect_together(
        &mut self,
        blocks: Vec<CheckedBlock>,
        crew: &Crew<'_>,
    ) -> ConnectedTogether {
        self.beside.before_several_blocks(self.set, crew);
        self.set.connect_together(blocks, crew)
    }

    fn read_ahead(&mut self, waiting: &CheckedBlock) {
        self.set.read_ahead(waiting);
    }

    fn read_ahead_together(&mut self, waiting: &[&CheckedBlock], crew: &Crew<'_>) {
        self.set.read_ahead_together(waiting, crew);
    }

    fn read_ahead_unchecked(&mut self, height: u32, spent: &[OutPoint]) {
        self.set.read_ahead_unchecked(height, spent);
    }

    fn read_ahead_unchecked_together(
        &mut self,
        first_height: u32,
        spent_by_block: Vec<Vec<OutPoint>>,
        crew: &Crew<'_>,
    ) {
        self.set
            .read_ahead_unchecked_together(first_height, spent_by_block, crew);
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        self.set.disconnect_connected(block)
    }
}

/// The validation of a batch started: its source may read the one after it.
struct BatchStart;

/// The batches a source sends, on the validating thread.
struct ReceivedBatches<SourceError> {
    receiver: Receiver<Result<ReceivedBatch, SourceError>>,
    starts: Sender<BatchStart>,
    /// Called after each start sent, and once at the end, for a source that waits for something else to see it.
    waker: Option<SourceWaker>,
    /// The batch after the one being validated, once it came.
    next: Option<Result<ReceivedBatch, SourceError>>,
}

impl<SourceError> ReceivedBatches<SourceError> {
    /// Waits for the next batch, `meanwhile` running until it comes, for as long as it asks for
    /// another call ([`ValidatedBatchStore::while_waiting_for_a_batch`]).
    fn wait_beside<StoreError>(
        &mut self,
        meanwhile: &mut dyn FnMut() -> Result<Option<Duration>, StoreError>,
    ) -> Result<(), StoreError> {
        while self.next.is_none() {
            // One that is there already does not wait for `meanwhile`.
            match self.receiver.try_recv() {
                Ok(batch) => {
                    self.next = Some(batch);
                    return Ok(());
                }
                Err(TryRecvError::Disconnected) => return Ok(()),
                Err(TryRecvError::Empty) => {}
            }
            let Some(until_the_next_call) = meanwhile()? else {
                return Ok(());
            };
            match self.receiver.recv_timeout(until_the_next_call) {
                Ok(batch) => self.next = Some(batch),
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
        Ok(())
    }

    /// The next batch, awaited if it did not come yet, whose validation starts now; `None`
    /// after the last one.
    fn start_next(&mut self) -> Option<Result<ReceivedBatch, SourceError>> {
        let batch = match self.next.take() {
            Some(batch) => batch,
            None => self.receiver.recv().ok()?,
        };
        // A source that ended hung up: there is none after this batch.
        let is_awaited = self.starts.send(BatchStart).is_ok();
        if is_awaited && let Some(wake) = &self.waker {
            wake();
        }
        Some(batch)
    }
}

/// Announces the first blocks of the next batch as soon as it comes.
impl<Set: OrderedSet, SourceError> BesideTheValidation<Set> for ReceivedBatches<SourceError> {
    fn before_several_blocks(&mut self, set: &mut Set, crew: &Crew<'_>) {
        if self.next.is_some() {
            return;
        }
        // None yet, or none any more: the validation asks again once it needs one.
        let Ok(next) = self.receiver.try_recv() else {
            return;
        };
        if let Ok(batch) = &next {
            announce_first_blocks(batch, set, crew);
        }
        self.next = Some(next);
    }
}

/// Tells `set` the coins the first blocks of `batch` spend.
fn announce_first_blocks<Set: OrderedSet>(batch: &ReceivedBatch, set: &mut Set, crew: &Crew<'_>) {
    let Some(decoded_blocks) = &batch.decoded_blocks else {
        return;
    };
    let block_count = batch.batch.len();
    let positions = 0..block_count.min(BLOCKS_ANNOUNCED_OF_THE_NEXT_BATCH);
    let spent_by_block = positions
        .map(|position| decoded_blocks.spent_by(position))
        .collect();
    set.read_ahead_unchecked_together(batch.batch.first_height(), spent_by_block, crew);
}

/// Sends every batch of `source`, or its first error, until the receiver hangs up: each once
/// the validation of the one before it started.
fn send_every_batch<Source: BatchSource>(
    source: &mut Source,
    sender: &SyncSender<Result<ReceivedBatch, Source::Error>>,
    starts: &Receiver<BatchStart>,
) {
    while let Some(batch) = source.next_batch() {
        let is_error = batch.is_err();
        // Never waits: the batch before it was taken before its validation started.
        let is_taken = sender.send(batch).is_ok();
        if is_error || !is_taken {
            return;
        }
        let has_started = if source.tends_while_waiting() {
            wait_for_the_start_tending(starts, &mut || source.tend())
        } else {
            starts.recv().is_ok()
        };
        if !has_started {
            return;
        }
    }
}

/// Waits until the validation of the batch sent starts, `tend` running meanwhile; whether it
/// did (`false` once the validation stopped). `tend` waits a little itself, so that the loop
/// does not spin; a source with a [`BatchSource::waker`] sees the start at once.
fn wait_for_the_start_tending(starts: &Receiver<BatchStart>, tend: &mut dyn FnMut()) -> bool {
    loop {
        match starts.try_recv() {
            Ok(BatchStart) => return true,
            Err(TryRecvError::Disconnected) => return false,
            Err(TryRecvError::Empty) => tend(),
        }
    }
}

#[cfg(test)]
mod tests;
