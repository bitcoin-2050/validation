// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The batches a source sends, one ahead of the validation.

use std::sync::mpsc::{Receiver, SyncSender, channel, sync_channel};
use std::thread;
use std::time::Duration;

use bitcoin2050_primitives::{Block, IdentifiedBlock};
use bitcoin2050_utxo_store::{ApplyError, OutPoint, SpentCoins};

use super::{
    BLOCKS_ANNOUNCED_OF_THE_NEXT_BATCH, BatchStart, BesideTheValidation, ReceivedBatches,
    wait_for_the_start_tending,
};
use crate::chain::{BlockBatch, ReceivedBatch};
use crate::check::{CheckedBlock, DecodedBlocks};
use crate::connect::OrderedSet;
use crate::prepared_set::KeyPreparer;
use crate::test_support::{GeneratedChain, generate_chain};
use crate::verify::ConnectedBlock;

/// How long the busy validation takes before it starts the batch.
const VALIDATION_BUSY: Duration = Duration::from_millis(50);
/// How long one tending waits.
const TEND_WAIT: Duration = Duration::from_millis(1);

/// While the validation is busy, the source tends; it goes on once its batch started.
#[test]
fn passing_the_source_tends_while_the_validation_is_busy_then_goes_on() {
    let (starts, started) = channel();
    let busy_validation = thread::spawn(move || {
        thread::sleep(VALIDATION_BUSY);
        starts.send(BatchStart).is_ok()
    });
    let mut tended = 0_u32;

    let has_started = wait_for_the_start_tending(&started, &mut || {
        tended += 1;
        thread::sleep(TEND_WAIT);
    });

    assert!(has_started);
    assert!(tended > 0);
    assert!(busy_validation.join().unwrap());
}

/// The start is there when the source wakes: it does not go back to its wait for another round.
#[test]
fn passing_the_source_is_woken_once_its_batch_started() {
    let (mut batches, sender, started) = batches_of_a_source();
    let (note, noted) = channel();
    batches.waker = Some(Box::new(move || {
        note.send(started.try_recv().is_ok()).unwrap();
    }));
    sender.send(Err("no peer left")).unwrap();

    let _batch = batches.start_next();

    assert_eq!(noted.try_iter().collect::<Vec<_>>(), [true]);
}

/// Nobody is woken after the last batch, whose source is gone.
#[test]
fn breaking_a_source_gone_is_not_woken() {
    let (mut batches, sender, started) = batches_of_a_source();
    let (note, noted) = channel();
    batches.waker = Some(Box::new(move || note.send(()).unwrap()));
    sender.send(Err("no peer left")).unwrap();
    drop(started);

    let _batch = batches.start_next();

    assert_eq!(noted.try_iter().count(), 0);
}

/// A validation gone stops the source: nothing starts.
#[test]
fn breaking_a_validation_gone_stops_the_source() {
    let (starts, started) = channel();
    drop(starts);

    let has_started = wait_for_the_start_tending(&started, &mut || {});

    assert!(!has_started);
}

/// A set that notes the blocks it is told of, and connects none.
#[derive(Default)]
struct NotingSet {
    told: Vec<(u32, Vec<OutPoint>)>,
}

impl OrderedSet for NotingSet {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        None
    }

    fn connect_checked(&mut self, _block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        Ok(SpentCoins::default())
    }

    fn read_ahead_unchecked(&mut self, height: u32, spent: &[OutPoint]) {
        self.told.push((height, spent.to_vec()));
    }

    fn disconnect_connected(&mut self, _block: &ConnectedBlock) -> Result<(), ApplyError> {
        Ok(())
    }
}

type TestBatch = Result<ReceivedBatch, &'static str>;

/// The batches of a source, its end to send them, and its end to know that one started.
fn batches_of_a_source() -> (
    ReceivedBatches<&'static str>,
    SyncSender<TestBatch>,
    Receiver<BatchStart>,
) {
    let (sender, receiver) = sync_channel(1);
    let (starts, started) = channel();
    let batches = ReceivedBatches {
        receiver,
        starts,
        waker: None,
        next: None,
    };
    (batches, sender, started)
}

fn decoded(chain: &GeneratedChain) -> Vec<IdentifiedBlock> {
    let mut blocks = Vec::new();
    for bytes in &chain.blocks {
        blocks.push(Block::decode_exact_with_identifiers(bytes).unwrap());
    }
    blocks
}

/// The whole of `chain` as one batch, its blocks decoded when `is_decoded`.
fn batch_of(chain: &GeneratedChain, is_decoded: bool) -> ReceivedBatch {
    let mut batch = BlockBatch::starting_at(chain.first_height);
    for block_bytes in &chain.blocks {
        batch.push(block_bytes.clone()).unwrap();
    }
    ReceivedBatch {
        batch,
        decoded_blocks: is_decoded.then(|| DecodedBlocks::new(decoded(chain))),
    }
}

/// The set is told what the first blocks of the next batch spend while the batch before
/// it is validated, once.
#[test]
fn passing_the_first_blocks_of_the_next_batch_are_told_to_the_set_once() {
    let chain = generate_chain(5, 200, BLOCKS_ANNOUNCED_OF_THE_NEXT_BATCH + 3, &[]);
    let (mut batches, sender, _started) = batches_of_a_source();
    let mut set = NotingSet::default();
    sender.send(Ok(batch_of(&chain, true))).unwrap();

    batches.before_a_block(&mut set);
    batches.before_a_block(&mut set);

    let mut expected = Vec::new();
    for (height, identified) in (chain.first_height..).zip(decoded(&chain)) {
        let mut spent = Vec::new();
        for transaction in identified.block().transactions.iter().skip(1) {
            for input in &transaction.inputs {
                spent.push(OutPoint::from(input.previous_output));
            }
        }
        expected.push((height, spent));
    }
    expected.truncate(BLOCKS_ANNOUNCED_OF_THE_NEXT_BATCH);
    assert_eq!(set.told, expected);
}

/// An error the source sends while a batch is validated waits for its turn.
#[test]
fn breaking_an_error_that_comes_early_is_given_at_its_turn() {
    let (mut batches, sender, _started) = batches_of_a_source();
    let mut set = NotingSet::default();
    sender.send(Err("no peer left")).unwrap();

    batches.before_a_block(&mut set);

    assert_eq!(set.told, Vec::new());
    assert_eq!(batches.start_next().unwrap().unwrap_err(), "no peer left");
}

/// Nothing came yet, or a batch whose source decodes nothing: nothing is told, and the
/// batch is validated all the same.
#[test]
fn neutral_without_decoded_blocks_nothing_is_told() {
    let chain = generate_chain(6, 50, 3, &[]);
    let (mut batches, sender, _started) = batches_of_a_source();
    let mut set = NotingSet::default();

    batches.before_a_block(&mut set);
    sender.send(Ok(batch_of(&chain, false))).unwrap();
    batches.before_a_block(&mut set);
    let next = batches.start_next().unwrap().unwrap();

    assert_eq!(set.told, Vec::new());
    assert_eq!(next.batch.blocks(), chain.blocks);
}

/// The source may read on only once its batch started, not as soon as it was looked at:
/// no third batch in memory. The end of the source ends the batches.
#[test]
fn inverse_a_batch_looked_at_early_starts_at_its_turn() {
    let chain = generate_chain(7, 50, 2, &[]);
    let (mut batches, sender, started) = batches_of_a_source();
    sender.send(Ok(batch_of(&chain, true))).unwrap();
    drop(sender);

    batches.before_a_block(&mut NotingSet::default());
    let was_started_early = started.try_recv().is_ok();
    let first = batches.start_next();

    assert!(!was_started_early);
    assert!(started.try_recv().is_ok());
    assert!(first.unwrap().is_ok());
    assert!(batches.start_next().is_none());
}

/// The store is called again and again while the source brings nothing, and the batch is taken as soon as it comes.
#[test]
fn passing_the_store_is_called_until_the_batch_comes() {
    const CALLS_BEFORE_THE_BATCH: u32 = 3;
    let (mut batches, sender, _started) = batches_of_a_source();
    let mut calls = 0;

    let waited = batches.wait_beside(&mut || {
        calls += 1;
        if calls == CALLS_BEFORE_THE_BATCH {
            sender.send(Err("no peer left")).unwrap();
        }
        Ok::<_, &str>(Some(TEND_WAIT))
    });

    assert_eq!(waited, Ok(()));
    assert_eq!(calls, CALLS_BEFORE_THE_BATCH);
    assert_eq!(batches.start_next().unwrap().unwrap_err(), "no peer left");
}

/// What the store refuses stops the validation, a batch or not.
#[test]
fn breaking_a_store_that_fails_while_it_waits_ends_the_wait() {
    let (mut batches, _sender, _started) = batches_of_a_source();

    let waited = batches.wait_beside(&mut || Err("the disk is full"));

    assert_eq!(waited, Err("the disk is full"));
}

/// A batch that is there already does not wait for the store, nor does the end of the source.
#[test]
fn neutral_a_batch_that_is_there_waits_for_nobody() {
    let (mut batches, sender, _started) = batches_of_a_source();
    sender.send(Err("no peer left")).unwrap();
    let mut never = || -> Result<Option<Duration>, &str> { Err("called") };

    assert_eq!(batches.wait_beside(&mut never), Ok(()));
    let taken = batches.start_next();
    drop(sender);
    assert_eq!(batches.wait_beside(&mut never), Ok(()));

    assert_eq!(taken.unwrap().unwrap_err(), "no peer left");
    assert!(batches.start_next().is_none());
}
