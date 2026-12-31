// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a program does once a block is refused: it goes on with the right one, it is told at once, and it
//! remembers only what the block itself is guilty of. And a batch validated on one thread alone.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test helpers: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;

use std::cell::Cell;
use std::collections::HashSet;
use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::{self, ThreadId};
use std::time::Duration;

use bitcoin2050_block_files::{BlockDirectory, NetworkMagic};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, ByteReader, Hash256, OutPoint, SerializedAmount, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness, hex,
};
use bitcoin2050_script::sigops::legacy_sigop_count;
use bitcoin2050_utxo_store::SpentCoins;
use bitcoin2050_validation::chain::{
    BatchLimits, BatchSource, BlockBatch, ChainError, ChainValidator, FeedError, PlacedBatches,
    ReceivedBatch, RefusalScope, RefusedBlock, SourceWaker,
};
use bitcoin2050_validation::check::{CheckError, CheckedBlock};
use bitcoin2050_validation::from_files::{ChainEnd, FilesToValidate, validate_block_files};
use bitcoin2050_validation::pipeline::LARGEST_WORKER_COUNT;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::signet::{
    SIGNET_HEADER, SignetSolution, SignetSolutionError, check_signet_block_solution,
    decode_solution, encode_solution,
};
use bitcoin2050_validation::test_support::{
    GENERATED_FIRST_HEIGHT, check_generated_block, generate_chain, seal_block,
};
use bitcoin2050_validation::verify::{
    ConnectedBlock, InputToVerify, InputVerdict, InputVerifier, SequenceLocks, SpentCoin,
    TransactionVerifyFault, VerificationTally, VerifyError, check_amounts,
    finish_block_verification,
};
use bitcoin2050_validation::{
    ExecutionError, PipelineOptions, ScriptVerifier, ScriptsLeftToVerify, UndoRetention,
    disconnect_blocks,
};
use support::{
    CoinbaseClaim, FEE_SATS, RegtestChain, SUBSIDY_SATS, TestDirectory, coins_of, expected_coins,
    mature_chain, options, with_altered_signature,
};

fn validator_on<'verifier>(
    chain: &RegtestChain,
    verifier: &'verifier ScriptVerifier,
    threads: PipelineOptions,
) -> ChainValidator<'verifier> {
    let genesis = bitcoin::consensus::serialize(&chain.blocks[0]);
    let regtest = &ChainParameters::REGTEST;
    ChainValidator::starting_at_genesis(PreparedSet::new(), &genesis, regtest, verifier, threads)
        .unwrap()
}

/// The blocks of `chain` from `first_height` on, as one batch.
fn batch_from(chain: &RegtestChain, first_height: u32) -> ReceivedBatch {
    let mut batch = BlockBatch::starting_at(first_height);
    for block in &chain.blocks[usize::try_from(first_height).unwrap()..] {
        batch.push(bitcoin::consensus::serialize(block)).unwrap();
    }
    batch.into()
}

/// Ten good blocks, then one that claims a satoshi too many, and the same ten with a good one after them.
fn refused_then_right() -> (RegtestChain, RegtestChain) {
    let mut refused = RegtestChain::new();
    refused.mine_empty_blocks(10);
    let mut right = RegtestChain::new();
    right.blocks.clone_from(&refused.blocks);
    refused.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    right.mine(Vec::new(), CoinbaseClaim::Subsidy);
    (refused, right)
}

/// A peer gives a bad block in the middle of a batch; another peer gives the right one, and the program
/// hands the batch over again. No good block is called invalid for it.
#[test]
fn breaking_the_good_blocks_of_a_batch_given_again_are_not_called_invalid() {
    let (refused, right) = refused_then_right();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&right, &verifier, options(2));
    let first_try = validator.validate_batch(&batch_from(&refused, 1), UndoRetention::Keep);
    let Err(ChainError::InvalidBlock(invalid)) = first_try else {
        panic!("{first_try:?}");
    };
    assert_eq!(invalid.height, 11);

    let again = validator.validate_batch(&batch_from(&right, 1), UndoRetention::Keep);

    if let Err(ChainError::InvalidBlock(accused)) = again {
        panic!("a block that every node takes: {accused}");
    }
}

/// The set holds the ten blocks before the refused one: the validator goes on right after them.
#[test]
fn derived_after_a_refusal_the_next_block_is_the_one_after_those_in_the_set() {
    let (refused, right) = refused_then_right();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&right, &verifier, options(2));
    let first_try = validator.validate_batch(&batch_from(&refused, 1), UndoRetention::Discard);
    assert!(first_try.is_err());
    assert_eq!(validator.set().coin_count(), 10);

    let heights_known = validator.block_times().len();
    let next = validator.validate_batch(&batch_from(&right, 11), UndoRetention::Discard);

    // The genesis block, whose coins are never in the set, and the ten.
    assert_eq!(heights_known, 11);
    assert!(next.is_ok(), "{next:?}");
}

/// The blocks given at once, whatever they are.
struct AtOnce(Option<ReceivedBatch>);

impl BatchSource for AtOnce {
    type Error = Infallible;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, Infallible>> {
        self.0.take().map(Ok)
    }
}

/// A block is missing in what the source gives: the fault is that of the source, not of the block. The program keeps
/// no good block in its records of the refused ones.
#[test]
fn neutral_a_source_that_skips_a_block_has_no_block_refused() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(5);
    let genesis_bytes = bitcoin::consensus::serialize(&chain.blocks[0]);
    let genesis = BlockHeader::decode(&mut ByteReader::new(&genesis_bytes)).unwrap();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&chain, &verifier, options(2));
    let mut with_a_gap = BlockBatch::starting_at(1);
    for block in [&chain.blocks[1], &chain.blocks[3]] {
        with_a_gap
            .push(bitcoin::consensus::serialize(block))
            .unwrap();
    }
    let source = AtOnce(Some(with_a_gap.into()));
    let placed = PlacedBatches::after(&genesis, &[], source, &ChainParameters::REGTEST);

    let error = validator.validate_every_batch_of(placed).unwrap_err();

    assert_eq!(error.refused_block(), None);
}

/// The next block of the network comes in ten minutes; here, in twenty seconds.
const NEXT_BLOCK: Duration = Duration::from_secs(20);
/// Far more than a batch of eleven blocks takes, and far less than the next block.
const ANSWER: Duration = Duration::from_secs(5);

/// The queue of a node, as the README describes it: `next_batch` waits until there is a block. It asks to be
/// woken when the validation has something to say.
struct QueueOfANode {
    first: Option<ReceivedBatch>,
    wake: Sender<()>,
    news: Receiver<()>,
    starts_seen: usize,
}

impl BatchSource for QueueOfANode {
    type Error = Infallible;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, Infallible>> {
        if let Some(batch) = self.first.take() {
            return Some(Ok(batch));
        }
        // The first news is the start of the batch above, already validated or being so.
        while self.news.recv_timeout(NEXT_BLOCK).is_ok() {
            self.starts_seen += 1;
            if self.starts_seen > 1 {
                break;
            }
        }
        None
    }

    fn waker(&self) -> Option<SourceWaker> {
        let wake = self.wake.clone();
        Some(Box::new(move || {
            // A source gone listens no more.
            wake.send(()).ok();
        }))
    }
}

/// A block is refused while the queue waits for the one after it: the program is told now, and not once the
/// network has found another.
#[test]
fn breaking_a_refusal_is_told_without_waiting_for_the_next_block() {
    let (refused, _) = refused_then_right();
    let (wake, news) = channel();
    let queue = QueueOfANode {
        first: Some(batch_from(&refused, 1)),
        wake,
        news,
        starts_seen: 0,
    };
    let (tell, told) = channel();
    let validation = thread::spawn(move || {
        let verifier = ScriptVerifier::new();
        let mut validator = validator_on(&refused, &verifier, options(2));
        let ended = validator.validate_every_batch_of(queue).map(|_times| ());
        tell.send(ended).ok();
    });

    let answer = told.recv_timeout(ANSWER);

    validation.join().unwrap();
    let ended = answer.expect("the refusal waited for the next block");
    assert!(matches!(
        ended,
        Err(FeedError::Validation(ChainError::InvalidBlock(invalid))) if invalid.height == 11
    ));
}

/// The disk of a source failed.
#[derive(Debug, PartialEq, Eq)]
struct DiskFailed;

/// A source that knows its end, `last`: nothing more, or an error. Its waker counts on somebody to listen.
struct EndingSource {
    first: Option<ReceivedBatch>,
    last: Option<Result<ReceivedBatch, DiskFailed>>,
    wake: Sender<()>,
    news: Receiver<()>,
}

impl BatchSource for EndingSource {
    type Error = DiskFailed;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, DiskFailed>> {
        // Whatever was said to it, it brings what it has.
        while self.news.try_recv().is_ok() {}
        self.first.take().map(Ok).or_else(|| self.last.take())
    }

    fn waker(&self) -> Option<SourceWaker> {
        let wake = self.wake.clone();
        Some(Box::new(move || wake.send(()).unwrap()))
    }
}

/// A source that ended by itself has nobody to wake: its chain is valid, or its error is told.
#[test]
fn neutral_a_source_that_ended_is_not_woken_any_more() {
    let (_, chain) = refused_then_right();
    let the_end_of_the_chain = None;
    let an_error = Some(Err(DiskFailed));
    for last in [the_end_of_the_chain, an_error] {
        let expected_error = last.as_ref().map(|_| FeedError::Source(DiskFailed));
        let verifier = ScriptVerifier::new();
        let mut validator = validator_on(&chain, &verifier, options(2));
        let (wake, news) = channel();
        let source = EndingSource {
            first: Some(batch_from(&chain, 1)),
            last,
            wake,
            news,
        };

        let ended = validator.validate_every_batch_of(source);

        assert_eq!(ended.err(), expected_error);
        assert_eq!(validator.block_times().len(), chain.blocks.len());
    }
}

/// How long a waker gives its source to be gone: far more than a thread takes to end.
const TIME_TO_BE_GONE: Duration = Duration::from_millis(500);

/// What a source does once it has nothing more to give.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LastAct {
    Ends,
    Dies,
}

/// A source with a slow waker, that speaks once the source is gone, or has had the time to go.
struct SlowlyWoken {
    /// Dropped before `_alive`: who hears that it hung up knows that this one is gone.
    source: EndingSource,
    /// Says nothing: it hangs up.
    _alive: Sender<Infallible>,
    is_alive: Cell<Option<Receiver<Infallible>>>,
    last_act: LastAct,
}

impl SlowlyWoken {
    fn giving(batch: ReceivedBatch, last_act: LastAct) -> SlowlyWoken {
        let (wake, news) = channel();
        let (alive, is_alive) = channel();
        SlowlyWoken {
            source: EndingSource {
                first: Some(batch),
                last: None,
                wake,
                news,
            },
            _alive: alive,
            is_alive: Cell::new(Some(is_alive)),
            last_act,
        }
    }
}

impl BatchSource for SlowlyWoken {
    type Error = DiskFailed;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, DiskFailed>> {
        let next = self.source.next_batch();
        let is_time_to_die = next.is_none() && self.last_act == LastAct::Dies;
        assert!(!is_time_to_die, "a source that dies, on purpose");
        next
    }

    fn waker(&self) -> Option<SourceWaker> {
        let wake = self.source.waker()?;
        let is_alive = self.is_alive.take()?;
        Some(Box::new(move || {
            is_alive.recv_timeout(TIME_TO_BE_GONE).unwrap_err();
            wake();
        }))
    }
}

/// The start of its last batch is told to a source at the very moment it ends: it is still there to hear it.
#[test]
fn neutral_a_source_that_ends_while_it_is_woken_is_there_to_hear_it() {
    let (_, chain) = refused_then_right();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&chain, &verifier, options(2));
    let source = SlowlyWoken::giving(batch_from(&chain, 1), LastAct::Ends);

    let ended = validator.validate_every_batch_of(source);

    assert_eq!(ended.err(), None);
    assert_eq!(validator.block_times().len(), chain.blocks.len());
}

/// The same of a source whose thread dies: the validation says so, and does not die with it.
#[test]
fn breaking_a_source_that_dies_while_it_is_woken_is_told_and_no_more() {
    let (_, chain) = refused_then_right();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&chain, &verifier, options(2));
    let source = SlowlyWoken::giving(batch_from(&chain, 1), LastAct::Dies);

    let ended = validator.validate_every_batch_of(source);

    assert_eq!(ended.err(), Some(FeedError::SourceStopped));
    assert_eq!(validator.block_times().len(), chain.blocks.len());
}

/// The section of the README on the block that a program keeps in its records.
fn section_on_the_refused_block() -> String {
    let readme = include_str!("../README.md");
    let (_, from_the_title) = readme
        .split_once("## Keep the block that was refused")
        .unwrap();
    let (section, _) = from_the_title.split_once("\n## ").unwrap();
    section.to_owned()
}

/// A copy changed on the way has the hash of the good block, and a block early by the clock of this machine
/// is good in two hours: whoever remembers either as invalid leaves the chain of everybody else.
#[test]
fn derived_the_readme_says_which_refusals_are_not_to_be_remembered() {
    let section = section_on_the_refused_block();

    assert!(section.contains("time-too-new"), "{section}");
    assert!(section.contains("copy"), "{section}");
}

/// Only what the block itself is guilty of is remembered: the five reasons of a changed copy, and the one of the clock, are not.
#[test]
fn derived_the_scope_of_a_refusal_says_what_to_remember() {
    let scope_of = |reason: Option<&str>| {
        let refused = RefusedBlock {
            height: Some(1),
            block_hash: BlockHash::default(),
            reject_reason: reason.map(str::to_owned),
        };
        refused.scope()
    };
    for reason in [
        "bad-txnmrklroot",
        "bad-txns-duplicate",
        "bad-witness-nonce-size",
        "bad-witness-merkle-match",
        "unexpected-witness",
    ] {
        assert_eq!(scope_of(Some(reason)), RefusalScope::ThisCopy, "{reason}");
    }
    assert_eq!(scope_of(None), RefusalScope::ThisCopy);
    assert_eq!(scope_of(Some("time-too-new")), RefusalScope::ThisMoment);
    for reason in [
        "bad-cb-amount",
        "high-hash",
        "time-too-old",
        "bad-txns-BIP30",
    ] {
        assert_eq!(scope_of(Some(reason)), RefusalScope::TheBlock, "{reason}");
    }
}

/// A copy with one bit changed in a transaction: refused, and the block of this hash is not to blame.
#[test]
fn inverse_a_copy_changed_on_the_way_is_not_the_block() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(3);
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&chain, &verifier, options(2));
    let mut changed = bitcoin::consensus::serialize(&chain.blocks[1]);
    let last = changed.len() - 1;
    changed[last] ^= 1;
    let mut batch = BlockBatch::starting_at(1);
    batch.push(changed).unwrap();
    let genesis_bytes = bitcoin::consensus::serialize(&chain.blocks[0]);
    let genesis = BlockHeader::decode(&mut ByteReader::new(&genesis_bytes)).unwrap();
    let source = AtOnce(Some(batch.into()));
    let placed = PlacedBatches::after(&genesis, &[], source, &ChainParameters::REGTEST);

    let error = validator.validate_every_batch_of(placed).unwrap_err();

    let refused = error.refused_block().unwrap();
    assert_eq!(refused.reject_reason.as_deref(), Some("bad-txnmrklroot"));
    assert_eq!(refused.scope(), RefusalScope::ThisCopy);
}

/// A block that spends a coinbase, valid or with its signature changed.
fn chain_with_a_spend(is_signature_right: bool) -> RegtestChain {
    let mut chain = mature_chain();
    let spend = chain.spend(
        &[chain.coinbase_outpoint(1)],
        vec![chain.output_to_key(SUBSIDY_SATS - FEE_SATS)],
    );
    let block = chain.block_on_tip(vec![spend], CoinbaseClaim::Subsidy);
    chain.blocks.push(if is_signature_right {
        block
    } else {
        with_altered_signature(&block, 1)
    });
    chain
}

/// On the calling thread alone or on all of them: the same answer, the same records, which undo the
/// blocks, and the same coins.
#[test]
fn neutral_a_batch_validated_on_the_calling_thread_alone_gives_the_same() {
    for is_signature_right in [true, false] {
        let chain = chain_with_a_spend(is_signature_right);
        let verifier = ScriptVerifier::new();
        let mut alone = validator_on(&chain, &verifier, options(4));
        let mut together = validator_on(&chain, &verifier, options(4));
        let batch = batch_from(&chain, 1);

        let by_one = alone.validate_batch_on_this_thread(&batch, UndoRetention::Keep);
        let by_all = together.validate_batch(&batch, UndoRetention::Keep);

        assert_eq!(by_one, by_all);
        assert_eq!(by_one.is_ok(), is_signature_right);
        assert_eq!(coins_of(alone.set()), coins_of(together.set()));
        assert_eq!(alone.block_times(), together.block_times());
        if let Ok(records) = by_one {
            assert_eq!(coins_of(alone.set()), expected_coins(&chain.blocks));
            disconnect_blocks(alone.set_mut(), &records).unwrap();
            assert_eq!(alone.set().coin_count(), 0);
        }
    }
}

/// On the calling thread while the scripts are cheap, the others held back, or on all of them
/// from the start: the same answer, the same records and the same coins, whatever is said of the
/// scripts left to verify.
#[test]
fn derived_a_batch_validated_alone_while_cheap_gives_the_same() {
    let said_left = [
        ScriptsLeftToVerify::default(),
        ScriptsLeftToVerify::of_first_block(vec![1]),
        ScriptsLeftToVerify::of_first_block(vec![0, 1, 99]),
    ];
    for is_signature_right in [true, false] {
        for scripts_left in &said_left {
            let chain = chain_with_a_spend(is_signature_right);
            let verifier = ScriptVerifier::new();
            let mut held_back = validator_on(&chain, &verifier, options(4));
            let mut together = validator_on(&chain, &verifier, options(4));
            let batch = batch_from(&chain, 1);

            let while_cheap = held_back.validate_batch_on_this_thread_while_cheap(
                &batch,
                UndoRetention::Keep,
                scripts_left,
            );
            let by_all = together.validate_batch(&batch, UndoRetention::Keep);

            assert_eq!(while_cheap, by_all);
            assert_eq!(while_cheap.is_ok(), is_signature_right);
            assert_eq!(coins_of(held_back.set()), coins_of(together.set()));
            assert_eq!(held_back.block_times(), together.block_times());
        }
    }
}

/// A verifier that notes the threads that call it, and takes its time: other threads, if any were
/// awake, would take their share of the inputs meanwhile.
struct ThreadNotingVerifier {
    scripts: ScriptVerifier,
    threads: Mutex<HashSet<ThreadId>>,
}

impl InputVerifier for ThreadNotingVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        self.threads.lock().unwrap().insert(thread::current().id());
        thread::sleep(TIME_OF_ONE_INPUT);
        self.scripts.verify_input(input)
    }
}

/// How long the noting verifier keeps each input: long enough for a thread that waits to take the next one.
const TIME_OF_ONE_INPUT: Duration = Duration::from_millis(20);
const INPUTS_OF_THE_SPEND: u32 = 8;

/// A block that spends eight coinbases in one transaction, each input in a slice of its own.
fn chain_with_a_spend_of_eight_inputs() -> RegtestChain {
    let mut chain = mature_chain();
    chain.mine_empty_blocks(INPUTS_OF_THE_SPEND);
    let coinbases: Vec<_> = (1..=INPUTS_OF_THE_SPEND)
        .map(|height| chain.coinbase_outpoint(height))
        .collect();
    let spend = chain.spend(
        &coinbases,
        vec![chain.output_to_key(SUBSIDY_SATS - FEE_SATS)],
    );
    let block = chain.block_on_tip(vec![spend], CoinbaseClaim::Subsidy);
    chain.blocks.push(block);
    chain
}

/// Asked for the calling thread alone, the validation wakes no other, whatever the options say:
/// the eight inputs are verified by the thread that called, and the block is valid.
#[test]
fn derived_a_batch_validated_on_the_calling_thread_is_verified_by_no_other() {
    let chain = chain_with_a_spend_of_eight_inputs();
    let verifier = ThreadNotingVerifier {
        scripts: ScriptVerifier::new(),
        threads: Mutex::new(HashSet::new()),
    };
    let one_input_a_slice = PipelineOptions {
        verify_slice_input_bytes: NonZeroUsize::MIN,
        ..options(4)
    };
    let genesis = bitcoin::consensus::serialize(&chain.blocks[0]);
    let regtest = &ChainParameters::REGTEST;
    let mut alone = ChainValidator::starting_at_genesis(
        PreparedSet::new(),
        &genesis,
        regtest,
        &verifier,
        one_input_a_slice,
    )
    .unwrap();
    let batch = batch_from(&chain, 1);

    let records = alone.validate_batch_on_this_thread(&batch, UndoRetention::Keep);

    assert_eq!(records.map(|kept| kept.len()), Ok(chain.blocks.len() - 1));
    let threads_seen = verifier.threads.lock().unwrap().clone();
    assert_eq!(threads_seen, HashSet::from([thread::current().id()]));
}

/// The threads asked for are counted before anything is read: the files of the main network take minutes.
#[test]
fn breaking_too_many_threads_are_refused_before_the_files_are_read() {
    let directory = TestDirectory::new("no-files");
    let files = FilesToValidate {
        directory: &BlockDirectory::open(&directory.path, NetworkMagic::REGTEST).unwrap(),
        parameters: &ChainParameters::REGTEST,
        end: ChainEnd::MostWork,
        batch_limits: BatchLimits {
            target_bytes: 1 << 20,
            max_blocks: 10,
        },
    };
    let too_many = PipelineOptions {
        worker_count: LARGEST_WORKER_COUNT + 1,
        ..PipelineOptions::with_threads(NonZeroUsize::MIN)
    };

    let refused = validate_block_files(&files, &ScriptVerifier::new(), too_many).unwrap_err();

    let expected = ExecutionError::TooManyWorkers {
        worker_count: LARGEST_WORKER_COUNT + 1,
    };
    assert_eq!(
        refused,
        FeedError::Validation(ChainError::Execution(expected))
    );
}

/// A coin of `height`, worth a thousand satoshis.
fn coin_at(height: u32, is_coinbase: bool) -> SpentCoin {
    SpentCoin {
        height,
        is_coinbase,
        amount_sats: 1_000,
    }
}

/// A transaction of the second version, with an input for each of `sequences`, that pays nothing.
fn spending_with(sequences: &[u32]) -> Transaction {
    let mut inputs = Vec::new();
    for (output_index, sequence) in (0_u32..).zip(sequences) {
        inputs.push(TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
                output_index,
            },
            script_sig: Vec::new(),
            sequence: *sequence,
            witness: Witness::default(),
        });
    }
    Transaction {
        version: 2,
        inputs,
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

/// The bit of a sequence that locks nothing, and the one of a lock in time (BIP68).
const NO_LOCK: u32 = 1 << 31;
const IN_TIME: u32 = 1 << 22;

/// A transaction waits for the last of its locks, whichever input has it, and an input without a lock hides none
/// of the others: every other test has a single input.
#[test]
fn breaking_every_input_counts_in_the_locks_of_a_transaction() {
    let coins = [
        coin_at(100, false),
        coin_at(100, false),
        coin_at(100, false),
    ];
    let time_at = |height: u32| -> Result<i64, ()> { Ok(i64::from(height) * 600) };
    let locks_of = |sequences: [u32; 3]| {
        SequenceLocks::for_transaction(&spending_with(&sequences), coins, time_at).unwrap()
    };
    for sequences in [
        [30, 5, 1],
        [5, 30, 1],
        [1, 5, 30],
        [NO_LOCK, 30, NO_LOCK | 0x5a],
    ] {
        assert_eq!(locks_of(sequences).last_locked_height, 129, "{sequences:?}");
    }
    let long = IN_TIME | 8;
    let short = IN_TIME | 2;
    for sequences in [
        [long, short, short],
        [short, long, short],
        [NO_LOCK, short, long],
    ] {
        // The block before the coins is of height 99; eight times 512 seconds, less one.
        let locks = locks_of(sequences);
        assert_eq!(
            locks.last_locked_time,
            99 * 600 + 4_096 - 1,
            "{sequences:?}"
        );
    }
}

/// The coinbase that is too young is found at any input.
#[test]
fn breaking_a_young_coinbase_is_refused_at_any_input() {
    let transaction = spending_with(&[u32::MAX; 3]);
    for young in 0..3 {
        let mut coins = [coin_at(1, true); 3];
        coins[young].height = 101;
        let refused = check_amounts(&transaction, coins, 200).unwrap_err();
        assert_eq!(
            refused,
            TransactionVerifyFault::PrematureCoinbaseSpend {
                input_index: young,
                depth_blocks: 99,
            }
        );
    }
}

/// A generated block that commits to its witnesses.
fn generated_block() -> Block {
    let chain = generate_chain(6, 32, 1, &[]);
    Block::decode_exact(&chain.blocks[0]).unwrap()
}

fn checked(block: &Block) -> Result<CheckedBlock, CheckError> {
    let bytes = block.encode(TransactionEncoding::WithWitness);
    check_generated_block(&bytes, GENERATED_FIRST_HEIGHT)
}

/// The witness of the coinbase is the reserved value and nothing else (BIP141): with a second item, nodes answer
/// `bad-witness-nonce-size`.
#[test]
fn breaking_a_second_item_beside_the_reserved_value_is_refused() {
    let mut block = generated_block();
    let reserved_value = block.transactions[0].inputs[0].witness.only_item();
    let reserved_value = reserved_value.unwrap().to_vec();
    assert!(checked(&block).is_ok());
    block.transactions[0].inputs[0].witness =
        Witness::from_items(vec![reserved_value.clone(), reserved_value]);

    assert_eq!(
        checked(&block).err(),
        Some(CheckError::WitnessReservedValueSize)
    );
}

/// The signature operations of the coinbase count in the cost of the block: twenty thousand reach the limit alone.
#[test]
fn breaking_one_operation_beside_a_coinbase_at_the_limit_is_too_many() {
    let mut block = generated_block();
    block.transactions.truncate(1);
    let others = legacy_sigop_count(&block.transactions[0]);
    let missing = usize::try_from(20_000 - others).unwrap();
    block.transactions[0].outputs.insert(
        0,
        TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![0xac; missing].into(),
        },
    );
    seal_block(&mut block);
    let connected = ConnectedBlock::new(checked(&block).unwrap(), SpentCoins::default()).unwrap();
    let with_cost = |sigop_cost| VerificationTally {
        sigop_cost,
        ..VerificationTally::default()
    };

    assert_eq!(
        finish_block_verification(&connected, with_cost(1)),
        Err(VerifyError::SigOpCostTooHigh { sigop_cost: 80_001 })
    );
    let at_the_limit = finish_block_verification(&connected, with_cost(0));
    assert!(!matches!(
        at_the_limit,
        Err(VerifyError::SigOpCostTooHigh { .. })
    ));
}

/// A block of the shared signet, and the solution that its coinbase carries.
fn signet_block() -> (Block, SignetSolution) {
    let digits = include_str!("data/signet/block-269206.hex").trim();
    let block = Block::decode_exact(&hex::decode(digits).unwrap()).unwrap();
    let script = signet_script_of(&block);
    let solution = decode_solution(&script[position_of_the_mark(&script) + 4..]).unwrap();
    (block, solution)
}

fn signet_script_of(block: &Block) -> Vec<u8> {
    let outputs = block.transactions[0].outputs.iter();
    let mut scripts = outputs.map(|output| output.script_pubkey.to_vec());
    scripts
        .find(|script| script.windows(4).any(|window| window == SIGNET_HEADER))
        .unwrap()
}

fn position_of_the_mark(script: &[u8]) -> usize {
    let mut windows = script.windows(4);
    windows.position(|window| window == SIGNET_HEADER).unwrap()
}

/// What the challenge of the shared signet says of `block` with `solution` in the place of its own.
fn verdict_with(block: &Block, solution: &SignetSolution) -> Result<(), SignetSolutionError> {
    let script = signet_script_of(block);
    let mark = position_of_the_mark(&script);
    let push_start = if script[mark - 2] == 0x4c {
        mark - 2
    } else {
        mark - 1
    };
    let data = [&SIGNET_HEADER[..], &encode_solution(solution)].concat();
    let size = u8::try_from(data.len()).unwrap();
    let changed_script = [&script[..push_start], &[0x4c, size], &data].concat();
    let mut changed = block.clone();
    for output in &mut changed.transactions[0].outputs {
        if output.script_pubkey.to_vec() == script {
            output.script_pubkey = changed_script.clone().into();
        }
    }
    let signet = &ChainParameters::SIGNET;
    check_signet_block_solution(
        &changed,
        block.header.block_hash(),
        signet.genesis_block_hash(),
        signet.signet_challenge().unwrap(),
    )
}

/// BIP325 checks a solution under BIP16, BIP141, BIP66 and BIP147. The value that a multisig drops is empty (BIP147).
#[test]
fn breaking_a_signet_solution_whose_dropped_value_is_not_empty_is_refused() {
    let (block, mut solution) = signet_block();
    assert_eq!(verdict_with(&block, &solution), Ok(()));
    assert_eq!(solution.script_sig[0], 0x00);
    solution.script_sig[0] = 0x51;

    assert!(matches!(
        verdict_with(&block, &solution),
        Err(SignetSolutionError::ChallengeNotSatisfied(_))
    ));
}

/// And a signature is in strict DER (BIP66): one zero too many before `r`, which older rules read past.
#[test]
fn breaking_a_signet_solution_signed_out_of_strict_der_is_refused() {
    let (block, mut solution) = signet_block();
    // OP_0, the size of the push, 0x30, the size of the rest, 0x02, the size of `r`, `r`.
    let script_sig = &mut solution.script_sig;
    assert_eq!((script_sig[2], script_sig[4]), (0x30, 0x02));
    script_sig[1] += 1;
    script_sig[3] += 1;
    script_sig[5] += 1;
    script_sig.insert(6, 0x00);

    assert!(matches!(
        verdict_with(&block, &solution),
        Err(SignetSolutionError::ChallengeNotSatisfied(_))
    ));
}
