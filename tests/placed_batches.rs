// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules that depend on the blocks before, applied to blocks that anyone brings: the same as
//! those of the block files, and a source that is wrong is told apart from a block that is.

mod support;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use bitcoin::block::Version;
use bitcoin::script::Builder;
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::{BlockHeader, ByteReader};
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::{
    BatchSource, BlockBatch, ChainError, ChainValidator, FeedError, OutOfPlace, PlaceFault,
    PlacedBatches, PlacedError, ReceivedBatch, RefusedBlock, SourceWaker, ValidatedChain,
};
use bitcoin2050_validation::prepared_set::PreparedSet;
use support::{
    CoinbaseClaim, RegtestChain, chain_spending_a_rare_script, coins_of, expected_coins,
    mine_again, options, our_block_hash,
};

const BLOCKS_PER_BATCH: usize = 8;

/// The blocks of a chain given a few at a time, then a failure if one is planned.
struct Waiting {
    blocks: Vec<Vec<u8>>,
    next_height: u32,
    failure: Option<&'static str>,
}

impl Waiting {
    /// The blocks of `chain` from `first_height` on.
    fn from_height(chain: &RegtestChain, first_height: u32) -> Waiting {
        let already_there = usize::try_from(first_height).unwrap();
        let blocks = chain.blocks.iter().skip(already_there);
        Waiting {
            blocks: blocks.map(bitcoin::consensus::serialize).collect(),
            next_height: first_height,
            failure: None,
        }
    }
}

impl BatchSource for Waiting {
    type Error = &'static str;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, &'static str>> {
        if self.blocks.is_empty() {
            return self.failure.take().map(Err);
        }
        let count = self.blocks.len().min(BLOCKS_PER_BATCH);
        let mut batch = BlockBatch::starting_at(self.next_height);
        for block_bytes in self.blocks.drain(..count) {
            batch.push(block_bytes).unwrap();
        }
        self.next_height += u32::try_from(count).unwrap();
        Some(Ok(ReceivedBatch::from(batch)))
    }
}

/// Our headers of the blocks of `chain` below `height`.
fn headers_below(chain: &RegtestChain, height: u32) -> Vec<BlockHeader> {
    let count = usize::try_from(height).unwrap();
    let mut headers = Vec::new();
    for block in chain.blocks.iter().take(count) {
        let header_bytes = bitcoin::consensus::serialize(&block.header);
        headers.push(BlockHeader::decode(&mut ByteReader::new(&header_bytes)).unwrap());
    }
    headers
}

fn placed<Source: BatchSource>(chain: &RegtestChain, source: Source) -> PlacedBatches<Source> {
    let genesis = headers_below(chain, 1)[0];
    PlacedBatches::after(&genesis, &[], source, &ChainParameters::REGTEST)
}

fn validated<Source: BatchSource>(
    chain: &RegtestChain,
    source: Source,
) -> Result<ValidatedChain, FeedError<Source::Error>> {
    let verifier = ScriptVerifier::new();
    let genesis = bitcoin::consensus::serialize(&chain.blocks[0]);
    let mut validator = ChainValidator::starting_at_genesis(
        PreparedSet::new(),
        &genesis,
        &ChainParameters::REGTEST,
        &verifier,
        options(2),
    )
    .unwrap();
    validator.validate_every_batch_of(source)?;
    Ok(validator.finish().unwrap())
}

/// The refusal that ends the batches of `source`, and how many blocks came before it.
fn refusal_after(mut source: PlacedBatches<Waiting>) -> (usize, OutOfPlace) {
    let mut placed_count = 0;
    while let Some(given) = source.next_batch() {
        match given {
            Ok(received) => placed_count += received.batch.len(),
            Err(PlacedError::OutOfPlace(refusal)) => return (placed_count, refusal),
            Err(PlacedError::Source(error)) => panic!("{error}"),
        }
    }
    panic!("every block was taken");
}

#[test]
fn passing_a_valid_chain_goes_through_and_leaves_its_coins() {
    let chain = chain_spending_a_rare_script();
    let source = placed(&chain, Waiting::from_height(&chain, 1));

    let validated = validated(&chain, source).unwrap();

    assert_eq!(coins_of(&validated.set), expected_coins(&chain.blocks));
}

/// A program keeps the block refused in its records, whichever side refused it, and blames none when its own source failed.
#[test]
fn inverse_the_refused_block_is_given_whoever_brings_the_blocks() {
    let mut greedy = RegtestChain::new();
    greedy.mine_empty_blocks(10);
    greedy.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let mut out_of_place = RegtestChain::new();
    out_of_place.mine_empty_blocks(10);
    let mut old_version = out_of_place.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    old_version.header.version = Version::from_consensus(3);
    out_of_place.blocks.push(mine_again(old_version));

    for (chain, reason) in [
        (&greedy, "bad-cb-amount"),
        (&out_of_place, "bad-version(0x00000003)"),
    ] {
        let error = validated(chain, placed(chain, Waiting::from_height(chain, 1))).unwrap_err();
        let expected = RefusedBlock {
            height: Some(11),
            block_hash: our_block_hash(chain.blocks[11].block_hash()),
            reject_reason: Some(reason.to_owned()),
        };
        assert_eq!(error.refused_block(), Some(expected));
    }

    let mut cut = Waiting::from_height(&greedy, 1);
    cut.blocks.pop();
    cut.failure = Some("the line was cut");
    let error = validated(&greedy, placed(&greedy, cut)).unwrap_err();
    assert_eq!(
        error,
        FeedError::Source(PlacedError::Source("the line was cut"))
    );
    assert_eq!(error.refused_block(), None);
}

/// The validator alone takes this chain: it has no header to judge the version by.
#[test]
fn breaking_a_block_that_only_its_place_refuses_is_named() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(10);
    let mut old_version = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    old_version.header.version = Version::from_consensus(3);
    chain.blocks.push(mine_again(old_version));
    chain.mine_empty_blocks(2);
    assert!(validated(&chain, Waiting::from_height(&chain, 1)).is_ok());

    let source = placed(&chain, Waiting::from_height(&chain, 1));
    let Err(FeedError::Source(PlacedError::OutOfPlace(refusal))) = validated(&chain, source) else {
        panic!("the chain was taken");
    };

    assert_eq!(refusal.height, 11);
    let broken_block = &chain.blocks[11];
    assert_eq!(
        refusal.block_hash,
        our_block_hash(broken_block.block_hash())
    );
    let reason = refusal.reject_reason();
    assert_eq!(reason.as_deref(), Some("bad-version(0x00000003)"));
}

/// A copy whose coinbase was changed on the way writes another height. The block is not at fault: it is
/// refused as a copy that is not the block, which nobody remembers as invalid.
#[test]
fn breaking_a_changed_copy_is_not_blamed_on_the_block() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(3);
    let mut copy = chain.blocks[3].clone();
    copy.txdata[0].input[0].script_sig = Builder::new().push_int(400).push_int(0).into_script();
    assert_eq!(copy.block_hash(), chain.blocks[3].block_hash());
    chain.blocks[3] = copy;

    let ended = validated(&chain, placed(&chain, Waiting::from_height(&chain, 1))).map(|_| ());

    let Err(FeedError::Validation(ChainError::InvalidBlock(invalid))) = ended else {
        panic!("{ended:?}");
    };
    assert_eq!(invalid.height, 3);
    assert_eq!(invalid.error.reject_reason(), Some("bad-txnmrklroot"));
}

/// A block is missing: no block is at fault, and the ones before the gap are given.
#[test]
fn breaking_a_source_that_skips_a_block_is_told_which_one_it_should_follow() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(20);
    let mut source = Waiting::from_height(&chain, 1);
    source.blocks.remove(12);

    let (placed_count, refusal) = refusal_after(placed(&chain, source));

    assert_eq!((placed_count, refusal.height), (12, 13));
    let last_block_hash = our_block_hash(chain.blocks[12].block_hash());
    assert_eq!(
        refusal.fault,
        PlaceFault::AfterAnotherBlock { last_block_hash }
    );
    assert_eq!(refusal.reject_reason(), None);
}

#[test]
fn neutral_the_failure_of_the_source_is_given_as_it_is() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(3);
    let mut source = Waiting::from_height(&chain, 1);
    source.failure = Some("the peer went away");

    let ended = validated(&chain, placed(&chain, source)).map(|_| ());

    let failure = PlacedError::Source("the peer went away");
    assert_eq!(ended, Err(FeedError::Source(failure)));
}

/// A source that works while it waits goes on doing it.
#[test]
fn neutral_the_work_of_a_waiting_source_goes_on() {
    struct Listening<'count>(&'count AtomicUsize);

    impl BatchSource for Listening<'_> {
        type Error = ChainError;

        fn next_batch(&mut self) -> Option<Result<ReceivedBatch, ChainError>> {
            None
        }

        fn tends_while_waiting(&self) -> bool {
            true
        }

        fn tend(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    let tended_count = AtomicUsize::new(0);
    let chain = RegtestChain::new();
    let mut source = placed(&chain, Listening(&tended_count));

    assert!(source.tends_while_waiting());
    source.tend();

    assert_eq!(tended_count.load(Ordering::Relaxed), 1);
}

/// A wait of a source for its peers, far longer than validating a batch.
const PEER_WAIT: Duration = Duration::from_secs(5);

/// A source that listens to peers while its next batch waits; its peers say nothing.
struct ListeningToSilence<'count> {
    blocks: Waiting,
    waker: Sender<()>,
    news: Receiver<()>,
    whole_waits: &'count AtomicUsize,
}

impl BatchSource for ListeningToSilence<'_> {
    type Error = &'static str;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, &'static str>> {
        self.blocks.next_batch()
    }

    fn tends_while_waiting(&self) -> bool {
        true
    }

    fn tend(&mut self) {
        if self.news.recv_timeout(PEER_WAIT).is_err() {
            self.whole_waits.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn waker(&self) -> Option<SourceWaker> {
        let waker = self.waker.clone();
        Some(Box::new(move || {
            // A source gone listens no more.
            waker.send(()).ok();
        }))
    }
}

/// The validation never waits for a source that listens to peers with nothing to say: the source leaves them as soon as
/// its next batch is wanted, whoever checks the places of its blocks in between.
#[test]
fn passing_a_source_listening_to_silent_peers_brings_its_next_batch_at_once() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(u32::try_from(4 * BLOCKS_PER_BATCH).unwrap());
    let whole_waits = AtomicUsize::new(0);
    let (waker, news) = channel();
    let source = ListeningToSilence {
        blocks: Waiting::from_height(&chain, 1),
        waker,
        news,
        whole_waits: &whole_waits,
    };

    let validated = validated(&chain, placed(&chain, source)).unwrap();

    assert_eq!(whole_waits.load(Ordering::Relaxed), 0);
    assert_eq!(coins_of(&validated.set), expected_coins(&chain.blocks));
}

/// A chain resumed from the headers already validated judges the next blocks as one that never
/// stopped.
#[test]
fn inverse_a_chain_resumed_from_its_headers_judges_the_same() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(25);
    let median_time_past = chain.blocks[chain.blocks.len() - 6].header.time;
    let mut too_old = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    too_old.header.time = median_time_past;
    chain.blocks.push(mine_again(too_old));

    let (whole_count, from_the_start) =
        refusal_after(placed(&chain, Waiting::from_height(&chain, 1)));
    let headers = headers_below(&chain, 18);
    let (genesis, later_headers) = headers.split_first().unwrap();
    let rest = Waiting::from_height(&chain, 18);
    let resumed = PlacedBatches::after(genesis, later_headers, rest, &ChainParameters::REGTEST);
    let (rest_count, once_resumed) = refusal_after(resumed);

    assert_eq!(once_resumed, from_the_start);
    assert_eq!(
        once_resumed.reject_reason().as_deref(),
        Some("time-too-old")
    );
    assert_eq!((whole_count, rest_count), (25, 8));
}

#[test]
fn derived_a_refusal_reads_with_its_block_and_its_height() {
    let chain = {
        let mut chain = RegtestChain::new();
        chain.mine_empty_blocks(2);
        chain
    };
    let mut source = Waiting::from_height(&chain, 1);
    source.blocks.remove(0);

    let (_, refusal) = refusal_after(placed(&chain, source));

    let expected = format!(
        "block {} at height 1: it does not follow {}, the last one",
        our_block_hash(chain.blocks[2].block_hash()),
        our_block_hash(chain.blocks[0].block_hash()),
    );
    assert_eq!(refusal.to_string(), expected);
    let as_given: PlacedError<&'static str> = PlacedError::OutOfPlace(refusal);
    assert_eq!(as_given.to_string(), expected);
}

/// A source with something to do while its next batch waits, or nothing.
struct Tended {
    has_work: bool,
}

impl BatchSource for Tended {
    type Error = &'static str;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, &'static str>> {
        None
    }

    fn tends_while_waiting(&self) -> bool {
        self.has_work
    }
}

/// Checking the places of the blocks does not change what the source does while it waits; one that
/// says nothing of it has nothing to do.
#[test]
fn neutral_a_source_goes_on_with_its_own_work_while_a_batch_waits() {
    let chain = RegtestChain::new();
    let genesis_bytes = bitcoin::consensus::serialize(&chain.blocks[0]);
    let genesis = BlockHeader::decode(&mut ByteReader::new(&genesis_bytes)).unwrap();
    for has_work in [false, true] {
        let source = Tended { has_work };

        let placed = PlacedBatches::after(&genesis, &[], source, &ChainParameters::REGTEST);

        assert_eq!(placed.tends_while_waiting(), has_work);
    }
    assert!(!Waiting::from_height(&chain, 1).tends_while_waiting());
}
