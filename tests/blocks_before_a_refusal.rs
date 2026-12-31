// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A batch with an invalid block in its middle: the valid blocks before it go to the store with their undo
//! records, so that what the store holds is what the set holds, and the chain goes on from there.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test helpers: a failing unwrap or index is the test failure, with its location"
)]

mod support;

use std::convert::Infallible;

use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_validation::chain::{
    BatchSource, BlockBatch, ChainError, ChainValidator, FeedError, ReceivedBatch,
    ValidatedBatchStore,
};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{ScriptVerifier, UndoRecord, UndoRetention, disconnect_blocks};
use support::{
    CoinbaseClaim, FEE_SATS, RegtestChain, SUBSIDY_SATS, coins_of, expected_coins, mature_chain,
    options,
};

/// The height of the refused block, after a hundred empty ones and four that spend a coin each.
const REFUSED_HEIGHT: u32 = 106;

/// The first `spending_count` blocks past the maturity, each spending the coinbase of its own, then nothing.
fn chain_with_spends(spending_count: u32) -> RegtestChain {
    let mut chain = mature_chain();
    for spent_height in 1..=spending_count {
        let outputs = vec![chain.output_to_key(SUBSIDY_SATS - FEE_SATS)];
        let spending = chain.spend(&[chain.coinbase_outpoint(spent_height)], outputs);
        chain.mine(vec![spending], CoinbaseClaim::Subsidy);
    }
    chain
}

/// The same blocks up to the refused one, then the refused one and another on it, or the right one in its place.
fn refused_and_right() -> (RegtestChain, RegtestChain) {
    let mut refused = chain_with_spends(4);
    assert_eq!(refused.tip_height() + 1, REFUSED_HEIGHT);
    refused.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    refused.mine(Vec::new(), CoinbaseClaim::Subsidy);
    let mut right = chain_with_spends(4);
    right.mine(Vec::new(), CoinbaseClaim::Subsidy);
    (refused, right)
}

fn validator_on<'verifier>(
    chain: &RegtestChain,
    verifier: &'verifier ScriptVerifier,
    thread_count: usize,
) -> ChainValidator<'verifier> {
    let genesis = bitcoin::consensus::serialize(&chain.blocks[0]);
    let regtest = &ChainParameters::REGTEST;
    let threads = options(thread_count);
    ChainValidator::starting_at_genesis(PreparedSet::new(), &genesis, regtest, verifier, threads)
        .unwrap()
}

/// The blocks of a chain from a height on, in one batch.
struct OneBatch(Option<ReceivedBatch>);

impl OneBatch {
    fn from_height(chain: &RegtestChain, first_height: u32) -> OneBatch {
        let mut batch = BlockBatch::starting_at(first_height);
        for block in &chain.blocks[usize::try_from(first_height).unwrap()..] {
            batch.push(bitcoin::consensus::serialize(block)).unwrap();
        }
        OneBatch(Some(batch.into()))
    }
}

impl BatchSource for OneBatch {
    type Error = Infallible;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, Infallible>> {
        self.0.take().map(Ok)
    }
}

/// A store that keeps the blocks and the records it is given, and the count of coins it is shown after them.
#[derive(Default)]
struct KeepingStore {
    block_bytes: Vec<Vec<u8>>,
    undo_records: Vec<UndoRecord>,
    coin_counts: Vec<usize>,
    is_full: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct DiskFull;

impl ValidatedBatchStore<PreparedSet> for KeepingStore {
    type Error = DiskFull;

    fn store_validated_batch(
        &mut self,
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
    ) -> Result<(), DiskFull> {
        if self.is_full {
            return Err(DiskFull);
        }
        self.block_bytes.extend_from_slice(batch.blocks());
        self.undo_records.extend(undo_records);
        Ok(())
    }

    fn after_batch_stored(&mut self, set: &mut PreparedSet) -> Result<(), DiskFull> {
        self.coin_counts.push(set.coin_count());
        Ok(())
    }
}

/// The height of the block that `ended` refuses.
fn refused_height(ended: &FeedError<Infallible, DiskFull>) -> Option<u32> {
    match ended {
        FeedError::Validation(ChainError::InvalidBlock(invalid)) => Some(invalid.height),
        FeedError::Source(_)
        | FeedError::Validation(_)
        | FeedError::SourceStopped
        | FeedError::Store(_) => None,
    }
}

#[test]
fn passing_the_blocks_before_a_refused_one_are_stored_with_their_records() {
    let (refused, _) = refused_and_right();
    for thread_count in [1, 4] {
        let verifier = ScriptVerifier::new();
        let mut validator = validator_on(&refused, &verifier, thread_count);
        let mut store = KeepingStore::default();
        let source = OneBatch::from_height(&refused, 1);

        let ended = validator
            .validate_every_batch_into(source, &mut store, UndoRetention::Keep)
            .unwrap_err();

        assert_eq!(refused_height(&ended), Some(REFUSED_HEIGHT));
        let valid_blocks = &refused.blocks[1..usize::try_from(REFUSED_HEIGHT).unwrap()];
        let expected: Vec<Vec<u8>> = valid_blocks
            .iter()
            .map(bitcoin::consensus::serialize)
            .collect();
        assert_eq!(store.block_bytes, expected);
        assert_eq!(store.undo_records.len(), expected.len());
        assert_eq!(store.coin_counts, [validator.set().coin_count()]);
    }
}

#[test]
fn breaking_a_batch_that_begins_with_the_refused_block_stores_nothing() {
    let (refused, _) = refused_and_right();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&refused, &verifier, 2);
    let before = OneBatch::from_height(&chain_with_spends(4), 1);
    validator.validate_every_batch_of(before).unwrap();
    let mut store = KeepingStore::default();
    let source = OneBatch::from_height(&refused, REFUSED_HEIGHT);

    let ended = validator
        .validate_every_batch_into(source, &mut store, UndoRetention::Keep)
        .unwrap_err();

    assert_eq!(refused_height(&ended), Some(REFUSED_HEIGHT));
    assert_eq!(store.block_bytes, Vec::<Vec<u8>>::new());
    assert_eq!(store.coin_counts, Vec::<usize>::new());
}

/// The refusal says nothing of the blocks that the store lost: its own fault is the one to tell.
#[test]
fn breaking_a_store_that_fails_before_the_refusal_is_the_error_told() {
    let (refused, _) = refused_and_right();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&refused, &verifier, 2);
    let mut store = KeepingStore {
        is_full: true,
        ..KeepingStore::default()
    };
    let source = OneBatch::from_height(&refused, 1);

    let ended = validator.validate_every_batch_into(source, &mut store, UndoRetention::Keep);

    assert_eq!(ended, Err(FeedError::Store(DiskFull)));
}

#[test]
fn neutral_a_batch_without_an_invalid_block_is_stored_whole() {
    let chain = chain_with_spends(4);
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&chain, &verifier, 2);
    let mut store = KeepingStore::default();
    let source = OneBatch::from_height(&chain, 1);

    validator
        .validate_every_batch_into(source, &mut store, UndoRetention::Discard)
        .unwrap();

    assert_eq!(store.block_bytes.len(), chain.blocks.len() - 1);
    assert_eq!(store.undo_records.len(), 0);
    assert_eq!(validator.finish().unwrap().batch_count, 1);
}

/// The records stored before the refusal take their blocks back out, down to a set without a coin.
#[test]
fn inverse_the_records_stored_before_a_refusal_undo_their_blocks() {
    let (refused, _) = refused_and_right();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&refused, &verifier, 2);
    let mut store = KeepingStore::default();
    let source = OneBatch::from_height(&refused, 1);
    validator
        .validate_every_batch_into(source, &mut store, UndoRetention::Keep)
        .unwrap_err();
    assert!(validator.set().coin_count() > 0);

    disconnect_blocks(validator.set_mut(), &store.undo_records).unwrap();

    assert_eq!(validator.set().coin_count(), 0);
}

#[test]
fn derived_the_chain_goes_on_with_the_right_block_after_those_stored() {
    let (refused, right) = refused_and_right();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_on(&refused, &verifier, 2);
    let mut store = KeepingStore::default();
    let with_the_refused_one = OneBatch::from_height(&refused, 1);
    validator
        .validate_every_batch_into(with_the_refused_one, &mut store, UndoRetention::Keep)
        .unwrap_err();
    let next_height = u32::try_from(store.block_bytes.len()).unwrap() + 1;

    validator
        .validate_every_batch_into(
            OneBatch::from_height(&right, next_height),
            &mut store,
            UndoRetention::Keep,
        )
        .unwrap();

    assert_eq!(store.block_bytes.len(), right.blocks.len() - 1);
    let set = validator.finish().unwrap().set;
    assert_eq!(coins_of(&set), expected_coins(&right.blocks));
}
