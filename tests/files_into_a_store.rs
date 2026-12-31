// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The files of a node validated with the coins on a disk, and what a program learns on the way: how far the
//! validation is, and which block stopped it.

mod support;

use std::fmt;
use std::num::NonZeroUsize;

use bitcoin::Block;
use bitcoin2050_block_files::{BlockDirectory, NetworkMagic, encode_undo_record};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_utxo_store::{BlockTag, PageStore, PageStoreOptions};
use bitcoin2050_validation::chain::{BatchLimits, BlockBatch, FeedError, ValidatedBatchStore};
use bitcoin2050_validation::from_files::{
    BlockFilesError, ChainEnd, ChainTip, FilesToValidate, RefusedBlock, ValidatedFiles, plan_chain,
    validate_block_files_into,
};
use bitcoin2050_validation::{OrderedStore, ScriptVerifier, UndoRecord};
use support::{
    CoinEntry, CoinbaseClaim, RegtestChain, TestDirectory, all_blocks, coin_entry, coins_of,
    mature_chain, mine_again, options, our_block_hash, validate_files_of, write_block_files,
};

/// Every block of a batch, so that a short chain spans several batches.
const BLOCKS_PER_BATCH: usize = 16;

/// Why a disk is full.
#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskFull {
    after_height: u32,
}

impl fmt::Display for DiskFull {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "the disk is full after block {}",
            self.after_height
        )
    }
}

/// Writes the store at each batch, and notes how far the chain is.
#[derive(Default)]
struct FlushedAtEachBatch {
    last_heights: Vec<u32>,
    coins_on_the_disk: Vec<usize>,
    full_after_height: Option<u32>,
}

impl ValidatedBatchStore<OrderedStore<PageStore>> for FlushedAtEachBatch {
    type Error = DiskFull;

    fn store_validated_batch(
        &mut self,
        batch: BlockBatch,
        _undo_records: Vec<UndoRecord>,
    ) -> Result<(), DiskFull> {
        let block_count = u32::try_from(batch.len()).unwrap();
        self.last_heights
            .push(batch.first_height() + block_count - 1);
        Ok(())
    }

    fn after_batch_stored(&mut self, set: &mut OrderedStore<PageStore>) -> Result<(), DiskFull> {
        let after_height = *self.last_heights.last().unwrap();
        if self
            .full_after_height
            .is_some_and(|full| after_height >= full)
        {
            return Err(DiskFull { after_height });
        }
        set.0.flush().unwrap();
        self.coins_on_the_disk.push(set.0.coin_count());
        Ok(())
    }
}

/// Validates the chain into a store of `directory`.
fn validate_into(
    directory: &TestDirectory,
    chain: &RegtestChain,
    progress: &mut FlushedAtEachBatch,
) -> Result<ValidatedFiles<OrderedStore<PageStore>>, FeedError<BlockFilesError, DiskFull>> {
    let blocks = directory.path.join("blocks");
    std::fs::create_dir_all(&blocks).unwrap();
    write_block_files(&blocks, &all_blocks(chain));
    let start = BlockTag::of_block(0, &ChainParameters::REGTEST.genesis_block_hash());
    let (store, _) = PageStore::open_or_create(
        &directory.path.join("coins"),
        start,
        PageStoreOptions::default(),
    )
    .unwrap();
    let files = FilesToValidate {
        directory: &BlockDirectory::open(&blocks, NetworkMagic::REGTEST).unwrap(),
        parameters: &ChainParameters::REGTEST,
        end: ChainEnd::MostWork,
        batch_limits: BatchLimits {
            target_bytes: usize::MAX,
            max_blocks: BLOCKS_PER_BATCH,
        },
    };
    validate_block_files_into(
        OrderedStore(store),
        progress,
        &files,
        &ScriptVerifier::new(),
        options(4),
    )
}

fn coins_on_disk(directory: &TestDirectory) -> Vec<CoinEntry> {
    let (store, _) =
        PageStore::open(&directory.path.join("coins"), PageStoreOptions::default()).unwrap();
    let mut coins = Vec::new();
    let walk = store.coin_walk_snapshot().unwrap();
    walk.for_each_coin_in_key_order(|outpoint, coin| {
        coins.push(coin_entry(outpoint, coin));
        Ok(())
    })
    .unwrap();
    coins.sort();
    coins
}

#[test]
fn passing_the_coins_left_on_the_disk_are_those_left_in_memory() {
    let chain = mature_chain();
    let directory = TestDirectory::new("into-a-store");
    let mut progress = FlushedAtEachBatch::default();

    let validated = validate_into(&directory, &chain, &mut progress).unwrap();
    let (tip, coin_count) = (validated.tip, validated.chain.set.0.coin_count());
    drop(validated);
    let in_memory =
        validate_files_of(&all_blocks(&chain), chain.tip(), &ScriptVerifier::new(), 4).unwrap();

    assert_eq!(tip, chain.tip());
    assert_eq!(coin_count, in_memory.chain.set.coin_count());
    assert_eq!(coins_on_disk(&directory), coins_of(&in_memory.chain.set));
}

/// How far the validation is, told at each batch, up to the last block.
#[test]
fn derived_each_batch_says_how_far_the_validation_is() {
    let chain = mature_chain();
    let directory = TestDirectory::new("progress");
    let mut progress = FlushedAtEachBatch::default();

    validate_into(&directory, &chain, &mut progress).unwrap();

    let mut expected: Vec<u32> = (16..chain.tip().height).step_by(BLOCKS_PER_BATCH).collect();
    expected.push(chain.tip().height);
    assert_eq!(progress.last_heights, expected);
    assert!(progress.coins_on_the_disk.is_sorted());
}

#[test]
fn breaking_a_store_that_fails_stops_the_validation_with_its_error() {
    let chain = mature_chain();
    let directory = TestDirectory::new("full");
    let mut progress = FlushedAtEachBatch {
        full_after_height: Some(40),
        ..FlushedAtEachBatch::default()
    };

    let error = validate_into(&directory, &chain, &mut progress)
        .err()
        .unwrap();

    assert_eq!(error, FeedError::Store(DiskFull { after_height: 48 }));
    assert_eq!(error.to_string(), "store: the disk is full after block 48");
    assert_eq!(error.refused_block(), None);
    assert_eq!(progress.last_heights, [16, 32, 48]);
}

/// The height, the hash and the reason of the block that stopped the validation, whatever rule it breaks.
#[test]
fn inverse_the_block_refused_is_given_with_its_place_and_its_reason() {
    let mut chain = mature_chain();
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let verifier = ScriptVerifier::new();

    let error = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 4).unwrap_err();

    let expected = RefusedBlock {
        height: Some(chain.tip().height),
        block_hash: chain.tip().block_hash,
        reject_reason: Some("bad-cb-amount".to_owned()),
    };
    assert_eq!(error.refused_block(), Some(expected));
}

/// Files that do not hold the chain blame no block.
#[test]
fn neutral_a_block_that_is_not_in_the_files_refuses_none() {
    let chain = mature_chain();
    let elsewhere = ChainTip {
        height: 7,
        block_hash: BlockHash::default(),
    };

    let error =
        validate_files_of(&all_blocks(&chain), elsewhere, &ScriptVerifier::new(), 2).unwrap_err();

    assert_eq!(
        error,
        FeedError::Source(BlockFilesError::TipNotFound { tip: elsewhere })
    );
    assert_eq!(error.refused_block(), None);
}

/// A test node is killed, forgets its blocks, and makes others over them. Its files are those of the new chain, and
/// what is left of the old one waits for no block.
#[test]
fn derived_the_chain_of_a_killed_node_is_the_one_that_it_made_since() {
    let mut old = RegtestChain::new();
    old.mine_empty_blocks(12);
    let mut new = RegtestChain::new();
    let mut other_first = new.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    other_first.header.time += 1;
    new.blocks.push(mine_again(other_first));
    new.mine_empty_blocks(3);
    let directory = TestDirectory::new("killed");
    let written_since: Vec<&Block> = new.blocks.iter().chain(&old.blocks[5..]).collect();
    write_block_files(&directory.path, &written_since);
    let blocks = BlockDirectory::open(&directory.path, NetworkMagic::REGTEST).unwrap();
    let planned = || {
        let genesis_hash = our_block_hash(new.blocks[0].block_hash());
        plan_chain(&blocks, genesis_hash, ChainEnd::MostWork, NonZeroUsize::MIN).unwrap()
    };

    let without_a_proof = planned();
    let mut undo_file = Vec::new();
    for block in &written_since[1..] {
        let parent = our_block_hash(block.header.prev_blockhash);
        undo_file.extend(encode_undo_record(NetworkMagic::REGTEST, &parent, &[0]).unwrap());
    }
    blocks.key().apply(&mut undo_file, 0);
    std::fs::write(directory.path.join("rev00000.dat"), undo_file).unwrap();
    let with_the_coins_spent = planned();

    assert_eq!(without_a_proof.tip(), Some(new.tip()));
    assert_eq!(without_a_proof.unlinked_block_count(), 8);
    assert_eq!(with_the_coins_spent.tip(), Some(new.tip()));
    assert_eq!(with_the_coins_spent.unlinked_block_count(), 0);
}
