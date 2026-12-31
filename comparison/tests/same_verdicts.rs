// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The same blocks given to both sides: the same ones are kept, and the same files are written.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]

#[allow(dead_code, reason = "the measure alone asks how much a block weighs")]
#[path = "../../benches/support/signed_chain.rs"]
mod signed_chain;
#[path = "../../tests/support/mod.rs"]
mod support;

use std::num::NonZeroUsize;
use std::path::Path;

use bitcoin::Block;
use bitcoin2050_block_files::{
    BlockDirectory, BlockReader, NetworkMagic, UndoReader, order_by_header_links,
};
use bitcoin2050_primitives::{BlockHash, Hash256};
use bitcoin2050_validation_comparison::ours::OurChain;
use bitcoin2050_validation_comparison::reference::ReferenceChain;
use signed_chain::SignedChain;
use support::{
    CoinbaseClaim, FEE_SATS, RegtestChain, SUBSIDY_SATS, TestDirectory, with_altered_signature,
};

/// A coinbase is spent in the hundredth block after its own.
const BLOCKS_TO_MATURITY: u32 = 100;
const SPENDING_BLOCKS: u32 = 5;

/// How many blocks each side kept.
#[derive(Debug, PartialEq, Eq)]
struct Kept {
    ours: usize,
    theirs: usize,
}

/// A chain whose last blocks spend coins, the first of them by the script that is run.
fn chain_that_spends() -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(BLOCKS_TO_MATURITY + SPENDING_BLOCKS);
    for height in 1..=SPENDING_BLOCKS {
        let outputs = vec![chain.output_to_rare_script(SUBSIDY_SATS - FEE_SATS)];
        let spend = chain.spend(&[chain.coinbase_outpoint(height)], outputs);
        chain.mine(vec![spend], CoinbaseClaim::Subsidy);
    }
    chain
}

/// The blocks after the genesis block, encoded.
fn encoded(blocks: &[Block]) -> Vec<Vec<u8>> {
    let after_genesis = blocks.iter().skip(1);
    after_genesis.map(bitcoin::consensus::serialize).collect()
}

fn kept_of(blocks: &[Vec<u8>], thread_count: usize) -> Kept {
    let threads = NonZeroUsize::new(thread_count).unwrap();
    let our_folder = TestDirectory::new("ours");
    let their_folder = TestDirectory::new("theirs");
    let mut our_chain = OurChain::new(&our_folder.path, threads).unwrap();
    let their_chain = ReferenceChain::new(&their_folder.path, threads).unwrap();
    Kept {
        ours: our_chain.process(blocks).unwrap(),
        theirs: their_chain.process(blocks).unwrap(),
    }
}

/// What is written of a block: its bytes, and the coins that it spent.
#[derive(PartialEq, Eq)]
struct Written {
    block: Vec<u8>,
    spent_coins: Vec<u8>,
}

/// The files that each side leaves of `blocks`, which are all valid, read as those of a node.
fn written_by_both(blocks: &[Vec<u8>]) -> [Vec<Written>; 2] {
    let threads = NonZeroUsize::MIN;
    let our_folder = TestDirectory::new("ours");
    let their_folder = TestDirectory::new("theirs");
    let mut our_chain = OurChain::new(&our_folder.path, threads).unwrap();
    let their_chain = ReferenceChain::new(&their_folder.path, threads).unwrap();
    assert_eq!(our_chain.process(blocks).unwrap(), blocks.len());
    assert_eq!(their_chain.process(blocks).unwrap(), blocks.len());
    [&our_folder, &their_folder].map(|folder| written_in(&folder.path))
}

/// Every block of the files of `folder`, the genesis block aside, from the first to the last.
fn written_in(folder: &Path) -> Vec<Written> {
    let directory = BlockDirectory::open(folder, NetworkMagic::REGTEST).unwrap();
    let scans = directory.scan_all_files().into_iter();
    let order = order_by_header_links(scans.flat_map(|file| file.scan.blocks).collect());
    assert_eq!(order.segments.len(), 1);
    let mut block_reader = BlockReader::new(&directory);
    let mut undo_reader = UndoReader::new(&directory);
    let mut written = Vec::new();
    for block in &order.segments[0].blocks {
        let is_genesis_block = block.previous_block_hash == BlockHash::from_hash(Hash256::ZERO);
        if is_genesis_block {
            continue;
        }
        written.push(Written {
            block: block_reader.read_block(block).unwrap().bytes.to_vec(),
            spent_coins: undo_reader.read_undo(block).unwrap().bytes.to_vec(),
        });
    }
    written
}

#[test]
fn passing_every_valid_block_is_kept_by_both() {
    let blocks = encoded(&chain_that_spends().blocks);

    let kept = kept_of(&blocks, 1);

    let every_block = blocks.len();
    assert_eq!(
        kept,
        Kept {
            ours: every_block,
            theirs: every_block
        }
    );
}

#[test]
fn breaking_the_same_block_stops_both() {
    let mut chain = chain_that_spends();
    let last_valid = chain.blocks.len() - 1;
    let unspent_txid = chain.blocks[last_valid].txdata[1].compute_txid();
    let outpoint = bitcoin::OutPoint {
        txid: unspent_txid,
        vout: 0,
    };
    let spend = chain.spend(
        &[outpoint],
        vec![chain.output_to_key(SUBSIDY_SATS - 2 * FEE_SATS)],
    );
    let good = chain.block_on_tip(vec![spend], CoinbaseClaim::Subsidy);
    let greedy = chain.block_on_tip(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);

    for refused in [with_altered_signature(&good, 1), greedy] {
        chain.blocks.push(refused);
        let kept = kept_of(&encoded(&chain.blocks), 1);
        assert_eq!(
            kept,
            Kept {
                ours: last_valid,
                theirs: last_valid
            }
        );
        chain.blocks.pop();
    }
}

#[test]
fn neutral_the_number_of_threads_changes_no_verdict() {
    let mut chain = chain_that_spends();
    let valid_count = chain.blocks.len() - 1;
    let last = chain.blocks[valid_count].clone();
    chain.blocks[valid_count] = with_altered_signature(&last, 1);
    let blocks = encoded(&chain.blocks);

    for thread_count in [1, 2, 8] {
        let expected = Kept {
            ours: valid_count - 1,
            theirs: valid_count - 1,
        };
        assert_eq!(kept_of(&blocks, thread_count), expected, "{thread_count}");
    }
}

/// The time of both holds the same writing: the same bytes of each block, and the same coins spent.
#[test]
fn inverse_both_leave_the_same_files() {
    let blocks = encoded(&chain_that_spends().blocks);

    let [ours, theirs] = written_by_both(&blocks);

    assert_eq!(ours.len(), blocks.len());
    assert!(ours == theirs);
}

/// A short chain made as the one that `cargo run --release` measures.
#[test]
fn derived_the_chain_that_is_measured_leaves_the_same_files() {
    let mut chain = SignedChain::with_coins(40);
    for _ in 0..3 {
        chain.mine_spending(20);
    }

    let [ours, theirs] = written_by_both(&chain.blocks);

    assert_eq!(ours.len(), chain.blocks.len());
    assert!(ours == theirs);
}
