// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A store on a disk says which block its coins stand after: its height and its hash, whoever applied the
//! block. After a reorganization, that tells that the coins are those of the branch that was left.

#![allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]

#[path = "support/test_folders.rs"]
mod test_folders;

use std::path::PathBuf;

use bitcoin2050_consensus::{ChainParameters, Network};
use bitcoin2050_primitives::{Block, hex};
use bitcoin2050_utxo_store::{BlockTag, PageStore, PageStoreOptions, ReferenceStore, UtxoStore};
use bitcoin2050_validation::{
    ChainSegment, ExecutionReport, OrderedStore, ScriptVerifier, UndoRetention, disconnect_blocks,
    validate_sequentially,
};

/// Block 1 of the main network.
const BLOCK_1: &[&str] = &[
    "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd",
    "1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299",
    "0101000000010000000000000000000000000000000000000000000000000000000000000000ffff",
    "ffff0704ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec1",
    "1600ae1390813a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf62",
    "1e73a82cbf2342c858eeac00000000",
];

/// A folder of its own for each test, removed at the end.
struct TestFolder(PathBuf);

impl TestFolder {
    fn new(name: &str) -> TestFolder {
        let folder = format!("named-blocks-{}-{name}", std::process::id());
        TestFolder(test_folders::own_folder().join(folder))
    }

    fn store(&self) -> PageStore {
        let opened = PageStore::open_or_create(&self.0, first_block(), PageStoreOptions::default());
        opened.unwrap().0
    }
}

impl Drop for TestFolder {
    fn drop(&mut self) {
        let _was_there = std::fs::remove_dir_all(&self.0).is_ok();
    }
}

fn first_block() -> BlockTag {
    BlockTag::of_block(0, &ChainParameters::MAINNET.genesis_block_hash())
}

/// Block 1 validated into `coins`.
fn validate_into<Store: UtxoStore>(coins: &mut OrderedStore<Store>) -> ExecutionReport {
    let blocks = [hex::decode(&BLOCK_1.concat()).unwrap()];
    let segment = ChainSegment::new(Network::Mainnet, 1, &blocks);
    validate_sequentially(coins, &segment, &ScriptVerifier::new(), UndoRetention::Keep).unwrap()
}

#[test]
fn passing_a_store_opened_again_names_the_last_block_validated() {
    let folder = TestFolder::new("again");
    let mut coins = OrderedStore(folder.store());
    validate_into(&mut coins);
    coins.0.flush().unwrap();
    drop(coins);

    let block = Block::decode_exact(&hex::decode(&BLOCK_1.concat()).unwrap()).unwrap();
    let expected = BlockTag::of_block(1, &block.block_hash());
    assert_eq!(folder.store().last_commit().tag, expected);
}

/// Undone, the block leaves the store after the one before it.
#[test]
fn inverse_a_block_undone_leaves_the_name_of_the_one_before() {
    let folder = TestFolder::new("undone");
    let mut coins = OrderedStore(folder.store());
    let report = validate_into(&mut coins);
    disconnect_blocks(&mut coins, &report.outcome.undo_records).unwrap();
    assert_eq!(coins.0.last_commit().tag, first_block());
    assert_eq!(coins.0.coin_count(), 0);
}

/// A set that keeps no name takes the same blocks.
#[test]
fn neutral_a_set_without_names_holds_the_same_coins() {
    let mut coins = OrderedStore(ReferenceStore::new());
    validate_into(&mut coins);
    assert_eq!(coins.0.coin_count(), 1);
}
