// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The time each side takes for the same blocks, on one thread, then on all the cores: `cargo run --release`, a few
//! minutes. Every signature is real, each side writes its block files, and each keeps its coins in memory.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a comparison whose blocks are refused must stop, not measure nothing"
)]

#[path = "../../benches/support/signed_chain.rs"]
mod signed_chain;
#[path = "../../tests/support/mod.rs"]
mod support;

use std::num::NonZeroUsize;
use std::thread::available_parallelism;
use std::time::{Duration, Instant};

use bitcoin2050_validation_comparison::ours::OurChain;
use bitcoin2050_validation_comparison::reference::ReferenceChain;
use signed_chain::SignedChain;
use support::TestDirectory;

/// Transactions of two inputs and two outputs that fill a block of four million weight units.
const FULL_BLOCK_TRANSACTIONS: usize = 4_780;
/// What a block must weigh to be called full here.
const FULL_BLOCK_WEIGHT_UNITS: u64 = 3_950_000;
const CHAIN_BLOCK_COUNT: usize = 1_000;
const CHAIN_BLOCK_TRANSACTIONS: usize = 50;
/// Passes of each side, one after the other: the median is kept.
const PASS_COUNT: usize = 5;

/// The same blocks for both sides.
struct Work<'chain> {
    name: String,
    /// What both have validated before the time starts.
    earlier_blocks: &'chain [Vec<u8>],
    blocks: &'chain [Vec<u8>],
}

fn main() {
    let mut chain = SignedChain::with_coins(FULL_BLOCK_TRANSACTIONS * 2);
    let full_block = chain.blocks.len();
    chain.mine_spending(FULL_BLOCK_TRANSACTIONS);
    assert!(chain.tip_weight_units() >= FULL_BLOCK_WEIGHT_UNITS);
    for _ in 0..CHAIN_BLOCK_COUNT {
        chain.mine_spending(CHAIN_BLOCK_TRANSACTIONS);
    }
    let works = [
        Work {
            name: "a full block".to_owned(),
            earlier_blocks: &chain.blocks[..full_block],
            blocks: &chain.blocks[full_block..=full_block],
        },
        Work {
            name: format!("{CHAIN_BLOCK_COUNT} blocks of {CHAIN_BLOCK_TRANSACTIONS} transactions"),
            earlier_blocks: &chain.blocks[..=full_block],
            blocks: &chain.blocks[full_block + 1..],
        },
    ];
    println!("| Operation | This crate | Other | Unit |");
    println!("| --- | ---: | ---: | --- |");
    for work in &works {
        compare(work, "one thread", NonZeroUsize::MIN);
        compare(work, "all the cores", available_parallelism().unwrap());
    }
}

fn compare(work: &Work<'_>, threads_name: &str, threads: NonZeroUsize) {
    let mut our_passes = Vec::with_capacity(PASS_COUNT);
    let mut their_passes = Vec::with_capacity(PASS_COUNT);
    for _ in 0..PASS_COUNT {
        our_passes.push(our_time(work, threads));
        their_passes.push(their_time(work, threads));
    }
    let our_ms = median(our_passes).as_secs_f64() * 1e3;
    let their_ms = median(their_passes).as_secs_f64() * 1e3;
    println!(
        "| Validate {}, {threads_name} | {our_ms:.1} | {their_ms:.1} (C++ library) | ms |",
        work.name
    );
}

fn our_time(work: &Work<'_>, threads: NonZeroUsize) -> Duration {
    let folder = TestDirectory::new("ours");
    let mut chain = OurChain::new(&folder.path, threads).unwrap();
    chain.process(work.earlier_blocks).unwrap();
    time_of(work, || chain.process(work.blocks).unwrap())
}

fn their_time(work: &Work<'_>, threads: NonZeroUsize) -> Duration {
    let folder = TestDirectory::new("theirs");
    let chain = ReferenceChain::new(&folder.path, threads).unwrap();
    chain.process(work.earlier_blocks).unwrap();
    time_of(work, || chain.process(work.blocks).unwrap())
}

/// How long `process` takes, which must validate every block of `work`.
fn time_of(work: &Work<'_>, process: impl FnOnce() -> usize) -> Duration {
    let started = Instant::now();
    let block_count = process();
    let elapsed = started.elapsed();
    assert_eq!(block_count, work.earlier_blocks.len() + work.blocks.len());
    elapsed
}

fn median(mut passes: Vec<Duration>) -> Duration {
    passes.sort();
    passes[passes.len() / 2]
}
