// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The time to check and to validate blocks, on one thread, then on all the cores:
//! `cargo bench --bench speed`, a minute. Every signature is real, and every verdict is checked.

#![expect(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a benchmark whose blocks are refused must stop, not measure nothing"
)]

#[path = "support/signed_chain.rs"]
mod signed_chain;
#[path = "../tests/support/mod.rs"]
mod support;
#[path = "support/timed.rs"]
mod timed;

use std::num::NonZeroUsize;
use std::thread::available_parallelism;
use std::time::Duration;

use bitcoin2050_consensus::Network;
use bitcoin2050_validation::check::{BlockPlace, check_block_at};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{
    ChainSegment, ExecutionReport, PipelineOptions, ScriptVerifier, UndoRetention,
    validate_in_pipeline, validate_sequentially,
};
use signed_chain::SignedChain;
use timed::{print_line, time_of};

const NETWORK: Network = Network::Regtest;
/// Transactions of two inputs and two outputs that fill a block of four million weight units.
const FULL_BLOCK_TRANSACTIONS: usize = 4_780;
/// What a block must weigh to be called full here.
const FULL_BLOCK_WEIGHT_UNITS: u64 = 3_950_000;
/// The coins the full block spends.
const COIN_COUNT: usize = FULL_BLOCK_TRANSACTIONS * 2;
const CHAIN_BLOCK_COUNT: usize = 1_000;
const CHAIN_BLOCK_TRANSACTIONS: usize = 50;

/// Blocks to validate, and the coins before the first one.
struct Stretch<'chain> {
    coins_before: PreparedSet,
    first_height: u32,
    blocks: &'chain [Vec<u8>],
}

#[derive(Clone, Copy)]
enum Threads {
    One,
    Every(NonZeroUsize),
}

fn main() {
    let mut chain = SignedChain::with_coins(COIN_COUNT);
    let full_block_position = chain.blocks.len();
    chain.mine_spending(FULL_BLOCK_TRANSACTIONS);
    assert!(chain.tip_weight_units() >= FULL_BLOCK_WEIGHT_UNITS);
    for _ in 0..CHAIN_BLOCK_COUNT {
        chain.mine_spending(CHAIN_BLOCK_TRANSACTIONS);
    }
    let (funding, spending) = chain.blocks.split_at(full_block_position);
    let (full_block, small_blocks) = spending.split_at(1);
    let full_block = stretch_after(PreparedSet::new(), 1, funding, full_block);
    let small_blocks = stretch_after(
        full_block.coins_before.clone(),
        full_block.first_height,
        full_block.blocks,
        small_blocks,
    );

    let all_the_cores = Threads::Every(available_parallelism().unwrap());
    println!(
        "| {FULL_BLOCK_TRANSACTIONS} transactions in the full block | One thread | All the cores |"
    );
    println!("| --- | ---: | ---: |");
    print_line(
        "Check a full block alone",
        vec![Some(&mut || checking_time(&full_block)), None],
    );
    let chain_name =
        format!("Validate {CHAIN_BLOCK_COUNT} blocks of {CHAIN_BLOCK_TRANSACTIONS} transactions");
    for (name, stretch) in [
        ("Validate a full block, signatures included", &full_block),
        (&chain_name, &small_blocks),
    ] {
        print_line(
            name,
            vec![
                Some(&mut || validation_time(stretch, Threads::One)),
                Some(&mut || validation_time(stretch, all_the_cores)),
            ],
        );
    }
}

/// `blocks`, with the coins that `earlier_blocks` leave, those from `first_height` on.
fn stretch_after<'chain>(
    mut coins: PreparedSet,
    first_height: u32,
    earlier_blocks: &[Vec<u8>],
    blocks: &'chain [Vec<u8>],
) -> Stretch<'chain> {
    let segment = ChainSegment::new(NETWORK, first_height, earlier_blocks);
    let report = validate(&mut coins, &segment, Threads::One);
    assert_every_block_is_valid(&report, earlier_blocks);
    Stretch {
        coins_before: coins,
        first_height: first_height + u32::try_from(earlier_blocks.len()).unwrap(),
        blocks,
    }
}

fn checking_time(stretch: &Stretch<'_>) -> Duration {
    let place = BlockPlace::new(NETWORK, stretch.first_height);
    let (elapsed, checked) = time_of(|| check_block_at(place, &stretch.blocks[0], None));
    assert_eq!(checked.unwrap().height(), stretch.first_height);
    elapsed
}

fn validation_time(stretch: &Stretch<'_>, threads: Threads) -> Duration {
    let mut coins = stretch.coins_before.clone();
    let segment = ChainSegment::new(NETWORK, stretch.first_height, stretch.blocks);
    let (elapsed, report) = time_of(|| validate(&mut coins, &segment, threads));
    assert_every_block_is_valid(&report, stretch.blocks);
    elapsed
}

fn validate(
    coins: &mut PreparedSet,
    segment: &ChainSegment<'_>,
    threads: Threads,
) -> ExecutionReport {
    let verifier = ScriptVerifier::new();
    let retention = UndoRetention::Keep;
    let report = match threads {
        Threads::One => validate_sequentially(coins, segment, &verifier, retention),
        Threads::Every(thread_count) => {
            let options = PipelineOptions::with_threads(thread_count);
            validate_in_pipeline(coins, segment, &verifier, options, retention)
        }
    };
    report.unwrap()
}

fn assert_every_block_is_valid(report: &ExecutionReport, blocks: &[Vec<u8>]) {
    assert_eq!(report.outcome.first_failure, None);
    assert_eq!(report.outcome.confirmed_block_count, blocks.len());
    assert_eq!(report.outcome.tally.uncovered_inputs, 0);
}
