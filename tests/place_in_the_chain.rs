// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules that depend on the blocks before, on chains read from block files: the difficulty, the
//! time and the version of each header, the height each coinbase writes, the lock times. Each broken
//! chain is refused at its first invalid block, for its reason.

mod support;

use bitcoin::block::Version;
use bitcoin::opcodes::OP_0;
use bitcoin::script::Builder;
use bitcoin::{Block, CompactTarget, Sequence, absolute};
use bitcoin2050_primitives::BlockHash;
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::{ChainError, FeedError};
use bitcoin2050_validation::from_files::BlockFilesError;
use support::{
    CoinbaseClaim, FEE_SATS, RegtestChain, SUBSIDY_SATS, all_blocks, coins_of, expected_coins,
    mature_chain, mine_again, our_block_hash, validate_files_of, with_altered_signature,
};

const THREADS: usize = 2;
/// The height of the broken block of these chains: past a whole batch, and not the first of one.
const BROKEN_HEIGHT: u32 = 21;
/// The last time a header can write, in 2106.
const FARTHEST_TIME: u32 = u32::MAX;
const HEIGHT_OF_THE_SPEND: u32 = 102;

/// A refusal, as whoever validates files reads it.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    height: u32,
    block_hash: BlockHash,
    reason: Option<String>,
}

fn refusal_of(chain: &RegtestChain) -> Refusal {
    let verifier = ScriptVerifier::new();
    let error = validate_files_of(&all_blocks(chain), chain.tip(), &verifier, THREADS).unwrap_err();
    if let FeedError::Validation(ChainError::InvalidBlock(invalid)) = &error {
        return Refusal {
            height: invalid.height,
            block_hash: invalid.block_hash,
            reason: invalid.error.reject_reason().map(str::to_owned),
        };
    }
    let FeedError::Source(BlockFilesError::OutOfPlace(refused)) = &error else {
        panic!("not a refusal of a block: {error}");
    };
    Refusal {
        height: refused.height,
        block_hash: refused.block_hash,
        reason: refused.reject_reason(),
    }
}

/// A chain whose block at [`BROKEN_HEIGHT`] was changed by `change`, then mined again, with two
/// blocks after it.
fn chain_broken_by(change: impl Fn(&mut Block)) -> RegtestChain {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(BROKEN_HEIGHT - 1);
    let mut block = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    change(&mut block);
    chain.blocks.push(mine_again(block));
    chain.mine_empty_blocks(2);
    chain
}

fn assert_refused_for(chain: &RegtestChain, height: u32, reason: &str) {
    let block = &chain.blocks[usize::try_from(height).unwrap()];
    let expected = Refusal {
        height,
        block_hash: our_block_hash(block.block_hash()),
        reason: Some(reason.to_owned()),
    };
    assert_eq!(refusal_of(chain), expected);
}

/// A lock time of each kind, both passed by one: the height of the block before, and the median time
/// past of the block before less a second.
#[test]
fn passing_a_chain_whose_locks_have_all_passed_is_valid() {
    let mut chain = mature_chain();
    let median_time_past = chain.blocks[chain.blocks.len() - 6].header.time;
    let by_height = absolute::LockTime::from_consensus(HEIGHT_OF_THE_SPEND - 1);
    let by_time = absolute::LockTime::from_consensus(median_time_past - 1);
    let first = chain.locked_spend(1, by_height, SUBSIDY_SATS - FEE_SATS);
    chain.mine(vec![first], CoinbaseClaim::Subsidy);
    let second = chain.locked_spend(2, by_time, SUBSIDY_SATS - FEE_SATS);
    chain.mine(vec![second], CoinbaseClaim::Subsidy);
    let verifier = ScriptVerifier::new();

    let validated =
        validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, THREADS).unwrap();

    assert_eq!(
        coins_of(&validated.chain.set),
        expected_coins(&chain.blocks)
    );
}

/// Harder than the network asks, and still the wrong difficulty.
#[test]
fn breaking_a_wrong_difficulty_is_refused() {
    let chain = chain_broken_by(|block| {
        block.header.bits = CompactTarget::from_consensus(0x207f_fffe);
    });

    assert_refused_for(&chain, BROKEN_HEIGHT, "bad-diffbits");
}

/// The time of the block six before it is the median of the last eleven.
#[test]
fn breaking_a_time_at_the_median_time_past_is_refused() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(BROKEN_HEIGHT - 1);
    let median_time_past = chain.blocks[chain.blocks.len() - 6].header.time;
    let mut block = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    block.header.time = median_time_past;
    chain.blocks.push(mine_again(block.clone()));

    assert_refused_for(&chain, BROKEN_HEIGHT, "time-too-old");

    block.header.time = median_time_past + 1;
    chain.blocks.pop();
    chain.blocks.push(mine_again(block));
    let verifier = ScriptVerifier::new();
    assert!(validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, THREADS).is_ok());
}

#[test]
fn breaking_a_time_far_ahead_of_the_clock_is_refused() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(BROKEN_HEIGHT - 1);
    let mut block = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    block.header.time = FARTHEST_TIME;
    chain.blocks.push(mine_again(block));

    assert_refused_for(&chain, BROKEN_HEIGHT, "time-too-new");
}

/// Regtest asks for version 4 from its first block.
#[test]
fn breaking_a_version_the_network_retired_is_refused() {
    let chain = chain_broken_by(|block| block.header.version = Version::from_consensus(3));

    assert_refused_for(&chain, BROKEN_HEIGHT, "bad-version(0x00000003)");
}

#[test]
fn breaking_a_coinbase_with_the_height_of_another_block_is_refused() {
    let chain = chain_broken_by(|block| {
        block.txdata[0].input[0].script_sig = Builder::new()
            .push_int(i64::from(BROKEN_HEIGHT) + 1)
            .push_opcode(OP_0)
            .into_script();
    });

    assert_refused_for(&chain, BROKEN_HEIGHT, "bad-cb-height");
}

/// Locked until the block after its own.
#[test]
fn breaking_a_lock_time_that_has_not_passed_is_refused() {
    let mut chain = mature_chain();
    let not_yet = absolute::LockTime::from_consensus(HEIGHT_OF_THE_SPEND);
    let locked = chain.locked_spend(1, not_yet, SUBSIDY_SATS - FEE_SATS);
    chain.mine(vec![locked], CoinbaseClaim::Subsidy);

    assert_refused_for(&chain, HEIGHT_OF_THE_SPEND, "bad-txns-nonfinal");
}

/// Two blocks of one batch are invalid, one for its script and a later one for its place: the first
/// of the chain is named, whichever rule is looked at first.
#[test]
fn breaking_two_blocks_names_the_first_of_the_chain() {
    let mut chain = mature_chain();
    let spend = chain.spend(
        &[chain.coinbase_outpoint(1)],
        vec![chain.output_to_key(SUBSIDY_SATS - FEE_SATS)],
    );
    let valid = chain.block_on_tip(vec![spend], CoinbaseClaim::Subsidy);
    chain.blocks.push(with_altered_signature(&valid, 1));
    let mut old_version = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    old_version.header.version = Version::from_consensus(3);
    chain.blocks.push(mine_again(old_version));

    let reason = "block-script-verify-flag-failed";
    assert_refused_for(&chain, HEIGHT_OF_THE_SPEND, reason);
}

/// A lock time counts for nothing when every input opts out of it.
#[test]
fn neutral_a_lock_time_every_input_ignores_changes_nothing() {
    let mut chain = mature_chain();
    let never = absolute::LockTime::from_consensus(400_000_000);
    let mut ignored = chain.locked_spend(1, never, SUBSIDY_SATS - FEE_SATS);
    ignored.input[0].sequence = Sequence::MAX;
    let signed = chain.signed(ignored);
    chain.mine(vec![signed], CoinbaseClaim::Subsidy);
    let verifier = ScriptVerifier::new();

    let validated = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, THREADS);

    assert!(validated.is_ok());
}

/// The same broken block off the chain does not stop the chain.
#[test]
fn neutral_a_broken_block_off_the_chain_does_not_stop_it() {
    let mut chain = RegtestChain::new();
    chain.mine_empty_blocks(BROKEN_HEIGHT);
    let mut stale = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    stale.header.version = Version::from_consensus(3);
    let stale = mine_again(stale);
    chain.mine_empty_blocks(2);
    let mut blocks = all_blocks(&chain);
    blocks.push(&stale);
    let verifier = ScriptVerifier::new();

    let validated = validate_files_of(&blocks, chain.tip(), &verifier, THREADS).unwrap();

    assert_eq!(validated.off_chain_block_count, 1);
}

/// The chain cut just before its broken block is valid.
#[test]
fn inverse_the_chain_without_its_broken_block_is_valid() {
    let mut chain = chain_broken_by(|block| block.header.version = Version::from_consensus(3));
    chain
        .blocks
        .truncate(usize::try_from(BROKEN_HEIGHT).unwrap());
    let verifier = ScriptVerifier::new();

    let validated =
        validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, THREADS).unwrap();

    assert_eq!(chain.tip().height, BROKEN_HEIGHT - 1);
    assert_eq!(
        coins_of(&validated.chain.set),
        expected_coins(&chain.blocks)
    );
}

/// Wherever the broken block falls in its batch, first, inside or last, it is the one named.
#[test]
fn derived_the_broken_block_is_named_wherever_its_batch_starts() {
    for broken_height in 1..=18 {
        let mut chain = RegtestChain::new();
        chain.mine_empty_blocks(broken_height - 1);
        let mut block = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
        block.header.version = Version::from_consensus(1);
        chain.blocks.push(mine_again(block));
        chain.mine_empty_blocks(1);

        assert_refused_for(&chain, broken_height, "bad-version(0x00000001)");
    }
}
