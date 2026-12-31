// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Whole chains, on small regtest ones: the coins they leave, read from block files or brought in
//! batches, the blocks refused, each at its height and for its reason, and the tip they stop on.

mod support;

use std::num::NonZeroUsize;
use std::time::Duration;

use bitcoin2050_block_files::{BlockDirectory, NetworkMagic};
use bitcoin2050_consensus::{ChainParameters, HeaderRuleViolation, Network};
use bitcoin2050_primitives::IdentifiedBlock;
use bitcoin2050_validation::block_times::{BlockTimes, BlockTimesGap};
use bitcoin2050_validation::chain::{
    BatchLimits, BatchSource, BlockBatch, ChainError, ChainTip, ChainValidator, FeedError,
    FeedTimes, InvalidBlock, ReceivedBatch, ValidatedBatchStore,
};
use bitcoin2050_validation::check::{DecodedBlocks, ReceiptChecks};
use bitcoin2050_validation::from_files::{BatchReader, BlockFilesError, ChainEnd, plan_chain};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::verify::NoScriptVerification;
use bitcoin2050_validation::{ScriptVerifier, UndoRecord, UndoRetention};
use support::{
    CoinbaseClaim, FEE_SATS, RegtestChain, TestDirectory, all_blocks, chain_tip_of, coins_of,
    expected_coins, mature_chain, options, our_block_hash, validate_files_of,
    with_altered_signature, write_block_files,
};

const SPENT_SATS: u64 = support::SUBSIDY_SATS;

/// A mature chain, then a block spending the coinbase of block 1 into two outputs, then
/// a block spending one of them: blocks 102 and 103.
fn chain_with_spends() -> RegtestChain {
    let mut chain = mature_chain();
    let first_coinbase = chain.coinbase_outpoint(1);
    let half_sats = (SPENT_SATS - FEE_SATS) / 2;
    let split = chain.spend(
        &[first_coinbase],
        vec![
            chain.output_to_key(half_sats),
            chain.output_to_key(half_sats),
        ],
    );
    let split_txid = split.compute_txid();
    chain.mine(vec![split], CoinbaseClaim::Subsidy);
    let second_spend = chain.spend(
        &[bitcoin::OutPoint {
            txid: split_txid,
            vout: 1,
        }],
        vec![chain.output_to_key(half_sats - FEE_SATS)],
    );
    chain.mine(vec![second_spend], CoinbaseClaim::Subsidy);
    chain
}

/// The invalid block an error names, if it names one.
fn refused_block<SourceError>(error: FeedError<SourceError>) -> Option<InvalidBlock> {
    if let FeedError::Validation(ChainError::InvalidBlock(invalid)) = error {
        return Some(invalid);
    }
    None
}

#[test]
fn passing_a_regtest_chain_is_rebuilt_to_its_tip_with_exactly_the_expected_coins() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();

    let rebuilt = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 4).unwrap();

    assert_eq!(rebuilt.chain_block_count, chain.blocks.len());
    assert_eq!(coins_of(&rebuilt.chain.set), expected_coins(&chain.blocks));
    assert_eq!(rebuilt.chain.tally.verified_inputs, 2);
    assert_eq!(rebuilt.chain.tally.uncovered_inputs, 0);
}

/// The coinbase of the genesis block can never be spent: no node has it in its set.
#[test]
fn derived_the_genesis_coinbase_never_enters_the_set() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();

    let rebuilt = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 2).unwrap();

    let coins = coins_of(&rebuilt.chain.set);
    assert!(coins.iter().all(|(_, (height, ..))| *height > 0));
    assert_eq!(coins.len(), expected_coins(&chain.blocks).len());
}

#[test]
fn breaking_an_altered_signature_stops_at_its_block_with_its_reason() {
    let mut chain = mature_chain();
    let spend = chain.spend(
        &[chain.coinbase_outpoint(1)],
        vec![chain.output_to_key(SPENT_SATS - FEE_SATS)],
    );
    let valid_block = chain.block_on_tip(vec![spend], CoinbaseClaim::Subsidy);
    let altered_block = with_altered_signature(&valid_block, 1);
    chain.blocks.push(altered_block);
    chain.mine_empty_blocks(2);
    let verifier = ScriptVerifier::new();

    let error = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 4).unwrap_err();

    let refused = refused_block(error).unwrap();
    assert_eq!(refused.height, 102);
    assert_eq!(
        refused.error.reject_reason(),
        Some("block-script-verify-flag-failed")
    );
}

#[test]
fn breaking_a_coinbase_claiming_one_satoshi_too_many_stops_with_bad_cb_amount() {
    let mut chain = mature_chain();
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(1);
    let verifier = ScriptVerifier::new();

    let error = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 4).unwrap_err();

    let refused = refused_block(error).unwrap();
    assert_eq!(refused.height, 102);
    assert_eq!(refused.error.reject_reason(), Some("bad-cb-amount"));
}

#[test]
fn breaking_a_double_spend_within_a_block_stops_with_missing_or_spent() {
    let mut chain = mature_chain();
    let coin = chain.coinbase_outpoint(1);
    let first = chain.spend(&[coin], vec![chain.output_to_key(SPENT_SATS - FEE_SATS)]);
    let second = chain.spend(
        &[coin],
        vec![chain.output_to_key(SPENT_SATS - 2 * FEE_SATS)],
    );
    chain.mine(vec![first, second], CoinbaseClaim::Subsidy);
    let verifier = ScriptVerifier::new();

    let error = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 4).unwrap_err();

    let refused = refused_block(error).unwrap();
    assert_eq!(refused.height, 102);
    assert_eq!(
        refused.error.reject_reason(),
        Some("bad-txns-inputs-missingorspent")
    );
}

/// The other side of a double spend: the coin was spent by an earlier block.
#[test]
fn inverse_a_coin_spent_by_an_earlier_block_cannot_be_spent_again() {
    let mut chain = mature_chain();
    let coin = chain.coinbase_outpoint(1);
    let first = chain.spend(&[coin], vec![chain.output_to_key(SPENT_SATS - FEE_SATS)]);
    chain.mine(vec![first], CoinbaseClaim::Subsidy);
    let again = chain.spend(
        &[coin],
        vec![chain.output_to_key(SPENT_SATS - 2 * FEE_SATS)],
    );
    chain.mine(vec![again], CoinbaseClaim::Subsidy);
    let verifier = ScriptVerifier::new();

    let error = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 4).unwrap_err();

    let refused = refused_block(error).unwrap();
    assert_eq!(refused.height, 103);
    assert_eq!(
        refused.error.reject_reason(),
        Some("bad-txns-inputs-missingorspent")
    );
}

#[test]
fn breaking_a_tip_that_is_not_on_the_chain_is_refused() {
    let mut chain = mature_chain();
    let stray = chain.block_on_tip(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(1);
    let stray_tip = chain_tip_of(&stray, 102);
    let verifier = ScriptVerifier::new();

    let error = validate_files_of(&all_blocks(&chain), stray_tip, &verifier, 2).unwrap_err();

    assert_eq!(
        error,
        FeedError::Source(BlockFilesError::TipNotFound { tip: stray_tip })
    );
}

/// The files hold two branches, and the tip named is on the shorter one: its links fix the chain.
#[test]
fn passing_a_named_tip_on_the_shorter_branch_is_reached() {
    let mut chain = mature_chain();
    let named = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    // Off the chain, a block has its proof of work checked and nothing else.
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(2);
    let named_tip = chain_tip_of(&named, 102);
    let mut blocks = all_blocks(&chain);
    blocks.push(&named);
    let verifier = ScriptVerifier::new();

    let validated = validate_files_of(&blocks, named_tip, &verifier, 2).unwrap();

    assert_eq!(validated.chain_block_count, 103);
    assert_eq!(validated.off_chain_block_count, 3);
}

/// No tip named: the branch with one block more has the most work, and the files say where it ends.
#[test]
fn passing_the_chain_with_the_most_work_is_found_and_validated() {
    let mut chain = mature_chain();
    // Off the chain, a block has its proof of work checked and nothing else.
    let stale = chain.block_on_tip(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(2);
    // The first block of the files, and its parent is in none.
    let mut elsewhere = mature_chain();
    elsewhere.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    elsewhere.mine_empty_blocks(1);
    let without_parent = elsewhere.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    let mut blocks = vec![&without_parent, &stale];
    blocks.extend(all_blocks(&chain));
    let verifier = ScriptVerifier::new();

    let found = validate_files_of(&blocks, ChainEnd::MostWork, &verifier, 2).unwrap();

    assert_eq!(found.tip, chain.tip());
    assert_eq!(found.off_chain_block_count, 2);
    let named = validate_files_of(&blocks, chain.tip(), &verifier, 2).unwrap();
    assert_eq!(named.tip, found.tip);
    assert_eq!(coins_of(&found.chain.set), coins_of(&named.chain.set));
}

/// A block missing from the files ends the chain before it, and what comes after is counted: a program that
/// looks at nothing but the tip would take a part of the chain for the whole.
#[test]
fn breaking_a_block_missing_in_the_middle_is_told() {
    let mut chain = mature_chain();
    chain.mine_empty_blocks(5);
    let blocks = all_blocks(&chain);
    let missing_height = blocks.len() - 4;
    let kept = blocks.iter().enumerate();
    let kept = kept.filter(|(height, _)| *height != missing_height);
    let kept: Vec<_> = kept.map(|(_, block)| *block).collect();
    let verifier = ScriptVerifier::new();

    let part = validate_files_of(&kept, ChainEnd::MostWork, &verifier, 2).unwrap();
    assert_eq!(part.chain_block_count, missing_height);
    assert_eq!(part.unlinked_block_count, 3);
    assert_eq!(part.chain.set.coin_count(), coins_of(&part.chain.set).len());

    let whole = validate_files_of(&blocks, ChainEnd::MostWork, &verifier, 2).unwrap();
    assert_eq!(whole.tip, chain.tip());
    assert_eq!(whole.unlinked_block_count, 0);
}

/// Beyond the missing block, a branch that lost is out of reach as well. One that lost on the chain is not.
#[test]
fn derived_the_branches_after_a_missing_block_are_counted_with_it() {
    let mut chain = mature_chain();
    let lost_on_the_chain = chain.block_on_tip(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(4);
    let lost_beyond = chain.block_on_tip(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(2);
    let mut blocks = all_blocks(&chain);
    let missing_height = blocks.len() - 4;
    blocks.remove(missing_height);
    blocks.extend([&lost_on_the_chain, &lost_beyond]);

    let part = validate_files_of(&blocks, ChainEnd::MostWork, &ScriptVerifier::new(), 2).unwrap();

    assert_eq!(part.chain_block_count, missing_height);
    assert_eq!(part.off_chain_block_count, 5);
    assert_eq!(part.unlinked_block_count, 4);
}

/// The chain with the most work is refused for its invalid block: the other branch is not given in its
/// place without a word.
#[test]
fn breaking_an_invalid_block_of_the_chain_with_the_most_work_is_refused() {
    let mut chain = mature_chain();
    let valid = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    chain.mine_empty_blocks(1);
    let mut blocks = all_blocks(&chain);
    blocks.push(&valid);

    let error = validate_files_of(&blocks, ChainEnd::MostWork, &ScriptVerifier::new(), 2);

    let Err(FeedError::Validation(ChainError::InvalidBlock(invalid))) = error else {
        panic!("{error:?}");
    };
    assert_eq!(invalid.error.reject_reason(), Some("bad-cb-amount"));
    let valid_tip = chain_tip_of(&valid, 102);
    assert!(validate_files_of(&blocks, valid_tip, &ScriptVerifier::new(), 2).is_ok());
}

#[test]
fn breaking_a_tip_named_at_another_height_is_refused() {
    let chain = mature_chain();
    let tip = chain.tip();
    let wrong_tip = ChainTip {
        height: tip.height - 1,
        block_hash: tip.block_hash,
    };
    let verifier = ScriptVerifier::new();

    let error = validate_files_of(&all_blocks(&chain), wrong_tip, &verifier, 2).unwrap_err();

    assert_eq!(
        error,
        FeedError::Source(BlockFilesError::TipAtOtherHeight {
            tip: wrong_tip,
            found_height: tip.height
        })
    );
}

/// Blocks past the tip, and a stale block at its height, are in the files of a node: the set at
/// the tip does not change.
#[test]
fn neutral_blocks_past_the_tip_and_a_stale_block_leave_the_set_unchanged() {
    let mut chain = chain_with_spends();
    let tip = chain.tip();
    let tip_blocks = chain.blocks.clone();
    let stale = {
        let mut branch = RegtestChain::new();
        branch.blocks = tip_blocks[..tip_blocks.len() - 1].to_vec();
        branch.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy)
    };
    chain.mine_empty_blocks(3);
    let verifier = ScriptVerifier::new();
    let mut files_with_more: Vec<&bitcoin::Block> = chain.blocks.iter().rev().collect();
    files_with_more.push(&stale);

    let with_more = validate_files_of(&files_with_more, tip, &verifier, 4).unwrap();
    let alone =
        validate_files_of(&tip_blocks.iter().collect::<Vec<_>>(), tip, &verifier, 4).unwrap();

    assert_eq!(with_more.off_chain_block_count, 4);
    assert_eq!(coins_of(&with_more.chain.set), coins_of(&alone.chain.set));
    assert_eq!(coins_of(&with_more.chain.set), expected_coins(&tip_blocks));
}

/// The set does not depend on the number of threads nor on the batches.
#[test]
fn derived_one_thread_and_four_threads_rebuild_the_same_set() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();

    let one_thread = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 1).unwrap();
    let four_threads = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 4).unwrap();

    assert_eq!(one_thread.chain.batch_count, four_threads.chain.batch_count);
    assert!(one_thread.chain.batch_count > 1);
    assert_eq!(
        coins_of(&one_thread.chain.set),
        coins_of(&four_threads.chain.set)
    );
}

/// The proof of work of the blocks off the chain is checked too: a stale one whose nonce misses
/// the target stops everything before any block.
#[test]
fn breaking_a_stale_header_failing_its_proof_of_work_is_refused() {
    let mut chain = mature_chain();
    let mut stale = chain.block_on_tip(Vec::new(), CoinbaseClaim::Subsidy);
    while stale.header.target().is_met_by(stale.block_hash()) {
        stale.header.nonce += 1;
    }
    chain.mine_empty_blocks(2);
    let mut files = all_blocks(&chain);
    files.push(&stale);
    let verifier = ScriptVerifier::new();

    let error = validate_files_of(&files, chain.tip(), &verifier, 2).unwrap_err();

    assert_eq!(
        error,
        FeedError::Source(BlockFilesError::OffChainProofOfWork {
            block_hash: our_block_hash(stale.block_hash()),
            violation: HeaderRuleViolation::HashAboveTarget {
                block_hash: our_block_hash(stale.block_hash()),
                bits: stale.header.bits.to_consensus(),
            },
        })
    );
}

/// The chain's blocks as the validator takes them, in batches of `blocks_per_batch`, the
/// genesis block left out: what any source (block files, a peer) hands over.
fn batches_after_genesis(chain: &RegtestChain, blocks_per_batch: usize) -> Vec<BlockBatch> {
    let mut batches = Vec::new();
    let blocks_after_genesis = &chain.blocks[1..];
    for (batch_index, blocks) in blocks_after_genesis.chunks(blocks_per_batch).enumerate() {
        let first_height = u32::try_from(1 + batch_index * blocks_per_batch).unwrap();
        let mut batch = BlockBatch::starting_at(first_height);
        for block in blocks {
            batch.push(bitcoin::consensus::serialize(block)).unwrap();
        }
        batches.push(batch);
    }
    batches
}

/// Batches held in memory, then an error if one is given: a source as a peer is.
struct MemorySource {
    batches: std::vec::IntoIter<BlockBatch>,
    error_after_last_batch: Option<&'static str>,
}

impl MemorySource {
    fn new(batches: Vec<BlockBatch>, error_after_last_batch: Option<&'static str>) -> MemorySource {
        MemorySource {
            batches: batches.into_iter(),
            error_after_last_batch,
        }
    }
}

impl BatchSource for MemorySource {
    type Error = &'static str;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, &'static str>> {
        match self.batches.next() {
            Some(batch) => Some(Ok(batch.into())),
            None => self.error_after_last_batch.take().map(Err),
        }
    }
}

/// Batches brought without any file, as peers would, reach the very set that the files reach.
#[test]
fn inverse_the_validator_fed_batch_by_batch_reaches_the_set_of_the_rebuild_from_files() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(&chain, &verifier, 4);

    let source = MemorySource::new(batches_after_genesis(&chain, 7), None);
    validator.validate_every_batch_of(source).unwrap();
    let validated = validator.finish().unwrap();

    let rebuilt = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 4).unwrap();
    let fed_coins = coins_of(&validated.set);
    assert_eq!(fed_coins, coins_of(&rebuilt.chain.set));
    assert_eq!(fed_coins, expected_coins(&chain.blocks));
}

/// A validator that has only seen the genesis block of `chain`, with an empty set.
fn validator_at_genesis_of<'verifier>(
    chain: &RegtestChain,
    verifier: &'verifier ScriptVerifier,
    thread_count: usize,
) -> ChainValidator<'verifier> {
    ChainValidator::starting_at_genesis(
        PreparedSet::new(),
        &bitcoin::consensus::serialize(&chain.blocks[0]),
        &ChainParameters::REGTEST,
        verifier,
        options(thread_count),
    )
    .unwrap()
}

/// The coins of the set a validator reaches on `chain`'s blocks, fed in batches of
/// three, with `receipt_checks`.
fn coins_fed_with(
    chain: &RegtestChain,
    receipt_checks: ReceiptChecks,
) -> Result<Vec<support::CoinEntry>, ChainError> {
    let verifier = ScriptVerifier::new();
    let mut validator =
        validator_at_genesis_of(chain, &verifier, 2).with_receipt_checks(receipt_checks);
    for batch in batches_after_genesis(chain, 3) {
        validator.validate_batch(&batch.into(), UndoRetention::Discard)?;
    }
    Ok(coins_of(&validator.finish()?.set))
}

/// An honest chain reaches the same set with the receipt checks as without them.
#[test]
fn neutral_the_receipt_checks_leave_the_set_of_an_honest_chain_unchanged() {
    let chain = chain_with_spends();

    let with = coins_fed_with(&chain, ReceiptChecks::MerkleRootAndWitnessCommitment).unwrap();

    assert_eq!(with, coins_fed_with(&chain, ReceiptChecks::None).unwrap());
    assert_eq!(with, expected_coins(&chain.blocks));
}

/// The validator hands the receipt checks to the check stage: a copy whose coinbase no longer
/// matches the Merkle root is refused as such without them, and passes the check stage with them,
/// since the root is then for the receiver to check.
#[test]
fn derived_the_validator_hands_the_receipt_checks_to_the_check_stage() {
    let mut chain = chain_with_spends();
    let last = chain.blocks.len() - 1;
    let coinbase_output = &mut chain.blocks[last].txdata[0].output[0];
    coinbase_output.value -= bitcoin::Amount::from_sat(1);

    let without = coins_fed_with(&chain, ReceiptChecks::None).unwrap_err();
    let with = coins_fed_with(&chain, ReceiptChecks::MerkleRootAndWitnessCommitment);

    let is_merkle_refusal = matches!(
        &without,
        ChainError::InvalidBlock(refused) if refused.error.reject_reason() == Some("bad-txnmrklroot")
    );
    assert!(is_merkle_refusal, "{without:?}");
    assert!(with.is_ok(), "{with:?}");
}

/// The coins a validator reaches on `chain` from `source`.
fn coins_fed_from(
    chain: &RegtestChain,
    source: impl BatchSource<Error = &'static str>,
) -> Vec<support::CoinEntry> {
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(chain, &verifier, 2);
    validator.validate_every_batch_of(source).unwrap();
    coins_of(&validator.finish().unwrap().set)
}

#[test]
fn breaking_another_block_given_as_the_genesis_block_is_refused_with_both_hashes() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();
    let first_block_bytes = bitcoin::consensus::serialize(&chain.blocks[1]);

    let refusal = ChainValidator::starting_at_genesis(
        PreparedSet::new(),
        &first_block_bytes,
        &ChainParameters::REGTEST,
        &verifier,
        options(2),
    )
    .err()
    .unwrap();

    assert_eq!(
        refusal,
        ChainError::NotTheGenesisBlock {
            expected: ChainParameters::REGTEST.genesis_block_hash(),
            found: our_block_hash(chain.blocks[1].block_hash()),
        }
    );
}

/// A batch that does not start right after the last validated block would hide the
/// blocks in between: it is refused before any of its blocks is validated.
#[test]
fn breaking_a_batch_that_skips_blocks_is_refused_as_a_gap() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(&chain, &verifier, 2);
    let batches = batches_after_genesis(&chain, 10);

    let refusal = validator
        .validate_batch(&batches[1].clone().into(), UndoRetention::Discard)
        .unwrap_err();

    assert_eq!(
        refusal,
        ChainError::BlockTimes(BlockTimesGap {
            times_end_height: 1,
            segment_first_height: 11,
        })
    );
}

/// A source that fails stops the validation with the source's own error, after the
/// batches it brought were validated.
#[test]
fn breaking_a_source_that_fails_midway_stops_the_validation_with_its_own_error() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(&chain, &verifier, 2);
    let mut batches = batches_after_genesis(&chain, 10);
    batches.truncate(2);
    let source = MemorySource::new(batches, Some("the peer went away"));

    let refusal = validator.validate_every_batch_of(source).unwrap_err();

    assert_eq!(refusal, FeedError::Source("the peer went away"));
    let validated = validator.finish().unwrap();
    assert_eq!(validated.batch_count, 2);
}

/// Every block connects, and no script was run: the chain is never said valid.
#[test]
fn breaking_a_chain_whose_scripts_were_not_all_judged_is_not_valid() {
    let chain = chain_with_spends();
    let mut validator = ChainValidator::starting_at_genesis(
        PreparedSet::new(),
        &bitcoin::consensus::serialize(&chain.blocks[0]),
        &ChainParameters::REGTEST,
        &NoScriptVerification,
        options(2),
    )
    .unwrap();
    let source = MemorySource::new(batches_after_genesis(&chain, 7), None);
    validator.validate_every_batch_of(source).unwrap();

    let refusal = validator.finish().err();

    let spending_inputs: usize = chain
        .blocks
        .iter()
        .flat_map(|block| block.txdata.iter().skip(1))
        .map(|transaction| transaction.input.len())
        .sum();
    assert_ne!(spending_inputs, 0);
    assert_eq!(
        refusal,
        Some(ChainError::UnjudgedInputs {
            uncovered_inputs: u64::try_from(spending_inputs).unwrap()
        })
    );
}

/// Batches held in memory, then a thread that dies: it says nothing, as a source at its end.
struct DyingSource(std::vec::IntoIter<BlockBatch>);

impl BatchSource for DyingSource {
    type Error = &'static str;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, &'static str>> {
        let Some(batch) = self.0.next() else {
            panic!("a source that dies, on purpose");
        };
        Some(Ok(batch.into()))
    }
}

/// The blocks brought before are kept, and their end is not taken for the end of the chain.
#[test]
fn breaking_a_source_whose_thread_dies_is_never_a_chain_that_ends() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(&chain, &verifier, 2);
    let mut batches = batches_after_genesis(&chain, 10);
    batches.truncate(2);

    let refusal = validator.validate_every_batch_of(DyingSource(batches.into_iter()));

    assert_eq!(refusal.unwrap_err(), FeedError::SourceStopped);
    assert_eq!(validator.finish().unwrap().batch_count, 2);
}

/// The times of the chain's blocks from the genesis block to `last_height`, as a node
/// takes them from its headers.
fn block_times_up_to(chain: &RegtestChain, last_height: usize) -> BlockTimes {
    let times = chain.blocks[..=last_height]
        .iter()
        .map(|block| block.header.time)
        .collect();
    BlockTimes::new(0, times)
}

/// A validator stopped after a first part of the chain, then another resumed on its coins for the
/// rest, reach the set of one run over the whole chain.
#[test]
fn inverse_a_validator_resumed_on_the_set_read_back_reaches_the_set_of_one_whole_run() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();
    let mut first_part = validator_at_genesis_of(&chain, &verifier, 2);
    let mut batches = batches_after_genesis(&chain, 10);
    let rest = batches.split_off(10);
    first_part
        .validate_every_batch_of(MemorySource::new(batches, None))
        .unwrap();
    let mut coins = Vec::new();
    for (outpoint, coin) in first_part.set().coins() {
        coins.push((*outpoint, coin.clone()));
    }

    let mut resumed = ChainValidator::resuming(
        PreparedSet::holding(&coins).unwrap(),
        block_times_up_to(&chain, 100),
        Network::Regtest,
        &verifier,
        options(2),
    );
    resumed
        .validate_every_batch_of(MemorySource::new(rest, None))
        .unwrap();

    let resumed_coins = coins_of(&resumed.finish().unwrap().set);
    assert_eq!(resumed_coins, expected_coins(&chain.blocks));
}

/// A resumed validator holds the set it was given until a batch comes.
#[test]
fn neutral_a_resumed_validator_holds_the_set_it_was_given() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();
    let rebuilt = validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, 2).unwrap();
    let mut coins = Vec::new();
    for (outpoint, coin) in rebuilt.chain.set.coins() {
        coins.push((*outpoint, coin.clone()));
    }

    let resumed = ChainValidator::resuming(
        PreparedSet::holding(&coins).unwrap(),
        block_times_up_to(&chain, chain.blocks.len() - 1),
        Network::Regtest,
        &verifier,
        options(2),
    );

    assert_eq!(resumed.set().coin_count(), coins.len());
    assert_eq!(resumed.finish().unwrap().batch_count, 0);
}

/// Batches held in memory, each block decoded beforehand, as a node decodes it when it receives
/// it; with `drops_last_decoded_block`, each batch has one decoded block fewer than blocks, and
/// none must be taken.
struct DecodedMemorySource {
    batches: std::vec::IntoIter<BlockBatch>,
    drops_last_decoded_block: bool,
}

impl DecodedMemorySource {
    fn new(batches: Vec<BlockBatch>) -> DecodedMemorySource {
        DecodedMemorySource {
            batches: batches.into_iter(),
            drops_last_decoded_block: false,
        }
    }
}

/// Each block of `batch`, decoded with its identifiers.
fn decoded_blocks_of(batch: &BlockBatch) -> Vec<IdentifiedBlock> {
    let mut decoded = Vec::new();
    for block_bytes in batch.blocks() {
        let identified = bitcoin2050_primitives::Block::decode_exact_with_identifiers(block_bytes);
        decoded.push(identified.unwrap());
    }
    decoded
}

impl BatchSource for DecodedMemorySource {
    type Error = &'static str;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, &'static str>> {
        let batch = self.batches.next()?;
        let mut decoded = decoded_blocks_of(&batch);
        if self.drops_last_decoded_block {
            decoded.pop();
        }
        Some(Ok(ReceivedBatch {
            batch,
            decoded_blocks: Some(DecodedBlocks::new(decoded)),
        }))
    }
}

/// Blocks decoded by the source reach the set the bytes reach.
#[test]
fn passing_blocks_decoded_by_the_source_reach_the_chains_set() {
    let chain = chain_with_spends();
    let decoded = DecodedMemorySource::new(batches_after_genesis(&chain, 3));

    let coins = coins_fed_from(&chain, decoded);

    assert_eq!(coins, expected_coins(&chain.blocks));
}

/// What a validator meets on `chain` from `source`.
fn feed_outcome_from(
    chain: &RegtestChain,
    source: impl BatchSource<Error = &'static str>,
) -> Result<FeedTimes, FeedError<&'static str>> {
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(chain, &verifier, 2);
    validator.validate_every_batch_of(source)
}

/// An invalid block decoded by the source is refused as from its bytes: same height, same reason.
#[test]
fn breaking_an_invalid_block_decoded_by_the_source_gets_the_same_refusal() {
    let mut chain = mature_chain();
    chain.mine(Vec::new(), CoinbaseClaim::OneSatoshiTooMany);
    let decoded = DecodedMemorySource::new(batches_after_genesis(&chain, 4));
    let bytes = MemorySource::new(batches_after_genesis(&chain, 4), None);

    let decoded_outcome = feed_outcome_from(&chain, decoded).unwrap_err();

    assert_eq!(
        decoded_outcome,
        feed_outcome_from(&chain, bytes).unwrap_err()
    );
    let refused = refused_block(decoded_outcome).unwrap();
    assert_eq!(refused.height, 102);
    assert_eq!(refused.error.reject_reason(), Some("bad-cb-amount"));
}

/// Decoded blocks for another number of blocks than the batch holds are not taken: the
/// bytes are decoded, and the set is the same.
#[test]
fn inverse_decoded_blocks_of_another_count_fall_back_to_the_bytes() {
    let chain = chain_with_spends();
    let mut decoded = DecodedMemorySource::new(batches_after_genesis(&chain, 3));
    decoded.drops_last_decoded_block = true;

    let coins = coins_fed_from(&chain, decoded);

    assert_eq!(coins, expected_coins(&chain.blocks));
}

/// A batch validated on its decoded blocks keeps the same undo data, and reaches the same set, as
/// the same batch validated from its bytes.
#[test]
fn derived_a_decoded_batch_keeps_the_same_undo_data_as_its_bytes() {
    let chain = chain_with_spends();
    let verifier = ScriptVerifier::new();
    let whole_chain = batches_after_genesis(&chain, 200).swap_remove(0);
    let decoded = ReceivedBatch {
        decoded_blocks: Some(DecodedBlocks::new(decoded_blocks_of(&whole_chain))),
        batch: whole_chain.clone(),
    };
    let mut from_bytes = validator_at_genesis_of(&chain, &verifier, 2);
    let mut from_decoded = validator_at_genesis_of(&chain, &verifier, 2);

    let bytes_undo = from_bytes
        .validate_batch(&whole_chain.into(), UndoRetention::Keep)
        .unwrap();
    let decoded_undo = from_decoded
        .validate_batch(&decoded, UndoRetention::Keep)
        .unwrap();

    assert_eq!(decoded_undo, bytes_undo);
    assert_eq!(decoded.decoded_blocks.unwrap().remaining_count(), 0);
    assert_eq!(
        coins_of(&from_decoded.finish().unwrap().set),
        coins_of(&from_bytes.finish().unwrap().set)
    );
}

/// A store that keeps nothing, and records the set's coin count after each batch; it
/// refuses to go on once it has seen `refused_after_batches` batches, if set.
struct CountingStore {
    coin_counts_after_batches: Vec<usize>,
    refused_after_batches: Option<usize>,
}

impl ValidatedBatchStore<PreparedSet> for CountingStore {
    type Error = &'static str;

    fn store_validated_batch(
        &mut self,
        _batch: BlockBatch,
        _undo_records: Vec<UndoRecord>,
    ) -> Result<(), &'static str> {
        Ok(())
    }

    fn after_batch_stored(&mut self, set: &mut PreparedSet) -> Result<(), &'static str> {
        self.coin_counts_after_batches.push(set.coin_count());
        if Some(self.coin_counts_after_batches.len()) == self.refused_after_batches {
            return Err("the cache could not be written");
        }
        Ok(())
    }
}

/// The step after each batch sees the set as it stands after its last block: one coinbase more per
/// block on a chain of empty blocks.
#[test]
fn passing_the_step_after_each_batch_sees_the_set_after_the_batch() {
    let chain = mature_chain();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(&chain, &verifier, 2);
    let mut store = CountingStore {
        coin_counts_after_batches: Vec::new(),
        refused_after_batches: None,
    };
    let source = MemorySource::new(batches_after_genesis(&chain, 25), None);

    validator
        .validate_every_batch_into(source, &mut store, UndoRetention::Discard)
        .unwrap();

    assert_eq!(store.coin_counts_after_batches, vec![25, 50, 75, 100, 101]);
}

/// An error of the step after a batch stops the validation with that error, after the
/// batch it followed.
#[test]
fn breaking_an_error_after_a_batch_stops_the_validation_with_that_error() {
    let chain = mature_chain();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(&chain, &verifier, 2);
    let mut store = CountingStore {
        coin_counts_after_batches: Vec::new(),
        refused_after_batches: Some(2),
    };
    let source = MemorySource::new(batches_after_genesis(&chain, 25), None);

    let refusal = validator
        .validate_every_batch_into(source, &mut store, UndoRetention::Discard)
        .unwrap_err();

    assert_eq!(refusal, FeedError::Store("the cache could not be written"));
    assert_eq!(validator.finish().unwrap().batch_count, 2);
}

/// A store that keeps what it is told of the waits, and the batches stored when it is.
#[derive(Default)]
struct WaitsStore {
    batches_stored: usize,
    waits: Vec<(usize, Duration)>,
}

impl ValidatedBatchStore<PreparedSet> for WaitsStore {
    type Error = &'static str;

    fn after_waiting_for_a_batch(&mut self, waited: Duration) {
        self.waits.push((self.batches_stored, waited));
    }

    fn store_validated_batch(
        &mut self,
        _batch: BlockBatch,
        _undo_records: Vec<UndoRecord>,
    ) -> Result<(), &'static str> {
        self.batches_stored += 1;
        Ok(())
    }
}

/// The store is told of each wait once, before the batch it was for, and of nothing after the last: the
/// waits it adds up are those of the whole source, but the one for its end.
#[test]
fn derived_a_store_is_told_of_the_wait_before_each_batch() {
    let chain = mature_chain();
    let verifier = ScriptVerifier::new();
    let mut validator = validator_at_genesis_of(&chain, &verifier, 2);
    let mut store = WaitsStore::default();
    let source = MemorySource::new(batches_after_genesis(&chain, 25), None);

    let times = validator
        .validate_every_batch_into(source, &mut store, UndoRetention::Discard)
        .unwrap();

    let stored_when_told: Vec<usize> = store.waits.iter().map(|(stored, _)| *stored).collect();
    assert_eq!(stored_when_told, [0, 1, 2, 3, 4]);
    let told: Duration = store.waits.iter().map(|(_, waited)| *waited).sum();
    assert_eq!(told, times.waiting_for_batches);
}

/// What a store was handed: the first height and the block count of each part, and the
/// undo records beside it.
#[derive(Default)]
struct PartsStore {
    parts: Vec<(u32, usize, usize)>,
}

impl ValidatedBatchStore<PreparedSet> for PartsStore {
    type Error = &'static str;

    fn store_validated_batch(
        &mut self,
        batch: BlockBatch,
        undo_records: Vec<UndoRecord>,
    ) -> Result<(), &'static str> {
        let part = (batch.first_height(), batch.len(), undo_records.len());
        self.parts.push(part);
        Ok(())
    }
}

/// A batch whose spent coins take more than may be held together is stored part by part, in chain
/// order, no block twice nor missing, and leaves the same set. The bound here is nothing, so that
/// every run of the pipeline ends as soon as it can.
#[test]
fn derived_a_batch_past_its_bound_of_spent_coins_is_stored_part_by_part() {
    let chain = mature_chain();
    let validated_with = |retention: UndoRetention| {
        let verifier = ScriptVerifier::new();
        let mut validator = validator_at_genesis_of(&chain, &verifier, 2);
        let mut store = PartsStore::default();
        let source = MemorySource::new(batches_after_genesis(&chain, 60), None);
        validator
            .validate_every_batch_into(source, &mut store, retention)
            .unwrap();
        (store.parts, validator.finish().unwrap().set)
    };
    let nothing = UndoRetention::KeepUpTo { spent_bytes: 0 };

    let (whole_parts, whole_set) = validated_with(UndoRetention::Keep);
    let (parts, set) = validated_with(nothing);

    assert!(parts.len() > whole_parts.len(), "{parts:?}");
    let mut next_height = 1;
    for (first_height, block_count, record_count) in parts {
        assert_eq!(first_height, next_height);
        assert_eq!(record_count, block_count);
        next_height += u32::try_from(block_count).unwrap();
    }
    assert_eq!(next_height, 102);
    assert_eq!(set.coin_count(), whole_set.coin_count());
}

/// Limits that no block fits give batches of one block: the reader never stands still.
#[test]
fn breaking_batch_limits_of_nothing_still_read_every_block() {
    let chain = mature_chain();
    let temporary = TestDirectory::new("limits");
    write_block_files(&temporary.path, &all_blocks(&chain));
    let directory = BlockDirectory::open(&temporary.path, NetworkMagic::REGTEST).unwrap();
    let genesis_hash = ChainParameters::REGTEST.genesis_block_hash();
    let plan = plan_chain(&directory, genesis_hash, chain.tip(), NonZeroUsize::MIN).unwrap();
    let nothing = BatchLimits {
        target_bytes: 0,
        max_blocks: 0,
    };

    let mut reader = BatchReader::new(&directory, plan.chain_blocks(), 0, nothing);

    let mut block_counts = Vec::new();
    while let Some(received) = reader.next_batch() {
        block_counts.push(received.unwrap().batch.len());
    }
    assert_eq!(block_counts, vec![1; chain.blocks.len()]);
}
