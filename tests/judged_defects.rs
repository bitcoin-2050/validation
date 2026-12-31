// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fourteen blocks of a test chain, eleven of them with one defect, and what a node of the network
//! answered to each: the same verdict here, for the same reason, whoever finds it.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use bitcoin::script::Builder;
use bitcoin::{Block, CompactTarget, OutPoint, Transaction, Txid, hashes::Hash};
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::{ChainError, FeedError};
use bitcoin2050_validation::from_files::{BlockFilesError, ChainEnd};
use support::{
    CoinbaseClaim, FEE_SATS, RegtestChain, SUBSIDY_SATS, all_blocks, mature_chain, mine_again,
    validate_files_of,
};

const THREAD_COUNTS: [usize; 2] = [1, 4];
/// The height of the blocks judged: that of the first coinbase is mature, that of the last is not.
const JUDGED_HEIGHT: u32 = 102;

/// A block, by its only defect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Defect {
    NoneEmpty,
    NoneSpendingAMatureCoin,
    NoneSpendingWithinTheBlock,
    CoinbaseTakesTooMuch,
    AnotherMerkleRoot,
    AnotherDifficulty,
    TimeOfTheMedian,
    CoinThatIsNotThere,
    ImmatureCoinbaseSpent,
    MoreSpentThanThereIs,
    LastTransactionTwice,
    CoinbaseWithoutItsHeight,
    HashAboveItsTarget,
    NoCoinbase,
}

/// What a node of the network answered to a block with each of these defects, on its own test chain.
const VERDICTS: [(Defect, Option<&str>); 14] = [
    (Defect::NoneEmpty, None),
    (Defect::NoneSpendingAMatureCoin, None),
    (Defect::NoneSpendingWithinTheBlock, None),
    (Defect::CoinbaseTakesTooMuch, Some("bad-cb-amount")),
    (Defect::AnotherMerkleRoot, Some("bad-txnmrklroot")),
    (Defect::AnotherDifficulty, Some("bad-diffbits")),
    (Defect::TimeOfTheMedian, Some("time-too-old")),
    (
        Defect::CoinThatIsNotThere,
        Some("bad-txns-inputs-missingorspent"),
    ),
    (
        Defect::ImmatureCoinbaseSpent,
        Some("bad-txns-premature-spend-of-coinbase"),
    ),
    (Defect::MoreSpentThanThereIs, Some("bad-txns-in-belowout")),
    (Defect::LastTransactionTwice, Some("bad-txns-duplicate")),
    (Defect::CoinbaseWithoutItsHeight, Some("bad-cb-height")),
    (Defect::HashAboveItsTarget, Some("high-hash")),
    (Defect::NoCoinbase, Some("bad-cb-missing")),
];

/// The block after the tip of `chain`, with `defect` and no other.
fn block_with(defect: Defect, chain: &RegtestChain) -> Block {
    let transactions = transactions_with(defect, chain);
    let claim = if defect == Defect::CoinbaseTakesTooMuch {
        CoinbaseClaim::OneSatoshiTooMany
    } else {
        CoinbaseClaim::Subsidy
    };
    let mut block = chain.block_on_tip(transactions, claim);
    match defect {
        Defect::AnotherMerkleRoot => {
            block.header.merkle_root = chain.blocks[1].header.merkle_root;
            mine_header(&mut block);
        }
        Defect::AnotherDifficulty => {
            block.header.bits = CompactTarget::from_consensus(0x207f_fffe);
            mine_header(&mut block);
        }
        Defect::TimeOfTheMedian => {
            block.header.time = chain.blocks[chain.blocks.len() - 6].header.time;
            mine_header(&mut block);
        }
        Defect::LastTransactionTwice => {
            let last = block.txdata[block.txdata.len() - 1].clone();
            block.txdata.push(last);
        }
        Defect::CoinbaseWithoutItsHeight => {
            let script_sig = Builder::new().push_int(0).push_int(0).into_script();
            block.txdata[0].input[0].script_sig = script_sig;
            block = mine_again(block);
        }
        Defect::HashAboveItsTarget => {
            while block.header.target().is_met_by(block.block_hash()) {
                block.header.nonce += 1;
            }
        }
        Defect::NoCoinbase => {
            block.txdata.remove(0);
            block = mine_again(block);
        }
        Defect::NoneEmpty
        | Defect::NoneSpendingAMatureCoin
        | Defect::NoneSpendingWithinTheBlock
        | Defect::CoinbaseTakesTooMuch
        | Defect::CoinThatIsNotThere
        | Defect::ImmatureCoinbaseSpent
        | Defect::MoreSpentThanThereIs => {}
    }
    block
}

/// The transactions of that block, after its coinbase.
fn transactions_with(defect: Defect, chain: &RegtestChain) -> Vec<Transaction> {
    let coinbase_spent_into = |height, amount_sats| {
        let outputs = vec![chain.output_to_key(amount_sats)];
        chain.spend(&[chain.coinbase_outpoint(height)], outputs)
    };
    let mature = coinbase_spent_into(1, SUBSIDY_SATS - FEE_SATS);
    match defect {
        Defect::NoneSpendingAMatureCoin | Defect::NoCoinbase => vec![mature],
        // A coinbase and two others: the root is the same when the last one comes twice.
        Defect::NoneSpendingWithinTheBlock | Defect::LastTransactionTwice => {
            let created = OutPoint {
                txid: mature.compute_txid(),
                vout: 0,
            };
            // Only a chain that has the first one can sign the second.
            let mut one_block_ahead = mature_chain();
            one_block_ahead.mine(vec![mature.clone()], CoinbaseClaim::Subsidy);
            let outputs = vec![chain.output_to_key(SUBSIDY_SATS - 2 * FEE_SATS)];
            vec![mature, one_block_ahead.spend(&[created], outputs)]
        }
        Defect::CoinThatIsNotThere => {
            let mut missing = mature;
            missing.input[0].previous_output.txid = Txid::from_byte_array([9; 32]);
            vec![missing]
        }
        Defect::ImmatureCoinbaseSpent => {
            vec![coinbase_spent_into(
                JUDGED_HEIGHT - 1,
                SUBSIDY_SATS - FEE_SATS,
            )]
        }
        Defect::MoreSpentThanThereIs => vec![coinbase_spent_into(1, SUBSIDY_SATS + 1)],
        Defect::NoneEmpty
        | Defect::CoinbaseTakesTooMuch
        | Defect::AnotherMerkleRoot
        | Defect::AnotherDifficulty
        | Defect::TimeOfTheMedian
        | Defect::CoinbaseWithoutItsHeight
        | Defect::HashAboveItsTarget => Vec::new(),
    }
}

/// A nonce that meets the target, the rest of the header as it is.
fn mine_header(block: &mut Block) {
    while !block.header.target().is_met_by(block.block_hash()) {
        block.header.nonce += 1;
    }
}

/// Our verdict on the chain that ends with `last`: the reason of the refusal, and its height.
fn verdict_on(chain: &RegtestChain, last: &Block, thread_count: usize) -> Option<(u32, String)> {
    let mut blocks = all_blocks(chain);
    blocks.push(last);
    let verifier = ScriptVerifier::new();
    let validated = validate_files_of(&blocks, ChainEnd::MostWork, &verifier, thread_count);
    match validated.map(|_| ()) {
        Ok(()) => None,
        Err(FeedError::Validation(ChainError::InvalidBlock(invalid))) => {
            let reason = invalid.error.reject_reason().unwrap();
            Some((invalid.height, reason.to_owned()))
        }
        Err(FeedError::Source(BlockFilesError::OutOfPlace(refusal))) => {
            Some((refusal.height, refusal.reject_reason().unwrap()))
        }
        Err(other) => panic!("no verdict: {other}"),
    }
}

#[test]
fn derived_fourteen_blocks_get_the_verdict_of_the_network() {
    let chain = mature_chain();
    for (defect, reason) in VERDICTS {
        let block = block_with(defect, &chain);
        let expected = reason.map(|reason| (JUDGED_HEIGHT, reason.to_owned()));
        for thread_count in THREAD_COUNTS {
            let verdict = verdict_on(&chain, &block, thread_count);
            assert_eq!(verdict, expected, "{defect:?}, {thread_count} threads");
        }
    }
}
