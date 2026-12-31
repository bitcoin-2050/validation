// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The proof of work, through the executors: a segment checks that of each header, unless its
//! headers were validated before.

use bitcoin2050_consensus::{HeaderRuleViolation, Network, NetworkParameters, check_proof_of_work};
use bitcoin2050_primitives::{Block, TransactionEncoding};
use bitcoin2050_validation::check::{BlockPlace, CheckError, HeaderCheck, check_block_at};
use bitcoin2050_validation::test_support::{GeneratedChain, MarkerVerifier, generate_chain};
use bitcoin2050_validation::{
    BlockError, ChainOutcome, ChainSegment, UndoRetention, validate_sequentially,
};

const COINS: usize = 16;

fn outcome_on(chain: &GeneratedChain, segment: &ChainSegment<'_>) -> ChainOutcome {
    let mut set = chain.initial_store().unwrap();
    validate_sequentially(&mut set, segment, &MarkerVerifier, UndoRetention::Discard)
        .unwrap()
        .outcome
}

/// Generated blocks carry no proof of work: said to be validated before, they are confirmed.
#[test]
fn passing_headers_already_validated_are_not_checked_again() {
    let chain = generate_chain(95, COINS, 3, &[]);

    let outcome = outcome_on(&chain, &chain.segment());

    assert_eq!(outcome.confirmed_block_count, 3);
}

/// The same blocks as real mainnet blocks: their first header fails its proof of work
/// (`high-hash`), and nothing is confirmed.
#[test]
fn breaking_a_header_without_its_work_is_refused_on_a_real_chain() {
    let chain = generate_chain(95, COINS, 3, &[]);
    let segment = ChainSegment::new(Network::Mainnet, chain.first_height, &chain.blocks);

    let outcome = outcome_on(&chain, &segment);

    let failure = outcome.first_failure.unwrap();
    let header = Block::decode_exact(&chain.blocks[0]).unwrap().header;
    assert_eq!(failure.position, 0);
    assert_eq!(
        failure.error,
        BlockError::Check(CheckError::ProofOfWork(
            HeaderRuleViolation::HashAboveTarget {
                block_hash: header.block_hash(),
                bits: header.bits
            }
        ))
    );
    assert_eq!(outcome.confirmed_block_count, 0);
}

/// Checking the work changes nothing else: a regtest header that meets its target
/// (regtest's easiest, ground here) gives the same checked block with or without the
/// check.
#[test]
fn neutral_a_header_that_meets_its_target_gets_the_same_check_either_way() {
    let chain = generate_chain(96, COINS, 1, &[]);
    let mut block = Block::decode_exact(&chain.blocks[0]).unwrap();
    block.header.bits = 0x207f_ffff;
    while check_proof_of_work(&block.header, &NetworkParameters::REGTEST).is_err() {
        block.header.nonce += 1;
    }
    let block_bytes = block.encode(TransactionEncoding::WithWitness);
    let place_with = |header_check| BlockPlace {
        network: Network::Regtest,
        height: chain.first_height,
        header_check,
    };

    let checked = check_block_at(place_with(HeaderCheck::ProofOfWork), &block_bytes, None);
    let unchecked = check_block_at(
        place_with(HeaderCheck::AlreadyValidated),
        &block_bytes,
        None,
    );

    assert_eq!(checked.unwrap(), unchecked.unwrap());
}
