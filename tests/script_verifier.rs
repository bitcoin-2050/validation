// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The verifier of every script, on the inputs of a chain and on spends alone: it leaves none without
//! a verdict, whether its script has a usual form or must be run.

mod support;

use bitcoin2050_script::sighash::TransactionHashes;
use bitcoin2050_script::{InputError, ScriptError, ScriptFlags};
use bitcoin2050_validation::ScriptVerifier;
use bitcoin2050_validation::chain::{ChainError, FeedError};
use bitcoin2050_validation::verify::{
    InputRejection, InputVerifier, LentCoins, TransactionToVerify,
};
use support::rare_spend::{RareSpend, SpentCoin, rules_before_taproot, whole_transaction};
use support::{
    CoinbaseClaim, FEE_SATS, SUBSIDY_SATS, all_blocks, chain_spending_a_rare_script, mature_chain,
    validate_files_of, with_altered_signature,
};

const THREAD_COUNT: usize = 4;

fn refused_with(error: ScriptError) -> InputRejection {
    InputRejection {
        input_index: 0,
        error: InputError::Script(error),
    }
}

/// `spend`, its first number changed: the sum is wrong.
fn with_a_wrong_sum(spend: &RareSpend) -> RareSpend {
    let mut items = spend.witness_items();
    items[0] = vec![1];
    spend.with_witness(&items)
}

#[test]
fn passing_a_rare_script_of_a_chain_is_run_and_found_valid() {
    let chain = chain_spending_a_rare_script();
    let verifier = ScriptVerifier::new();

    let validated =
        validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, THREAD_COUNT).unwrap();

    assert_eq!(verifier.counts().interpreted_inputs, 1);
    assert_eq!(verifier.counts().direct_inputs, 1);
    assert_eq!(validated.chain.tally.verified_inputs, 2);
    assert_eq!(validated.chain.tally.uncovered_inputs, 0);
}

#[test]
fn passing_a_witness_script_and_a_tapscript_are_judged_valid() {
    let verifier = ScriptVerifier::new();

    for spend in [RareSpend::witness_script(), RareSpend::tapscript()] {
        let counts = spend
            .verdict_of(&verifier, ScriptFlags::POST_TAPROOT)
            .unwrap();
        assert_eq!(counts.verified_inputs, 1, "{spend:?}");
    }
}

#[test]
fn breaking_an_altered_signature_of_a_rare_script_stops_its_block() {
    let mut chain = chain_spending_a_rare_script();
    let spending_block = chain.blocks.pop().unwrap();
    chain
        .blocks
        .push(with_altered_signature(&spending_block, 1));
    let verifier = ScriptVerifier::new();

    let refused =
        validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, THREAD_COUNT).unwrap_err();

    let FeedError::Validation(ChainError::InvalidBlock(invalid)) = refused else {
        panic!("not a verdict: {refused:?}");
    };
    assert_eq!(invalid.height, 103);
    assert_eq!(
        invalid.error.reject_reason(),
        Some("block-script-verify-flag-failed")
    );
}

/// The refusal carries the error of the script: a wrong sum, and a leaf the output never committed
/// to.
#[test]
fn breaking_a_refused_script_names_its_error() {
    let verifier = ScriptVerifier::new();
    let spend = RareSpend::tapscript();
    let mut wrong_leaf = spend.witness_items();
    wrong_leaf[2].reverse();

    let sum_verdict = with_a_wrong_sum(&spend).verdict_of(&verifier, ScriptFlags::POST_TAPROOT);
    let leaf_verdict = spend
        .with_witness(&wrong_leaf)
        .verdict_of(&verifier, ScriptFlags::POST_TAPROOT);

    assert_eq!(sum_verdict, Err(refused_with(ScriptError::EvalFalse)));
    assert_eq!(
        leaf_verdict,
        Err(refused_with(ScriptError::WitnessProgramMismatch))
    );
}

/// Coins that are not one per input: refused, never judged on what is there.
#[test]
fn breaking_a_transaction_without_its_coins_is_refused() {
    let (transaction, _) = RareSpend::tapscript().decoded();
    let no_coins = whole_transaction(&transaction, &[], ScriptFlags::POST_TAPROOT);

    let verdict = ScriptVerifier::new().verify_inputs(&no_coins);

    assert_eq!(
        verdict,
        Err(InputRejection {
            input_index: 0,
            error: InputError::SpentOutputCount {
                input_count: 1,
                spent_output_count: 0
            },
        })
    );
}

/// A script of a usual form is never run.
#[test]
fn neutral_a_usual_script_is_never_run() {
    let mut chain = mature_chain();
    let spend = chain.spend(
        &[chain.coinbase_outpoint(1)],
        vec![chain.output_to_key(SUBSIDY_SATS - FEE_SATS)],
    );
    chain.mine(vec![spend], CoinbaseClaim::Subsidy);
    let verifier = ScriptVerifier::new();

    validate_files_of(&all_blocks(&chain), chain.tip(), &verifier, THREAD_COUNT).unwrap();

    assert_eq!(verifier.counts().interpreted_inputs, 0);
    assert_eq!(verifier.counts().direct_inputs, 1);
}

/// The other side of taproot's activation: a witness refused since then was free before, when a
/// program of version 1 had no meaning yet.
#[test]
fn inverse_a_tapscript_refused_since_taproot_was_free_before_it() {
    let verifier = ScriptVerifier::new();
    let refused_since = with_a_wrong_sum(&RareSpend::tapscript());

    let since_taproot = refused_since.verdict_of(&verifier, ScriptFlags::POST_TAPROOT);
    let before_taproot = refused_since.verdict_of(&verifier, rules_before_taproot());

    assert!(since_taproot.is_err());
    assert!(before_taproot.is_ok());
}

/// Every byte of the witness counts: altered, the spend is refused, wherever the byte is.
#[test]
fn derived_no_witness_byte_can_change_and_leave_the_spend_valid() {
    let verifier = ScriptVerifier::new();
    for spend in [RareSpend::witness_script(), RareSpend::tapscript()] {
        let mut cases = spend.with_every_witness_byte_altered().into_iter();
        let intact = cases.next().unwrap();

        let intact_verdict = intact.verdict_of(&verifier, ScriptFlags::POST_TAPROOT);

        assert!(intact_verdict.is_ok());
        for altered in cases {
            let verdict = altered.verdict_of(&verifier, ScriptFlags::POST_TAPROOT);
            assert!(verdict.is_err(), "{altered:?}");
        }
    }
}

/// Two threads that judge inputs of one transaction are lent the same hashes: made once, they serve
/// both.
#[test]
fn derived_two_shares_of_a_transaction_make_its_hashes_once() {
    let (transaction, spent) = RareSpend::tapscript().decoded();
    let hashes = TransactionHashes::default();
    let compressions_after_one_share = || {
        let share = TransactionToVerify {
            shared_hashes: Some(&hashes),
            ..whole_transaction(&transaction, &spent, ScriptFlags::POST_TAPROOT)
        };
        make_the_taproot_hashes(&share, &spent);
        hashes.compressions()
    };

    let by_the_first = compressions_after_one_share();
    let by_both = compressions_after_one_share();

    assert!(by_the_first > 0);
    assert_eq!(by_both, by_the_first);
}

fn make_the_taproot_hashes(share: &TransactionToVerify<'_>, spent: &[SpentCoin]) {
    let coins = LentCoins(spent);
    share.digests(&coins).unwrap().taproot_hashes();
}
