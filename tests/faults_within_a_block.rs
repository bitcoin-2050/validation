// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Faults inside one block, where the order decides the verdict: the earlier of two faults verified
//! by two threads, and an output spent before it is created.

use std::num::NonZeroUsize;
use std::thread;
use std::time::Duration;

use bitcoin2050_primitives::{
    Block, OutPoint as WireOutPoint, SerializedAmount, Transaction, TransactionEncoding,
    TransactionInput, TransactionOutput, Witness,
};
use bitcoin2050_script::{InputError, ScriptError};
use bitcoin2050_utxo_store::{ApplyError, OutPoint};
use bitcoin2050_validation::pipeline::DEFAULT_VERIFY_SLICE_INPUT_BYTES;
use bitcoin2050_validation::test_support::{
    GeneratedChain, MarkerVerifier, PlannedFault, generate_chain, generated_segment, seal_block,
};
use bitcoin2050_validation::verify::{
    InputToVerify, InputVerdict, InputVerifier, TransactionVerifyFault, VerifyError,
};
use bitcoin2050_validation::{
    BlockError, ChainOutcome, OrderedSet, OrderedThreadRole, PipelineOptions, UndoRetention,
    validate_in_pipeline, validate_sequentially,
};

const COINS: usize = 64;
/// How long the slow transaction waits per input: long enough for a later slice to report
/// first on a loaded machine, short enough for 16 runs.
const SLOW_TRANSACTION_DELAY: Duration = Duration::from_millis(30);
const REFUSAL: InputError = InputError::Script(ScriptError::EvalFalse);

/// Refuses every input of the listed transactions, and makes one of them slow.
struct RefusingVerifier {
    refused_txids: Vec<[u8; 32]>,
    slow_txid: [u8; 32],
}

impl InputVerifier for RefusingVerifier {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        let txid = *input.transaction.txid().as_hash().as_bytes();
        if txid == self.slow_txid {
            thread::sleep(SLOW_TRANSACTION_DELAY);
        }
        if self.refused_txids.contains(&txid) {
            return InputVerdict::Invalid { error: REFUSAL };
        }
        InputVerdict::Valid
    }
}

fn txids_of(block_bytes: &[u8]) -> Vec<[u8; 32]> {
    let block = Block::decode_exact(block_bytes).unwrap();
    block
        .transactions
        .iter()
        .map(|transaction| *transaction.txid().as_hash().as_bytes())
        .collect()
}

/// A one-block chain of at least six transactions.
fn chain_of_six_transactions() -> GeneratedChain {
    for seed in 70.. {
        let chain = generate_chain(seed, COINS, 1, &[]);
        if txids_of(&chain.blocks[0]).len() >= 6 {
            return chain;
        }
    }
    unreachable!("some seed gives six transactions")
}

fn options(thread_count: usize, role: OrderedThreadRole) -> PipelineOptions {
    PipelineOptions {
        ordered_thread_role: role,
        verify_slice_transactions: NonZeroUsize::MIN,
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        window_blocks: NonZeroUsize::MIN,
        ..PipelineOptions::with_threads(NonZeroUsize::new(thread_count).unwrap())
    }
}

/// Transactions 1 and 4 are both refused, each in its own slice, and transaction 1 is slow, so
/// that slice 4 reports first. The block fails on transaction 1, as on one thread, at every number
/// of threads and in both roles of the calling one.
#[test]
fn derived_two_faulty_transactions_in_different_slices_report_the_earlier_one() {
    let chain = chain_of_six_transactions();
    let txids = txids_of(&chain.blocks[0]);
    let verifier = RefusingVerifier {
        refused_txids: vec![txids[1], txids[4]],
        slow_txid: txids[1],
    };
    let mut sequential_set = chain.initial_store().unwrap();
    let sequential = validate_sequentially(
        &mut sequential_set,
        &chain.segment(),
        &verifier,
        UndoRetention::Discard,
    )
    .unwrap();
    let expected_error = BlockError::Verify(VerifyError::Transaction {
        transaction_position: 1,
        fault: TransactionVerifyFault::InputRejected {
            input_index: 0,
            error: REFUSAL,
        },
    });
    assert_eq!(
        sequential.outcome.first_failure.as_ref().unwrap().error,
        expected_error
    );

    for role in [
        OrderedThreadRole::OrderedStagesOnly,
        OrderedThreadRole::HelpsWhenIdle,
    ] {
        for thread_count in 1..=8 {
            let mut set = chain.initial_store().unwrap();
            let pipelined = validate_in_pipeline(
                &mut set,
                &chain.segment(),
                &verifier,
                options(thread_count, role),
                UndoRetention::Discard,
            )
            .unwrap();

            assert_eq!(
                pipelined.outcome, sequential.outcome,
                "{thread_count} threads, {role:?}"
            );
            assert_eq!(set, sequential_set, "{thread_count} threads, {role:?}");
        }
    }
}

/// Refuses both inputs of one transaction, the first slowly.
struct RefusingBothInputs {
    txid: [u8; 32],
}

impl InputVerifier for RefusingBothInputs {
    fn verify_input(&self, input: &InputToVerify<'_>) -> InputVerdict {
        if *input.transaction.txid().as_hash().as_bytes() != self.txid {
            return InputVerdict::Valid;
        }
        if input.input_index == 0 {
            thread::sleep(SLOW_TRANSACTION_DELAY);
        }
        InputVerdict::Invalid { error: REFUSAL }
    }
}

/// How many seeds are tried for a chain of the shape wanted.
const SEEDS_TRIED: u64 = 200;

/// A one-block chain, and the txid of one of its transactions of two inputs.
fn chain_with_a_transaction_of_two_inputs() -> (GeneratedChain, [u8; 32]) {
    for seed in 0..SEEDS_TRIED {
        let chain = generate_chain(seed, COINS, 1, &[]);
        let block = Block::decode_exact(&chain.blocks[0]).unwrap();
        let of_two_inputs = block
            .transactions
            .iter()
            .find(|transaction| transaction.inputs.len() == 2);
        if let Some(transaction) = of_two_inputs {
            return (chain, *transaction.txid().as_hash().as_bytes());
        }
    }
    unreachable!("some seed gives a transaction of two inputs")
}

/// Two inputs of one transaction are refused, each in its own slice, and the earlier one reports
/// last. The block fails on the earlier one, as on one thread.
#[test]
fn derived_two_faulty_inputs_of_one_transaction_report_the_earlier_one() {
    let (chain, txid) = chain_with_a_transaction_of_two_inputs();
    let verifier = RefusingBothInputs { txid };
    let mut sequential_set = chain.initial_store().unwrap();
    let sequential = validate_sequentially(
        &mut sequential_set,
        &chain.segment(),
        &verifier,
        UndoRetention::Discard,
    )
    .unwrap();

    for thread_count in 1..=8 {
        let mut set = chain.initial_store().unwrap();
        let by_input = PipelineOptions {
            verify_slice_input_bytes: NonZeroUsize::MIN,
            ..options(thread_count, OrderedThreadRole::HelpsWhenIdle)
        };
        let pipelined = validate_in_pipeline(
            &mut set,
            &chain.segment(),
            &verifier,
            by_input,
            UndoRetention::Discard,
        )
        .unwrap();

        assert_eq!(
            pipelined.outcome, sequential.outcome,
            "{thread_count} threads"
        );
        assert_eq!(set, sequential_set, "{thread_count} threads");
    }
    let failure = sequential.outcome.first_failure.unwrap();
    assert!(matches!(
        failure.error,
        BlockError::Verify(VerifyError::Transaction {
            fault: TransactionVerifyFault::InputRejected { input_index: 0, .. },
            ..
        })
    ));
}

/// A transaction spending `outpoint` into one output of zero value.
fn spend_of(outpoint: WireOutPoint) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: outpoint,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

/// Where the extra spend of the last transaction's first output goes.
#[derive(Debug, Clone, Copy)]
enum SpendPlace {
    /// Before the transaction that creates the output.
    BeforeItsCreation,
    /// At the end of the block, after it.
    AfterItsCreation,
}

/// A one-block chain whose block also spends the first output of its last transaction,
/// at `place`, and that output.
fn chain_spending_its_last_output(place: SpendPlace) -> (GeneratedChain, WireOutPoint) {
    let mut chain = generate_chain(80, COINS, 1, &[]);
    let mut block = Block::decode_exact(&chain.blocks[0]).unwrap();
    let last_txid = block.transactions.last().unwrap().txid();
    let last_output = WireOutPoint {
        txid: last_txid,
        output_index: 0,
    };
    match place {
        SpendPlace::BeforeItsCreation => block.transactions.insert(1, spend_of(last_output)),
        SpendPlace::AfterItsCreation => block.transactions.push(spend_of(last_output)),
    }
    seal_block(&mut block);
    chain.blocks[0] = block.encode(TransactionEncoding::WithWitness);
    (chain, last_output)
}

/// The outcome of the sequential executor and of the pipeline on `initial`, which must
/// agree.
fn both_executors_on<Set: OrderedSet + Clone>(
    chain: &GeneratedChain,
    initial: &Set,
) -> ChainOutcome {
    let mut sequential_set = initial.clone();
    let sequential = validate_sequentially(
        &mut sequential_set,
        &chain.segment(),
        &MarkerVerifier,
        UndoRetention::Discard,
    )
    .unwrap();
    let mut pipeline_set = initial.clone();
    let pipeline_options = PipelineOptions {
        verify_slice_transactions: NonZeroUsize::MIN,
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        ..PipelineOptions::with_threads(NonZeroUsize::new(4).unwrap())
    };
    let pipelined = validate_in_pipeline(
        &mut pipeline_set,
        &generated_segment(chain.first_height, &chain.blocks),
        &MarkerVerifier,
        pipeline_options,
        UndoRetention::Discard,
    )
    .unwrap();
    assert_eq!(pipelined.outcome, sequential.outcome);
    sequential.outcome
}

/// A transaction placed before the one that creates the output it spends finds no coin, on both
/// sets and in both executors.
#[test]
fn breaking_spending_an_output_created_later_in_the_same_block_is_refused() {
    let (chain, later_output) = chain_spending_its_last_output(SpendPlace::BeforeItsCreation);
    let expected_error = BlockError::Connect(ApplyError::MissingCoin {
        outpoint: OutPoint::from(later_output),
        transaction_position: 1,
    });

    let on_reference = both_executors_on(&chain, &chain.initial_store().unwrap());
    let on_prepared = both_executors_on(&chain, &chain.initial_prepared_set().unwrap());

    assert_eq!(on_reference.first_failure.unwrap().error, expected_error);
    assert_eq!(on_prepared.first_failure.unwrap().error, expected_error);
}

/// The inverse: the same spend after the creating transaction is valid.
#[test]
fn passing_spending_it_after_its_creation_is_accepted() {
    let (chain, _) = chain_spending_its_last_output(SpendPlace::AfterItsCreation);

    let on_reference = both_executors_on(&chain, &chain.initial_store().unwrap());
    let on_prepared = both_executors_on(&chain, &chain.initial_prepared_set().unwrap());

    assert_eq!(on_reference.first_failure, None);
    assert_eq!(on_prepared.first_failure, None);
    assert_eq!(on_prepared.confirmed_block_count, 1);
}

/// A script refused in transaction 1, and a last transaction that creates more than it spends:
/// both executors name the script, the first fault in the order of the transactions.
#[test]
fn derived_a_script_failure_before_an_overspending_is_the_one_named() {
    let chain = generate_chain(71, COINS, 1, &[(0, PlannedFault::OutputsExceedInputs)]);
    let txids = txids_of(&chain.blocks[0]);
    let verifier = RefusingVerifier {
        refused_txids: vec![txids[1]],
        slow_txid: [0; 32],
    };
    let mut set = chain.initial_store().unwrap();

    let outcome = validate_sequentially(
        &mut set,
        &chain.segment(),
        &verifier,
        UndoRetention::Discard,
    )
    .unwrap()
    .outcome;

    let error = outcome.first_failure.unwrap().error;
    assert!(
        matches!(
            error,
            BlockError::Verify(VerifyError::Transaction {
                transaction_position: 1,
                fault: TransactionVerifyFault::InputRejected { .. },
            })
        ),
        "{error:?}"
    );
}
