// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One thread, one block after the other: what the pipeline must agree with.
//!
//! A block is checked, connected, verified, then judged as a whole. The first invalid one stops
//! everything; if it was connected, it is disconnected, so that the set holds exactly the blocks
//! before it.

use std::sync::Arc;
use std::time::Instant;

use crate::block_times::BlockTimes;
use crate::check::check_in_segment;
use crate::connect::{Connection, OrderedSet, connect_block, disconnect_block};
use crate::execution_error::ExecutionError;
use crate::outcome::{BlockError, BlockFailure, ChainOutcome, ExecutionReport, UndoRetention};
use crate::prepared_set::KeyPreparer;
use crate::segment::ChainSegment;
use crate::stage_times::{StageTimes, TimedStage};
use crate::verify::{
    ConnectedBlock, InputVerifier, VerificationTally, VerifyError, finish_block_verification,
    verify_transactions,
};

/// What validating one block came to.
enum BlockStep {
    Confirmed(Arc<ConnectedBlock>, VerificationTally),
    Failed(BlockError),
}

/// Validates `segment` on `store`, one block after the other.
///
/// # Errors
///
/// An internal fault (store, height); invalid blocks are a verdict, in the outcome.
pub fn validate_sequentially<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    segment: &ChainSegment<'_>,
    verifier: &dyn InputVerifier,
    retention: UndoRetention,
) -> Result<ExecutionReport, ExecutionError> {
    let mut outcome = ChainOutcome::default();
    let mut times = StageTimes::default();
    let key_preparer = store.key_preparer();
    let block_times = Arc::new(segment.block_times());
    for position in 0..segment.block_count() {
        let height = segment.height_of(position)?;
        let context = BlockContext {
            segment,
            position,
            verifier,
            key_preparer: key_preparer.as_ref(),
            block_times: &block_times,
        };
        let step = validate_block(store, &context, &mut times)?;
        match step {
            BlockStep::Confirmed(block, tally) => {
                // Freed here: the sequential executor has no other thread.
                drop(outcome.record_confirmed(position, block, tally, retention)?);
            }
            BlockStep::Failed(error) => {
                outcome.first_failure = Some(BlockFailure {
                    position,
                    height,
                    error,
                });
                break;
            }
        }
    }
    Ok(ExecutionReport { outcome, times })
}

/// What validating one block reads.
struct BlockContext<'run> {
    segment: &'run ChainSegment<'run>,
    position: usize,
    verifier: &'run dyn InputVerifier,
    key_preparer: Option<&'run KeyPreparer>,
    block_times: &'run Arc<BlockTimes>,
}

/// Check, connect, verify and confirm one block, timing each stage.
fn validate_block<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    context: &BlockContext<'_>,
    times: &mut StageTimes,
) -> Result<BlockStep, ExecutionError> {
    let position = context.position;
    let verifier = context.verifier;
    let place = context.segment.place_of(position)?;
    let block_bytes = context
        .segment
        .block_bytes(position)
        .ok_or(ExecutionError::MissingBlock { position })?;
    let check_started = Instant::now();
    let checked = check_in_segment(
        context.segment,
        place,
        position,
        block_bytes,
        context.key_preparer,
    );
    times.add(TimedStage::Check, check_started.elapsed())?;
    let mut checked = match checked {
        Ok(checked) => checked,
        Err(error) => return Ok(BlockStep::Failed(BlockError::Check(error))),
    };
    checked.attach_block_times(Arc::clone(context.block_times));
    let connect_started = Instant::now();
    let connection = connect_block(store, checked, position)?;
    times.add(TimedStage::Connect, connect_started.elapsed())?;
    let connected = match connection {
        Connection::Connected(connected) => *connected,
        Connection::Rejected(error) => return Ok(BlockStep::Failed(BlockError::Connect(error))),
    };
    let verify_started = Instant::now();
    let every_transaction = 0..connected.transaction_count();
    let transactions_verdict = verify_transactions(&connected, every_transaction, verifier);
    times.add(TimedStage::Verify, verify_started.elapsed())?;
    let confirm_started = Instant::now();
    let step = confirm_block(store, connected, transactions_verdict, position)?;
    times.add(TimedStage::Confirm, confirm_started.elapsed())?;
    Ok(step)
}

/// The block-level rules after the transactions; a block that fails is disconnected.
fn confirm_block<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    connected: ConnectedBlock,
    transactions_verdict: Result<VerificationTally, VerifyError>,
    position: usize,
) -> Result<BlockStep, ExecutionError> {
    let verdict = transactions_verdict
        .and_then(|tally| finish_block_verification(&connected, tally).map(|()| tally));
    match verdict {
        Ok(tally) => Ok(BlockStep::Confirmed(Arc::new(connected), tally)),
        Err(VerifyError::BlockTimeUnknown { height, .. }) => {
            disconnect_block(store, &connected, position)?;
            Err(ExecutionError::BlockTimeUnknown { position, height })
        }
        Err(error) => {
            disconnect_block(store, &connected, position)?;
            Ok(BlockStep::Failed(BlockError::Verify(error)))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use bitcoin2050_primitives::{Block, Transaction};
    use bitcoin2050_utxo_store::{ApplyError, OutPoint, ReferenceStore, UtxoStore};

    use super::validate_sequentially;
    use crate::block_times::BlockTimes;
    use crate::check::{CheckError, TransactionFault};
    use crate::connect::disconnect_blocks;
    use crate::execution_error::ExecutionError;
    use crate::outcome::{BlockError, ChainOutcome, UndoRetention};
    use crate::pipeline::{PipelineOptions, validate_in_pipeline};
    use crate::test_support::unit::{
        FIRST_HEIGHT, block_with, coin_of, outpoint_of_byte, transaction_spending,
    };
    use crate::test_support::{
        GeneratedChain, MarkerVerifier, PlannedFault, REJECTED_INPUT_ERROR, generate_chain,
        generated_segment, store_holding,
    };
    use crate::verify::{NoScriptVerification, TransactionVerifyFault, VerifyError};

    const COINS: usize = 64;
    const BLOCKS: usize = 8;

    fn run(chain: &GeneratedChain, retention: UndoRetention) -> (ReferenceStore, ChainOutcome) {
        let mut store = chain.initial_store().unwrap();
        let report =
            validate_sequentially(&mut store, &chain.segment(), &MarkerVerifier, retention)
                .unwrap();
        (store, report.outcome)
    }

    /// The set after the first `block_count` blocks of `chain`, all valid.
    fn store_after(chain: &GeneratedChain, block_count: usize) -> ReferenceStore {
        let mut store = chain.initial_store().unwrap();
        let prefix = generated_segment(chain.first_height, &chain.blocks[..block_count]);
        let report =
            validate_sequentially(&mut store, &prefix, &MarkerVerifier, UndoRetention::Discard)
                .unwrap();
        assert_eq!(report.outcome.first_failure, None);
        store
    }

    /// Only the stage and kind of the error: each fault's exact error is checked by the
    /// stage's own tests.
    fn is_expected_error(fault: PlannedFault, error: &BlockError) -> bool {
        match fault {
            PlannedFault::MissingCoin
            | PlannedFault::DoubleSpendAcrossBlocks
            | PlannedFault::DoubleSpendInBlock => {
                matches!(error, BlockError::Connect(ApplyError::MissingCoin { .. }))
            }
            PlannedFault::DuplicateInputInTransaction => {
                matches!(error, BlockError::Check(CheckError::Transaction { .. }))
            }
            PlannedFault::BadMerkleRoot => {
                *error == BlockError::Check(CheckError::MerkleRootMismatch)
            }
            PlannedFault::BadWitnessCommitment => {
                *error == BlockError::Check(CheckError::WitnessCommitmentMismatch)
            }
            PlannedFault::OutputsExceedInputs => matches!(
                error,
                BlockError::Verify(VerifyError::Transaction {
                    fault: TransactionVerifyFault::OutputsExceedInputs { .. },
                    ..
                })
            ),
            PlannedFault::PrematureCoinbaseSpend => matches!(
                error,
                BlockError::Verify(VerifyError::Transaction {
                    fault: TransactionVerifyFault::PrematureCoinbaseSpend { .. },
                    ..
                })
            ),
            PlannedFault::RejectedByVerifier => matches!(
                error,
                BlockError::Verify(VerifyError::Transaction {
                    fault: TransactionVerifyFault::InputRejected { .. },
                    ..
                })
            ),
            PlannedFault::CoinbaseRewardTooHigh => matches!(
                error,
                BlockError::Verify(VerifyError::CoinbaseRewardTooHigh { .. })
            ),
        }
    }

    #[test]
    fn passing_valid_chain_is_confirmed_whole() {
        let chain = generate_chain(20, COINS, BLOCKS, &[]);
        let (_, outcome) = run(&chain, UndoRetention::Discard);

        assert_eq!(outcome.confirmed_block_count, BLOCKS);
        assert_eq!(outcome.first_failure, None);
        assert_eq!(outcome.undo_records.len(), 0);
    }

    /// Every kind of fault, at every position: the first one stops the chain, and the
    /// set holds exactly the blocks before it.
    #[test]
    fn breaking_each_fault_stops_the_chain_at_its_block_and_keeps_the_blocks_before() {
        for fault in PlannedFault::ALL {
            for position in [0, 3, BLOCKS - 1] {
                let chain = generate_chain(21, COINS, BLOCKS, &[(position, fault)]);
                let (store, outcome) = run(&chain, UndoRetention::Discard);

                let failure = outcome.first_failure.unwrap();
                assert_eq!(failure.position, position, "{fault:?}");
                assert_eq!(
                    failure.height,
                    chain.first_height + u32::try_from(position).unwrap()
                );
                assert!(
                    is_expected_error(fault, &failure.error),
                    "{fault:?}: {:?}",
                    failure.error
                );
                assert_eq!(outcome.confirmed_block_count, position);
                assert_eq!(
                    store,
                    store_after(&chain, position),
                    "{fault:?} at {position}"
                );
            }
        }
    }

    /// The exact error each fault gives, read from the faulty block itself: the fault's
    /// transaction is the last one, and the block-level faults name the coinbase.
    fn exact_error_of(fault: PlannedFault, block_bytes: &[u8]) -> BlockError {
        let block = Block::decode_exact(block_bytes).unwrap();
        let last_position = block.transactions.len() - 1;
        let last = &block.transactions[last_position];
        let first_spent = OutPoint::from(last.inputs[0].previous_output);
        let output_sats = |transaction: &Transaction| -> u64 {
            transaction
                .outputs
                .iter()
                .map(|output| u64::try_from(output.value.0).unwrap())
                .sum()
        };
        let in_last = |transaction_fault| {
            BlockError::Verify(VerifyError::Transaction {
                transaction_position: last_position,
                fault: transaction_fault,
            })
        };
        match fault {
            PlannedFault::MissingCoin
            | PlannedFault::DoubleSpendAcrossBlocks
            | PlannedFault::DoubleSpendInBlock => BlockError::Connect(ApplyError::MissingCoin {
                outpoint: first_spent,
                transaction_position: last_position,
            }),
            PlannedFault::DuplicateInputInTransaction => {
                BlockError::Check(CheckError::Transaction {
                    transaction_position: last_position,
                    fault: TransactionFault::DuplicateInput { input_index: 1 },
                })
            }
            PlannedFault::OutputsExceedInputs => {
                let overspent_sats = output_sats(last);
                in_last(TransactionVerifyFault::OutputsExceedInputs {
                    input_sats: overspent_sats - 1,
                    output_sats: overspent_sats,
                })
            }
            PlannedFault::PrematureCoinbaseSpend => {
                in_last(TransactionVerifyFault::PrematureCoinbaseSpend {
                    input_index: 0,
                    depth_blocks: 1,
                })
            }
            PlannedFault::RejectedByVerifier => in_last(TransactionVerifyFault::InputRejected {
                input_index: 0,
                error: REJECTED_INPUT_ERROR,
            }),
            PlannedFault::CoinbaseRewardTooHigh => {
                let reward_sats = output_sats(&block.transactions[0]);
                BlockError::Verify(VerifyError::CoinbaseRewardTooHigh {
                    reward_sats,
                    allowed_sats: reward_sats - 1,
                })
            }
            PlannedFault::BadMerkleRoot => BlockError::Check(CheckError::MerkleRootMismatch),
            PlannedFault::BadWitnessCommitment => {
                BlockError::Check(CheckError::WitnessCommitmentMismatch)
            }
        }
    }

    /// The test above checks the stage and the kind of each error; this one the exact variant, its
    /// values included, of every fault at every position.
    #[test]
    fn breaking_each_fault_is_reported_with_its_exact_error() {
        for fault in PlannedFault::ALL {
            for position in [0, 3, BLOCKS - 1] {
                let chain = generate_chain(21, COINS, BLOCKS, &[(position, fault)]);

                let (_, outcome) = run(&chain, UndoRetention::Discard);

                let failure = outcome.first_failure.unwrap();
                let expected = exact_error_of(fault, &chain.blocks[position]);
                assert_eq!(failure.position, position, "{fault:?}");
                assert_eq!(failure.error, expected, "{fault:?} at {position}");
            }
        }
    }

    /// One block at [`FIRST_HEIGHT`] whose transaction spends a coin created 30 blocks
    /// earlier, before the segment, under a relative time lock of one unit.
    fn time_locked_block() -> (ReferenceStore, Vec<Vec<u8>>, u32) {
        let (outpoint, wire_outpoint) = outpoint_of_byte(0x42);
        let coin_height = FIRST_HEIGHT - 30;
        let store = store_holding(&[(outpoint, coin_of(coin_height, false, 1_000))]).unwrap();
        let mut transaction = transaction_spending(&[wire_outpoint], 0);
        transaction.inputs[0].sequence = (1 << 22) | 1;
        (store, vec![block_with(vec![transaction])], coin_height)
    }

    /// A time lock on a coin older than the segment, whose median time was not given, stops both
    /// executors with an internal error that names the height, and leaves the set as it was:
    /// neither valid nor invalid.
    #[test]
    fn breaking_a_time_lock_without_block_times_stops_both_executors_with_an_internal_error() {
        let (initial, blocks, coin_height) = time_locked_block();
        let segment = generated_segment(FIRST_HEIGHT, &blocks);
        let expected = ExecutionError::BlockTimeUnknown {
            position: 0,
            height: coin_height - 1,
        };

        let mut sequential_set = initial.clone();
        let sequential = validate_sequentially(
            &mut sequential_set,
            &segment,
            &MarkerVerifier,
            UndoRetention::Discard,
        );
        let mut pipeline_set = initial.clone();
        let options = PipelineOptions::with_threads(NonZeroUsize::new(3).unwrap());
        let pipelined = validate_in_pipeline(
            &mut pipeline_set,
            &segment,
            &MarkerVerifier,
            options,
            UndoRetention::Discard,
        );

        assert_eq!(sequential.unwrap_err(), expected);
        assert_eq!(pipelined.unwrap_err(), expected);
        assert_eq!(sequential_set, initial);
        assert_eq!(pipeline_set, initial);
    }

    /// The same block with the times before the segment given: a verdict, the same in both
    /// executors.
    #[test]
    fn inverse_with_the_earlier_block_times_the_same_lock_is_judged() {
        let (initial, blocks, coin_height) = time_locked_block();
        let header_time = Block::decode_exact(&blocks[0]).unwrap().header.time;
        let first_known = coin_height - 12;
        let count = usize::try_from(FIRST_HEIGHT - first_known).unwrap();
        let earlier = BlockTimes::new(first_known, vec![header_time - 10_000; count]);
        let segment = generated_segment(FIRST_HEIGHT, &blocks)
            .with_earlier_block_times(&earlier)
            .unwrap();

        let mut set = initial.clone();
        let report =
            validate_sequentially(&mut set, &segment, &MarkerVerifier, UndoRetention::Discard)
                .unwrap();

        let failure = report.outcome.first_failure.unwrap();
        assert!(
            matches!(
                failure.error,
                BlockError::Verify(VerifyError::Transaction {
                    fault: TransactionVerifyFault::SequenceLocked { .. },
                    ..
                })
            ),
            "{:?}",
            failure.error
        );
        assert_eq!(set, initial);
    }

    #[test]
    fn neutral_kept_undo_records_change_neither_the_verdict_nor_the_set() {
        let chain = generate_chain(22, COINS, BLOCKS, &[(5, PlannedFault::OutputsExceedInputs)]);
        let (store_kept, outcome_kept) = run(&chain, UndoRetention::Keep);
        let (store_discarded, outcome_discarded) = run(&chain, UndoRetention::Discard);

        assert_eq!(store_kept, store_discarded);
        assert_eq!(outcome_kept.first_failure, outcome_discarded.first_failure);
        assert_eq!(outcome_kept.undo_records.len(), 5);
        let positions: Vec<_> = outcome_kept
            .undo_records
            .iter()
            .map(|record| record.position)
            .collect();
        assert_eq!(positions, vec![0, 1, 2, 3, 4]);
    }

    /// The verifier judges scripts only: on a chain without a rejected marker, judging
    /// nothing leaves the same set and the same verdict.
    #[test]
    fn neutral_the_verifier_does_not_change_the_set_when_it_refuses_nothing() {
        let chain = generate_chain(23, COINS, BLOCKS, &[(6, PlannedFault::MissingCoin)]);
        let (marker_store, marker_outcome) = run(&chain, UndoRetention::Discard);
        let mut blind_store = chain.initial_store().unwrap();
        let blind_report = validate_sequentially(
            &mut blind_store,
            &chain.segment(),
            &NoScriptVerification,
            UndoRetention::Discard,
        )
        .unwrap();

        assert_eq!(marker_store, blind_store);
        assert_eq!(
            marker_outcome.first_failure,
            blind_report.outcome.first_failure
        );
    }

    #[test]
    fn inverse_disconnecting_every_confirmed_block_restores_the_initial_set() {
        let chain = generate_chain(24, COINS, BLOCKS, &[]);
        let (mut store, outcome) = run(&chain, UndoRetention::Keep);
        assert_ne!(store, chain.initial_store().unwrap());

        disconnect_blocks(&mut store, &outcome.undo_records).unwrap();

        assert_eq!(store, chain.initial_store().unwrap());
    }

    /// A block with two faults: transaction 1 creates more than it spends, transaction 2 spends a
    /// missing coin. Every spend of a block comes before any rule on its amounts, so the missing
    /// coin is named. The network, which goes transaction by transaction, would name the other:
    /// the block is invalid either way.
    #[test]
    fn derived_a_block_with_two_faults_is_refused_for_its_missing_coin_before_its_overspending() {
        let (outpoint, wire_outpoint) = outpoint_of_byte(0x42);
        let (_, missing_outpoint) = outpoint_of_byte(0x43);
        let mut store =
            store_holding(&[(outpoint, coin_of(FIRST_HEIGHT - 10, false, 1_000))]).unwrap();
        let blocks = vec![block_with(vec![
            transaction_spending(&[wire_outpoint], 1_001),
            transaction_spending(&[missing_outpoint], 0),
        ])];

        let report = validate_sequentially(
            &mut store,
            &generated_segment(FIRST_HEIGHT, &blocks),
            &MarkerVerifier,
            UndoRetention::Discard,
        )
        .unwrap();

        let error = report.outcome.first_failure.unwrap().error;
        let expected_missing = OutPoint::from(missing_outpoint);
        assert_eq!(
            error,
            BlockError::Connect(ApplyError::MissingCoin {
                outpoint: expected_missing,
                transaction_position: 2
            })
        );
    }

    /// The set grows by what the confirmed blocks created and shrinks by what they spent.
    #[test]
    fn derived_the_coin_count_follows_the_confirmed_blocks_changes() {
        let chain = generate_chain(25, COINS, BLOCKS, &[]);
        let (store, outcome) = run(&chain, UndoRetention::Keep);

        let mut expected_count = chain.initial_coins.len();
        for record in &outcome.undo_records {
            for transaction in &record.block().checked().changes().transactions {
                expected_count += transaction.created.len();
                expected_count -= transaction.spent.len();
            }
        }
        assert_eq!(store.coin_count(), expected_count);
        let spent_total: u64 = outcome
            .undo_records
            .iter()
            .map(|record| record.block().spent_coins().spent.len() as u64)
            .sum();
        assert_eq!(outcome.tally.verified_inputs, spent_total);
    }
}
