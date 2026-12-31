// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Every error a caller may log says what went wrong and with which values, and is a standard
//! error, so that it goes through `Box<dyn Error>`.

use std::error::Error;

use bitcoin2050_block_files::{BlockFileNumber, ScanError, ScanErrorKind};
use bitcoin2050_consensus::{BlockRuleViolation, HeaderCheckError, HeaderRuleViolation};
use bitcoin2050_primitives::{BlockHash, DecodeError, DecodeErrorKind, Hash256};
use bitcoin2050_script::{InputError, ScriptError};
use bitcoin2050_utxo_store::{ApplyError, OutPoint};
use bitcoin2050_validation::block_times::BlockTimesGap;
use bitcoin2050_validation::chain::{
    ChainError, ChainTip, FeedError, InvalidBlock, OutOfPlace, PlaceFault, PlacedError,
};
use bitcoin2050_validation::check::{CheckError, TransactionFault};
use bitcoin2050_validation::from_files::BlockFilesError;
use bitcoin2050_validation::signet::{SignetSolutionError, SolutionDecodeError};
use bitcoin2050_validation::verify::{
    InconsistentSpentCoins, InputRejection, TransactionVerifyFault, VerifyError,
};
use bitcoin2050_validation::{
    BlockError, BlockFailure, ExecutionError, OrderedCount, ReleaseError, TimedStage,
};

const TRAILING: DecodeError = DecodeError {
    kind: DecodeErrorKind::TrailingBytes { unread_bytes: 3 },
    position_bytes: 80,
};
const ZERO_TARGET: HeaderRuleViolation = HeaderRuleViolation::ZeroTarget { bits: 0 };
const SCRIPT_REFUSAL: InputError = InputError::Script(ScriptError::EvalFalse);

fn block(byte: u8) -> BlockHash {
    BlockHash::from_hash(Hash256::from_bytes([byte; 32]))
}

fn missing_coin() -> ApplyError {
    ApplyError::MissingCoin {
        outpoint: OutPoint {
            txid: [0x11; 32],
            output_index: 1,
        },
        transaction_position: 3,
    }
}

fn assert_texts(cases: &[(&dyn Error, &str)]) {
    for (error, expected_text) in cases {
        assert_eq!(error.to_string(), *expected_text);
    }
}

fn a_broken_rule() -> BlockError {
    BlockError::Check(CheckError::Transaction {
        transaction_position: 3,
        fault: TransactionFault::DuplicateInput { input_index: 2 },
    })
}

#[test]
fn derived_a_refused_block_is_named_by_its_height_and_its_broken_rule() {
    let failure = BlockFailure {
        position: 4,
        height: 1_004,
        error: a_broken_rule(),
    };
    let invalid_block = InvalidBlock {
        height: 1_004,
        block_hash: BlockHash::from_hash(Hash256::from_bytes([0xab; 32])),
        error: a_broken_rule(),
    };
    let invalid_text = format!(
        "block {} at height 1004: transaction 3: input 2 spends an output that an earlier one \
         spends (bad-txns-inputs-duplicate)",
        "ab".repeat(32)
    );

    assert_texts(&[
        (
            &failure,
            "block 4 of the segment, at height 1004: transaction 3: input 2 spends an output that \
             an earlier one spends",
        ),
        (&invalid_block, &invalid_text),
    ]);
}

#[test]
fn derived_an_internal_fault_says_where_it_was_met() {
    let gap = BlockTimesGap {
        times_end_height: 100,
        segment_first_height: 105,
    };
    let released_twice = ReleaseError::AlreadyReleased {
        sequence: 7,
        next_sequence: 9,
    };

    assert_texts(&[
        (
            &gap,
            "the block times end right before height 100, the segment starts at 105",
        ),
        (
            &ChainError::BlockTimes(gap),
            "the last block validated is right before height 100, the batch starts at 105",
        ),
        (
            &InconsistentSpentCoins {
                transaction_position: 12,
            },
            "spent coins do not match the inputs of transaction 12",
        ),
        (
            &released_twice,
            "result 7 already released (next to release: 9)",
        ),
        (
            &ExecutionError::Ordering(released_twice),
            "ordering broken: result 7 already released (next to release: 9)",
        ),
    ]);
}

/// Asserts the text of each rule a block breaks, and the reason nodes give for it.
fn assert_reasons(cases: &[(BlockError, &str, Option<&str>)]) {
    for (error, expected_text, expected_reason) in cases {
        assert_eq!(error.to_string(), *expected_text);
        assert_eq!(error.reject_reason(), *expected_reason, "{expected_text}");
    }
}

#[test]
fn derived_a_broken_rule_of_a_transaction_has_its_text_and_its_reason() {
    let cases = [
        (
            TransactionFault::NoInputs,
            "it has no input",
            "bad-txns-vin-empty",
        ),
        (
            TransactionFault::NoOutputs,
            "it has no output",
            "bad-txns-vout-empty",
        ),
        (
            TransactionFault::NegativeOutput { output_index: 1 },
            "output 1 has a negative value",
            "bad-txns-vout-negative",
        ),
        (
            TransactionFault::OutputTooLarge { output_index: 1 },
            "output 1 is worth more than 21 million bitcoins",
            "bad-txns-vout-toolarge",
        ),
        (
            TransactionFault::OutputTotalTooLarge,
            "its outputs are worth more than 21 million bitcoins together",
            "bad-txns-txouttotal-toolarge",
        ),
        (
            TransactionFault::DuplicateInput { input_index: 2 },
            "input 2 spends an output that an earlier one spends",
            "bad-txns-inputs-duplicate",
        ),
        (
            TransactionFault::CoinbaseScriptSize { size_bytes: 101 },
            "the script of the coinbase has 101 bytes",
            "bad-cb-length",
        ),
        (
            TransactionFault::NullPreviousOutput { input_index: 0 },
            "input 0 names no output",
            "bad-txns-prevout-null",
        ),
    ];
    for (fault, text, reason) in cases {
        let in_a_block = BlockError::Check(CheckError::Transaction {
            transaction_position: 3,
            fault,
        });
        assert_eq!(fault.reject_reason(), reason);
        assert_reasons(&[(in_a_block, &format!("transaction 3: {text}"), Some(reason))]);
    }
}

#[test]
fn derived_a_broken_rule_of_a_whole_block_has_its_text_and_its_reason() {
    let refused = BlockError::Check;
    let position = 4;
    assert_reasons(&[
        (
            refused(CheckError::Decode(TRAILING)),
            "not a block: byte 80: 3 unexpected trailing bytes",
            None,
        ),
        (
            refused(CheckError::ProofOfWork(ZERO_TARGET)),
            &ZERO_TARGET.explanation(),
            Some("high-hash"),
        ),
        (
            refused(CheckError::LegacySigOpsTooMany {
                sigop_count: 20_001,
            }),
            "20001 signature operations in its scripts",
            Some("bad-blk-sigops"),
        ),
        (
            refused(CheckError::MerkleRootMismatch),
            "the Merkle root is not that of the transactions",
            Some("bad-txnmrklroot"),
        ),
        (
            refused(CheckError::MutatedMerkleTree),
            "the Merkle tree repeats transactions",
            Some("bad-txns-duplicate"),
        ),
        (
            refused(CheckError::SizeLimits),
            "no transaction, or too large",
            Some("bad-blk-length"),
        ),
        (
            refused(CheckError::WeightTooHigh {
                weight_units: 4_000_001,
            }),
            "it weighs 4000001 units",
            Some("bad-blk-weight"),
        ),
        (
            refused(CheckError::SixtyFourByteTransaction {
                transaction_position: position,
            }),
            "no coinbase first, and transaction 4 has 64 bytes, the size of a node of the Merkle \
             tree",
            None,
        ),
    ]);
}

#[test]
fn derived_a_broken_rule_of_the_coinbase_has_its_text_and_its_reason() {
    let refused = BlockError::Check;
    assert_reasons(&[
        (
            refused(CheckError::FirstTransactionNotCoinbase),
            "the first transaction is not a coinbase",
            Some("bad-cb-missing"),
        ),
        (
            refused(CheckError::SecondCoinbase {
                transaction_position: 4,
            }),
            "transaction 4 is a second coinbase",
            Some("bad-cb-multiple"),
        ),
        (
            refused(CheckError::WitnessReservedValueSize),
            "the witness of the coinbase is not one item of 32 bytes",
            Some("bad-witness-nonce-size"),
        ),
        (
            refused(CheckError::WitnessCommitmentMismatch),
            "the witnesses are not those the coinbase commits to",
            Some("bad-witness-merkle-match"),
        ),
        (
            refused(CheckError::UnexpectedWitness),
            "witnesses in a block that commits to none",
            Some("unexpected-witness"),
        ),
    ]);
}

#[test]
fn derived_a_transaction_refused_with_its_coins_has_its_text_and_its_reason() {
    let refused_input = format!("transaction 3: input 1: {SCRIPT_REFUSAL}");
    let cases = [
        (
            TransactionVerifyFault::PrematureCoinbaseSpend {
                input_index: 1,
                depth_blocks: 99,
            },
            "transaction 3: input 1 spends a coinbase after 99 blocks",
            "bad-txns-premature-spend-of-coinbase",
        ),
        (
            TransactionVerifyFault::InputValueOutOfRange { input_index: 1 },
            "transaction 3: up to input 1, it spends more than 21 million bitcoins",
            "bad-txns-inputvalues-outofrange",
        ),
        (
            TransactionVerifyFault::OutputsExceedInputs {
                input_sats: 5,
                output_sats: 6,
            },
            "transaction 3: it spends 5 satoshis and creates 6",
            "bad-txns-in-belowout",
        ),
        (
            TransactionVerifyFault::SequenceLocked {
                last_locked_height: 100,
                last_locked_time: -1,
            },
            "transaction 3: locked up to height 100 and median time -1",
            "bad-txns-nonfinal",
        ),
        (
            TransactionVerifyFault::InputRejected {
                input_index: 1,
                error: SCRIPT_REFUSAL,
            },
            &refused_input,
            "block-script-verify-flag-failed",
        ),
    ];
    for (fault, text, reason) in cases {
        let in_a_block = BlockError::Verify(VerifyError::Transaction {
            transaction_position: 3,
            fault,
        });
        assert_reasons(&[(in_a_block, text, Some(reason))]);
    }
}

#[test]
fn derived_a_block_refused_with_its_coins_has_its_text_and_its_reason() {
    let refused = BlockError::Verify;
    let missing_text = missing_coin().to_string();
    let duplicate = ApplyError::DuplicateCoin {
        outpoint: OutPoint {
            txid: [0x11; 32],
            output_index: 1,
        },
        transaction_position: 3,
    };
    let duplicate_text = duplicate.to_string();
    assert_reasons(&[
        (
            refused(VerifyError::FeeTotalOutOfRange),
            "its fees exceed 21 million bitcoins",
            Some("bad-txns-accumulated-fee-outofrange"),
        ),
        (
            refused(VerifyError::SigOpCostTooHigh { sigop_cost: 80_001 }),
            "its signature operations cost 80001",
            Some("bad-blk-sigops"),
        ),
        (
            refused(VerifyError::BlockTimeUnknown {
                transaction_position: 3,
                height: 90,
            }),
            "transaction 3 needs the median time past of height 90, not given",
            None,
        ),
        (
            refused(VerifyError::CoinbaseRewardTooHigh {
                reward_sats: 11,
                allowed_sats: 10,
            }),
            "the coinbase claims 11 satoshis, 10 are allowed",
            Some("bad-cb-amount"),
        ),
        (
            BlockError::Connect(missing_coin()),
            &missing_text,
            Some("bad-txns-inputs-missingorspent"),
        ),
        (
            BlockError::Connect(duplicate),
            &duplicate_text,
            Some("bad-txns-BIP30"),
        ),
    ]);
}

#[test]
fn derived_a_chain_that_stops_says_where_and_why() {
    let expected = "11".repeat(32);
    let found = "22".repeat(32);
    let genesis_text = format!("block {found} given as the genesis block, which is {expected}");
    let source_failure =
        FeedError::<ReleaseError, ReleaseError>::Source(ReleaseError::Duplicate { sequence: 5 });
    let store_failure =
        FeedError::<ReleaseError, ReleaseError>::Store(ReleaseError::Duplicate { sequence: 5 });
    let stopped = FeedError::<ReleaseError, ReleaseError>::SourceStopped;
    assert_texts(&[
        (
            &ChainError::GenesisRefused(CheckError::Decode(TRAILING)),
            "genesis block: not a block: byte 80: 3 unexpected trailing bytes",
        ),
        (
            &ChainError::NotTheGenesisBlock {
                expected: block(0x11),
                found: block(0x22),
            },
            &genesis_text,
        ),
        (
            &ChainError::Execution(ExecutionError::Stalled),
            "internal fault: the pipeline waits for nothing",
        ),
        (
            &ChainError::IncompleteBatch {
                first_height: 100,
                confirmed_block_count: 7,
                block_count: 9,
            },
            "batch at 100: 7 blocks of 9 confirmed, no verdict on the others",
        ),
        (
            &ChainError::UnjudgedInputs {
                uncovered_inputs: 4,
            },
            "4 inputs left without a verdict",
        ),
        (&source_failure, "a result for 5 is already waiting"),
        (&store_failure, "store: a result for 5 is already waiting"),
        (&stopped, "the thread of the source stopped"),
    ]);
}

#[test]
fn derived_an_execution_that_stops_says_at_which_block() {
    let missing = missing_coin();
    let connecting = format!("block 6: store failed while connecting: {missing}");
    let disconnecting = format!("block 6: disconnecting failed: {missing}");
    let position = 6;
    assert_texts(&[
        (
            &ExecutionError::HeightOverflow { position },
            "block 6: height past 2^32",
        ),
        (
            &ExecutionError::Store {
                position,
                error: missing_coin(),
            },
            &connecting,
        ),
        (
            &ExecutionError::Disconnect {
                position,
                error: missing_coin(),
            },
            &disconnecting,
        ),
        (
            &ExecutionError::InconsistentSpentCoins {
                position,
                transaction_position: 2,
            },
            "block 6: spent coins do not match the inputs of transaction 2",
        ),
        (
            &ExecutionError::MissingBlock { position },
            "block 6: not in the segment",
        ),
        (
            &ExecutionError::BlockTimeUnknown {
                position,
                height: 90,
            },
            "block 6: a relative time lock needs the median time past of height 90, not given",
        ),
    ]);
}

#[test]
fn derived_a_thread_that_fails_says_which_and_how() {
    let position = 6;
    assert_texts(&[
        (
            &ExecutionError::WorkerPanicked { position },
            "block 6: a worker thread panicked",
        ),
        (
            &ExecutionError::OrderedThreadPanicked { position },
            "block 6: the set panicked on the ordered thread",
        ),
        (
            &ExecutionError::UnexpectedVerification { position },
            "block 6: unexpected verification result",
        ),
        (
            &ExecutionError::HaltOutOfOrder { position },
            "block 6: connection stopped out of order",
        ),
        (
            &ExecutionError::TooManyWorkers {
                worker_count: 70_000,
            },
            "70000 worker threads asked for: too many",
        ),
        (
            &ExecutionError::CountOutOfRange {
                count: OrderedCount::StageTime(TimedStage::Connect),
            },
            "a count left its range: StageTime(Connect)",
        ),
        (
            &ExecutionError::Ordering(ReleaseError::BeyondWindow {
                sequence: 40,
                next_sequence: 5,
                window: 32,
            }),
            "ordering broken: result 40 beyond the window of 32 from 5",
        ),
    ]);
}

/// After a fault of the set itself, nobody knows what the set holds; after any other, it is that of
/// the last block confirmed.
#[test]
fn derived_only_a_fault_of_the_set_leaves_it_unknown() {
    let position = 6;
    let of_the_set = [
        ExecutionError::Store {
            position,
            error: missing_coin(),
        },
        ExecutionError::Disconnect {
            position,
            error: missing_coin(),
        },
        ExecutionError::InconsistentSpentCoins {
            position,
            transaction_position: 2,
        },
        ExecutionError::OrderedThreadPanicked { position },
    ];
    let of_the_rest = [
        ExecutionError::HeightOverflow { position },
        ExecutionError::WorkerPanicked { position },
        ExecutionError::UnexpectedVerification { position },
        ExecutionError::HaltOutOfOrder { position },
        ExecutionError::Stalled,
        ExecutionError::MissingBlock { position },
        ExecutionError::TooManyWorkers { worker_count: 1 },
    ];

    assert!(
        of_the_set
            .iter()
            .all(ExecutionError::leaves_the_set_unknown)
    );
    assert!(
        !of_the_rest
            .iter()
            .any(ExecutionError::leaves_the_set_unknown)
    );
}

/// A block out of its place: its text, and the reason nodes give when it is a verdict.
#[test]
fn derived_a_block_out_of_its_place_says_why() {
    let height_mismatch = BlockRuleViolation::CoinbaseHeightMismatch;
    let faults = [
        (
            PlaceFault::AfterAnotherBlock {
                last_block_hash: block(0x22),
            },
            format!("it does not follow {}, the last one", "22".repeat(32)),
            None,
        ),
        (
            PlaceFault::Header(HeaderCheckError::Invalid(ZERO_TARGET)),
            ZERO_TARGET.explanation(),
            Some(ZERO_TARGET.reject_reason()),
        ),
        (
            PlaceFault::Block(height_mismatch),
            height_mismatch.to_string(),
            Some("bad-cb-height".to_owned()),
        ),
        (
            PlaceFault::SignetSolution(SignetSolutionError::NoCoinbase),
            "the block has no coinbase".to_owned(),
            Some("bad-signet-blksig".to_owned()),
        ),
    ];
    for (fault, text, reason) in faults {
        let refusal = OutOfPlace {
            height: 840_000,
            block_hash: block(0x11),
            fault,
        };
        let expected = format!("block {} at height 840000: {text}", "11".repeat(32));
        assert_eq!(refusal.to_string(), expected);
        assert_eq!(refusal.reject_reason(), reason);
        let placed = PlacedError::<ReleaseError>::OutOfPlace(refusal.clone());
        assert_eq!(placed.to_string(), expected);
        let from_files = BlockFilesError::OutOfPlace(refusal);
        assert_eq!(from_files.to_string(), expected);
        assert_eq!(from_files.reject_reason(), reason);
    }
    let source = PlacedError::Source(ReleaseError::Duplicate { sequence: 5 });
    assert_eq!(source.to_string(), "a result for 5 is already waiting");
}

#[test]
fn derived_the_files_of_a_node_refused_say_why() {
    let tip = ChainTip {
        height: 840_000,
        block_hash: block(0x11),
    };
    let block_hash = block(0x11);
    let name = "11".repeat(32);
    let damage = ScanError {
        file_number: BlockFileNumber(12),
        offset_bytes: 4_096,
        kind: ScanErrorKind::BlockSizeOutOfRange {
            announced_size_bytes: 1,
        },
    };
    let cases = [
        (
            BlockFilesError::DamagedFile(damage.clone()),
            format!("damaged file: {damage}"),
        ),
        (
            BlockFilesError::GenesisNotFound {
                genesis_hash: block_hash,
            },
            format!("genesis block {name} not in the files"),
        ),
        (
            BlockFilesError::TipNotFound { tip },
            format!("the chain never reaches {name}, at height 840000"),
        ),
        (
            BlockFilesError::TipAtOtherHeight {
                tip,
                found_height: 7,
            },
            format!("{name} is at height 7, not 840000"),
        ),
        (
            BlockFilesError::HeaderUndecodable {
                block_hash,
                decode_error: TRAILING,
            },
            format!("header of {name}: byte 80: 3 unexpected trailing bytes"),
        ),
        (
            BlockFilesError::HeightOverflow,
            "more blocks than heights".to_owned(),
        ),
        (
            BlockFilesError::ScannerStopped,
            "a thread that reads the files stopped".to_owned(),
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
        assert_eq!(error.reject_reason(), None);
    }
}

/// A header without its work is refused even off the chain, with the reason of the rule.
#[test]
fn derived_a_header_off_the_chain_without_its_work_says_why() {
    let name = "11".repeat(32);
    let off_the_chain = BlockFilesError::OffChainProofOfWork {
        block_hash: block(0x11),
        violation: ZERO_TARGET,
    };
    let reason = ZERO_TARGET.explanation();
    let expected = format!("header {name}, off the chain: {reason}");
    assert_eq!(off_the_chain.to_string(), expected);
    assert_eq!(
        off_the_chain.reject_reason(),
        Some(ZERO_TARGET.reject_reason())
    );
}

#[test]
fn derived_a_signet_solution_refused_says_why() {
    let challenge_text = format!("the signet solution fails the challenge: {SCRIPT_REFUSAL}");
    let trailing = SolutionDecodeError::TrailingBytes {
        trailing_byte_count: 2,
    };
    assert_texts(&[
        (
            &SignetSolutionError::NoWitnessCommitment,
            "the coinbase has no witness commitment",
        ),
        (
            &SignetSolutionError::UndecodableSolution(trailing),
            "the signet solution does not decode: 2 bytes after the witness",
        ),
        (
            &SolutionDecodeError::Malformed(TRAILING),
            "byte 80: 3 unexpected trailing bytes",
        ),
        (
            &SignetSolutionError::ChallengeNotSatisfied(SCRIPT_REFUSAL),
            &challenge_text,
        ),
        (
            &InputRejection {
                input_index: 4,
                error: SCRIPT_REFUSAL,
            },
            &format!("input 4: {SCRIPT_REFUSAL}"),
        ),
    ]);
}
