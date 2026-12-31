// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Merkle root and the witness commitment, checked when a block arrives and not again.
//!
//! On every block that is what its header says, the verdict and the set are the same with this
//! option and without it, in both executors; another copy is found on receipt, with the very error
//! of the check stage; and the option skips nothing else.

use std::num::NonZeroUsize;

use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::{
    Block, BlockView, Hash256, MerkleRoot, Transaction, TransactionEncoding, Txid, Witness, Wtxid,
    compute_merkle_root, compute_witness_merkle_root,
};
use bitcoin2050_utxo_store::ReferenceStore;
use bitcoin2050_validation::check::{
    BlockPlace, CheckError, HeaderCheck, ReceiptChecks, check_block_after_receipt, check_block_at,
    check_block_mutation, check_view_mutation,
};
use bitcoin2050_validation::pipeline::DEFAULT_VERIFY_SLICE_INPUT_BYTES;
use bitcoin2050_validation::test_support::{
    GENERATED_FIRST_HEIGHT, GeneratedChain, MarkerVerifier, PlacedFault, PlannedFault,
    generate_chain, generate_chain_with_placed_faults,
};
use bitcoin2050_validation::{
    BlockError, ChainOutcome, ChainSegment, OrderedThreadRole, PipelineOptions, UndoRetention,
    validate_in_pipeline, validate_sequentially,
};

const COINS: usize = 48;
const BLOCKS: usize = 6;
/// The position of the faulty block in each faulty chain.
const FAULT_POSITION: usize = 3;
/// Seeds of the corpus: each draws other transactions, other witnesses, other faults'
/// places.
const SEEDS: [u64; 4] = [3, 17, 2_026, 98_765];
/// The two faults a receipt check catches: the copy's transactions do not match its
/// header.
const MUTATION_FAULTS: [PlannedFault; 2] = [
    PlannedFault::BadMerkleRoot,
    PlannedFault::BadWitnessCommitment,
];

fn place_at(height: u32) -> BlockPlace {
    BlockPlace {
        network: Network::Mainnet,
        height,
        header_check: HeaderCheck::AlreadyValidated,
    }
}

fn pipeline_options() -> PipelineOptions {
    PipelineOptions {
        worker_count: 3,
        window_blocks: NonZeroUsize::new(4).unwrap(),
        verify_slice_transactions: NonZeroUsize::new(2).unwrap(),
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        ordered_thread_role: OrderedThreadRole::HelpsWhenIdle,
    }
}

/// The final set and the outcome of both executors on `segment`.
fn outcomes_of(chain: &GeneratedChain, segment: &ChainSegment<'_>) -> BothOutcomes {
    let mut sequential_store = chain.initial_store().unwrap();
    let sequential = validate_sequentially(
        &mut sequential_store,
        segment,
        &MarkerVerifier,
        UndoRetention::Keep,
    )
    .unwrap();
    let mut pipeline_store = chain.initial_store().unwrap();
    let pipelined = validate_in_pipeline(
        &mut pipeline_store,
        segment,
        &MarkerVerifier,
        pipeline_options(),
        UndoRetention::Keep,
    )
    .unwrap();
    [
        (sequential_store, sequential.outcome),
        (pipeline_store, pipelined.outcome),
    ]
}

/// The final set and the outcome of the sequential executor, then of the pipeline.
type BothOutcomes = [(ReferenceStore, ChainOutcome); 2];

fn outcomes_without_and_with_the_option(chain: &GeneratedChain) -> (BothOutcomes, BothOutcomes) {
    let without = outcomes_of(chain, &chain.segment());
    let checked_on_receipt = chain
        .segment()
        .with_receipt_checks(ReceiptChecks::MerkleRootAndWitnessCommitment);
    let with = outcomes_of(chain, &checked_on_receipt);
    (without, with)
}

/// The receipt check of the block at `position` of `chain`.
fn mutation_of(chain: &GeneratedChain, position: usize) -> Result<(), CheckError> {
    let identified = Block::decode_exact_with_identifiers(&chain.blocks[position]).unwrap();
    let height = GENERATED_FIRST_HEIGHT + u32::try_from(position).unwrap();
    check_block_mutation(&identified, Network::Mainnet, height)
}

/// Every block of an honest chain passes the receipt check, and the check stage gives
/// the same checked block with the option as without it.
#[test]
fn passing_honest_blocks_pass_on_receipt_and_check_the_same_with_the_option() {
    for seed in SEEDS {
        let chain = generate_chain(seed, COINS, BLOCKS, &[]);
        for (position, block_bytes) in chain.blocks.iter().enumerate() {
            let height = GENERATED_FIRST_HEIGHT + u32::try_from(position).unwrap();
            assert_eq!(mutation_of(&chain, position), Ok(()));

            let without = check_block_at(place_at(height), block_bytes, None).unwrap();
            let with = check_block_after_receipt(
                place_at(height),
                ReceiptChecks::MerkleRootAndWitnessCommitment,
                block_bytes,
                None,
            )
            .unwrap();

            assert_eq!(with.changes(), without.changes());
            assert_eq!(with.script_flags(), without.script_flags());
        }
    }
}

/// A copy whose Merkle root or witness commitment is wrong is found on receipt, with
/// the very error the check stage gives without the option.
#[test]
fn breaking_a_mutated_copy_is_found_on_receipt_with_the_check_stages_own_error() {
    let expected_errors = [
        CheckError::MerkleRootMismatch,
        CheckError::WitnessCommitmentMismatch,
    ];
    for (fault, expected_error) in MUTATION_FAULTS.into_iter().zip(expected_errors) {
        let chain = generate_chain(SEEDS[0], COINS, BLOCKS, &[(FAULT_POSITION, fault)]);

        assert_eq!(
            mutation_of(&chain, FAULT_POSITION),
            Err(expected_error),
            "{fault:?}"
        );
    }
}

/// The verdict on the copy `block_bytes` at `height`, read in place.
fn mutation_in_place(block_bytes: &[u8], height: u32) -> Result<(), CheckError> {
    let view = BlockView::decode_exact(block_bytes).unwrap();
    check_view_mutation(
        &view,
        &view.transaction_identifiers(),
        Network::Mainnet,
        height,
    )
}

/// Read in place, a mutated copy is found with the same errors.
#[test]
fn breaking_a_mutated_copy_read_in_place_is_found_too() {
    let expected_errors = [
        CheckError::MerkleRootMismatch,
        CheckError::WitnessCommitmentMismatch,
    ];
    let height = GENERATED_FIRST_HEIGHT + u32::try_from(FAULT_POSITION).unwrap();
    for (fault, expected_error) in MUTATION_FAULTS.into_iter().zip(expected_errors) {
        let chain = generate_chain(SEEDS[0], COINS, BLOCKS, &[(FAULT_POSITION, fault)]);

        let verdict = mutation_in_place(&chain.blocks[FAULT_POSITION], height);

        assert_eq!(verdict, Err(expected_error), "{fault:?}");
    }
}

/// Whatever a block breaks, and where it stands, its two forms get one verdict: before segwit too,
/// where a witness has no place, and without a coinbase first.
#[test]
fn derived_a_copy_read_in_place_gets_the_verdict_of_its_owned_form() {
    let sixty_four_bytes = sixty_four_byte_transaction();
    let transaction = Transaction::decode_exact(&sixty_four_bytes).unwrap();
    let mut copies = vec![block_of_one_transaction(&sixty_four_bytes, &transaction)];
    for placed in PlacedFault::ALL {
        let faults = [(FAULT_POSITION, placed)];
        copies.extend(generate_chain_with_placed_faults(SEEDS[3], COINS, BLOCKS, &faults).blocks);
    }
    let before_segwit = 481_823;
    let mut verdicts = Vec::new();
    for block_bytes in &copies {
        for height in [GENERATED_FIRST_HEIGHT, before_segwit] {
            let owned = Block::decode_exact_with_identifiers(block_bytes).unwrap();
            let expected = check_block_mutation(&owned, Network::Mainnet, height);

            assert_eq!(mutation_in_place(block_bytes, height), expected);
            verdicts.push(expected);
        }
    }

    for met in [
        Ok(()),
        Err(CheckError::MerkleRootMismatch),
        Err(CheckError::WitnessCommitmentMismatch),
        Err(CheckError::UnexpectedWitness),
        Err(CheckError::SixtyFourByteTransaction {
            transaction_position: 0,
        }),
    ] {
        assert!(verdicts.contains(&met), "{met:?} is never met");
    }
}

/// What is wrong with a large copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LargeCopyFault {
    Nothing,
    /// Its header has the root of other transactions.
    Root,
    /// A witness changed after the coinbase committed to it.
    Witness,
    /// Both: the root is what the peer is told of.
    RootAndWitness,
    /// Its last two transactions come twice: the root is the same.
    TwoLastAgain,
}

/// The script of the output that commits to the witnesses (BIP141), before the 32 bytes it commits to.
const COMMITMENT_SCRIPT_START: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

/// A copy of `transaction_count` transactions, half of them with a witness.
fn large_copy(transaction_count: usize, fault: LargeCopyFault) -> Vec<u8> {
    let chain = generate_chain(SEEDS[0], COINS, 1, &[]);
    let mut block = Block::decode_exact(&chain.blocks[0]).unwrap();
    block.transactions.truncate(2);
    let spend = block.transactions[1].clone();
    block.transactions.truncate(1);
    for number in 1..u32::try_from(transaction_count).unwrap() {
        let mut other = spend.clone();
        other.lock_time = number;
        let items = if number % 2 == 0 {
            vec![]
        } else {
            vec![number.to_le_bytes().to_vec()]
        };
        other.inputs[0].witness = Witness::from_items(items);
        block.transactions.push(other);
    }
    commit_to_the_witnesses(&mut block);
    let txids: Vec<Txid> = block.transactions.iter().map(Transaction::txid).collect();
    block.header.merkle_root = compute_merkle_root(&txids).root();
    if matches!(fault, LargeCopyFault::Root | LargeCopyFault::RootAndWitness) {
        block.header.merkle_root = MerkleRoot::from_hash(Hash256::from_bytes([7; 32]));
    }
    if matches!(
        fault,
        LargeCopyFault::Witness | LargeCopyFault::RootAndWitness
    ) {
        block.transactions[1].inputs[0].witness = Witness::from_items(vec![vec![0xff]]);
    }
    if fault == LargeCopyFault::TwoLastAgain {
        let again = block.transactions[transaction_count - 2..].to_vec();
        block.transactions.extend(again);
    }
    block.encode(TransactionEncoding::WithWitness)
}

fn commit_to_the_witnesses(block: &mut Block) {
    let reserved_value = [0; 32];
    block.transactions[0].inputs[0].witness = Witness::from_items(vec![reserved_value.to_vec()]);
    let wtxids: Vec<Wtxid> = block.transactions.iter().map(Transaction::wtxid).collect();
    let root = compute_witness_merkle_root(&wtxids);
    let committed = [root.as_hash().as_bytes().as_slice(), &reserved_value].concat();
    let commitment = Hash256::double_sha256(&committed);
    let script = [COMMITMENT_SCRIPT_START.as_slice(), commitment.as_bytes()].concat();
    let coinbase = &mut block.transactions[0];
    let mut output = coinbase.outputs[0].clone();
    output.script_pubkey = script.into();
    coinbase.outputs = vec![coinbase.outputs[0].clone(), output];
}

/// From a thousand transactions on, the two trees of a block are made at once: each fault gets the error it gets in a small
/// block, and that of the copy read in place, whose trees are made one after the other.
#[test]
fn derived_a_large_copy_whose_trees_are_made_at_once_gets_the_verdict_of_a_small_one() {
    let faults = [
        LargeCopyFault::Nothing,
        LargeCopyFault::Root,
        LargeCopyFault::Witness,
        LargeCopyFault::RootAndWitness,
        LargeCopyFault::TwoLastAgain,
    ];
    let mut reasons = Vec::new();
    // Two more than a multiple of four: the last two, repeated, leave the root as it was.
    for transaction_count in [502, 998, 1_002, 2_502] {
        let mut reasons_here = Vec::new();
        for fault in faults {
            let bytes = large_copy(transaction_count, fault);
            let identified = Block::decode_exact_with_identifiers(&bytes).unwrap();

            let verdict =
                check_block_mutation(&identified, Network::Mainnet, GENERATED_FIRST_HEIGHT);

            assert_eq!(verdict, mutation_in_place(&bytes, GENERATED_FIRST_HEIGHT));
            reasons_here.push(verdict.err().and_then(CheckError::reject_reason));
        }
        reasons.push(reasons_here);
    }

    let expected = [
        None,
        Some("bad-txnmrklroot"),
        Some("bad-witness-merkle-match"),
        Some("bad-txnmrklroot"),
        Some("bad-txns-duplicate"),
    ];
    assert_eq!(reasons, [expected; 4]);
}

/// A block without a coinbase first, whose only transaction has 64 bytes without its witnesses, is
/// a mutated copy, even with the right Merkle root.
#[test]
fn breaking_a_sixty_four_byte_transaction_without_a_coinbase_is_a_mutation() {
    let transaction_bytes = sixty_four_byte_transaction();
    let transaction = Transaction::decode_exact(&transaction_bytes).unwrap();
    assert!(!transaction.is_coinbase());
    let block_bytes = block_of_one_transaction(&transaction_bytes, &transaction);
    let identified = Block::decode_exact_with_identifiers(&block_bytes).unwrap();

    let mutation = check_block_mutation(&identified, Network::Mainnet, GENERATED_FIRST_HEIGHT);

    assert_eq!(
        mutation,
        Err(CheckError::SixtyFourByteTransaction {
            transaction_position: 0
        })
    );
    assert_eq!(mutation.unwrap_err().reject_reason(), None);
}

/// The option skips the root and the commitment only: a block that breaks another rule
/// of the check stage is refused with the same error with the option as without it.
#[test]
fn breaking_with_the_option_the_other_check_rules_still_refuse() {
    let chain = generate_chain(
        SEEDS[1],
        COINS,
        BLOCKS,
        &[(FAULT_POSITION, PlannedFault::DuplicateInputInTransaction)],
    );
    let height = GENERATED_FIRST_HEIGHT + u32::try_from(FAULT_POSITION).unwrap();
    let block_bytes = &chain.blocks[FAULT_POSITION];

    let without = check_block_at(place_at(height), block_bytes, None).unwrap_err();
    let with = check_block_after_receipt(
        place_at(height),
        ReceiptChecks::MerkleRootAndWitnessCommitment,
        block_bytes,
        None,
    )
    .unwrap_err();

    assert!(matches!(without, CheckError::Transaction { .. }));
    assert_eq!(with, without);
}

/// On honest chains, and on every fault but the two a receipt check finds, both executors give the
/// same verdict and the same set with the option as without it.
#[test]
fn neutral_the_option_changes_no_verdict_on_the_corpus() {
    for seed in SEEDS {
        let honest = generate_chain(seed, COINS, BLOCKS, &[]);
        let (honest_without, honest_with) = outcomes_without_and_with_the_option(&honest);
        assert_eq!(honest_with, honest_without, "honest chain, seed {seed}");
        for fault in PlannedFault::ALL {
            if MUTATION_FAULTS.contains(&fault) {
                continue;
            }
            let chain = generate_chain(seed, COINS, BLOCKS, &[(FAULT_POSITION, fault)]);
            let (planned_without, planned_with) = outcomes_without_and_with_the_option(&chain);
            assert_eq!(planned_with, planned_without, "{fault:?}, seed {seed}");
        }
        for placed in PlacedFault::ALL {
            if let PlacedFault::Planned(planned) = placed
                && MUTATION_FAULTS.contains(&planned)
            {
                continue;
            }
            let chain =
                generate_chain_with_placed_faults(seed, COINS, BLOCKS, &[(FAULT_POSITION, placed)]);
            let (placed_without, placed_with) = outcomes_without_and_with_the_option(&chain);
            assert_eq!(placed_with, placed_without, "{placed:?}, seed {seed}");
        }
    }
}

/// A segment built as before checks the root and the commitment: the option is off
/// unless asked for, and a mutated copy is still refused by the check stage.
#[test]
fn neutral_a_segment_built_as_before_checks_the_root_and_the_commitment() {
    let chain = generate_chain(
        SEEDS[2],
        COINS,
        BLOCKS,
        &[(FAULT_POSITION, PlannedFault::BadMerkleRoot)],
    );

    assert_eq!(chain.segment().receipt_checks(), ReceiptChecks::None);
    let [(_, sequential), (_, pipelined)] = outcomes_of(&chain, &chain.segment());
    for outcome in [sequential, pipelined] {
        let failure = outcome.first_failure.unwrap();
        assert_eq!(failure.position, FAULT_POSITION);
        assert_eq!(
            failure.error,
            BlockError::Check(CheckError::MerkleRootMismatch)
        );
    }
}

/// The two surfaces of the same rule: what the receipt check refuses is exactly what the
/// check stage, without the option, refuses for the same copy.
#[test]
fn inverse_the_receipt_check_and_the_check_stage_refuse_a_copy_alike() {
    for seed in SEEDS {
        for fault in MUTATION_FAULTS {
            let chain = generate_chain(seed, COINS, BLOCKS, &[(FAULT_POSITION, fault)]);
            let height = GENERATED_FIRST_HEIGHT + u32::try_from(FAULT_POSITION).unwrap();
            let check_stage_error =
                check_block_at(place_at(height), &chain.blocks[FAULT_POSITION], None).unwrap_err();

            assert_eq!(
                mutation_of(&chain, FAULT_POSITION),
                Err(check_stage_error),
                "{fault:?}, seed {seed}"
            );
        }
    }
}

/// The option removes the computation itself: told that the root and the commitment passed on
/// receipt, the check stage does not look at them, so that a copy that would fail them passes it.
/// The caller answers for the receipt check.
#[test]
fn derived_the_option_skips_the_root_and_the_commitment_entirely() {
    for fault in MUTATION_FAULTS {
        let chain = generate_chain(SEEDS[3], COINS, BLOCKS, &[(FAULT_POSITION, fault)]);
        let height = GENERATED_FIRST_HEIGHT + u32::try_from(FAULT_POSITION).unwrap();

        let checked = check_block_after_receipt(
            place_at(height),
            ReceiptChecks::MerkleRootAndWitnessCommitment,
            &chain.blocks[FAULT_POSITION],
            None,
        );

        assert!(checked.is_ok(), "{fault:?}: {:?}", checked.err());
    }
}

/// The reasons nodes give, word for word.
#[test]
fn derived_a_mutation_carries_the_reason_nodes_give() {
    let cases = [
        (CheckError::MerkleRootMismatch, "bad-txnmrklroot"),
        (CheckError::MutatedMerkleTree, "bad-txns-duplicate"),
        (
            CheckError::WitnessReservedValueSize,
            "bad-witness-nonce-size",
        ),
        (
            CheckError::WitnessCommitmentMismatch,
            "bad-witness-merkle-match",
        ),
        (CheckError::UnexpectedWitness, "unexpected-witness"),
    ];
    for (check_error, reason) in cases {
        assert_eq!(check_error.reject_reason(), Some(reason));
    }
}

/// A legacy transaction of exactly 64 bytes: version, one input with an empty script,
/// one output with a 4-byte script, lock time.
fn sixty_four_byte_transaction() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&[7; 32]);
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.push(0);
    bytes.extend_from_slice(&u32::MAX.to_le_bytes());
    bytes.push(1);
    bytes.extend_from_slice(&1_000_u64.to_le_bytes());
    bytes.push(4);
    bytes.extend_from_slice(&[0x51; 4]);
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    assert_eq!(bytes.len(), 64);
    bytes
}

/// A block of the one transaction `transaction`, whose Merkle root is that transaction's
/// txid, as for any block of one transaction.
fn block_of_one_transaction(transaction_bytes: &[u8], transaction: &Transaction) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0x2000_0000_u32.to_le_bytes());
    bytes.extend_from_slice(&[1; 32]);
    bytes.extend_from_slice(transaction.txid().as_hash().as_bytes());
    bytes.extend_from_slice(&1_800_000_000_u32.to_le_bytes());
    bytes.extend_from_slice(&0x207f_ffff_u32.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.push(1);
    bytes.extend_from_slice(transaction_bytes);
    bytes
}
