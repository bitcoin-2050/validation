// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The wtxid handed to the verifier with each transaction, for a verifier that remembers those it
//! has judged: it is the one hashed when the block was decoded, in both executors.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::Mutex;

use bitcoin2050_primitives::{Block, Txid, Wtxid};
use bitcoin2050_validation::pipeline::DEFAULT_VERIFY_SLICE_INPUT_BYTES;
use bitcoin2050_validation::test_support::{GeneratedChain, generate_chain};
use bitcoin2050_validation::verify::{
    InputCounts, InputRejection, InputToVerify, InputVerdict, InputVerifier, TransactionToVerify,
};
use bitcoin2050_validation::{
    OrderedThreadRole, PipelineOptions, UndoRetention, validate_in_pipeline, validate_sequentially,
};

/// Coins of the generated chain.
const COINS: usize = 64;
/// The seed of the generated chain: any seed gives transactions beside the coinbase.
const CHAIN_SEED: u64 = 71;
/// Threads of the pipelined run.
const PIPELINE_THREADS: usize = 4;

/// Accepts every input, and records the wtxid each transaction came with, by txid.
#[derive(Default)]
struct RecordingVerifier {
    handed_wtxids: Mutex<BTreeMap<Txid, Option<Wtxid>>>,
}

impl InputVerifier for RecordingVerifier {
    fn verify_input(&self, _input: &InputToVerify<'_>) -> InputVerdict {
        InputVerdict::Valid
    }

    fn verify_inputs(
        &self,
        transaction: &TransactionToVerify<'_>,
    ) -> Result<InputCounts, InputRejection> {
        self.handed_wtxids
            .lock()
            .unwrap()
            .insert(transaction.transaction.txid(), transaction.wtxid);
        Ok(InputCounts {
            verified_inputs: u64::try_from(transaction.inputs.count()).unwrap(),
            uncovered_inputs: 0,
        })
    }
}

/// The txid and wtxid of each transaction of `chain`'s blocks but the coinbases.
fn own_wtxids_of(chain: &GeneratedChain) -> BTreeMap<Txid, Option<Wtxid>> {
    let mut own_wtxids = BTreeMap::new();
    for block_bytes in &chain.blocks {
        let block = Block::decode_exact(block_bytes).unwrap();
        for transaction in block.transactions.iter().skip(1) {
            own_wtxids.insert(transaction.txid(), Some(transaction.wtxid()));
        }
    }
    own_wtxids
}

#[test]
fn passing_every_transaction_reaches_the_verifier_with_its_own_wtxid() {
    let chain = generate_chain(CHAIN_SEED, COINS, 2, &[]);
    let verifier = RecordingVerifier::default();
    let mut set = chain.initial_store().unwrap();

    validate_sequentially(
        &mut set,
        &chain.segment(),
        &verifier,
        UndoRetention::Discard,
    )
    .unwrap();

    let handed_wtxids = verifier.handed_wtxids.into_inner().unwrap();
    assert!(!handed_wtxids.is_empty());
    assert_eq!(handed_wtxids, own_wtxids_of(&chain));
}

#[test]
fn derived_the_pipeline_hands_over_the_wtxids_the_sequential_executor_hands_over() {
    let chain = generate_chain(CHAIN_SEED, COINS, 2, &[]);
    let sequential = RecordingVerifier::default();
    let pipelined = RecordingVerifier::default();
    let options = PipelineOptions {
        ordered_thread_role: OrderedThreadRole::HelpsWhenIdle,
        verify_slice_transactions: NonZeroUsize::MIN,
        verify_slice_input_bytes: DEFAULT_VERIFY_SLICE_INPUT_BYTES,
        ..PipelineOptions::with_threads(NonZeroUsize::new(PIPELINE_THREADS).unwrap())
    };

    let mut sequential_set = chain.initial_store().unwrap();
    validate_sequentially(
        &mut sequential_set,
        &chain.segment(),
        &sequential,
        UndoRetention::Discard,
    )
    .unwrap();
    let mut pipelined_set = chain.initial_store().unwrap();
    validate_in_pipeline(
        &mut pipelined_set,
        &chain.segment(),
        &pipelined,
        options,
        UndoRetention::Discard,
    )
    .unwrap();

    assert_eq!(
        pipelined.handed_wtxids.into_inner().unwrap(),
        sequential.handed_wtxids.into_inner().unwrap()
    );
}
