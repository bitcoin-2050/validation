// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blocks connected on a set in memory, for the unit tests.

use bitcoin2050_primitives::{
    Block, Hash256, OutPoint as WireOutPoint, SerializedAmount, Transaction, TransactionEncoding,
    TransactionInput, TransactionOutput, Txid, Witness,
};
use bitcoin2050_utxo_store::{Coin, OutPoint, ReferenceStore, UtxoStore};

use super::blocks::mainnet_subsidy_sats;
use super::{
    GENERATED_FIRST_HEIGHT, GeneratedChain, check_generated_block, generate_chain, seal_block,
    store_holding,
};
use crate::verify::ConnectedBlock;

/// The store after the blocks before `position`, and the block at `position` connected
/// on it.
pub(crate) fn connected_at(
    chain: &GeneratedChain,
    position: usize,
) -> (ReferenceStore, ConnectedBlock) {
    let mut store = chain.initial_store().unwrap();
    for (earlier, block_bytes) in chain.blocks.iter().enumerate().take(position) {
        let height = chain.first_height + u32::try_from(earlier).unwrap();
        let checked = check_generated_block(block_bytes, height).unwrap();
        store.apply_block(checked.changes()).unwrap();
    }
    let height = chain.first_height + u32::try_from(position).unwrap();
    let checked = check_generated_block(&chain.blocks[position], height).unwrap();
    let spent_coins = store.apply_block(checked.changes()).unwrap();
    let connected = ConnectedBlock::new(checked, spent_coins).unwrap();
    (store, connected)
}

/// An outpoint no generated chain uses: a txid of a single repeated byte.
pub(crate) fn outpoint_of_byte(byte: u8) -> (OutPoint, WireOutPoint) {
    let txid = [byte; 32];
    let wire = WireOutPoint {
        txid: Txid::from_hash(Hash256::from_bytes(txid)),
        output_index: 0,
    };
    (
        OutPoint {
            txid,
            output_index: 0,
        },
        wire,
    )
}

/// A transaction spending `outpoints` into one output of `output_sats`.
pub(crate) fn transaction_spending(outpoints: &[WireOutPoint], output_sats: u64) -> Transaction {
    let inputs = outpoints
        .iter()
        .map(|outpoint| TransactionInput {
            previous_output: *outpoint,
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::default(),
        })
        .collect();
    Transaction {
        version: 2,
        inputs,
        outputs: vec![TransactionOutput {
            value: SerializedAmount(i64::try_from(output_sats).unwrap()),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time: 0,
    }
}

/// An encoded, sealed block at [`FIRST_HEIGHT`]: a generated coinbase claiming the
/// subsidy alone (valid whatever the fees), then `spending`.
pub(crate) fn block_with(spending: Vec<Transaction>) -> Vec<u8> {
    let template = generate_chain(1, 1, 1, &[]);
    let mut block = Block::decode_exact(&template.blocks[0]).unwrap();
    block.transactions.truncate(1);
    let subsidy_sats = i64::try_from(mainnet_subsidy_sats(FIRST_HEIGHT)).unwrap();
    block.transactions[0].outputs[0].value = SerializedAmount(subsidy_sats);
    block.transactions.extend(spending);
    seal_block(&mut block);
    block.encode(TransactionEncoding::WithWitness)
}

/// An encoded, sealed block at `height`, before segwit: a generated coinbase claiming the
/// subsidy of `height` alone, without witness nor commitment, then `spending`.
pub(crate) fn pre_segwit_block_with(height: u32, spending: Vec<Transaction>) -> Vec<u8> {
    let template = generate_chain(1, 1, 1, &[]);
    let mut block = Block::decode_exact(&template.blocks[0]).unwrap();
    block.transactions.truncate(1);
    let coinbase = &mut block.transactions[0];
    coinbase.inputs[0].witness = Witness::default();
    coinbase.outputs.truncate(1);
    let subsidy_sats = i64::try_from(mainnet_subsidy_sats(height)).unwrap();
    coinbase.outputs[0].value = SerializedAmount(subsidy_sats);
    block.transactions.extend(spending);
    seal_block(&mut block);
    block.encode(TransactionEncoding::WithWitness)
}

/// A block at `height` whose only spending transaction spends `coin` into one output of
/// `output_sats`, connected on a store holding just that coin: put there by hand, for no block can
/// create some of the coins that the verification must refuse.
pub(crate) fn connected_spending(coin: Coin, output_sats: u64, height: u32) -> ConnectedBlock {
    let (outpoint, wire_outpoint) = outpoint_of_byte(0x42);
    let mut store = ReferenceStore::new();
    store.insert_coin(outpoint, coin);
    let block_bytes = block_with(vec![transaction_spending(&[wire_outpoint], output_sats)]);
    let checked = check_generated_block(&block_bytes, height).unwrap();
    let spent_coins = store.apply_block(checked.changes()).unwrap();
    ConnectedBlock::new(checked, spent_coins).unwrap()
}

/// A block at `height` whose only spending transaction spends every coin of `coins`, one
/// input each, into one output of `output_sats`, connected on a store holding just them.
pub(crate) fn connected_spending_all(
    coins: Vec<Coin>,
    output_sats: u64,
    height: u32,
) -> ConnectedBlock {
    let mut held = Vec::new();
    let mut wire_outpoints = Vec::new();
    for (byte, coin) in (0x42_u8..).zip(coins) {
        let (outpoint, wire_outpoint) = outpoint_of_byte(byte);
        held.push((outpoint, coin));
        wire_outpoints.push(wire_outpoint);
    }
    let mut store = store_holding(&held).unwrap();
    let block_bytes = block_with(vec![transaction_spending(&wire_outpoints, output_sats)]);
    let checked = check_generated_block(&block_bytes, height).unwrap();
    let spent_coins = store.apply_block(checked.changes()).unwrap();
    ConnectedBlock::new(checked, spent_coins).unwrap()
}

/// A coin of `amount_sats` created at `height`.
pub(crate) fn coin_of(height: u32, is_coinbase: bool, amount_sats: u64) -> Coin {
    Coin {
        height,
        is_coinbase,
        amount_sats,
        script_pubkey: vec![0x51].into(),
    }
}

/// The height generated chains start at.
pub(crate) const FIRST_HEIGHT: u32 = GENERATED_FIRST_HEIGHT;
