// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Chains made from a seed, with faults at chosen places.

use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint as WireOutPoint, SerializedAmount,
    Transaction, TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness,
};
use bitcoin2050_utxo_store::{ApplyError, Coin, OutPoint, ReferenceStore};

use super::blocks::{
    FINAL_SEQUENCE, OP_TRUE_SCRIPT, TRANSACTION_VERSION, coinbase_reward_sats,
    coinbase_transaction, damage_block, output_of, seal_block,
};
use super::faults::PlannedFault;
use super::marker_verifier::REJECTED_INPUT_MARKER;
use super::random::SeededRandom;
use super::{GENERATED_FIRST_HEIGHT, generated_segment, store_holding};
use crate::prepared_set::PreparedSet;
use crate::segment::ChainSegment;

/// A P2WPKH-shaped script: version 0, a 20-byte push.
const WITNESS_V0_KEY_HASH_PREFIX: [u8; 2] = [0x00, 0x14];
const KEY_HASH_BYTES: usize = 20;
/// `OP_RETURN` with one data byte: never spendable, never in the set.
const UNSPENDABLE_SCRIPT: [u8; 2] = [0x6a, 0x00];
/// BIP9 version bits: what current miners put in the header.
const HEADER_VERSION: i32 = 0x2000_0000;
/// Header time and target: never judged, for no generated block carries a proof of work.
const HEADER_TIME: u32 = 1_766_000_000;
const HEADER_BITS: u32 = 0x1703_0ecd;
/// Value of each initial coin, and the largest fee a generated transaction pays.
const INITIAL_COIN_SATS: u64 = 100_000_000;
const LARGEST_FEE_SATS: u64 = 5_000;
/// Spending transactions per block, inputs and outputs per transaction: small ranges
/// keep hundreds of chains fast while every shape still occurs.
const LARGEST_SPENDING_TRANSACTIONS: usize = 8;
const LARGEST_INPUT_COUNT: usize = 2;
const LARGEST_OUTPUT_COUNT: usize = 3;
const LARGEST_WITNESS_ITEM_BYTES: usize = 72;
const LARGEST_SCRIPT_SIG_BYTES: usize = 8;
/// One chance in this many of each optional shape (witness, unspendable output).
const OPTIONAL_SHAPE_ODDS: usize = 3;
/// Immature coinbase coins in the initial set, for the premature-spend fault.
const INITIAL_IMMATURE_COINBASE_COINS: usize = 2;

/// A coin the generator may spend.
#[derive(Debug, Clone, Copy)]
pub(super) struct WalletCoin {
    pub(super) outpoint: WireOutPoint,
    amount_sats: u64,
}

/// Builds blocks one after the other from a seed. Cloning it at a position and
/// reseeding the clone gives a competing branch from that point: a reorganisation.
#[derive(Debug, Clone)]
pub struct ChainGenerator {
    pub(super) random: SeededRandom,
    pub(super) next_height: u32,
    pub(super) previous_block_hash: BlockHash,
    initial_coins: Vec<(OutPoint, Coin)>,
    wallet: Vec<WalletCoin>,
    coinbase_outputs: Vec<WireOutPoint>,
    spent_history: Vec<WireOutPoint>,
    /// The coinbase of the previous block when it was built without witness nor
    /// commitment: the only coinbase a later block can repeat exactly.
    pub(super) last_witnessless_coinbase: Option<Transaction>,
}

/// A generated chain: the initial set and the blocks on top of it.
#[derive(Debug, Clone)]
pub struct GeneratedChain {
    /// Height of the first block.
    pub first_height: u32,
    /// The coins of the set before the first block.
    pub initial_coins: Vec<(OutPoint, Coin)>,
    /// The encoded blocks, in chain order.
    pub blocks: Vec<Vec<u8>>,
}

impl GeneratedChain {
    /// The blocks as a segment, for the executors.
    #[must_use]
    pub fn segment(&self) -> ChainSegment<'_> {
        generated_segment(self.first_height, &self.blocks)
    }

    /// A prepared set holding the initial coins.
    ///
    /// # Errors
    ///
    /// Two initial coins share an outpoint (never with distinct random txids).
    pub fn initial_prepared_set(&self) -> Result<PreparedSet, ApplyError> {
        PreparedSet::holding(&self.initial_coins)
    }

    /// A reference store holding the initial coins.
    ///
    /// # Errors
    ///
    /// Two initial coins share an outpoint (never with distinct random txids).
    pub fn initial_store(&self) -> Result<ReferenceStore, ApplyError> {
        store_holding(&self.initial_coins)
    }
}

/// `block_count` blocks from `seed` on `initial_coin_count` coins, with `faults` placed
/// at their positions.
#[must_use]
pub fn generate_chain(
    seed: u64,
    initial_coin_count: usize,
    block_count: usize,
    faults: &[(usize, PlannedFault)],
) -> GeneratedChain {
    let mut generator = ChainGenerator::new(seed, initial_coin_count);
    let initial_coins = generator.initial_coins().to_vec();
    let mut blocks = Vec::with_capacity(block_count);
    for position in 0..block_count {
        let fault = fault_at(faults, position);
        blocks.push(generator.next_block(fault));
    }
    GeneratedChain {
        first_height: GENERATED_FIRST_HEIGHT,
        initial_coins,
        blocks,
    }
}

/// The first fault planned at `position`, if any.
#[must_use]
pub fn fault_at(faults: &[(usize, PlannedFault)], position: usize) -> Option<PlannedFault> {
    faults
        .iter()
        .find(|(fault_position, _)| *fault_position == position)
        .map(|(_, fault)| *fault)
}

impl ChainGenerator {
    /// A generator whose first block is at [`GENERATED_FIRST_HEIGHT`], on top of
    /// `initial_coin_count` mature coins and two immature coinbase coins.
    #[must_use]
    pub fn new(seed: u64, initial_coin_count: usize) -> ChainGenerator {
        let mut random = SeededRandom::new(seed);
        let mut generator = ChainGenerator {
            previous_block_hash: BlockHash::from_hash(Hash256::from_bytes(random.bytes_32())),
            random,
            next_height: GENERATED_FIRST_HEIGHT,
            initial_coins: Vec::new(),
            wallet: Vec::new(),
            coinbase_outputs: Vec::new(),
            spent_history: Vec::new(),
            last_witnessless_coinbase: None,
        };
        generator.add_initial_coins(initial_coin_count);
        generator
    }

    fn add_initial_coins(&mut self, initial_coin_count: usize) {
        let mature_height = GENERATED_FIRST_HEIGHT - 1_000;
        for _ in 0..initial_coin_count {
            let outpoint = self.random_outpoint();
            self.wallet.push(WalletCoin {
                outpoint,
                amount_sats: INITIAL_COIN_SATS,
            });
            let coin = plain_coin(mature_height, INITIAL_COIN_SATS);
            self.initial_coins.push((OutPoint::from(outpoint), coin));
        }
        for _ in 0..INITIAL_IMMATURE_COINBASE_COINS {
            let outpoint = self.random_outpoint();
            self.coinbase_outputs.push(outpoint);
            let mut coin = plain_coin(GENERATED_FIRST_HEIGHT - 1, INITIAL_COIN_SATS);
            coin.is_coinbase = true;
            self.initial_coins.push((OutPoint::from(outpoint), coin));
        }
    }

    /// The coins of the set before the first block.
    #[must_use]
    pub fn initial_coins(&self) -> &[(OutPoint, Coin)] {
        &self.initial_coins
    }

    /// Height of the next block.
    #[must_use]
    pub fn next_height(&self) -> u32 {
        self.next_height
    }

    /// Changes the randomness from here on: a clone reseeded builds a competing branch.
    pub fn reseed(&mut self, seed: u64) {
        self.random = SeededRandom::new(seed);
    }

    /// The next block, with `fault` placed in it, encoded.
    pub fn next_block(&mut self, fault: Option<PlannedFault>) -> Vec<u8> {
        let height = self.next_height;
        let (mut spending, fees_sats) = self.spending_transactions();
        self.add_transaction_fault(fault, &mut spending);
        let coinbase_reward_sats = coinbase_reward_sats(height, fees_sats, fault);
        let mut transactions = vec![coinbase_transaction(height, coinbase_reward_sats)];
        transactions.extend(spending);
        let mut block = self.block_on_top(transactions);
        seal_block(&mut block);
        damage_block(&mut block, fault);
        self.previous_block_hash = block.header.block_hash();
        self.remember_coinbase(&block);
        self.last_witnessless_coinbase = None;
        self.next_height += 1;
        block.encode(TransactionEncoding::WithWitness)
    }

    pub(super) fn random_outpoint(&mut self) -> WireOutPoint {
        WireOutPoint {
            txid: Txid::from_hash(Hash256::from_bytes(self.random.bytes_32())),
            output_index: 0,
        }
    }

    /// Valid transactions spending wallet coins, each output added to the wallet at once
    /// so that a later transaction of the same block may spend it.
    pub(super) fn spending_transactions(&mut self) -> (Vec<Transaction>, u64) {
        let count = self.random.between_one_and(LARGEST_SPENDING_TRANSACTIONS);
        let mut transactions = Vec::with_capacity(count);
        let mut fees_sats: u64 = 0;
        for _ in 0..count {
            let Some((transaction, transaction_fee_sats)) = self.spending_transaction() else {
                break;
            };
            fees_sats += transaction_fee_sats;
            transactions.push(transaction);
        }
        (transactions, fees_sats)
    }

    pub(super) fn spending_transaction(&mut self) -> Option<(Transaction, u64)> {
        let input_count = self.random.between_one_and(LARGEST_INPUT_COUNT);
        let mut inputs = Vec::with_capacity(input_count);
        let mut input_sats: u64 = 0;
        for _ in 0..input_count {
            let Some(coin) = self.take_wallet_coin() else {
                break;
            };
            input_sats += coin.amount_sats;
            inputs.push(self.input_spending(coin.outpoint));
        }
        if inputs.is_empty() {
            return None;
        }
        let fee_sats = (self.random.next_u64() % LARGEST_FEE_SATS).min(input_sats);
        let outputs = self.outputs_worth(input_sats - fee_sats);
        let transaction = Transaction {
            version: TRANSACTION_VERSION,
            inputs,
            outputs,
            lock_time: 0,
        };
        self.add_outputs_to_wallet(&transaction);
        Some((transaction, fee_sats))
    }

    pub(super) fn take_wallet_coin(&mut self) -> Option<WalletCoin> {
        if self.wallet.is_empty() {
            return None;
        }
        let index = self.random.below(self.wallet.len());
        let coin = self.wallet.swap_remove(index);
        self.spent_history.push(coin.outpoint);
        Some(coin)
    }

    /// An input spending `outpoint`, with a random signature script and, one time in
    /// three, a witness: the wtxid then differs from the txid.
    fn input_spending(&mut self, outpoint: WireOutPoint) -> TransactionInput {
        let script_sig_size = self.random.below(LARGEST_SCRIPT_SIG_BYTES);
        let mut script_sig = self.random.bytes(script_sig_size);
        if script_sig.starts_with(&REJECTED_INPUT_MARKER[..1]) {
            script_sig.clear();
        }
        let mut witness = Witness::default();
        if self.random.one_in(OPTIONAL_SHAPE_ODDS) {
            let item_size = self.random.between_one_and(LARGEST_WITNESS_ITEM_BYTES);
            witness.push(&self.random.bytes(item_size));
        }
        TransactionInput {
            previous_output: outpoint,
            script_sig,
            sequence: FINAL_SEQUENCE,
            witness,
        }
    }

    /// Outputs worth `total_sats` together, and sometimes an unspendable one worth 0.
    fn outputs_worth(&mut self, total_sats: u64) -> Vec<TransactionOutput> {
        let output_count = self.random.between_one_and(LARGEST_OUTPUT_COUNT);
        let mut outputs = Vec::with_capacity(output_count + 1);
        let mut remaining_sats = total_sats;
        for output_index in 0..output_count {
            let is_last = output_index + 1 == output_count;
            let amount_sats = if is_last {
                remaining_sats
            } else {
                self.random.next_u64() % (remaining_sats + 1)
            };
            remaining_sats -= amount_sats;
            let script_pubkey = self.spendable_script();
            outputs.push(output_of(amount_sats, script_pubkey));
        }
        if self.random.one_in(OPTIONAL_SHAPE_ODDS) {
            outputs.push(output_of(0, UNSPENDABLE_SCRIPT.to_vec()));
        }
        outputs
    }

    fn spendable_script(&mut self) -> Vec<u8> {
        if self.random.one_in(2) {
            return OP_TRUE_SCRIPT.to_vec();
        }
        let mut script = WITNESS_V0_KEY_HASH_PREFIX.to_vec();
        script.extend(self.random.bytes(KEY_HASH_BYTES));
        script
    }

    fn add_outputs_to_wallet(&mut self, transaction: &Transaction) {
        let txid = transaction.txid();
        for (output_index, output) in (0_u32..).zip(&transaction.outputs) {
            if output.script_pubkey.as_slice() == UNSPENDABLE_SCRIPT.as_slice() {
                continue;
            }
            let amount_sats = u64::try_from(output.value.0).unwrap_or(0);
            self.wallet.push(WalletCoin {
                outpoint: WireOutPoint { txid, output_index },
                amount_sats,
            });
        }
    }

    /// Places a transaction-level fault: a new transaction at the end of the block, or
    /// a change to the last one.
    pub(super) fn add_transaction_fault(
        &mut self,
        fault: Option<PlannedFault>,
        spending: &mut Vec<Transaction>,
    ) {
        let Some(fault) = fault else {
            return;
        };
        match fault {
            PlannedFault::MissingCoin => {
                let outpoint = self.random_outpoint();
                spending.push(self.transaction_spending(&[outpoint]));
            }
            PlannedFault::DoubleSpendAcrossBlocks => self.add_cross_block_double_spend(spending),
            PlannedFault::DoubleSpendInBlock => self.add_in_block_double_spend(spending),
            PlannedFault::DuplicateInputInTransaction => {
                let outpoint = self.random_outpoint();
                spending.push(self.transaction_spending(&[outpoint, outpoint]));
            }
            PlannedFault::OutputsExceedInputs => self.add_overspending_transaction(spending),
            PlannedFault::PrematureCoinbaseSpend => {
                let youngest = self.coinbase_outputs.last().copied();
                let outpoint = youngest.unwrap_or_else(|| self.random_outpoint());
                spending.push(self.transaction_spending(&[outpoint]));
            }
            PlannedFault::RejectedByVerifier => self.add_rejected_transaction(spending),
            PlannedFault::CoinbaseRewardTooHigh
            | PlannedFault::BadMerkleRoot
            | PlannedFault::BadWitnessCommitment => {}
        }
    }

    /// A transaction spending `outpoints` into one output of zero value: valid amounts
    /// whatever the coins are worth.
    pub(super) fn transaction_spending(&mut self, outpoints: &[WireOutPoint]) -> Transaction {
        let mut inputs = Vec::with_capacity(outpoints.len());
        for outpoint in outpoints {
            inputs.push(self.input_spending(*outpoint));
        }
        Transaction {
            version: TRANSACTION_VERSION,
            inputs,
            outputs: vec![output_of(0, OP_TRUE_SCRIPT.to_vec())],
            lock_time: 0,
        }
    }

    fn add_cross_block_double_spend(&mut self, spending: &mut Vec<Transaction>) {
        let spent_this_block = spending_input_count(spending);
        let earlier_count = self.spent_history.len().saturating_sub(spent_this_block);
        if earlier_count == 0 {
            self.add_in_block_double_spend(spending);
            return;
        }
        let index = self.random.below(earlier_count);
        let outpoint = self.spent_history.get(index).copied();
        let outpoint = outpoint.unwrap_or_else(|| self.random_outpoint());
        spending.push(self.transaction_spending(&[outpoint]));
    }

    fn add_in_block_double_spend(&mut self, spending: &mut Vec<Transaction>) {
        if spending.is_empty() {
            let Some((transaction, _)) = self.spending_transaction() else {
                return;
            };
            spending.push(transaction);
        }
        let first_spent = spending
            .first()
            .and_then(|transaction| transaction.inputs.first())
            .map(|input| input.previous_output);
        let outpoint = first_spent.unwrap_or_else(|| self.random_outpoint());
        spending.push(self.transaction_spending(&[outpoint]));
    }

    /// A wallet coin spent into an output one satoshi above its value.
    fn add_overspending_transaction(&mut self, spending: &mut Vec<Transaction>) {
        let coin = self.take_wallet_coin().unwrap_or(WalletCoin {
            outpoint: WireOutPoint::NULL,
            amount_sats: 0,
        });
        let mut transaction = self.transaction_spending(&[coin.outpoint]);
        let overspent_sats = i64::try_from(coin.amount_sats + 1).unwrap_or(i64::MAX);
        transaction.outputs = vec![TransactionOutput {
            value: SerializedAmount(overspent_sats),
            script_pubkey: OP_TRUE_SCRIPT.to_vec().into(),
        }];
        spending.push(transaction);
    }

    /// A wallet coin spent by an input carrying the rejected marker.
    fn add_rejected_transaction(&mut self, spending: &mut Vec<Transaction>) {
        let coin = self.take_wallet_coin().unwrap_or(WalletCoin {
            outpoint: WireOutPoint::NULL,
            amount_sats: 0,
        });
        let mut transaction = self.transaction_spending(&[coin.outpoint]);
        if let Some(input) = transaction.inputs.first_mut() {
            input.script_sig = REJECTED_INPUT_MARKER.to_vec();
        }
        spending.push(transaction);
    }

    /// The transactions under a header on top of the previous block, not yet sealed.
    pub(super) fn block_on_top(&self, transactions: Vec<Transaction>) -> Block {
        Block {
            header: BlockHeader {
                version: HEADER_VERSION,
                previous_block_hash: self.previous_block_hash,
                merkle_root: MerkleRoot::default(),
                time: HEADER_TIME,
                bits: HEADER_BITS,
                nonce: 0,
            },
            transactions,
        }
    }

    pub(super) fn remember_coinbase(&mut self, block: &Block) {
        let Some(coinbase) = block.transactions.first() else {
            return;
        };
        self.coinbase_outputs.push(WireOutPoint {
            txid: coinbase.txid(),
            output_index: 0,
        });
    }
}

/// A coin of `amount_sats` to `OP_TRUE`, not from a coinbase.
fn plain_coin(height: u32, amount_sats: u64) -> Coin {
    Coin {
        height,
        is_coinbase: false,
        amount_sats,
        script_pubkey: OP_TRUE_SCRIPT.to_vec().into(),
    }
}

fn spending_input_count(spending: &[Transaction]) -> usize {
    spending
        .iter()
        .map(|transaction| transaction.inputs.len())
        .sum()
}
