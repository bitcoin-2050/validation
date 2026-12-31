// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Chains whose blocks hold several faults each, at drawn places.

use bitcoin2050_primitives::{
    Block, OutPoint as WireOutPoint, Transaction, TransactionEncoding, Witness,
};

use super::GENERATED_FIRST_HEIGHT;
use super::blocks::{coinbase_reward_sats, coinbase_transaction, damage_block, seal_block};
use super::faults::{PlacedFault, PlannedFault};
use super::generator::{ChainGenerator, GeneratedChain};
use crate::check::WITNESS_COMMITMENT_HEADER;

/// Whether a block carries witnesses and a commitment, or neither.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WitnessShape {
    /// The generator's usual block: a commitment, and witnesses here and there.
    WithWitnesses,
    /// No witness anywhere and no commitment: valid past segwit, and its coinbase can be
    /// repeated by the next block.
    Witnessless,
}

/// What a block's coinbase is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum CoinbasePlan {
    /// Claims exactly the subsidy and the fees.
    #[default]
    Honest,
    /// Claims one satoshi too many.
    RewardTooHigh,
    /// Repeats the previous block's coinbase.
    RepeatsThePrevious,
}

/// The block-level faults of one block, each counted once.
#[derive(Debug, Default)]
struct BlockLevelFaults {
    coinbase: CoinbasePlan,
    has_bad_merkle_root: bool,
    has_bad_witness_commitment: bool,
}

impl BlockLevelFaults {
    /// Whether the block must keep its commitment, so that the damage done to it shows.
    fn needs_a_commitment(&self) -> bool {
        self.has_bad_witness_commitment
    }
}

/// `block_count` blocks from `seed` with `faults` placed: several may share a block, and
/// the transactions they add go at positions drawn from the seed.
#[must_use]
pub fn generate_chain_with_placed_faults(
    seed: u64,
    initial_coin_count: usize,
    block_count: usize,
    faults: &[(usize, PlacedFault)],
) -> GeneratedChain {
    let mut generator = ChainGenerator::new(seed, initial_coin_count);
    let initial_coins = generator.initial_coins().to_vec();
    let mut blocks = Vec::with_capacity(block_count);
    for position in 0..block_count {
        let faults_here = placed_faults_at(faults, position);
        let next_position = position.saturating_add(1);
        let is_repeated_next =
            placed_faults_at(faults, next_position).contains(&PlacedFault::RepeatedCoinbase);
        let must_commit =
            faults_here.contains(&PlacedFault::Planned(PlannedFault::BadWitnessCommitment));
        let shape = if is_repeated_next && !must_commit {
            WitnessShape::Witnessless
        } else {
            WitnessShape::WithWitnesses
        };
        blocks.push(generator.next_block_with_placed_faults(&faults_here, shape));
    }
    GeneratedChain {
        first_height: GENERATED_FIRST_HEIGHT,
        initial_coins,
        blocks,
    }
}

/// Every fault placed at `position`, in the order given.
fn placed_faults_at(faults: &[(usize, PlacedFault)], position: usize) -> Vec<PlacedFault> {
    let mut faults_here = Vec::new();
    for (fault_position, fault) in faults {
        if *fault_position == position {
            faults_here.push(*fault);
        }
    }
    faults_here
}

impl ChainGenerator {
    /// The next block with every fault of `faults`, in the requested witness shape (a
    /// repeated coinbase forces the witnessless one), encoded.
    fn next_block_with_placed_faults(
        &mut self,
        faults: &[PlacedFault],
        requested_shape: WitnessShape,
    ) -> Vec<u8> {
        let height = self.next_height;
        let (mut spending, fees_sats) = self.spending_transactions();
        let block_faults = self.place_transaction_faults(faults, &mut spending);
        let repeated_coinbase = self.repeated_coinbase(block_faults.coinbase);
        let shape = if repeated_coinbase.is_some() {
            WitnessShape::Witnessless
        } else {
            requested_shape
        };
        let coinbase = repeated_coinbase
            .unwrap_or_else(|| fresh_coinbase(height, fees_sats, block_faults.coinbase, shape));
        let mut transactions = vec![coinbase];
        transactions.extend(spending);
        if shape == WitnessShape::Witnessless {
            strip_witnesses(&mut transactions);
        }
        let mut block = self.block_on_top(transactions);
        seal_block(&mut block);
        damage_block_once_per_fault(&mut block, &block_faults);
        self.finish_block(&block, shape);
        block.encode(TransactionEncoding::WithWitness)
    }

    /// Adds the transaction faults to `spending`, each at a drawn position, and returns
    /// the block-level ones.
    fn place_transaction_faults(
        &mut self,
        faults: &[PlacedFault],
        spending: &mut Vec<Transaction>,
    ) -> BlockLevelFaults {
        let mut block_faults = BlockLevelFaults::default();
        for fault in faults {
            match fault {
                PlacedFault::Planned(PlannedFault::CoinbaseRewardTooHigh) => {
                    if block_faults.coinbase == CoinbasePlan::Honest {
                        block_faults.coinbase = CoinbasePlan::RewardTooHigh;
                    }
                }
                PlacedFault::Planned(PlannedFault::BadMerkleRoot) => {
                    block_faults.has_bad_merkle_root = true;
                }
                PlacedFault::Planned(PlannedFault::BadWitnessCommitment) => {
                    block_faults.has_bad_witness_commitment = true;
                }
                PlacedFault::Planned(transaction_fault) => {
                    self.add_transaction_fault(Some(*transaction_fault), spending);
                    self.move_last_to_a_drawn_position(spending);
                }
                PlacedFault::SpendCreatedLaterInBlock => self.add_forward_spend(spending),
                PlacedFault::SecondInputMissing => self.add_second_input_missing(spending),
                PlacedFault::RepeatedCoinbase => {
                    self.place_repeated_coinbase(&mut block_faults, spending);
                }
            }
        }
        block_faults
    }

    /// Asks for the previous coinbase to be repeated, or, when there is none to repeat
    /// or the block must keep its commitment, places a missing second input instead.
    fn place_repeated_coinbase(
        &mut self,
        block_faults: &mut BlockLevelFaults,
        spending: &mut Vec<Transaction>,
    ) {
        let can_repeat =
            self.last_witnessless_coinbase.is_some() && !block_faults.needs_a_commitment();
        if can_repeat {
            block_faults.coinbase = CoinbasePlan::RepeatsThePrevious;
            return;
        }
        self.add_second_input_missing(spending);
    }

    /// The previous block's coinbase, when this one is to repeat it.
    fn repeated_coinbase(&self, plan: CoinbasePlan) -> Option<Transaction> {
        match plan {
            CoinbasePlan::RepeatsThePrevious => self.last_witnessless_coinbase.clone(),
            CoinbasePlan::Honest | CoinbasePlan::RewardTooHigh => None,
        }
    }

    /// Moves the last transaction to a position drawn among `spending`'s.
    fn move_last_to_a_drawn_position(&mut self, spending: &mut Vec<Transaction>) {
        let Some(transaction) = spending.pop() else {
            return;
        };
        let position = self.random.below(spending.len().saturating_add(1));
        spending.insert(position, transaction);
    }

    /// A transaction spending the first output of a transaction drawn in the block, put
    /// at a drawn position before it.
    fn add_forward_spend(&mut self, spending: &mut Vec<Transaction>) {
        if spending.is_empty() {
            let Some((transaction, _)) = self.spending_transaction() else {
                return;
            };
            spending.push(transaction);
        }
        let creator_position = self.random.below(spending.len());
        let Some(creator) = spending.get(creator_position) else {
            return;
        };
        let later_output = WireOutPoint {
            txid: creator.txid(),
            output_index: 0,
        };
        let forward_spend = self.transaction_spending(&[later_output]);
        let position = self.random.below(creator_position.saturating_add(1));
        spending.insert(position, forward_spend);
    }

    /// A transaction spending a wallet coin then an output that never existed, put at a
    /// drawn position.
    fn add_second_input_missing(&mut self, spending: &mut Vec<Transaction>) {
        let present = self.take_wallet_coin().map(|coin| coin.outpoint);
        let first_input = present.unwrap_or_else(|| self.random_outpoint());
        let missing = self.random_outpoint();
        spending.push(self.transaction_spending(&[first_input, missing]));
        self.move_last_to_a_drawn_position(spending);
    }

    /// Records the block as the tip.
    fn finish_block(&mut self, block: &Block, shape: WitnessShape) {
        self.previous_block_hash = block.header.block_hash();
        self.remember_coinbase(block);
        self.last_witnessless_coinbase = match shape {
            WitnessShape::Witnessless => block.transactions.first().cloned(),
            WitnessShape::WithWitnesses => None,
        };
        self.next_height += 1;
    }
}

/// A new coinbase at `height`, honest or claiming one satoshi too many.
fn fresh_coinbase(
    height: u32,
    fees_sats: u64,
    plan: CoinbasePlan,
    shape: WitnessShape,
) -> Transaction {
    let reward_fault = match plan {
        CoinbasePlan::RewardTooHigh => Some(PlannedFault::CoinbaseRewardTooHigh),
        CoinbasePlan::Honest | CoinbasePlan::RepeatsThePrevious => None,
    };
    let reward_sats = coinbase_reward_sats(height, fees_sats, reward_fault);
    shaped_coinbase(coinbase_transaction(height, reward_sats), shape)
}

/// The coinbase as `shape` wants it: unchanged, or without reserved value nor
/// commitment output.
fn shaped_coinbase(mut coinbase: Transaction, shape: WitnessShape) -> Transaction {
    if shape == WitnessShape::Witnessless {
        coinbase
            .outputs
            .retain(|output| !output.script_pubkey.starts_with(&WITNESS_COMMITMENT_HEADER));
    }
    coinbase
}

fn strip_witnesses(transactions: &mut [Transaction]) {
    for transaction in transactions {
        for input in &mut transaction.inputs {
            input.witness = Witness::default();
        }
    }
}

/// Breaks the sealed block once for each block-level fault: the commitment first, whose
/// damage reseals the root, then the root.
fn damage_block_once_per_fault(block: &mut Block, block_faults: &BlockLevelFaults) {
    if block_faults.has_bad_witness_commitment {
        damage_block(block, Some(PlannedFault::BadWitnessCommitment));
    }
    if block_faults.has_bad_merkle_root {
        damage_block(block, Some(PlannedFault::BadMerkleRoot));
    }
}
