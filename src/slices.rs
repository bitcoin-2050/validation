// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! How the verification of a block is shared between threads: runs of its inputs, in block order,
//! that cost about the same.
//!
//! The bytes of an input are mostly signatures, and signatures take the time. Before segwit, each
//! of them also hashes the whole transaction, which counts for a large one. A large transaction is
//! shared too: otherwise a block of a hundred of them would keep one thread busy and the others
//! waiting.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;

use bitcoin2050_primitives::{Transaction, TransactionEncoding, TransactionInput};
use bitcoin2050_script::sighash::TransactionHashes;
use bitcoin2050_utxo_store::{Coin, OutPoint};

use crate::input_checks::written_signature_checks;
use crate::verify::{ConnectedBlock, InputRange};

/// The outpoint and the sequence of an input.
const INPUT_FIXED_BYTES: usize = 36 + 4;
/// The most runs one transaction is cut into: enough for every thread to have its part, few
/// enough for each to be worth handing over.
const MOST_SLICES_PER_TRANSACTION: usize = 32;

/// The bytes hashed in the time that checking one byte of signature takes: a signature of
/// a hundred bytes is checked in about 40 microseconds, and 2 GB are hashed in a second.
pub(crate) const HASHED_BYTES_PER_SIGNATURE_BYTE: usize = 512;
/// The bytes of script that stand for one signature check, at the least.
pub(crate) const SCRIPT_BYTES_PER_CHECK: usize = 100;

/// A place between two inputs of a block: before the input `input_index` of the transaction
/// at `transaction_position`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct InputPlace {
    /// The transaction.
    pub(crate) transaction_position: usize,
    /// The input.
    pub(crate) input_index: usize,
}

impl InputPlace {
    /// Before the first input of the transaction at `transaction_position`.
    #[must_use]
    pub(crate) const fn start_of(transaction_position: usize) -> InputPlace {
        InputPlace {
            transaction_position,
            input_index: 0,
        }
    }
}

/// The inputs of a block between two places.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BlockSlice {
    /// Before its first input.
    pub(crate) start: InputPlace,
    /// After its last one.
    pub(crate) end: InputPlace,
}

impl BlockSlice {
    /// Its inputs of `transaction`, the one at `transaction_position`; `None` when it ends
    /// before that transaction's first.
    pub(crate) fn inputs_of(
        &self,
        transaction_position: usize,
        transaction: &Transaction,
    ) -> Option<InputRange> {
        if self.end <= InputPlace::start_of(transaction_position) {
            return None;
        }
        let mut inputs = InputRange::whole(transaction);
        if transaction_position == self.start.transaction_position {
            inputs.start = self.start.input_index.min(inputs.end);
        }
        if transaction_position == self.end.transaction_position {
            inputs.end = self.end.input_index.min(inputs.end);
        }
        Some(inputs)
    }
}

/// The hashes the signatures of a transaction share, for each transaction of a block cut between
/// slices: the first slice that needs them makes them for all. A transaction judged whole needs
/// none.
#[derive(Debug, Default)]
pub(crate) struct HashesOfCutTransactions {
    by_position: BTreeMap<usize, TransactionHashes>,
}

impl HashesOfCutTransactions {
    /// A place for the hashes of every transaction `slices` cut, none made yet.
    #[must_use]
    pub(crate) fn between(slices: &[BlockSlice]) -> HashesOfCutTransactions {
        let mut by_position = BTreeMap::new();
        for slice in slices {
            if slice.start.input_index > 0 {
                by_position.insert(
                    slice.start.transaction_position,
                    TransactionHashes::default(),
                );
            }
        }
        HashesOfCutTransactions { by_position }
    }

    /// Those of the transaction at `transaction_position`; `None` when it is not cut.
    #[must_use]
    pub(crate) fn of_transaction(&self, transaction_position: usize) -> Option<&TransactionHashes> {
        self.by_position.get(&transaction_position)
    }
}

/// How large a slice may be: whichever bound comes first ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SliceBounds {
    /// The transactions it touches.
    pub(crate) transactions: NonZeroUsize,
    /// The bytes of its inputs, scripts and witnesses included, and what the hashes of old
    /// signatures cost beside them.
    pub(crate) input_bytes: NonZeroUsize,
}

/// Cuts `block` into slices, in order, that hold every input once: one at least, empty for
/// a block of a coinbase alone.
#[must_use]
pub(crate) fn slices_of(block: &ConnectedBlock, bounds: SliceBounds) -> Vec<BlockSlice> {
    let transactions = &block.checked().block().transactions;
    let mut cutter = SliceCutter::new(bounds);
    for (transaction_position, transaction) in transactions.iter().enumerate().skip(1) {
        let costs = costs_of_inputs(transaction, block.spent_coins_of(transaction_position));
        cutter.add_transaction(transaction_position, &costs);
    }
    cutter.end_at(InputPlace::start_of(transactions.len()))
}

/// `block` as one slice, that holds every input.
#[must_use]
pub(crate) fn whole_of(block: &ConnectedBlock) -> BlockSlice {
    let transaction_count = block.checked().block().transactions.len();
    BlockSlice {
        start: InputPlace::start_of(0),
        end: InputPlace::start_of(transaction_count),
    }
}

struct SliceCutter {
    bounds: SliceBounds,
    slices: Vec<BlockSlice>,
    start: InputPlace,
    transactions: usize,
    input_bytes: usize,
}

impl SliceCutter {
    fn new(bounds: SliceBounds) -> SliceCutter {
        SliceCutter {
            bounds,
            slices: Vec::new(),
            start: InputPlace::start_of(0),
            transactions: 0,
            input_bytes: 0,
        }
    }

    fn add_transaction(&mut self, transaction_position: usize, costs: &[usize]) {
        if self.transactions >= self.bounds.transactions.get() {
            self.cut_at(InputPlace::start_of(transaction_position));
        }
        let transaction_cost: usize = costs.iter().copied().fold(0, usize::saturating_add);
        let least_bound = transaction_cost / MOST_SLICES_PER_TRANSACTION;
        let bound = self.bounds.input_bytes.get().max(least_bound);
        for (input_index, cost) in costs.iter().enumerate() {
            if self.input_bytes >= bound {
                self.cut_at(InputPlace {
                    transaction_position,
                    input_index,
                });
            }
            self.input_bytes = self.input_bytes.saturating_add(*cost);
        }
        self.transactions = self.transactions.saturating_add(1);
    }

    fn cut_at(&mut self, end: InputPlace) {
        self.slices.push(BlockSlice {
            start: self.start,
            end,
        });
        self.start = end;
        self.transactions = 0;
        self.input_bytes = 0;
    }

    fn end_at(mut self, end: InputPlace) -> Vec<BlockSlice> {
        self.cut_at(end);
        self.slices
    }
}

/// What verifying each input of `transaction` costs, in bytes of signatures; `spent` are the
/// coins it spends.
fn costs_of_inputs(transaction: &Transaction, spent: &[(OutPoint, Coin)]) -> Vec<usize> {
    let hashed_bytes = transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness);
    let mut costs = Vec::with_capacity(transaction.inputs.len());
    for (input_index, input) in transaction.inputs.iter().enumerate() {
        let spent_script = spent
            .get(input_index)
            .map_or(&[][..], |(_, coin)| &coin.script_pubkey[..]);
        let of_hashes = cost_of_old_hashes(input, spent_script.len(), hashed_bytes);
        let of_dense_checks = cost_of_dense_checks(input, spent_script, hashed_bytes);
        let cost = bytes_of_input(input)
            .saturating_add(of_hashes)
            .saturating_add(of_dense_checks);
        costs.push(cost);
    }
    costs
}

/// What the bytes of an input do not tell: a script may check a signature every three bytes, where
/// a signature takes some seventy. Each check written past those its bytes stand for costs as much
/// as one of them, and its hash of `hashed_bytes` without a witness. Nothing for the scripts
/// everybody writes.
fn cost_of_dense_checks(
    input: &TransactionInput,
    spent_script: &[u8],
    hashed_bytes: usize,
) -> usize {
    let written_checks = written_signature_checks(input, spent_script);
    let told_by_its_bytes = bytes_of_input(input).div_ceil(SCRIPT_BYTES_PER_CHECK);
    let of_signatures = written_checks
        .saturating_sub(told_by_its_bytes)
        .saturating_mul(SCRIPT_BYTES_PER_CHECK);
    if !input.witness.is_empty() {
        return of_signatures;
    }
    let script_bytes = input.script_sig.len().saturating_add(spent_script.len());
    let hashes_counted_already = script_bytes.div_ceil(SCRIPT_BYTES_PER_CHECK);
    let of_hashes = written_checks
        .saturating_sub(hashes_counted_already)
        .saturating_mul(hashed_bytes / HASHED_BYTES_PER_SIGNATURE_BYTE);
    of_signatures.saturating_add(of_hashes)
}

fn bytes_of_input(input: &TransactionInput) -> usize {
    let witness_bytes: usize = input.witness.items().map(<[u8]>::len).sum();
    INPUT_FIXED_BYTES
        .saturating_add(input.script_sig.len())
        .saturating_add(witness_bytes)
}

/// The hashes of an input without witness: `hashed_bytes`, the whole transaction, at each
/// signature its scripts may check. Nothing with one, whose hashes are short (BIP143).
fn cost_of_old_hashes(
    input: &TransactionInput,
    spent_script_bytes: usize,
    hashed_bytes: usize,
) -> usize {
    if !input.witness.is_empty() {
        return 0;
    }
    let script_bytes = input.script_sig.len().saturating_add(spent_script_bytes);
    let check_count = script_bytes.div_ceil(SCRIPT_BYTES_PER_CHECK);
    (hashed_bytes / HASHED_BYTES_PER_SIGNATURE_BYTE).saturating_mul(check_count)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::sync::Mutex;

    use bitcoin2050_primitives::{OutPoint, TransactionInput, Witness};
    use bitcoin2050_utxo_store::{Coin, UtxoStore};

    use super::{
        BlockSlice, HashesOfCutTransactions, InputPlace, MOST_SLICES_PER_TRANSACTION, SliceBounds,
        cost_of_old_hashes, slices_of,
    };
    use crate::test_support::unit::{
        FIRST_HEIGHT, block_with, connected_at, connected_spending_all,
    };
    use crate::test_support::{MarkerVerifier, check_generated_block, generate_chain};
    use crate::verify::{
        ConnectedBlock, InputCounts, InputRejection, InputToVerify, InputVerdict, InputVerifier,
        NoScriptVerification, TransactionToVerify, VerificationTally, verify_slice,
        verify_transactions,
    };

    const COIN_SATS: u64 = 1_000;
    /// The bytes of an input without script nor witness.
    const BARE_INPUT_BYTES: usize = 40;

    fn bounds(transactions: usize, input_bytes: usize) -> SliceBounds {
        SliceBounds {
            transactions: NonZeroUsize::new(transactions).unwrap(),
            input_bytes: NonZeroUsize::new(input_bytes).unwrap(),
        }
    }

    /// A block whose only spending transaction has `input_count` bare inputs.
    fn block_of_one_transaction(input_count: usize) -> ConnectedBlock {
        let coins = (0..input_count)
            .map(|_| Coin {
                height: FIRST_HEIGHT - 10,
                is_coinbase: false,
                amount_sats: COIN_SATS,
                script_pubkey: vec![0x51].into(),
            })
            .collect();
        connected_spending_all(coins, COIN_SATS, FIRST_HEIGHT)
    }

    /// The places of the inputs of `slices`, one after the other.
    fn inputs_held(block: &ConnectedBlock, slices: &[BlockSlice]) -> Vec<InputPlace> {
        let mut held = Vec::new();
        for slice in slices {
            for (position, transaction) in block.checked().block().transactions.iter().enumerate() {
                let is_past_start = position >= slice.start.transaction_position;
                let inputs = slice
                    .inputs_of(position, transaction)
                    .filter(|_| is_past_start);
                let Some(inputs) = inputs else {
                    continue;
                };
                for input_index in inputs.positions() {
                    held.push(InputPlace {
                        transaction_position: position,
                        input_index,
                    });
                }
            }
        }
        held
    }

    fn every_input(block: &ConnectedBlock) -> Vec<InputPlace> {
        let mut places = Vec::new();
        for (position, transaction) in block.checked().block().transactions.iter().enumerate() {
            for input_index in 0..transaction.inputs.len() {
                places.push(InputPlace {
                    transaction_position: position,
                    input_index,
                });
            }
        }
        places
    }

    #[test]
    fn passing_the_slices_hold_every_input_once_in_order() {
        let chain = generate_chain(3, 40, 6, &[]);
        for position in 0..chain.blocks.len() {
            let (_, block) = connected_at(&chain, position);
            for input_bytes in [1, 90, 400, 100_000] {
                let slices = slices_of(&block, bounds(3, input_bytes));

                assert_eq!(inputs_held(&block, &slices), every_input(&block));
            }
        }
    }

    /// One large transaction is shared between threads, not left to one.
    #[test]
    fn breaking_a_large_transaction_is_cut_into_many_slices_of_a_bounded_count() {
        let block = block_of_one_transaction(180);

        let by_ten = slices_of(&block, bounds(256, 10 * BARE_INPUT_BYTES));
        let by_one = slices_of(&block, bounds(256, 1));

        // Ten inputs or a little less: each also counts for the hash of the 7 KB they make.
        assert!((18..=25).contains(&by_ten.len()), "{}", by_ten.len());
        assert!(by_one.len() <= MOST_SLICES_PER_TRANSACTION + 1);
        assert!(by_one.len() > MOST_SLICES_PER_TRANSACTION / 2);
    }

    /// A hostile block: few bytes of inputs, but each makes the node hash a large transaction. It
    /// counts as thousands of bytes; a witness spares it.
    #[test]
    fn breaking_inputs_that_hash_a_large_transaction_are_not_left_to_one_thread() {
        let old_input = TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: Vec::new(),
            sequence: 0,
            witness: Witness::default(),
        };
        let segwit_input = TransactionInput {
            witness: Witness::from_items(vec![vec![1]]),
            ..old_input.clone()
        };

        assert_eq!(cost_of_old_hashes(&old_input, 180, 900_000), 2 * 1_757);
        assert_eq!(cost_of_old_hashes(&old_input, 25, 300), 0);
        assert_eq!(cost_of_old_hashes(&segwit_input, 180, 900_000), 0);
    }

    /// Whatever the cut, the slices add up to the whole block's tally: the rules of a
    /// transaction are checked once, its fees and signature operations counted once.
    #[test]
    fn neutral_the_slices_add_up_to_the_whole_block() {
        let block = block_of_one_transaction(50);
        let whole =
            verify_transactions(&block, 0..block.transaction_count(), &NoScriptVerification)
                .unwrap();
        for input_bytes in [1, 100, 1_000, 100_000] {
            let mut total = VerificationTally::default();
            let slices = slices_of(&block, bounds(256, input_bytes));
            let shared_hashes = HashesOfCutTransactions::between(&slices);
            for slice in &slices {
                let tally =
                    verify_slice(&block, slice, &shared_hashes, &NoScriptVerification).unwrap();
                total = total.combined_with(tally);
            }

            assert_eq!(total, whole, "{input_bytes} bytes");
        }
        assert_eq!(whole.uncovered_inputs, 50);
    }

    /// Notes where the hashes each call was lent are, `None` for a transaction judged whole.
    #[derive(Default)]
    struct LentHashesRecorder {
        places: Mutex<Vec<Option<usize>>>,
    }

    impl InputVerifier for LentHashesRecorder {
        fn verify_input(&self, _input: &InputToVerify<'_>) -> InputVerdict {
            InputVerdict::NotCovered
        }

        fn verify_inputs(
            &self,
            transaction: &TransactionToVerify<'_>,
        ) -> Result<InputCounts, InputRejection> {
            let place = transaction
                .shared_hashes
                .map(|hashes| std::ptr::from_ref(hashes).addr());
            self.places.lock().unwrap().push(place);
            Ok(InputCounts::default())
        }
    }

    /// Every slice of a cut transaction is lent the same hashes, so that the first that needs them
    /// makes them for all.
    #[test]
    fn derived_the_slices_of_a_transaction_share_its_hashes() {
        let block = block_of_one_transaction(50);
        let slices = slices_of(&block, bounds(256, 1));
        assert!(slices.len() > 1);
        let shared_hashes = HashesOfCutTransactions::between(&slices);
        let recorder = LentHashesRecorder::default();

        for slice in &slices {
            verify_slice(&block, slice, &shared_hashes, &recorder).unwrap();
        }

        let places = recorder.places.into_inner().unwrap();
        assert_eq!(places.len(), slices.len());
        assert!(places[0].is_some());
        assert!(places.iter().all(|place| *place == places[0]));
    }

    /// Transactions judged whole keep their own hashes: nothing is held for them.
    #[test]
    fn neutral_a_transaction_judged_whole_is_lent_no_hashes() {
        let chain = generate_chain(9, 60, 4, &[]);
        let (_, block) = connected_at(&chain, 3);
        let slices = slices_of(&block, bounds(2, 1_000_000));
        let shared_hashes = HashesOfCutTransactions::between(&slices);

        for transaction_position in 0..block.transaction_count() {
            assert!(shared_hashes.of_transaction(transaction_position).is_none());
        }
    }

    /// A block of a coinbase alone still has a slice, which verifies nothing.
    #[test]
    fn inverse_a_block_without_a_spend_is_one_empty_slice() {
        let chain = generate_chain(1, 1, 1, &[]);
        let mut store = chain.initial_store().unwrap();
        let checked = check_generated_block(&block_with(Vec::new()), FIRST_HEIGHT).unwrap();
        let spent_coins = store.apply_block(checked.changes()).unwrap();
        let block = ConnectedBlock::new(checked, spent_coins).unwrap();

        let slices = slices_of(&block, bounds(256, 1));

        assert_eq!(slices.len(), 1);
        let tally = verify_slice(
            &block,
            slices.first().unwrap(),
            &HashesOfCutTransactions::default(),
            &MarkerVerifier,
        );
        assert_eq!(tally, Ok(VerificationTally::default()));
    }

    /// A slice never passes its bound by more than its last input, nor its transactions.
    #[test]
    fn derived_no_slice_goes_past_its_bounds() {
        let chain = generate_chain(9, 60, 4, &[]);
        let (_, block) = connected_at(&chain, 3);
        for slice in slices_of(&block, bounds(2, 1_000_000)) {
            let transactions = slice.end.transaction_position - slice.start.transaction_position;
            // The first slice also spans the coinbase.
            let coinbases = usize::from(slice.start.transaction_position == 0);
            assert!(transactions <= 2 + coinbases, "{slice:?}");
        }
        let large = block_of_one_transaction(64);
        for slice in slices_of(&large, bounds(256, 4 * BARE_INPUT_BYTES)) {
            let input_count = inputs_held(&large, &[slice]).len();
            assert!(input_count <= 5, "{input_count} inputs");
        }
    }

    /// A coin whose script checks `check_count` signatures, three bytes for each.
    fn coin_of_dense_checks(check_count: usize) -> Coin {
        const DUPLICATE_CHECK_DROP: [u8; 3] = [0x6e, 0xac, 0x75];
        Coin {
            height: FIRST_HEIGHT - 10,
            is_coinbase: false,
            amount_sats: COIN_SATS,
            script_pubkey: DUPLICATE_CHECK_DROP.repeat(check_count).into(),
        }
    }

    /// Sixty-four inputs of forty bytes look like nothing, and check 4,224 signatures: with the
    /// default bounds they are shared between many slices, not left to one thread.
    #[test]
    fn passing_inputs_of_many_checks_in_few_bytes_are_shared_between_slices() {
        let coins = (0..64).map(|_| coin_of_dense_checks(66)).collect();
        let block = connected_spending_all(coins, COIN_SATS, FIRST_HEIGHT);
        let default_bounds = bounds(256, 16 * 1_024);

        let slices = slices_of(&block, default_bounds);

        assert_eq!(inputs_held(&block, &slices), every_input(&block));
        assert!(slices.len() >= 14, "{} slices", slices.len());
    }

    /// The scripts everybody writes cost what their bytes say, as before: a check their bytes
    /// already stand for is not counted twice.
    #[test]
    fn neutral_a_check_that_the_bytes_of_an_input_stand_for_costs_nothing_more() {
        let one_check = coin_of_dense_checks(1);
        let signed_input = TransactionInput {
            previous_output: crate::test_support::unit::outpoint_of_byte(1).1,
            script_sig: vec![0x00; 107],
            sequence: 0,
            witness: Witness::default(),
        };

        let cost = super::cost_of_dense_checks(&signed_input, &one_check.script_pubkey, 1_000_000);

        assert_eq!(cost, 0);
    }
}
