// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A block nobody validated, and an undo made with the data of another block: the prepared set gives
//! the answer of the simple one, and stays as it was.

use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, ReferenceStore,
    SpentCoins, TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::prepared_set::PreparedSet;

/// 21 million coins, in satoshis.
const MAX_MONEY_SATS: u64 = 21_000_000 * 100_000_000;

fn outpoint(transaction_number: u8, output_index: u32) -> OutPoint {
    OutPoint {
        txid: [transaction_number; 32],
        output_index,
    }
}

fn coin(height: u32, amount_sats: u64) -> Coin {
    Coin {
        height,
        is_coinbase: false,
        amount_sats,
        script_pubkey: vec![0x51].into(),
    }
}

fn creation(outpoint: OutPoint, coin: Coin) -> CoinCreation {
    CoinCreation {
        outpoint,
        coin,
        rule: CreationRule::MustBeNew,
    }
}

fn block(spent: Vec<OutPoint>, created: Vec<CoinCreation>) -> BlockChanges {
    BlockChanges {
        transactions: vec![TransactionChanges { spent, created }],
    }
}

/// Spends `(1, 0)`, and creates `(2, 0)`.
fn spending_block() -> BlockChanges {
    block(
        vec![outpoint(1, 0)],
        vec![creation(outpoint(2, 0), coin(11, 4_000))],
    )
}

/// One set of each kind after a block that created `(1, 0)`.
fn funded_sets() -> (PreparedSet, ReferenceStore) {
    let funding = block(vec![], vec![creation(outpoint(1, 0), coin(10, 5_000))]);
    let (mut prepared, mut reference) = (PreparedSet::new(), ReferenceStore::new());
    prepared.apply_block(&funding).unwrap();
    reference.apply_block(&funding).unwrap();
    (prepared, reference)
}

/// Undoes the spending block with the data `change` damaged: both sets refuse it at `expected`, then
/// take the right data.
fn assert_undo_refused_by_both(
    change: impl Fn(&mut BlockChanges, &mut SpentCoins),
    expected: OutPoint,
) {
    let (mut prepared, mut reference) = funded_sets();
    let block = spending_block();
    let spent_coins = prepared.apply_block(&block).unwrap();
    assert_eq!(reference.apply_block(&block).unwrap(), spent_coins);
    let (mut wrong_block, mut wrong_coins) = (block.clone(), spent_coins.clone());
    change(&mut wrong_block, &mut wrong_coins);

    let mismatch = Err(ApplyError::UndoMismatch { outpoint: expected });
    assert_eq!(reference.undo_block(&wrong_block, &wrong_coins), mismatch);
    assert_eq!(prepared.undo_block(&wrong_block, &wrong_coins), mismatch);
    assert!(prepared.holds_the_same_coins_as(&reference).unwrap());

    reference.undo_block(&block, &spent_coins).unwrap();
    prepared.undo_block(&block, &spent_coins).unwrap();
    assert_eq!(prepared.coin(&outpoint(1, 0)), Ok(Some(coin(10, 5_000))));
    assert!(prepared.holds_the_same_coins_as(&reference).unwrap());
}

#[test]
fn breaking_an_impossible_amount_is_refused_as_by_the_simple_set() {
    let (mut prepared, mut reference) = funded_sets();
    let too_much = block(
        vec![outpoint(1, 0)],
        vec![
            creation(outpoint(3, 0), coin(11, MAX_MONEY_SATS)),
            creation(outpoint(3, 1), coin(11, MAX_MONEY_SATS + 1)),
        ],
    );
    let refusal = Err(ApplyError::AmountAboveMaxMoney {
        outpoint: outpoint(3, 1),
        amount_sats: MAX_MONEY_SATS + 1,
    });
    assert_eq!(reference.apply_block(&too_much), refusal);
    assert_eq!(prepared.apply_block(&too_much), refusal);
    assert_eq!(prepared.coin_count(), 1);
    assert!(prepared.holds_the_same_coins_as(&reference).unwrap());
}

#[test]
fn breaking_an_undo_with_one_coin_too_many_is_refused() {
    let one_too_many = (outpoint(9, 9), coin(9, 9));
    assert_undo_refused_by_both(
        |_block, coins| coins.spent.insert(0, one_too_many.clone()),
        outpoint(9, 9),
    );
    assert_undo_refused_by_both(
        |_block, coins| coins.replaced.push(one_too_many.clone()),
        outpoint(9, 9),
    );
}

#[test]
fn breaking_an_undo_of_a_block_that_created_another_coin_is_refused() {
    assert_undo_refused_by_both(
        |block, _coins| block.transactions[0].created[0].coin.amount_sats += 1,
        outpoint(2, 0),
    );
}

#[test]
fn breaking_an_undo_with_a_coin_nobody_can_hold_is_refused() {
    assert_undo_refused_by_both(
        |_block, coins| coins.spent[0].1.amount_sats = MAX_MONEY_SATS + 1,
        outpoint(1, 0),
    );
}

/// An output replaced twice in one block comes back as it was before the block.
#[test]
fn inverse_an_output_replaced_twice_in_a_block_comes_back() {
    let (mut prepared, mut reference) = funded_sets();
    let replacing = |amount_sats| CoinCreation {
        rule: CreationRule::MayReplaceExisting,
        ..creation(outpoint(1, 0), coin(91_842, amount_sats))
    };
    let block = block(vec![], vec![replacing(1), replacing(2)]);
    let spent_coins = prepared.apply_block(&block).unwrap();
    assert_eq!(reference.apply_block(&block).unwrap(), spent_coins);
    assert_eq!(spent_coins.replaced.len(), 2);

    prepared.undo_block(&block, &spent_coins).unwrap();
    reference.undo_block(&block, &spent_coins).unwrap();
    assert_eq!(prepared.coin(&outpoint(1, 0)), Ok(Some(coin(10, 5_000))));
    assert!(prepared.holds_the_same_coins_as(&reference).unwrap());
}
