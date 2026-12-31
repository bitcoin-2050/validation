// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What every set of coins must do (`UtxoStore`), asked of the prepared set, whole or in shards, and of the
//! simple one; and the comparison of two sets, which the other tests rely on.

use bitcoin2050_primitives::constants::MAX_SCRIPT_SIZE_BYTES;
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, ReferenceStore,
    TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::prepared_set::PreparedSet;

/// One fresh, empty set of each kind, by name.
fn every_set() -> Vec<(&'static str, Box<dyn UtxoStore>)> {
    vec![
        ("reference", Box::new(ReferenceStore::new())),
        ("prepared", Box::new(PreparedSet::new())),
        (
            "prepared, in shards",
            Box::new(PreparedSet::new_in_shards()),
        ),
    ]
}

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

fn transaction(spent: Vec<OutPoint>, created: Vec<CoinCreation>) -> TransactionChanges {
    TransactionChanges { spent, created }
}

fn block_of(transactions: Vec<TransactionChanges>) -> BlockChanges {
    BlockChanges { transactions }
}

/// Coins `(1, 0)` worth 5 000 and `(1, 1)` worth 7 000, at height 10.
fn funding_block() -> BlockChanges {
    block_of(vec![transaction(
        Vec::new(),
        vec![
            creation(outpoint(1, 0), coin(10, 5_000)),
            creation(outpoint(1, 1), coin(10, 7_000)),
        ],
    )])
}

#[test]
fn passing_a_created_coin_is_found_until_it_is_spent_on_every_set() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        assert_eq!(
            set.coin(&outpoint(1, 0)).unwrap(),
            Some(coin(10, 5_000)),
            "{name}"
        );

        set.apply_block(&block_of(vec![transaction(
            vec![outpoint(1, 0)],
            Vec::new(),
        )]))
        .unwrap();

        assert_eq!(set.coin(&outpoint(1, 0)).unwrap(), None, "{name}");
        assert_eq!(
            set.coin(&outpoint(1, 1)).unwrap(),
            Some(coin(10, 7_000)),
            "{name}"
        );
    }
}

#[test]
fn breaking_spending_a_missing_coin_is_refused_and_changes_nothing_on_every_set() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        let block = block_of(vec![
            transaction(
                vec![outpoint(1, 0)],
                vec![creation(outpoint(2, 0), coin(11, 4_000))],
            ),
            transaction(vec![outpoint(9, 0)], Vec::new()),
        ]);

        let refused = set.apply_block(&block);

        let expected = ApplyError::MissingCoin {
            outpoint: outpoint(9, 0),
            transaction_position: 1,
        };
        assert_eq!(refused, Err(expected), "{name}");
        assert_eq!(
            set.coin(&outpoint(1, 0)).unwrap(),
            Some(coin(10, 5_000)),
            "{name}"
        );
        assert_eq!(set.coin(&outpoint(2, 0)).unwrap(), None, "{name}");
        assert_eq!(set.coin_count(), 2, "{name}");
    }
}

#[test]
fn breaking_creating_an_unspent_outpoint_again_is_refused_on_every_set() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        let block = block_of(vec![transaction(
            Vec::new(),
            vec![creation(outpoint(1, 1), coin(12, 1))],
        )]);

        let refused = set.apply_block(&block);

        let expected = ApplyError::DuplicateCoin {
            outpoint: outpoint(1, 1),
            transaction_position: 0,
        };
        assert_eq!(refused, Err(expected), "{name}");
        assert_eq!(
            set.coin(&outpoint(1, 1)).unwrap(),
            Some(coin(10, 7_000)),
            "{name}"
        );
    }
}

/// Transaction 1 spends a present coin, then a missing one, after transaction 0 created a coin.
/// Everything is undone: the present coin is back, the created one gone.
#[test]
fn breaking_a_present_then_missing_input_leaves_every_set_unchanged() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        let block = block_of(vec![
            transaction(Vec::new(), vec![creation(outpoint(2, 0), coin(11, 1))]),
            transaction(vec![outpoint(1, 0), outpoint(9, 0)], Vec::new()),
        ]);

        let refused = set.apply_block(&block);

        let expected = ApplyError::MissingCoin {
            outpoint: outpoint(9, 0),
            transaction_position: 1,
        };
        assert_eq!(refused, Err(expected), "{name}");
        assert_eq!(
            set.coin(&outpoint(1, 0)).unwrap(),
            Some(coin(10, 5_000)),
            "{name}"
        );
        assert_eq!(set.coin(&outpoint(2, 0)).unwrap(), None, "{name}");
        assert_eq!(set.coin_count(), 2, "{name}");
    }
}

/// A transaction spends a coin, creates a new one, then one that exists. Its spend and its first
/// creation are undone.
#[test]
fn breaking_a_duplicate_second_creation_leaves_every_set_unchanged() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        let block = block_of(vec![transaction(
            vec![outpoint(1, 0)],
            vec![
                creation(outpoint(3, 0), coin(11, 1)),
                creation(outpoint(1, 1), coin(11, 2)),
            ],
        )]);

        let refused = set.apply_block(&block);

        let expected = ApplyError::DuplicateCoin {
            outpoint: outpoint(1, 1),
            transaction_position: 0,
        };
        assert_eq!(refused, Err(expected), "{name}");
        assert_eq!(
            set.coin(&outpoint(1, 0)).unwrap(),
            Some(coin(10, 5_000)),
            "{name}"
        );
        assert_eq!(
            set.coin(&outpoint(1, 1)).unwrap(),
            Some(coin(10, 7_000)),
            "{name}"
        );
        assert_eq!(set.coin(&outpoint(3, 0)).unwrap(), None, "{name}");
        assert_eq!(set.coin_count(), 2, "{name}");
    }
}

/// An output created by a transaction can be spent by a later one of the same block.
#[test]
fn neutral_an_output_created_and_spent_in_the_same_block_leaves_no_trace_on_every_set() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        let block = block_of(vec![
            transaction(
                vec![outpoint(1, 0)],
                vec![creation(outpoint(2, 0), coin(11, 4_000))],
            ),
            transaction(
                vec![outpoint(2, 0)],
                vec![creation(outpoint(3, 0), coin(11, 3_000))],
            ),
        ]);

        set.apply_block(&block).unwrap();

        assert_eq!(set.coin(&outpoint(2, 0)).unwrap(), None, "{name}");
        assert_eq!(
            set.coin(&outpoint(3, 0)).unwrap(),
            Some(coin(11, 3_000)),
            "{name}"
        );
        assert_eq!(set.coin_count(), 2, "{name}");
    }
}

/// Outputs that can never be spent never enter the set, and undoing their block finds nothing
/// missing.
#[test]
fn neutral_unspendable_outputs_never_enter_any_set() {
    for (name, mut set) in every_set() {
        let op_return = Coin {
            script_pubkey: vec![0x6a, 0x01, 0x02].into(),
            ..coin(10, 0)
        };
        let oversized = Coin {
            script_pubkey: vec![0x51; MAX_SCRIPT_SIZE_BYTES + 1].into(),
            ..coin(10, 1)
        };
        let block = block_of(vec![transaction(
            Vec::new(),
            vec![
                creation(outpoint(9, 0), op_return),
                creation(outpoint(9, 1), oversized),
                creation(outpoint(9, 2), coin(10, 5)),
            ],
        )]);

        let spent_coins = set.apply_block(&block).unwrap();

        assert_eq!(set.coin_count(), 1, "{name}");
        assert_eq!(
            set.coin(&outpoint(9, 2)).unwrap(),
            Some(coin(10, 5)),
            "{name}"
        );
        set.undo_block(&block, &spent_coins).unwrap();
        assert_eq!(set.coin_count(), 0, "{name}");
    }
}

/// The two BIP30 exceptions replaced unspent coinbase outputs; undoing them brings the
/// replaced coin back.
#[test]
fn inverse_undo_restores_every_set_even_after_a_replacement() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        let replacing = CoinCreation {
            outpoint: outpoint(1, 1),
            coin: coin(91_880, 50),
            rule: CreationRule::MayReplaceExisting,
        };
        let block = block_of(vec![
            transaction(Vec::new(), vec![replacing]),
            transaction(
                vec![outpoint(1, 0)],
                vec![creation(outpoint(4, 0), coin(91_880, 4_999))],
            ),
        ]);
        let spent_coins = set.apply_block(&block).unwrap();
        assert_eq!(
            set.coin(&outpoint(1, 1)).unwrap(),
            Some(coin(91_880, 50)),
            "{name}"
        );

        set.undo_block(&block, &spent_coins).unwrap();

        assert_eq!(
            set.coin(&outpoint(1, 0)).unwrap(),
            Some(coin(10, 5_000)),
            "{name}"
        );
        assert_eq!(
            set.coin(&outpoint(1, 1)).unwrap(),
            Some(coin(10, 7_000)),
            "{name}"
        );
        assert_eq!(set.coin(&outpoint(4, 0)).unwrap(), None, "{name}");
        assert_eq!(set.coin_count(), 2, "{name}");
    }
}

/// An undo whose spent coins do not match what the block spent is refused, and the set
/// stays as the block left it.
#[test]
fn breaking_an_undo_with_foreign_spent_coins_is_refused_and_changes_no_set() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        let block = block_of(vec![transaction(
            vec![outpoint(1, 0)],
            vec![creation(outpoint(5, 0), coin(11, 1_000))],
        )]);
        let mut spent_coins = set.apply_block(&block).unwrap();
        spent_coins.spent[0].0 = outpoint(7, 7);

        let refused = set.undo_block(&block, &spent_coins);

        let expected = ApplyError::UndoMismatch {
            outpoint: outpoint(1, 0),
        };
        assert_eq!(refused, Err(expected), "{name}");
        assert_eq!(
            set.coin(&outpoint(5, 0)).unwrap(),
            Some(coin(11, 1_000)),
            "{name}"
        );
        assert_eq!(set.coin(&outpoint(1, 0)).unwrap(), None, "{name}");
    }
}

/// An undo that puts back a coin already there is refused: the set would hold it twice.
#[test]
fn breaking_an_undo_restoring_a_coin_already_present_is_refused_on_every_set() {
    for (name, mut set) in every_set() {
        set.apply_block(&funding_block()).unwrap();
        let spender = block_of(vec![transaction(vec![outpoint(1, 0)], Vec::new())]);
        let spent_coins = set.apply_block(&spender).unwrap();
        set.undo_block(&spender, &spent_coins).unwrap();

        let refused = set.undo_block(&spender, &spent_coins);

        let expected = ApplyError::UndoMismatch {
            outpoint: outpoint(1, 0),
        };
        assert_eq!(refused, Err(expected), "{name}");
        assert_eq!(set.coin_count(), 2, "{name}");
    }
}

/// The count follows the blocks: created minus spent.
#[test]
fn derived_the_coin_count_is_created_minus_spent_on_every_set() {
    for (name, mut set) in every_set() {
        let mut expected_count = 0_usize;
        for transaction_number in 1..=20_u8 {
            let mut spent = Vec::new();
            if transaction_number > 1 {
                spent.push(outpoint(transaction_number - 1, 0));
                expected_count -= 1;
            }
            let height = u32::from(transaction_number);
            let created = vec![
                creation(outpoint(transaction_number, 0), coin(height, 9)),
                creation(outpoint(transaction_number, 1), coin(height, 8)),
            ];
            expected_count += created.len();

            set.apply_block(&block_of(vec![transaction(spent, created)]))
                .unwrap();

            assert_eq!(set.coin_count(), expected_count, "{name}");
        }
    }
}

/// The comparison of two sets tells apart a coin missing, a coin too many and a coin that differs,
/// and recognises the same set.
#[test]
fn derived_holds_the_same_coins_as_tells_apart_a_missing_an_extra_and_a_different_coin() {
    let coins = [
        (outpoint(1, 0), coin(10, 5_000)),
        (outpoint(1, 1), coin(10, 7_000)),
    ];
    let prepared = PreparedSet::holding(&coins).unwrap();
    let same = PreparedSet::holding(&coins).unwrap();
    let missing = PreparedSet::holding(&coins[..1]).unwrap();
    let extra_coin = (outpoint(2, 0), coin(11, 1));
    let extra = PreparedSet::holding(&[coins[0].clone(), coins[1].clone(), extra_coin]).unwrap();
    let different_amount = (outpoint(1, 1), coin(10, 7_001));
    let different = PreparedSet::holding(&[coins[0].clone(), different_amount]).unwrap();
    let elsewhere = (outpoint(3, 1), coin(10, 7_000));
    let moved = PreparedSet::holding(&[coins[0].clone(), elsewhere]).unwrap();

    assert!(prepared.holds_the_same_coins_as(&same).unwrap());
    assert!(!prepared.holds_the_same_coins_as(&missing).unwrap());
    assert!(!prepared.holds_the_same_coins_as(&extra).unwrap());
    assert!(!prepared.holds_the_same_coins_as(&different).unwrap());
    assert!(!prepared.holds_the_same_coins_as(&moved).unwrap());
}
