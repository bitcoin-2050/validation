// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A set in shards against a plain map, over random histories: coins created, spent, undone,
//! forgotten, kept by age and moved between sets, their number crossing again and again the one at
//! which a set goes into its shards, inside one block too.

use std::collections::BTreeMap;

use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, TransactionChanges, UtxoStore,
};
use bitcoin2050_validation::prepared_set::{PreparedSet, script_heap_bytes_of};

const HISTORIES: u64 = 12;
const STEPS_PER_HISTORY: u32 = 400;
/// The largest block of a history: a third of what sends a set into its shards (3,584).
const LARGEST_BLOCK_COINS: u64 = 1_400;

struct Dice(u64);

impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound.max(1)
    }
}

type Coins = BTreeMap<OutPoint, Coin>;

fn random_coin(dice: &mut Dice, height: u32) -> (OutPoint, Coin) {
    let mut txid = [0_u8; 32];
    for chunk in txid.chunks_mut(8) {
        chunk.copy_from_slice(&dice.next().to_le_bytes());
    }
    let script_bytes = usize::try_from(dice.below(80)).unwrap();
    let coin = Coin {
        height,
        is_coinbase: false,
        amount_sats: dice.below(1_000_000),
        script_pubkey: vec![0x51; script_bytes].into(),
    };
    (
        OutPoint {
            txid,
            output_index: 0,
        },
        coin,
    )
}

/// A block of one transaction, spending some of `coins` and creating others.
fn random_block(dice: &mut Dice, coins: &Coins, height: u32) -> BlockChanges {
    let mut spent = Vec::new();
    let spend_one_in = 1 + dice.below(12);
    for outpoint in coins.keys() {
        if dice.below(spend_one_in * 3) == 0 {
            spent.push(*outpoint);
        }
    }
    let mut created = Vec::new();
    for _ in 0..dice.below(LARGEST_BLOCK_COINS) {
        let (outpoint, coin) = random_coin(dice, height);
        created.push(CoinCreation {
            outpoint,
            coin,
            rule: CreationRule::MustBeNew,
        });
    }
    BlockChanges {
        transactions: vec![TransactionChanges { spent, created }],
    }
}

fn apply_to_map(coins: &mut Coins, changes: &BlockChanges) {
    for transaction in &changes.transactions {
        for outpoint in &transaction.spent {
            coins.remove(outpoint).unwrap();
        }
        for creation in &transaction.created {
            coins.insert(creation.outpoint, creation.coin.clone());
        }
    }
}

/// The set holds what the map holds, and counts the heap of exactly those scripts.
fn check(set: &PreparedSet, coins: &Coins, step: u32) {
    let held: Coins = set
        .coins()
        .map(|(outpoint, coin)| (*outpoint, coin.clone()))
        .collect();
    assert_eq!(set.coin_count(), coins.len(), "count at step {step}");
    assert!(held == *coins, "coins at step {step}");
    for (outpoint, coin) in coins.iter().step_by(17) {
        assert_eq!(
            set.coin(outpoint).unwrap().as_ref(),
            Some(coin),
            "step {step}"
        );
    }
    // Each coin counted once as it is held: a drift would break the cache's bound.
    let script_bytes: u64 = set
        .coins()
        .map(|(_, coin)| script_heap_bytes_of(coin))
        .sum();
    assert_eq!(
        set.script_heap_bytes(),
        script_bytes,
        "script bytes at step {step}"
    );
    assert!(set.capacity() >= coins.len(), "room at step {step}");
}

/// One history on a set and the set its coins move into, as a cache keeps them.
fn play(seed: u64) {
    let mut dice = Dice(seed);
    let mut set = PreparedSet::new_in_shards();
    let mut kept = set.empty_with_same_salt_in_shards();
    let (mut set_coins, mut kept_coins) = (Coins::new(), Coins::new());
    for step in 0..STEPS_PER_HISTORY {
        match dice.below(12) {
            0..=5 => {
                let changes = random_block(&mut dice, &set_coins, step);
                let spent = set.apply_block(&changes).unwrap();
                if dice.below(3) == 0 {
                    set.undo_block(&changes, &spent).unwrap();
                } else {
                    apply_to_map(&mut set_coins, &changes);
                }
            }
            6 => {
                let youngest = step.saturating_sub(u32::try_from(dice.below(40)).unwrap());
                kept.keep_only(|coin| coin.height >= youngest);
                kept_coins.retain(|_, coin| coin.height >= youngest);
            }
            7 | 8 => {
                let emptied = set.empty_with_same_salt_in_shards();
                let moved = std::mem::replace(&mut set, emptied);
                let is_even = |coin: &Coin| coin.amount_sats.is_multiple_of(2);
                moved.move_matching_into(&mut kept, is_even);
                let moved_coins = std::mem::take(&mut set_coins);
                kept_coins.extend(moved_coins.into_iter().filter(|(_, coin)| is_even(coin)));
            }
            9 => {
                let chosen: Vec<OutPoint> = kept_coins.keys().step_by(5).copied().collect();
                for outpoint in chosen {
                    assert!(kept.move_coin_into(&outpoint, &mut set));
                    set_coins.insert(outpoint, kept_coins.remove(&outpoint).unwrap());
                }
            }
            10 => {
                let chosen: Vec<OutPoint> = set_coins.keys().step_by(3).copied().collect();
                for outpoint in chosen {
                    assert!(set.forget(&outpoint));
                    set_coins.remove(&outpoint);
                }
            }
            _ => {
                let other_salt = PreparedSet::new_in_shards();
                let moved = std::mem::replace(&mut kept, other_salt);
                moved.move_all_into(&mut kept);
            }
        }
        check(&set, &set_coins, step);
        check(&kept, &kept_coins, step);
    }
}

#[test]
fn derived_a_set_in_shards_follows_a_plain_map_over_random_histories() {
    for seed in 0..HISTORIES {
        play(seed);
    }
}
