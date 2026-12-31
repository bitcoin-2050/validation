// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The prepared set against the simple one of `bitcoin2050-utxo-store`, operation by operation.

use std::hash::{BuildHasher, BuildHasherDefault};

use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, CoinCreation, CreationRule, OutPoint, ReferenceStore,
    TransactionChanges, UtxoStore,
};

use super::keys::{PreparedCoin, StoredHash};
use super::{KeyPreparer, PreparedSet, funding_changes};
use crate::check::CheckedBlock;
use crate::connect::OrderedSet;
use crate::test_support::unit::{FIRST_HEIGHT, coin_of, outpoint_of_byte};
use crate::test_support::{
    GeneratedChain, PlannedFault, check_generated_block, check_generated_block_preparing,
    generate_chain, store_holding,
};
use crate::verify::ConnectedBlock;

const COINS: usize = 48;

fn height_of(chain: &GeneratedChain, position: usize) -> u32 {
    chain.first_height + u32::try_from(position).unwrap()
}

fn prepared_block(chain: &GeneratedChain, position: usize, set: &PreparedSet) -> CheckedBlock {
    let preparer = set.key_preparer();
    check_generated_block_preparing(
        &chain.blocks[position],
        height_of(chain, position),
        Some(preparer),
    )
    .unwrap()
}

fn plain_block(chain: &GeneratedChain, position: usize) -> CheckedBlock {
    check_generated_block(&chain.blocks[position], height_of(chain, position)).unwrap()
}

fn one_creation(outpoint: OutPoint, rule: CreationRule) -> BlockChanges {
    BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created: vec![CoinCreation {
                outpoint,
                coin: coin_of(FIRST_HEIGHT, false, 7),
                rule,
            }],
        }],
    }
}

/// Block by block, the prepared set spends the same coins as the simple set
/// and ends each block on the same set.
#[test]
fn passing_prepared_blocks_reach_the_reference_set_block_by_block() {
    let chain = generate_chain(50, COINS, 10, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let mut reference = chain.initial_store().unwrap();
    for position in 0..chain.blocks.len() {
        let mut block = prepared_block(&chain, position, &prepared);
        let reference_spent = reference
            .apply_block(plain_block(&chain, position).changes())
            .unwrap();

        let spent = prepared.connect_checked(&mut block).unwrap();

        assert_eq!(spent, reference_spent, "block {position}");
        assert!(
            prepared.holds_the_same_coins_as(&reference).unwrap(),
            "block {position}"
        );
    }
}

/// A missing coin is refused as the reference refuses it; the set and the block are
/// left as they were, new coins back in the block.
#[test]
fn breaking_a_missing_coin_is_refused_like_the_reference_and_changes_nothing() {
    let chain = generate_chain(51, COINS, 3, &[(2, PlannedFault::MissingCoin)]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let mut reference = chain.initial_store().unwrap();
    for position in 0..2 {
        prepared
            .connect_checked(&mut prepared_block(&chain, position, &prepared))
            .unwrap();
        reference
            .apply_block(plain_block(&chain, position).changes())
            .unwrap();
    }
    let before = prepared.clone();
    let mut faulty = prepared_block(&chain, 2, &prepared);

    let refused = prepared.connect_checked(&mut faulty);

    let reference_refusal = reference.apply_block(plain_block(&chain, 2).changes());
    assert!(matches!(refused, Err(ApplyError::MissingCoin { .. })));
    assert_eq!(refused, reference_refusal);
    assert!(prepared.holds_the_same_coins_as(&before).unwrap());
    assert_eq!(faulty.changes(), plain_block(&chain, 2).changes());
}

#[test]
fn breaking_a_creation_over_an_unspent_coin_is_refused_like_the_reference() {
    let (outpoint, _) = outpoint_of_byte(0x51);
    let first = one_creation(outpoint, CreationRule::MustBeNew);
    let mut prepared = PreparedSet::new();
    let mut reference = ReferenceStore::new();
    prepared.apply_block(&first).unwrap();
    reference.apply_block(&first).unwrap();

    let expected = Err(ApplyError::DuplicateCoin {
        outpoint,
        transaction_position: 0,
    });
    assert_eq!(prepared.apply_block(&first), expected);
    assert_eq!(reference.apply_block(&first), expected);
    assert_eq!(prepared.coin_count(), 1);
}

#[test]
fn breaking_undoing_a_block_that_was_not_connected_is_refused_like_the_reference() {
    let chain = generate_chain(52, COINS, 2, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let mut reference = chain.initial_store().unwrap();
    let block = plain_block(&chain, 1);
    let before = prepared.clone();

    let refused = prepared.undo_block(
        block.changes(),
        &bitcoin2050_utxo_store::SpentCoins::default(),
    );

    let reference_refusal = reference.undo_block(
        block.changes(),
        &bitcoin2050_utxo_store::SpentCoins::default(),
    );
    assert!(matches!(refused, Err(ApplyError::UndoMismatch { .. })));
    assert_eq!(refused, reference_refusal);
    assert!(prepared.holds_the_same_coins_as(&before).unwrap());
}

/// Keys prepared under another salt are not used: the set hashes them itself and
/// reaches the same set. A clone shares its salt, so its prepared keys serve.
fn three_coins() -> Vec<(OutPoint, bitcoin2050_utxo_store::Coin)> {
    (1_u8..=3)
        .map(|byte| {
            (
                outpoint_of_byte(byte).0,
                coin_of(FIRST_HEIGHT, false, u64::from(byte) * 1_000),
            )
        })
        .collect()
}

#[test]
fn passing_coins_lists_every_coin_of_the_set_once() {
    let coins = three_coins();
    let set = PreparedSet::holding(&coins).unwrap();

    let mut listed: Vec<(OutPoint, bitcoin2050_utxo_store::Coin)> = set
        .coins()
        .map(|(outpoint, coin)| (*outpoint, coin.clone()))
        .collect();
    listed.sort_by_key(|(_, coin)| coin.amount_sats);

    assert_eq!(listed, coins);
}

#[test]
fn passing_the_set_holds_its_coins_and_no_other() {
    let coins = three_coins();
    let set = PreparedSet::holding(&coins).unwrap();

    for (outpoint, _) in &coins {
        assert!(set.holds(outpoint));
    }
    assert!(!set.holds(&outpoint_of_byte(200).0));
}

#[test]
fn inverse_a_spent_coin_is_no_longer_held() {
    let (outpoint, _) = outpoint_of_byte(9);
    let mut set = PreparedSet::holding(&[(outpoint, coin_of(FIRST_HEIGHT, false, 5_000))]).unwrap();

    set.apply_block(&BlockChanges {
        transactions: vec![TransactionChanges {
            spent: vec![outpoint],
            created: Vec::new(),
        }],
    })
    .unwrap();

    assert!(!set.holds(&outpoint));
}

#[test]
fn inverse_a_forgotten_coin_is_no_longer_held_and_the_others_stay() {
    let coins = three_coins();
    let mut set = PreparedSet::holding(&coins).unwrap();
    let (forgotten, _) = &coins[0];

    let was_held = set.forget(forgotten);
    let was_held_again = set.forget(forgotten);

    assert!(was_held);
    assert!(!was_held_again);
    assert!(!set.holds(forgotten));
    assert_eq!(set.coins().count(), coins.len() - 1);
}

#[test]
fn passing_a_moved_coin_leaves_one_set_for_the_other() {
    let coins = three_coins();
    let mut source = PreparedSet::holding(&coins).unwrap();
    let mut destination = source.empty_with_same_salt();
    let (moved, moved_coin) = &coins[1];

    let was_moved = source.move_coin_into(moved, &mut destination);

    assert!(was_moved);
    assert!(!source.holds(moved));
    assert_eq!(destination.coin(moved), Ok(Some(moved_coin.clone())));
    assert_eq!(source.coins().count(), coins.len() - 1);
    assert_eq!(destination.coins().count(), 1);
}

#[test]
fn neutral_moving_a_coin_the_set_lacks_changes_neither_set() {
    let coins = three_coins();
    let mut source = PreparedSet::holding(&coins).unwrap();
    let mut destination = source.empty_with_same_salt();
    let source_before = source.clone();

    let was_moved = source.move_coin_into(&outpoint_of_byte(200).0, &mut destination);

    assert!(!was_moved);
    assert_eq!(source.holds_the_same_coins_as(&source_before), Ok(true));
    assert_eq!(destination.coins().count(), 0);
}

#[test]
fn inverse_coins_moved_out_and_back_give_the_same_set() {
    let coins = three_coins();
    let original = PreparedSet::holding(&coins).unwrap();
    let mut source = original.clone();
    let mut aside = source.empty_with_same_salt();
    for (outpoint, _) in &coins {
        source.move_coin_into(outpoint, &mut aside);
    }

    aside.move_all_into(&mut source);

    assert_eq!(source.holds_the_same_coins_as(&original), Ok(true));
}

/// Across two salts, the moved coins are hashed again: the destination finds them
/// under its own salt.
#[test]
fn derived_coins_moved_to_a_set_of_another_salt_are_found_there() {
    let coins = three_coins();
    let source = PreparedSet::holding(&coins).unwrap();
    let mut destination = PreparedSet::new();

    source.move_all_into(&mut destination);

    for (outpoint, coin) in &coins {
        assert_eq!(destination.coin(outpoint), Ok(Some(coin.clone())));
    }
    assert_eq!(destination.coins().count(), coins.len());
}

/// A set in shards holds, finds, moves and forgets coins as a set in one table does,
/// and the coins moved into it and back out give the same set.
#[test]
fn neutral_a_set_in_shards_holds_the_same_coins_as_one_table() {
    let coins = three_coins();
    let original = PreparedSet::holding(&coins).unwrap();
    let mut in_shards = original.empty_with_same_salt_in_shards();

    original.clone().move_all_into(&mut in_shards);
    let mut back = in_shards.empty_with_same_salt();
    let (forgotten, _) = &coins[0];
    assert!(in_shards.forget(forgotten));
    assert!(!in_shards.holds(forgotten));
    in_shards.move_all_into(&mut back);
    let (outpoint, coin) = &coins[0];
    back.apply_block(&funding_changes(&[(*outpoint, coin.clone())]))
        .unwrap();

    assert!(original.empty_with_same_salt_in_shards().is_in_shards());
    assert!(!back.is_in_shards());
    assert_eq!(back.holds_the_same_coins_as(&original), Ok(true));
}

/// Moving only the coins a predicate accepts puts exactly those in the destination, which makes
/// room for them alone, and drops the others.
#[test]
fn derived_moving_the_matching_coins_moves_exactly_them() {
    let coins = three_coins();
    let source = PreparedSet::holding(&coins).unwrap();
    let mut destination = source.empty_with_same_salt_in_shards();
    let first_amount_kept = 2_000;

    source.move_matching_into(&mut destination, |coin| {
        coin.amount_sats >= first_amount_kept
    });

    let mut moved: Vec<u64> = destination
        .coins()
        .map(|(_, coin)| coin.amount_sats)
        .collect();
    moved.sort_unstable();
    assert_eq!(moved, [2_000, 3_000]);
    assert!(destination.capacity() >= 2);
    let (dropped, _) = &coins[0];
    assert!(!destination.holds(dropped));
}

/// Coins enough to fill each of the 256 tables of a set in shards with several.
const COINS_ACROSS_SHARDS: u32 = 4_000;

/// `COINS_ACROSS_SHARDS` coins of distinct outpoints, their amounts their positions.
fn coins_across_shards() -> Vec<(OutPoint, bitcoin2050_utxo_store::Coin)> {
    let mut coins = Vec::new();
    for position in 0..COINS_ACROSS_SHARDS {
        let mut txid = [0_u8; 32];
        let (position_bytes, _) = txid.split_at_mut(4);
        position_bytes.copy_from_slice(&position.to_le_bytes());
        let outpoint = OutPoint {
            txid,
            output_index: 0,
        };
        coins.push((outpoint, coin_of(FIRST_HEIGHT, false, u64::from(position))));
    }
    coins
}

/// The coins in a set in shards.
fn set_in_shards_of(coins: &[(OutPoint, bitcoin2050_utxo_store::Coin)]) -> PreparedSet {
    let source = PreparedSet::holding(coins).unwrap();
    let mut in_shards = source.empty_with_same_salt_in_shards();
    source.move_all_into(&mut in_shards);
    in_shards
}

/// Between two sets in shards under one salt, every coin moves, table by table, with
/// the heap its script takes.
#[test]
fn passing_a_set_in_shards_moved_into_another_keeps_every_coin_and_its_scripts() {
    let coins = coins_across_shards();
    let source = set_in_shards_of(&coins);
    let script_heap_bytes = source.script_heap_bytes();
    let mut destination = source.empty_with_same_salt_in_shards();

    source.move_all_into(&mut destination);

    assert!(destination.is_in_shards());
    assert_eq!(destination.coins().count(), coins.len());
    assert_eq!(destination.script_heap_bytes(), script_heap_bytes);
    for (outpoint, coin) in &coins {
        assert_eq!(destination.coin(outpoint), Ok(Some(coin.clone())));
    }
}

/// A coin the predicate refuses never reaches the destination, table by table too.
#[test]
fn breaking_coins_a_predicate_refuses_stay_out_of_a_set_in_shards() {
    let coins = coins_across_shards();
    let source = set_in_shards_of(&coins);
    let mut destination = source.empty_with_same_salt_in_shards();
    let first_amount_moved = u64::from(COINS_ACROSS_SHARDS / 2);

    source.move_matching_into(&mut destination, |coin| {
        coin.amount_sats >= first_amount_moved
    });

    for (outpoint, coin) in &coins {
        let is_moved = coin.amount_sats >= first_amount_moved;
        assert_eq!(destination.holds(outpoint), is_moved, "{coin:?}");
    }
}

/// Moved table by table between sets in shards, or through one table, the coins end
/// the same.
#[test]
fn neutral_a_move_between_sets_in_shards_ends_as_a_move_through_one_table() {
    let coins = coins_across_shards();
    let through_one_table = PreparedSet::holding(&coins).unwrap();
    let mut table_by_table = set_in_shards_of(&coins).empty_with_same_salt_in_shards();

    set_in_shards_of(&coins).move_all_into(&mut table_by_table);

    assert_eq!(
        table_by_table.holds_the_same_coins_as(&through_one_table),
        Ok(true)
    );
}

/// Coins moved table by table into a set in shards, then back into a new one, give
/// the set they came from.
#[test]
fn inverse_coins_moved_table_by_table_and_back_give_the_same_set() {
    let coins = coins_across_shards();
    let original = PreparedSet::holding(&coins).unwrap();
    let source = set_in_shards_of(&coins);
    let mut aside = source.empty_with_same_salt_in_shards();
    source.move_all_into(&mut aside);
    let mut back = aside.empty_with_same_salt_in_shards();

    aside.move_all_into(&mut back);

    assert_eq!(back.holds_the_same_coins_as(&original), Ok(true));
}

/// Each table of the destination makes room for the coins of the source's table at
/// its place only: the destination ends with no more room than the coins it holds
/// call for, the source's tables gone.
#[test]
fn derived_a_set_in_shards_moved_table_by_table_holds_room_for_its_coins_only() {
    let coins = coins_across_shards();
    let source = set_in_shards_of(&coins);
    let source_capacity = source.capacity();
    let mut destination = source.empty_with_same_salt_in_shards();

    source.move_all_into(&mut destination);

    assert!(destination.capacity() >= coins.len());
    assert!(destination.capacity() <= source_capacity);
}

#[test]
fn inverse_coins_listed_from_a_set_rebuild_the_same_set() {
    let set = PreparedSet::holding(&three_coins()).unwrap();
    let listed: Vec<(OutPoint, bitcoin2050_utxo_store::Coin)> = set
        .coins()
        .map(|(outpoint, coin)| (*outpoint, coin.clone()))
        .collect();

    let rebuilt = PreparedSet::holding(&listed).unwrap();

    assert_eq!(rebuilt.holds_the_same_coins_as(&set), Ok(true));
}

#[test]
fn neutral_set_with_reserved_capacity_starts_empty_and_holds_like_a_new_one() {
    let mut reserved = PreparedSet::with_capacity(1_024);
    let mut fresh = PreparedSet::new();

    assert_eq!(reserved.coins().count(), 0);
    for set in [&mut reserved, &mut fresh] {
        set.apply_block(&one_creation(
            outpoint_of_byte(9).0,
            CreationRule::MustBeNew,
        ))
        .unwrap();
    }
    assert_eq!(reserved.holds_the_same_coins_as(&fresh), Ok(true));
}

#[test]
fn neutral_keys_of_another_salt_are_recomputed_and_a_clone_shares_the_salt() {
    let chain = generate_chain(53, COINS, 4, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let mut clone = prepared.clone();
    let stranger = KeyPreparer::new();
    for position in 0..chain.blocks.len() {
        let height = height_of(&chain, position);
        let mut foreign =
            check_generated_block_preparing(&chain.blocks[position], height, Some(&stranger))
                .unwrap();
        let mut own = prepared_block(&chain, position, &clone);
        prepared.connect_checked(&mut foreign).unwrap();
        clone.connect_checked(&mut own).unwrap();
    }
    assert!(prepared.holds_the_same_coins_as(&clone).unwrap());
    assert_eq!(
        clone.key_preparer().key_hash(&outpoint_of_byte(1).0),
        prepared.key_preparer().key_hash(&outpoint_of_byte(1).0)
    );
}

/// Connecting blocks, then disconnecting them newest first, gives back the initial
/// set; so does the contract path, including a BIP30-style replacement.
#[test]
fn inverse_disconnecting_what_was_connected_restores_the_set() {
    let chain = generate_chain(54, COINS, 6, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let initial = prepared.clone();
    let mut connected = Vec::new();
    for position in 0..chain.blocks.len() {
        let mut block = prepared_block(&chain, position, &prepared);
        let spent = prepared.connect_checked(&mut block).unwrap();
        connected.push(ConnectedBlock::new(block, spent).unwrap());
    }
    for block in connected.iter().rev() {
        prepared.disconnect_connected(block).unwrap();
    }
    assert!(prepared.holds_the_same_coins_as(&initial).unwrap());

    let (outpoint, _) = outpoint_of_byte(0x52);
    let mut replacing = one_creation(outpoint, CreationRule::MayReplaceExisting);
    replacing.transactions[0].created[0].coin.amount_sats = 9;
    prepared
        .apply_block(&one_creation(outpoint, CreationRule::MustBeNew))
        .unwrap();
    let after_first = prepared.clone();
    let spent = prepared.apply_block(&replacing).unwrap();
    assert_eq!(spent.replaced.len(), 1);
    prepared.undo_block(&replacing, &spent).unwrap();
    assert!(prepared.holds_the_same_coins_as(&after_first).unwrap());
}

/// The table hashes a key with the hash it carries, and nothing else: two keys land in the same
/// place only if their hashes do.
#[test]
fn derived_the_coin_table_hashes_each_key_with_its_keyed_hash() {
    let preparer = KeyPreparer::new();
    let table_hasher = BuildHasherDefault::<StoredHash>::default();
    for byte in 0..=u8::MAX {
        let (outpoint, _) = outpoint_of_byte(byte);
        let key = preparer.keyed(&outpoint);

        let table_hash = table_hasher.hash_one(key);

        assert_eq!(table_hash, key.hash, "outpoint of byte {byte}");
        assert_eq!(table_hash, preparer.key_hash(&outpoint));
    }
}

/// The outputs of one transaction, whose outpoints differ only by their index, get distinct
/// hashes: a transaction of many outputs does not pile them up in one bucket.
#[test]
fn neutral_outpoints_of_one_txid_spread_over_distinct_hashes() {
    const OUTPUT_COUNT: u32 = 4_096;
    let preparer = KeyPreparer::new();
    let mut hashes = std::collections::HashSet::new();
    for output_index in 0..OUTPUT_COUNT {
        let outpoint = OutPoint {
            txid: [0x5a; 32],
            output_index,
        };
        hashes.insert(preparer.key_hash(&outpoint));
    }

    assert_eq!(hashes.len(), usize::try_from(OUTPUT_COUNT).unwrap());
}

/// The salt is per set: the same outpoint hashes differently under two sets, so a
/// hash learnt from one node tells nothing of another.
#[test]
fn derived_two_sets_hash_the_same_outpoint_differently() {
    let (outpoint, _) = outpoint_of_byte(0x53);
    let first = PreparedSet::new();
    let second = PreparedSet::new();

    assert_ne!(
        first.key_preparer().key_hash(&outpoint),
        second.key_preparer().key_hash(&outpoint)
    );
    assert_eq!(
        first.key_preparer().key_hash(&outpoint),
        first.key_preparer().key_hash(&outpoint)
    );
}

/// Connects `block`, disconnects it, then connects again the copy of the checked block
/// that its connected form keeps (what an undo record hands back to a reorganisation
/// that returns to its first branch).
fn connect_disconnect_and_connect_again<Set: OrderedSet>(set: &mut Set, mut block: CheckedBlock) {
    let spent = set.connect_checked(&mut block).unwrap();
    let connected = ConnectedBlock::new(block, spent).unwrap();
    set.disconnect_connected(&connected).unwrap();
    let mut again = connected.checked().clone();
    set.connect_checked(&mut again).unwrap();
}

/// A block connected, disconnected, then connected again leaves every set with the true coins of
/// the block.
#[test]
fn inverse_a_block_disconnected_then_connected_again_restores_its_coins_on_every_set() {
    let chain = generate_chain(54, COINS, 1, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let mut reference = chain.initial_store().unwrap();

    let prepared_block_zero = prepared_block(&chain, 0, &prepared);
    connect_disconnect_and_connect_again(&mut prepared, prepared_block_zero);
    connect_disconnect_and_connect_again(&mut reference, plain_block(&chain, 0));

    assert!(prepared.holds_the_same_coins_as(&reference).unwrap());
    for transaction in &plain_block(&chain, 0).changes().transactions {
        for creation in &transaction.created {
            let expected = Some(creation.coin.clone());
            assert_eq!(prepared.coin(&creation.outpoint).unwrap(), expected);
            assert_eq!(reference.coin(&creation.outpoint).unwrap(), expected);
        }
    }
}

/// Whatever set a block was connected to, its changes keep showing the coins it created, never an
/// emptied place.
#[test]
fn derived_a_connected_blocks_changes_never_show_coins_it_does_not_hold() {
    let chain = generate_chain(55, COINS, 3, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    for position in 0..chain.blocks.len() {
        let mut block = prepared_block(&chain, position, &prepared);

        prepared.connect_checked(&mut block).unwrap();

        let fresh = plain_block(&chain, position);
        assert_eq!(block.changes(), fresh.changes(), "block {position}");
    }
}

fn creation_of(outpoint: OutPoint, amount_sats: u64) -> CoinCreation {
    CoinCreation {
        outpoint,
        coin: coin_of(FIRST_HEIGHT, false, amount_sats),
        rule: CreationRule::MustBeNew,
    }
}

/// A prepared set and a simple set both holding the coins of `outpoints`.
fn both_sets_holding(outpoints: &[OutPoint]) -> (PreparedSet, ReferenceStore) {
    let coins: Vec<_> = outpoints
        .iter()
        .map(|outpoint| (*outpoint, coin_of(FIRST_HEIGHT - 10, false, 5)))
        .collect();
    let prepared = PreparedSet::holding(&coins).unwrap();
    let reference = store_holding(&coins).unwrap();
    (prepared, reference)
}

/// Connects `changes` with keys and coins prepared for them under the set's salt, the
/// pipeline's path, and returns the result with the keys as the connection left them.
fn connect_with_prepared_keys(
    set: &mut PreparedSet,
    changes: &BlockChanges,
) -> Result<bitcoin2050_utxo_store::SpentCoins, ApplyError> {
    let mut keys = set.key_preparer().prepare(changes);
    set.connect_prepared(changes, Some(&mut keys))
}

/// Transaction 1 spends a present coin then a missing one, after transaction 0 created a coin:
/// everything is undone.
#[test]
fn breaking_a_present_then_missing_input_leaves_the_prepared_set_unchanged() {
    let (present, _) = outpoint_of_byte(0x66);
    let (missing, _) = outpoint_of_byte(0x65);
    let (created, _) = outpoint_of_byte(0x64);
    let (mut prepared, mut reference) = both_sets_holding(&[present]);
    let before = prepared.clone();
    let changes = BlockChanges {
        transactions: vec![
            TransactionChanges {
                spent: Vec::new(),
                created: vec![creation_of(created, 1)],
            },
            TransactionChanges {
                spent: vec![present, missing],
                created: Vec::new(),
            },
        ],
    };

    let refused = connect_with_prepared_keys(&mut prepared, &changes);

    let expected = Err(ApplyError::MissingCoin {
        outpoint: missing,
        transaction_position: 1,
    });
    assert_eq!(refused, expected);
    assert_eq!(reference.apply_block(&changes), expected);
    assert!(prepared.holds_the_same_coins_as(&before).unwrap());
    assert!(prepared.holds_the_same_coins_as(&reference).unwrap());
}

/// A transaction spends a coin, creates a new one, then one that exists: its spend and its first
/// creation are undone.
#[test]
fn breaking_a_duplicate_second_creation_leaves_the_prepared_set_unchanged() {
    let (spent, _) = outpoint_of_byte(0x77);
    let (existing, _) = outpoint_of_byte(0x78);
    let (fresh, _) = outpoint_of_byte(0x79);
    let (mut prepared, mut reference) = both_sets_holding(&[spent, existing]);
    let before = prepared.clone();
    let changes = BlockChanges {
        transactions: vec![
            TransactionChanges {
                spent: Vec::new(),
                created: vec![creation_of(outpoint_of_byte(0x7a).0, 3)],
            },
            TransactionChanges {
                spent: vec![spent],
                created: vec![creation_of(fresh, 1), creation_of(existing, 2)],
            },
        ],
    };

    let refused = connect_with_prepared_keys(&mut prepared, &changes);

    let expected = Err(ApplyError::DuplicateCoin {
        outpoint: existing,
        transaction_position: 1,
    });
    assert_eq!(refused, expected);
    assert_eq!(reference.apply_block(&changes), expected);
    assert!(prepared.holds_the_same_coins_as(&before).unwrap());
    assert!(prepared.holds_the_same_coins_as(&reference).unwrap());
}

/// A coin unspent before the block may not be created again in it (BIP30), even once the block has
/// spent it: found whichever set the block's keys were prepared for.
#[test]
fn breaking_a_coin_spent_then_created_again_is_found_with_the_keys_of_another_set() {
    let (existing, _) = outpoint_of_byte(0x7b);
    let (prepared, _) = both_sets_holding(&[existing]);
    let changes = BlockChanges {
        transactions: vec![
            TransactionChanges {
                spent: vec![existing],
                created: Vec::new(),
            },
            TransactionChanges {
                spent: Vec::new(),
                created: vec![creation_of(existing, 1)],
            },
        ],
    };
    let expected = Err(ApplyError::DuplicateCoin {
        outpoint: existing,
        transaction_position: 1,
    });

    for preparer in [prepared.key_preparer().clone(), KeyPreparer::new()] {
        let keys = preparer.prepare(&changes);

        let refused = prepared.refuse_coins_already_unspent(&changes, Some(&keys));

        assert_eq!(refused, expected);
    }
}

/// A disconnection that finds its first spent coin wrong only at the end, after undoing every
/// later change, puts all of them back.
#[test]
fn breaking_a_disconnect_failing_halfway_leaves_the_prepared_set_unchanged() {
    let chain = generate_chain(56, COINS, 1, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let mut reference = chain.initial_store().unwrap();
    let mut block = prepared_block(&chain, 0, &prepared);
    let mut spent_coins = prepared.connect_checked(&mut block).unwrap();
    reference.apply_block(block.changes()).unwrap();
    let connected = prepared.clone();
    assert!(
        spent_coins.spent.len() >= 2,
        "the block spends several coins"
    );
    let first_spent_outpoint = spent_coins.spent[0].0;
    spent_coins.spent[0].0 = outpoint_of_byte(0x7f).0;

    let refused =
        prepared.disconnect_prepared(block.changes(), &spent_coins, block.prepared_keys());

    let expected = Err(ApplyError::UndoMismatch {
        outpoint: first_spent_outpoint,
    });
    assert_eq!(refused, expected);
    assert_eq!(
        reference.undo_block(block.changes(), &spent_coins),
        expected
    );
    assert!(prepared.holds_the_same_coins_as(&connected).unwrap());
    assert!(prepared.holds_the_same_coins_as(&reference).unwrap());
}

/// Keys prepared under the set's salt but for another block are never used: the connection is an
/// internal fault, and the set unchanged.
#[test]
fn breaking_keys_prepared_for_another_block_are_never_used() {
    let chain = generate_chain(81, COINS, 2, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let before = prepared.clone();
    let block_zero = plain_block(&chain, 0);
    let block_one = prepared_block(&chain, 1, &prepared);
    let mut keys_of_block_one = block_one.prepared_keys().unwrap().clone();

    let refused = prepared.connect_prepared(block_zero.changes(), Some(&mut keys_of_block_one));

    assert!(
        matches!(refused, Err(ApplyError::Storage { ref description }) if description.contains("not the block's")),
        "{refused:?}"
    );
    assert!(prepared.holds_the_same_coins_as(&before).unwrap());
}

/// Keys that stop short of their block are an internal fault, never a half-connected set nor a
/// silent fallback.
#[test]
fn breaking_prepared_keys_shorter_than_their_block_are_an_internal_error() {
    let chain = generate_chain(57, COINS, 1, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let before = prepared.clone();
    let block = plain_block(&chain, 0);
    let mut keys = prepared.key_preparer().prepare(block.changes());
    keys.creations.pop();

    let refused = prepared.connect_prepared(block.changes(), Some(&mut keys));

    assert!(
        matches!(refused, Err(ApplyError::Storage { ref description }) if description.contains("not the block's")),
        "{refused:?}"
    );
    assert!(prepared.holds_the_same_coins_as(&before).unwrap());
}

/// A prepared connection moves the prepared coins and hashes nothing more: every coin
/// built by the check stage has been taken, and the set equals the reference.
#[test]
fn derived_a_prepared_connection_takes_every_prepared_coin() {
    let chain = generate_chain(58, COINS, 3, &[]);
    let mut prepared = chain.initial_prepared_set().unwrap();
    let mut reference = chain.initial_store().unwrap();
    for position in 0..chain.blocks.len() {
        let mut block = prepared_block(&chain, position, &prepared);

        prepared.connect_checked(&mut block).unwrap();

        reference.apply_block(block.changes()).unwrap();
        let keys = block.prepared_keys().unwrap();
        for creation in &keys.creations {
            assert!(
                matches!(creation.coin, PreparedCoin::Taken),
                "block {position}"
            );
        }
        assert!(prepared.holds_the_same_coins_as(&reference).unwrap());
    }
}

/// On chains with any fault, connecting through the prepared set and through the
/// simple set gives the same result block after block, until the first refusal.
#[test]
fn derived_prepared_and_reference_agree_on_100_seeded_chains_with_faults() {
    for seed in 0..100_u64 {
        let kind = PlannedFault::ALL[usize::try_from(seed).unwrap() % PlannedFault::ALL.len()];
        let chain = generate_chain(
            seed,
            COINS,
            6,
            &[(usize::try_from(seed % 6).unwrap(), kind)],
        );
        let mut prepared = chain.initial_prepared_set().unwrap();
        let mut reference = chain.initial_store().unwrap();
        for position in 0..chain.blocks.len() {
            let height = height_of(&chain, position);
            let Ok(plain) = check_generated_block(&chain.blocks[position], height) else {
                break;
            };
            let mut block = prepared_block(&chain, position, &prepared);
            let result = prepared.connect_checked(&mut block);
            assert_eq!(
                result,
                reference.apply_block(plain.changes()),
                "seed {seed}, block {position}"
            );
            assert!(
                prepared.holds_the_same_coins_as(&reference).unwrap(),
                "seed {seed}"
            );
            if result.is_err() {
                break;
            }
        }
    }
}

/// The coins a block spends and does not create itself are the same whether the check
/// stage prepared them or the set works them out, under its own salt or another's.
#[test]
fn derived_the_spends_from_before_are_the_same_prepared_or_not() {
    let chain = generate_chain(12, COINS, 6, &[]);
    let set = chain.initial_prepared_set().unwrap();
    let other_salt = PreparedSet::new();
    for position in 0..chain.blocks.len() {
        let block = prepared_block(&chain, position, &set);
        let changes = block.changes();
        let mut created = std::collections::HashSet::new();
        let mut spent = Vec::new();
        for transaction in &changes.transactions {
            spent.extend(transaction.spent.iter().copied());
            created.extend(transaction.created.iter().map(|new| new.outpoint));
        }
        spent.retain(|outpoint| !created.contains(outpoint));

        let prepared = set.spends_from_before(changes, block.prepared_keys());
        let worked_out = set.spends_from_before(changes, None);
        let under_another = other_salt.spends_from_before(changes, block.prepared_keys());

        assert_eq!(prepared.len(), spent.len());
        assert_eq!(prepared.into_outpoints(), spent);
        assert_eq!(worked_out.into_outpoints(), spent);
        assert_eq!(under_another.into_outpoints(), spent);
    }
}

/// A coin spent twice by one block, or an outpoint asked twice, is looked up once.
#[test]
fn breaking_an_outpoint_given_twice_is_kept_once() {
    let set = PreparedSet::new();
    let (first, _) = outpoint_of_byte(1);
    let (second, _) = outpoint_of_byte(2);
    let changes = BlockChanges {
        transactions: vec![TransactionChanges {
            spent: vec![first, second, first],
            created: Vec::new(),
        }],
    };

    let spends = set.spends_from_before(&changes, None);
    let prepared = set.key_preparer().prepare(&changes);
    let spends_prepared = set.spends_from_before(&changes, Some(&prepared));
    let asked = set.keyed([&second, &first, &second].into_iter());

    assert_eq!(spends.into_outpoints(), [first, second]);
    assert_eq!(spends_prepared.into_outpoints(), [first, second]);
    assert_eq!(asked.into_outpoints(), [second, first]);
}

/// Outpoints keyed by one set are looked up in a set of another salt as in its own: held,
/// moved, or lacked.
#[test]
fn inverse_outpoints_keyed_elsewhere_find_the_same_coins() {
    let coins: Vec<_> = (0..40)
        .map(|byte| (outpoint_of_byte(byte).0, coin_of(1, false, 50)))
        .collect();
    let held = PreparedSet::holding(&coins[..20]).unwrap();
    let mut moved_from = PreparedSet::holding(&coins[20..30]).unwrap();
    let mut destination = PreparedSet::new_in_shards();
    let every_outpoint = || coins.iter().map(|(outpoint, _)| outpoint);
    let mut asked = PreparedSet::new().keyed(every_outpoint());

    held.leave_those_lacked(&mut asked);
    let moved = moved_from.move_coins_into(&mut asked, &mut destination);

    let outpoints: Vec<OutPoint> = every_outpoint().copied().collect();
    assert_eq!(moved, outpoints[20..30]);
    assert_eq!(asked.into_outpoints(), outpoints[30..]);
    assert_eq!((moved_from.coin_count(), destination.coin_count()), (0, 10));
    assert!(destination.holds(&outpoints[25]));
}

/// Copies are given of the coins held alone, whichever set keyed the outpoints, and the set keeps its own.
#[test]
fn passing_copies_are_those_of_the_coins_held() {
    let coins: Vec<_> = (0..10)
        .map(|byte| (outpoint_of_byte(byte).0, coin_of(1, false, u64::from(byte))))
        .collect();
    let held = PreparedSet::holding(&coins[..4]).unwrap();
    let every_outpoint = || coins.iter().map(|(outpoint, _)| outpoint);
    for mut asked in [
        held.keyed(every_outpoint()),
        PreparedSet::new().keyed(every_outpoint()),
    ] {
        let copies = held.copies_of_those_held(&mut asked);

        let lacked: Vec<OutPoint> = every_outpoint().skip(4).copied().collect();
        assert_eq!(copies, coins[..4]);
        assert_eq!(asked.into_outpoints(), lacked);
        assert_eq!(held.coin_count(), 4);
    }
}

/// A coin read from a database enters once: a second copy would hide a spend.
#[test]
fn breaking_a_coin_taken_in_twice_is_an_internal_fault() {
    let mut set = PreparedSet::new();
    let (outpoint, _) = outpoint_of_byte(3);
    set.take_in(&outpoint, coin_of(1, false, 50)).unwrap();

    let refused = set.take_in(&outpoint, coin_of(1, false, 50));

    assert!(
        matches!(&refused, Err(ApplyError::Storage { description }) if description.contains("read again")),
        "{refused:?}"
    );
    assert_eq!(set.coin_count(), 1);
}

/// What a set tells of itself in a log: how many coins it holds, and never its salt.
#[test]
fn derived_the_text_of_a_set_gives_its_coin_count_alone() {
    let mut set = PreparedSet::new();
    set.apply_block(&funding_changes(&three_coins())).unwrap();

    assert_eq!(format!("{set:?}"), "PreparedSet { coin_count: 3, .. }");
}

/// A set in shards stays so when it is emptied under the same salt; the others are one table.
#[test]
fn neutral_an_emptied_set_keeps_its_salt_and_what_it_was_asked_to_be() {
    let coins = coins_across_shards();
    let sharded = set_in_shards_of(&coins);
    let same_salt = sharded.empty_with_same_salt();
    let same_salt_in_shards = sharded.empty_with_same_salt_in_shards();

    assert!(PreparedSet::new_in_shards().is_in_shards());
    assert!(!PreparedSet::new().is_in_shards());
    assert!(!same_salt.is_in_shards());
    assert!(same_salt_in_shards.is_in_shards());
    let (outpoint, _coin) = &coins[0];
    let own_hash = sharded.key_preparer().key_hash(outpoint);
    for emptied in [same_salt, same_salt_in_shards] {
        assert_eq!(emptied.coin_count(), 0);
        assert_eq!(emptied.key_preparer().key_hash(outpoint), own_hash);
    }
}

/// The room asked for is there before the first coin.
#[test]
fn passing_a_set_asked_for_room_has_it() {
    let set = PreparedSet::with_capacity(10_000);

    assert!(set.capacity() >= 10_000, "{}", set.capacity());
    assert!(set.table_bytes() >= 10_000 * 64, "{}", set.table_bytes());
    assert_eq!(set.coin_count(), 0);
}

/// What a set says it would take with the coins of another bounds what it takes once it has them, and
/// by less than twice.
#[test]
fn derived_the_bytes_foretold_bound_those_a_move_takes() {
    let coins = coins_across_shards();
    for moved_count in [0, 1, coins.len() / 2, coins.len()] {
        for kept_coins in [&coins[moved_count..], &[]] {
            let mut destination = set_in_shards_of(kept_coins);
            let mut source = destination.empty_with_same_salt_in_shards();
            source
                .apply_block(&funding_changes(&coins[..moved_count]))
                .unwrap();
            let foretold = destination.bytes_after_taking(&source);

            source.move_all_into(&mut destination);

            let taken = destination.table_bytes() + destination.script_heap_bytes();
            let kept_count = kept_coins.len();
            assert!(foretold >= taken, "{moved_count} into {kept_count}");
            assert!(
                foretold <= 2 * taken,
                "{moved_count} into {kept_count}: {foretold}"
            );
        }
    }
}

/// The set made for the pipeline has its keys prepared before; the simple one looks them up itself.
#[test]
fn neutral_only_the_prepared_set_asks_for_prepared_keys() {
    let prepared = PreparedSet::new();
    let reference = ReferenceStore::new();
    let ordered = crate::connect::OrderedStore(ReferenceStore::new());

    assert!(OrderedSet::key_preparer(&prepared).is_some());
    assert!(OrderedSet::key_preparer(&reference).is_none());
    assert!(OrderedSet::key_preparer(&ordered).is_none());
}

/// BIP30: a coin the set holds is not made again, even by a block that spends it first; one that may
/// be replaced is.
#[test]
fn breaking_a_coin_spent_then_made_again_by_the_same_block_is_still_refused() {
    let coins = three_coins();
    let set = PreparedSet::holding(&coins).unwrap();
    let held = coins[0].0;
    let spent_first = |rule: CreationRule| {
        let mut changes = one_creation(outpoint_of_byte(77).0, CreationRule::MustBeNew);
        changes.transactions[0].spent.push(held);
        changes
            .transactions
            .extend(one_creation(held, rule).transactions);
        changes
    };
    let preparer = set.key_preparer();

    for rule in [CreationRule::MustBeNew, CreationRule::MayReplaceExisting] {
        let changes = spent_first(rule);
        let block_keys = preparer.prepare(&changes);
        for keys in [None, Some(&block_keys)] {
            let checked = set.refuse_coins_already_unspent(&changes, keys);

            let expected = match rule {
                CreationRule::MustBeNew => Err(ApplyError::DuplicateCoin {
                    outpoint: held,
                    transaction_position: 1,
                }),
                CreationRule::MayReplaceExisting => Ok(()),
            };
            assert_eq!(checked, expected, "{rule:?}");
        }
    }
}

/// Outpoints keyed under a salt are counted, kept or left as a list is.
#[test]
fn passing_keyed_outpoints_are_kept_or_left_one_by_one() {
    let set = PreparedSet::new();
    let outpoints = [1, 2, 3].map(|byte| outpoint_of_byte(byte).0);
    let mut keyed = set.keyed(outpoints.iter());

    assert_eq!((keyed.len(), keyed.is_empty()), (3, false));
    keyed.retain(|outpoint| *outpoint != outpoints[1]);
    assert_eq!(
        keyed.clone().into_outpoints(),
        vec![outpoints[0], outpoints[2]]
    );
    keyed.retain(|_outpoint| false);
    assert_eq!((keyed.len(), keyed.is_empty()), (0, true));
}

/// Whoever reads the logs of a node must not learn its hashes: with them, he could choose outpoints
/// that all fall in one place of the table.
#[test]
fn breaking_no_text_shows_a_hash_or_a_salt() {
    let set = PreparedSet::new();
    let preparer = set.key_preparer();
    let changes = one_creation(outpoint_of_byte(5).0, CreationRule::MustBeNew);
    let block_keys = preparer.prepare(&changes);
    let keyed = set.keyed([outpoint_of_byte(5).0].iter());

    assert_eq!(format!("{preparer:?}"), "KeyPreparer { .. }");
    assert_eq!(format!("{keyed:?}"), "KeyedOutPoints { count: 1, .. }");
    assert_eq!(
        format!("{block_keys:?}"),
        "PreparedKeys { spent_count: 0, created_count: 1, .. }"
    );
}
