// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One table of coins, which grows only when its coins call for it.
//!
//! The table of the standard library (hashbrown) marks a slot freed inside a full group as deleted:
//! no new entry takes its room until the table is rebuilt. When marks and entries fill the table,
//! it rebuilds itself at its size only if its entries take half of it at most, and doubles
//! otherwise. A cache of coins creates and spends without end: its tables would double while its
//! coins do not grow, and no estimate made from the coins would show it.
//!
//! So the table never grows by itself here. Before each entry, room is made at the same size while
//! the coins take three quarters of it at most, and at twice the size past that. A rebuild then
//! moves at most three coins for each slot it frees. The tables of one set also grow one after the
//! other, each at its own fill between three quarters and the whole: coins spread evenly over them,
//! and they would otherwise all double at the same moment.

use std::collections::hash_map::Entry;
use std::hash::BuildHasherDefault;

use bitcoin2050_utxo_store::Coin;

use super::CoinTable;
use super::keys::KeyedOutPoint;
use super::sharded_coins::script_heap_bytes_of;

/// The share of a table's room its coins may take for it to be rebuilt at its size once
/// deleted marks fill the rest: three quarters.
const SAME_SIZE_NUMERATOR: usize = 3;
const SAME_SIZE_DENOMINATOR: usize = 4;
/// A table that grows doubles, as the standard library's.
const GROWTH_FACTOR: usize = 2;
/// The least room of a table that grows before it is full: under 512 buckets, 45 KB, a
/// set's tables growing together take little, and growing early would only leave them
/// emptier.
const SMALLEST_ROOM_GROWN_EARLY: usize = 448;
/// The buckets of the smallest table, with room for three coins.
const SMALLEST_BUCKETS: usize = 4;
/// hashbrown fills its buckets up to seven eighths, and all but one below eight buckets.
const LOAD_NUMERATOR: usize = 7;
const LOAD_DENOMINATOR: usize = 8;

/// A table of coins and the room its buckets have for them.
#[derive(Clone)]
pub(super) struct CoinShard {
    coins: CoinTable,
    /// The coins its buckets have room for with no deleted mark: what `coins.capacity()`
    /// says of a new table, and says less of as marks take its slots.
    full_room: usize,
    /// The place of the table among those of its set: it sets the fill it grows at.
    position: usize,
    table_count: usize,
    /// The coins the table was asked room for: it does not grow below them.
    asked_room: usize,
    /// The heap of the scripts of its coins, estimated ([`script_heap_bytes_of`]).
    script_heap_bytes: u64,
}

impl CoinShard {
    /// The table at `position` of `table_count`, with room for `coin_count` coins; for
    /// none, it allocates nothing.
    pub(super) fn with_room(position: usize, table_count: usize, coin_count: usize) -> CoinShard {
        let coins = CoinTable::with_capacity_and_hasher(coin_count, BuildHasherDefault::default());
        CoinShard {
            full_room: coins.capacity(),
            coins,
            position,
            table_count,
            asked_room: coin_count,
            script_heap_bytes: 0,
        }
    }

    /// The heap of the scripts of its coins, estimated.
    pub(super) fn script_heap_bytes(&self) -> u64 {
        self.script_heap_bytes
    }

    /// Puts `coin` at `key`; the coin it replaces, if any.
    pub(super) fn insert(&mut self, key: KeyedOutPoint, coin: Coin) -> Option<Coin> {
        self.count_entering(&coin);
        let replaced = self.with_room_for_one().insert(key, coin)?;
        self.count_leaving(&replaced);
        Some(replaced)
    }

    /// Puts `coin` at `key` when no coin is there, with one look at the table; gives `coin` back,
    /// nothing changed, when one is.
    pub(super) fn insert_if_vacant(&mut self, key: KeyedOutPoint, coin: Coin) -> Result<(), Coin> {
        let script_bytes = script_heap_bytes_of(&coin);
        match self.with_room_for_one().entry(key) {
            Entry::Vacant(vacant) => {
                vacant.insert(coin);
            }
            Entry::Occupied(_) => return Err(coin),
        }
        self.script_heap_bytes = self.script_heap_bytes.saturating_add(script_bytes);
        Ok(())
    }

    /// Takes the coin at `key` out, with its key.
    pub(super) fn remove_entry(&mut self, key: &KeyedOutPoint) -> Option<(KeyedOutPoint, Coin)> {
        let (removed_key, removed) = self.coins.remove_entry(key)?;
        self.count_leaving(&removed);
        Some((removed_key, removed))
    }

    /// Keeps only the coins `is_kept` accepts, in a table of the same size.
    pub(super) fn keep_only(&mut self, is_kept: &mut impl FnMut(&Coin) -> bool) {
        let mut kept_script_bytes: u64 = 0;
        self.coins.retain(|_, coin| {
            let is_coin_kept = is_kept(coin);
            if is_coin_kept {
                kept_script_bytes = kept_script_bytes.saturating_add(script_heap_bytes_of(coin));
            }
            is_coin_kept
        });
        self.script_heap_bytes = kept_script_bytes;
    }

    fn count_entering(&mut self, coin: &Coin) {
        let script_bytes = script_heap_bytes_of(coin);
        self.script_heap_bytes = self.script_heap_bytes.saturating_add(script_bytes);
    }

    fn count_leaving(&mut self, coin: &Coin) {
        let script_bytes = script_heap_bytes_of(coin);
        self.script_heap_bytes = self.script_heap_bytes.saturating_sub(script_bytes);
    }

    pub(super) fn coins(&self) -> &CoinTable {
        &self.coins
    }

    /// The coins the table can hold now without being rebuilt.
    pub(super) fn capacity(&self) -> usize {
        self.coins.capacity()
    }

    pub(super) fn into_coins(self) -> CoinTable {
        self.coins
    }

    /// The table, to take coins out of it as nothing counts them.
    #[cfg(test)]
    pub(super) fn coins_mut(&mut self) -> &mut CoinTable {
        &mut self.coins
    }

    /// The table with room for one more coin, so that adding it never grows the table by
    /// itself.
    fn with_room_for_one(&mut self) -> &mut CoinTable {
        let coin_count = self.coins.len();
        let is_full = coin_count == self.coins.capacity();
        if is_full || coin_count >= self.grows_at() {
            self.make_room(coin_count, is_full);
        }
        &mut self.coins
    }

    /// Room for `additional` more coins.
    pub(super) fn reserve(&mut self, additional: usize) {
        let needed = self.coins.len().saturating_add(additional);
        self.asked_room = self.asked_room.max(needed);
        if needed > self.coins.capacity() {
            self.rebuild(needed.max(self.full_room));
        }
    }

    /// Gives back the room the coins held do not call for: a table that would keep its
    /// buckets is left as it is.
    pub(super) fn shrink(&mut self) {
        let coin_count = self.coins.len();
        self.asked_room = coin_count;
        if room_called_for(coin_count) < self.full_room {
            self.rebuild(coin_count);
        }
    }

    /// The bytes of the table's buckets: each an entry and its control byte.
    pub(super) fn bucket_bytes(&self) -> usize {
        bucket_bytes_of_room(self.full_room)
    }

    /// The most bytes the table's buckets take once it has taken `coin_count` more coins, one
    /// at a time, or all at once when it is empty.
    pub(super) fn bucket_bytes_after_taking(&self, coin_count: usize) -> usize {
        let coins_after = self.coins.len().saturating_add(coin_count);
        if self.coins.is_empty() || coin_count == 0 {
            return bucket_bytes_of_room(room_called_for(coins_after).max(self.full_room));
        }
        let mut room = self.full_room;
        while coins_after > self.most_coins_without_growing(room) {
            room = room.saturating_mul(GROWTH_FACTOR);
        }
        bucket_bytes_of_room(room)
    }

    /// The most coins this table surely holds in `room` without growing past it: where it
    /// grows with no deleted mark in it, and three quarters of its room with some, since
    /// they may fill it from there on.
    fn most_coins_without_growing(&self, room: usize) -> usize {
        let has_marks = self.coins.capacity() < self.full_room;
        if has_marks {
            return same_size_limit(room);
        }
        self.grows_at_in(room)
    }

    /// The coins at which the table grows although it is not full: between three quarters
    /// of its room and all of it, by its place among the tables of its set; a small table
    /// only once full.
    fn grows_at(&self) -> usize {
        self.grows_at_in(self.full_room)
    }

    /// The same, were its room `room`.
    fn grows_at_in(&self, room: usize) -> usize {
        if room < SMALLEST_ROOM_GROWN_EARLY {
            return room;
        }
        let always_kept = same_size_limit(room);
        let spread = room.saturating_sub(always_kept);
        let own_part =
            spread.saturating_mul(self.position.saturating_add(1)) / self.table_count.max(1);
        always_kept.saturating_add(own_part).max(self.asked_room)
    }

    /// Rebuilds the table, at its size when marks fill it more than coins do, else twice
    /// as large.
    fn make_room(&mut self, coin_count: usize, is_full: bool) {
        let marks_fill_it = is_full && coin_count < same_size_limit(self.full_room);
        if marks_fill_it {
            self.rebuild(self.full_room);
            return;
        }
        let grown = self.full_room.saturating_mul(GROWTH_FACTOR);
        self.rebuild(grown.max(room_of_buckets(SMALLEST_BUCKETS)));
    }

    /// Moves the coins into a new table with room for `room` coins, the old one freed.
    fn rebuild(&mut self, room: usize) {
        let mut rebuilt = CoinTable::with_capacity_and_hasher(room, BuildHasherDefault::default());
        self.full_room = rebuilt.capacity();
        rebuilt.extend(std::mem::take(&mut self.coins));
        self.coins = rebuilt;
    }
}

/// The coins under which a table of `full_room` is rebuilt at its size.
fn same_size_limit(full_room: usize) -> usize {
    full_room.saturating_mul(SAME_SIZE_NUMERATOR) / SAME_SIZE_DENOMINATOR
}

/// The room of the smallest table that holds `coin_count` coins: the buckets of hashbrown, a power
/// of two from four on, filled as above.
fn room_called_for(coin_count: usize) -> usize {
    if coin_count == 0 {
        return 0;
    }
    let mut buckets = SMALLEST_BUCKETS;
    while room_of_buckets(buckets) < coin_count {
        buckets = buckets.saturating_mul(GROWTH_FACTOR);
    }
    room_of_buckets(buckets)
}

fn room_of_buckets(buckets: usize) -> usize {
    if buckets < LOAD_DENOMINATOR {
        return buckets.saturating_sub(1);
    }
    buckets / LOAD_DENOMINATOR * LOAD_NUMERATOR
}

/// The bytes of the smallest table that holds `coin_count` coins.
pub(super) fn bucket_bytes_called_for(coin_count: usize) -> usize {
    bucket_bytes_of_room(room_called_for(coin_count))
}

fn bucket_bytes_of_room(full_room: usize) -> usize {
    let bucket_bytes = size_of::<(KeyedOutPoint, Coin)>().saturating_add(1);
    buckets_of_room(full_room).saturating_mul(bucket_bytes)
}

/// The buckets of a table with room for `full_room` coins.
fn buckets_of_room(full_room: usize) -> usize {
    if full_room == 0 {
        return 0;
    }
    if full_room < LOAD_DENOMINATOR {
        return full_room.saturating_add(1);
    }
    full_room / LOAD_NUMERATOR * LOAD_DENOMINATOR
}

#[cfg(test)]
mod tests {
    use bitcoin2050_utxo_store::OutPoint;

    use super::{CoinShard, buckets_of_room, room_called_for};
    use crate::prepared_set::keys::KeyedOutPoint;
    use crate::test_support::unit::{FIRST_HEIGHT, coin_of};

    /// The room of 16,384 buckets.
    const ROOM: usize = 14_336;
    /// Coins spent and created in turn, many times the table's room.
    const CHURNED_COINS: usize = 200_000;

    /// The key of coin `number`, its hash spread as a real one (`SplitMix64`).
    fn key(number: usize) -> KeyedOutPoint {
        let mut hash = u64::try_from(number)
            .unwrap()
            .wrapping_add(0x9e37_79b9_7f4a_7c15);
        hash = (hash ^ (hash >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        hash = (hash ^ (hash >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        hash ^= hash >> 31;
        let mut txid = [0; 32];
        txid[..8].copy_from_slice(&number.to_le_bytes());
        let outpoint = OutPoint {
            txid,
            output_index: 0,
        };
        KeyedOutPoint { hash, outpoint }
    }

    fn add(shard: &mut CoinShard, number: usize) {
        let coin = coin_of(FIRST_HEIGHT, false, u64::try_from(number).unwrap());
        shard.with_room_for_one().insert(key(number), coin);
    }

    /// The last table of a set, which grows once full, holding `coin_count` coins.
    fn shard_of(coin_count: usize) -> CoinShard {
        let mut shard = CoinShard::with_room(255, 256, 0);
        for number in 0..coin_count {
            add(&mut shard, number);
        }
        shard
    }

    /// Spends the oldest coin and creates one, `CHURNED_COINS` times: the largest room.
    fn largest_room_under_churn(shard: &mut CoinShard, coin_count: usize) -> usize {
        let mut largest_room = shard.full_room;
        for number in 0..CHURNED_COINS {
            assert!(shard.coins_mut().remove(&key(number)).is_some());
            add(shard, coin_count + number);
            largest_room = largest_room.max(shard.full_room);
        }
        largest_room
    }

    #[test]
    fn passing_a_table_whose_coins_grow_doubles_and_keeps_them_all() {
        let shard = shard_of(ROOM + 1);

        assert_eq!(shard.full_room, 2 * ROOM);
        assert_eq!(shard.coins().len(), ROOM + 1);
        for number in 0..=ROOM {
            assert!(shard.coins().contains_key(&key(number)), "coin {number}");
        }
    }

    /// The table of the standard library doubles here.
    #[test]
    fn breaking_coins_spent_and_created_in_turn_never_double_the_table() {
        for coin_count in [7_300, 9_000, 10_700] {
            let mut shard = shard_of(coin_count);
            assert_eq!(shard.full_room, ROOM, "{coin_count} coins");

            let largest_room = largest_room_under_churn(&mut shard, coin_count);

            assert_eq!(largest_room, ROOM, "{coin_count} coins");
            assert_eq!(shard.coins().len(), coin_count);
            for number in CHURNED_COINS..CHURNED_COINS + coin_count {
                assert!(shard.coins().contains_key(&key(number)), "coin {number}");
            }
        }
    }

    #[test]
    fn neutral_a_table_asked_for_room_does_not_grow_below_it() {
        let mut first_of_its_set = CoinShard::with_room(0, 256, 0);
        first_of_its_set.reserve(ROOM);

        for number in 0..ROOM {
            add(&mut first_of_its_set, number);
        }

        assert_eq!(first_of_its_set.full_room, ROOM);
    }

    #[test]
    fn inverse_a_table_emptied_and_shrunk_gives_back_all_its_room() {
        let mut shard = shard_of(1_000);
        for number in 0..1_000 {
            shard.coins_mut().remove(&key(number));
        }

        shard.shrink();

        assert_eq!(shard.full_room, 0);
        assert_eq!(shard.bucket_bytes(), 0);
        add(&mut shard, 1);
        assert_eq!(shard.coins().len(), 1);
    }

    /// The tables of a set filled alike grow one after the other: over the last quarter
    /// of their room, each at its own fill.
    #[test]
    fn derived_the_tables_of_a_set_grow_one_after_the_other() {
        let mut fills_at_growth = Vec::new();
        for position in [0, 63, 127, 191, 255] {
            let mut shard = CoinShard::with_room(position, 256, 0);
            shard.rebuild(ROOM);
            let mut coin_count = 0;
            while shard.full_room == ROOM {
                add(&mut shard, coin_count);
                coin_count += 1;
            }
            fills_at_growth.push(coin_count - 1);
        }

        assert_eq!(fills_at_growth, [10_766, 11_648, 12_544, 13_440, 14_336]);
    }

    /// The bytes counted are those of the table: 16,384 buckets of 105 bytes, a short script among them.
    #[test]
    fn derived_the_bytes_counted_are_those_of_the_buckets() {
        for coin_count in [0, 1, 3, 4, 7, 8, 14, 15, 448, 449, ROOM, ROOM + 1] {
            let made = CoinShard::with_room(0, 1, coin_count);
            assert_eq!(room_called_for(coin_count), made.full_room, "{coin_count}");
        }
        assert_eq!(buckets_of_room(0), 0);
        assert_eq!(buckets_of_room(3), 4);
        assert_eq!(buckets_of_room(7), 8);
        assert_eq!(buckets_of_room(14), 16);
        assert_eq!(shard_of(10_000).bucket_bytes(), 1_720_320);
    }
}
