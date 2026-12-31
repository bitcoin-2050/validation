// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The coins of a [`super::PreparedSet`]: one table or, for a large set that grows, 256 shards,
//! each a table that grows by itself.
//!
//! A table that grows moves its entries to a new one before it frees the old one: for a moment it
//! holds both. In shards, that moment costs a 256th of the set. Each access costs a little more: a
//! set is in shards only when asked.
//!
//! The shard is chosen by bits of the keyed hash that the tables do not read. The standard
//! library's table reads the low bits for the bucket and the seven top bits for its control bytes;
//! the shard takes eight bits between them, so that the keys of one shard still spread over all its
//! buckets.
//!
//! The heap the scripts take is counted too ([`script_heap_bytes_of`]), as coins enter and leave: a
//! coin of a long script weighs hundreds of times more than another.
//!
//! The shards may be parted into strands, sixteen neighbours each, for as many threads to work on
//! them, then joined again ([`ShardedCoins::part_into_strands`]).

use bitcoin2050_primitives::ScriptBytes;
use bitcoin2050_utxo_store::Coin;

use super::CoinTable;
use super::coin_shard::{CoinShard, bucket_bytes_called_for};
use super::keys::KeyedOutPoint;
use super::strand_order::STRAND_COUNT;

/// The bits of the keyed hash that choose the shard of a set in shards.
pub(super) const SHARD_BITS: u32 = 8;
/// The shards of a set in shards.
const SHARD_COUNT: usize = 1 << SHARD_BITS;
/// The shards of a strand.
const SHARDS_PER_STRAND: usize = SHARD_COUNT / STRAND_COUNT;
/// The coins from which a set that asked for shards is in them: fourteen a shard, what 16
/// buckets hold. Fewer coins would leave most of the shards' buckets empty, and one table
/// of 4,096 buckets, 365 KB, grows without being noticed.
const COINS_BEFORE_SHARDS: usize = 14 * SHARD_COUNT;
/// Where the shard's bits start: above the 48 low bits a table of up to 2^48 buckets
/// reads, and below the seven top bits of the control bytes.
const SHARD_SHIFT: u32 = 48;

/// The shard of an outpoint, from its hash, in a set in shards.
pub(super) fn shard_of(hash: u64) -> usize {
    let bits = (hash >> SHARD_SHIFT) & Layout::Shards.shard_mask();
    usize::try_from(bits).unwrap_or_default()
}

/// The shard's bits that choose a table within its strand, the lowest ones.
const IN_STRAND_MASK: u64 = (1 << (SHARD_BITS - super::strand_order::STRAND_BITS)) - 1;

/// The least heap counted for a script: the 48 bytes where the usual ones, of 22 to 34 bytes, fall
/// at most (macOS rounds a small allocation up to 16 bytes, glibc adds its header of 8 bytes
/// first), counted for an empty script too.
pub const MIN_SCRIPT_HEAP_BYTES: u64 = 48;
/// The header glibc's allocator puts before each block (`SIZE_SZ` on 64 bits); macOS's
/// keeps none in the block, so that counting it covers both.
const ALLOCATOR_HEADER_BYTES: usize = 8;
/// The quantum of small allocations: 16 bytes on both allocators (glibc's
/// `MALLOC_ALIGNMENT`, macOS's tiny quantum), up to [`TINY_ALLOCATION_LIMIT_BYTES`].
const TINY_QUANTUM_BYTES: usize = 16;
/// The largest allocation of macOS's tiny class; past it, its small class rounds up to
/// [`SMALL_QUANTUM_BYTES`] (Apple libmalloc, `magazine_tiny.c`, `magazine_small.c`).
const TINY_ALLOCATION_LIMIT_BYTES: usize = 1_024;
/// The quantum of macOS's small allocations.
const SMALL_QUANTUM_BYTES: usize = 512;

/// The heap a script of `script_capacity` bytes takes, estimated from the classes of the
/// allocators: at least [`MIN_SCRIPT_HEAP_BYTES`], the script and the header of an allocator
/// rounded up to the quantum of its class.
#[must_use]
pub fn estimated_script_heap_bytes(script_capacity: usize) -> u64 {
    let with_header = script_capacity.saturating_add(ALLOCATOR_HEADER_BYTES);
    let quantum = if with_header <= TINY_ALLOCATION_LIMIT_BYTES {
        TINY_QUANTUM_BYTES
    } else {
        SMALL_QUANTUM_BYTES
    };
    let rounded = with_header.div_ceil(quantum).saturating_mul(quantum);
    let rounded_bytes = u64::try_from(rounded).unwrap_or(u64::MAX);
    rounded_bytes.max(MIN_SCRIPT_HEAP_BYTES)
}

/// The heap `script` takes, estimated: none when it is kept in place, that of its bytes otherwise
/// ([`estimated_script_heap_bytes`]).
#[must_use]
pub fn heap_bytes_of_script(script: &ScriptBytes) -> u64 {
    match script.bytes_apart() {
        0 => 0,
        script_bytes => estimated_script_heap_bytes(script_bytes),
    }
}

/// The heap `coin`'s script takes, estimated ([`heap_bytes_of_script`]).
#[must_use]
pub fn script_heap_bytes_of(coin: &Coin) -> u64 {
    heap_bytes_of_script(&coin.script_pubkey)
}

/// How a set lays its coins out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Layout {
    /// One table: the fastest access, a growth that holds the old table beside the new.
    OneTable,
    /// [`SHARD_COUNT`] tables, each growing on its own.
    Shards,
    /// One table until it holds [`COINS_BEFORE_SHARDS`], [`SHARD_COUNT`] from then on.
    ShardsOnceLarge,
}

impl Layout {
    const fn table_count(self) -> usize {
        match self {
            Layout::OneTable | Layout::ShardsOnceLarge => 1,
            Layout::Shards => SHARD_COUNT,
        }
    }

    /// The mask of the shard's bits, once shifted down.
    const fn shard_mask(self) -> u64 {
        match self {
            Layout::OneTable | Layout::ShardsOnceLarge => 0,
            Layout::Shards => (1 << SHARD_BITS) - 1,
        }
    }
}

/// The coins of a set, in the tables of its [`Layout`]. An empty table allocates
/// nothing.
#[derive(Clone)]
pub(super) struct ShardedCoins {
    /// As many tables as the layout has, never fewer.
    tables: Vec<CoinShard>,
    shard_mask: u64,
    /// Whether the one table goes into shards once it holds [`COINS_BEFORE_SHARDS`].
    goes_into_shards: bool,
}

impl Default for ShardedCoins {
    fn default() -> ShardedCoins {
        ShardedCoins::with_capacity(Layout::OneTable, 0)
    }
}

impl ShardedCoins {
    /// Tables of `layout` with room for `coin_count` coins spread evenly over them.
    pub(super) fn with_capacity(layout: Layout, coin_count: usize) -> ShardedCoins {
        let table_count = layout.table_count();
        let per_table = coin_count.div_ceil(table_count);
        let mut tables = Vec::with_capacity(table_count);
        for position in 0..table_count {
            tables.push(CoinShard::with_room(position, table_count, per_table));
        }
        ShardedCoins {
            tables,
            shard_mask: layout.shard_mask(),
            goes_into_shards: layout == Layout::ShardsOnceLarge,
        }
    }

    /// The heap of every coin's script, estimated ([`script_heap_bytes_of`]).
    pub(super) fn script_heap_bytes(&self) -> u64 {
        let mut bytes: u64 = 0;
        for table in &self.tables {
            bytes = bytes.saturating_add(table.script_heap_bytes());
        }
        bytes
    }

    /// The layout of the tables.
    pub(super) fn layout(&self) -> Layout {
        if self.goes_into_shards {
            return Layout::ShardsOnceLarge;
        }
        if self.tables.len() == 1 {
            return Layout::OneTable;
        }
        Layout::Shards
    }

    /// The table of `key`, the set gone into shards if it is due.
    fn table_to_grow(&mut self, key: &KeyedOutPoint) -> &mut CoinShard {
        if self.goes_into_shards && self.len() >= COINS_BEFORE_SHARDS {
            self.go_into_shards();
        }
        self.table_mut(key)
    }

    /// Moves the coins of the one table into [`SHARD_COUNT`].
    fn go_into_shards(&mut self) {
        let in_shards = ShardedCoins::with_capacity(Layout::Shards, 0);
        let one_table = std::mem::replace(self, in_shards);
        for (key, coin) in one_table {
            self.table_mut(&key).insert(key, coin);
        }
    }

    /// Goes into shards now, however few coins there are, unless the set stays in one table.
    pub(super) fn go_into_shards_now(&mut self) {
        if self.goes_into_shards {
            self.go_into_shards();
        }
    }

    /// The shards, parted into [`STRAND_COUNT`] strands to be worked on by as many threads; none
    /// for a set in one table. The set holds nothing until they are joined again
    /// ([`ShardedCoins::join_strands`]).
    pub(super) fn part_into_strands(&mut self) -> Option<Vec<ShardedCoins>> {
        if self.tables.len() != SHARD_COUNT {
            return None;
        }
        let mut shards = std::mem::take(&mut self.tables).into_iter();
        let mut strands = Vec::with_capacity(STRAND_COUNT);
        for _ in 0..STRAND_COUNT {
            strands.push(ShardedCoins {
                tables: shards.by_ref().take(SHARDS_PER_STRAND).collect(),
                shard_mask: IN_STRAND_MASK,
                goes_into_shards: false,
            });
        }
        Some(strands)
    }

    /// Takes back the shards of `strands`, in the order they were given.
    pub(super) fn join_strands(&mut self, strands: impl IntoIterator<Item = ShardedCoins>) {
        self.tables.reserve_exact(SHARD_COUNT);
        for strand in strands {
            self.tables.extend(strand.tables);
        }
    }

    /// The coins held.
    pub(super) fn len(&self) -> usize {
        let mut count: usize = 0;
        for table in &self.tables {
            count = count.saturating_add(table.coins().len());
        }
        count
    }

    /// Room for `additional` coins in the table at `position`, if there is one and it is empty. A
    /// table that holds coins grows as they come, at its own fill: made room for ahead, the 256
    /// tables would all double together.
    pub(super) fn reserve_in_empty_table(&mut self, position: usize, additional: usize) {
        if let Some(table) = self.tables.get_mut(position)
            && table.coins().is_empty()
        {
            table.reserve(additional);
        }
    }

    /// The tables, one or [`SHARD_COUNT`].
    pub(super) fn table_count(&self) -> usize {
        self.tables.len()
    }

    /// The tables, given up whole: a caller that moves their coins elsewhere frees each
    /// table once it has gone through it.
    pub(super) fn into_tables(self) -> impl Iterator<Item = CoinTable> {
        self.tables.into_iter().map(CoinShard::into_coins)
    }

    /// The coin at `key`.
    pub(super) fn get(&self, key: &KeyedOutPoint) -> Option<&Coin> {
        self.table(key).get(key)
    }

    /// Whether a coin is at `key`.
    pub(super) fn contains_key(&self, key: &KeyedOutPoint) -> bool {
        self.table(key).contains_key(key)
    }

    /// Takes the coin at `key` out.
    pub(super) fn remove(&mut self, key: &KeyedOutPoint) -> Option<Coin> {
        let (_, removed) = self.table_mut(key).remove_entry(key)?;
        Some(removed)
    }

    /// Takes the coin at `key` out, with its key.
    pub(super) fn remove_entry(&mut self, key: &KeyedOutPoint) -> Option<(KeyedOutPoint, Coin)> {
        self.table_mut(key).remove_entry(key)
    }

    /// Puts `coin` at `key`; the coin it replaces, if any.
    pub(super) fn insert(&mut self, key: KeyedOutPoint, coin: Coin) -> Option<Coin> {
        self.table_to_grow(&key).insert(key, coin)
    }

    /// Puts `coin` at `key` when no coin is there, with one look at the table; gives
    /// `coin` back, nothing changed, when one is.
    pub(super) fn insert_if_vacant(&mut self, key: KeyedOutPoint, coin: Coin) -> Result<(), Coin> {
        self.table_to_grow(&key).insert_if_vacant(key, coin)
    }

    /// Every coin with its key, table after table.
    pub(super) fn iter(&self) -> impl Iterator<Item = (&KeyedOutPoint, &Coin)> + '_ {
        self.tables.iter().flat_map(|table| table.coins().iter())
    }

    /// The coins of the strand at `position`: those of all its tables, or of the only table for the
    /// first strand.
    pub(super) fn coins_of_strand(&self, position: usize) -> impl Iterator<Item = &Coin> + '_ {
        let first = position.saturating_mul(SHARDS_PER_STRAND);
        let tables = self.tables.iter().skip(first).take(SHARDS_PER_STRAND);
        tables.flat_map(|table| table.coins().values())
    }

    /// Keeps only the coins `is_kept` accepts, table after table, each table then shrunk
    /// to the coins it keeps: the room of the others goes back one table at a time, a
    /// 256th of the set at once in shards.
    pub(super) fn keep_only(&mut self, mut is_kept: impl FnMut(&Coin) -> bool) {
        for table in &mut self.tables {
            table.keep_only(&mut is_kept);
            table.shrink();
        }
    }

    /// The room of the tables, in coins.
    pub(super) fn capacity(&self) -> usize {
        let mut room: usize = 0;
        for table in &self.tables {
            room = room.saturating_add(table.capacity());
        }
        room
    }

    /// The bytes these tables would take with every coin of `source` moved into them, as
    /// [`super::PreparedSet::move_all_into`] moves them.
    pub(super) fn table_bytes_after_taking(&self, source: &ShardedCoins) -> u64 {
        let mut bytes: usize = 0;
        if self.table_count() == source.table_count() {
            for (table, moved) in self.tables.iter().zip(&source.tables) {
                let after = table.bucket_bytes_after_taking(moved.coins().len());
                bytes = bytes.saturating_add(after);
            }
        } else {
            let coin_count = self.len().saturating_add(source.len());
            let table_count = self.table_count().max(source.table_count());
            let per_table = bucket_bytes_called_for(coin_count.div_ceil(table_count));
            bytes = per_table.saturating_mul(table_count);
        }
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }

    /// The bytes the tables' buckets take, as they are: not estimated from the coins, which
    /// say nothing of a table grown and then emptied of some of them.
    pub(super) fn table_bytes(&self) -> u64 {
        let mut bytes: usize = 0;
        for table in &self.tables {
            bytes = bytes.saturating_add(table.bucket_bytes());
        }
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`table_index` is masked below the tables' count, which only a set whose strands are away has not"
    )]
    fn table(&self, key: &KeyedOutPoint) -> &CoinTable {
        self.tables[self.table_index(key)].coins()
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`table_index` is masked below the tables' count, which only a set whose strands are away has not"
    )]
    fn table_mut(&mut self, key: &KeyedOutPoint) -> &mut CoinShard {
        let index = self.table_index(key);
        &mut self.tables[index]
    }

    /// The table of `key`: eight bits of its hash between those the table reads, or the
    /// only table.
    fn table_index(&self, key: &KeyedOutPoint) -> usize {
        let bits = (key.hash >> SHARD_SHIFT) & self.shard_mask;
        usize::try_from(bits).unwrap_or_default()
    }
}

impl IntoIterator for ShardedCoins {
    type Item = (KeyedOutPoint, Coin);
    type IntoIter =
        std::iter::FlatMap<std::vec::IntoIter<CoinShard>, CoinTable, fn(CoinShard) -> CoinTable>;

    /// Every coin with its key, table after table: each table is freed once emptied, so
    /// that a set moved into another never holds all of its tables beside the other's
    /// growth.
    fn into_iter(self) -> Self::IntoIter {
        self.tables.into_iter().flat_map(CoinShard::into_coins)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_utxo_store::{Coin, OutPoint};

    use super::{
        COINS_BEFORE_SHARDS, Layout, MIN_SCRIPT_HEAP_BYTES, SHARD_COUNT, ShardedCoins,
        estimated_script_heap_bytes, script_heap_bytes_of,
    };
    use crate::prepared_set::keys::KeyedOutPoint;

    fn key(hash: u64) -> KeyedOutPoint {
        KeyedOutPoint {
            hash,
            outpoint: OutPoint {
                txid: hash.to_le_bytes().repeat(4).try_into().unwrap(),
                output_index: 0,
            },
        }
    }

    /// Too long to be kept in the coin: its bytes are on the heap, and counted.
    const SCRIPT_KEPT_APART_BYTES: usize = 40;

    fn coin(amount_sats: u64) -> Coin {
        Coin {
            height: 1,
            is_coinbase: false,
            amount_sats,
            script_pubkey: vec![0x51; SCRIPT_KEPT_APART_BYTES].into(),
        }
    }

    fn shards() -> ShardedCoins {
        ShardedCoins::with_capacity(Layout::Shards, 0)
    }

    /// A coin put in is found at its key, and taken out once.
    #[test]
    fn passing_a_coin_put_in_is_found_then_taken_out() {
        let mut coins = shards();
        coins.insert(key(7 << 48), coin(5));

        assert_eq!(coins.get(&key(7 << 48)), Some(&coin(5)));
        assert_eq!(coins.remove(&key(7 << 48)), Some(coin(5)));
        assert_eq!(coins.remove(&key(7 << 48)), None);
        assert_eq!(coins.len(), 0);
    }

    /// A key the set never held is found nowhere, in an empty set as in a full one, and
    /// an empty set allocates no table to say so.
    #[test]
    fn breaking_a_key_never_held_is_found_nowhere() {
        let empty = shards();
        let mut held = shards();
        held.insert(key(1), coin(1));

        assert!(!empty.contains_key(&key(1)));
        assert_eq!(empty.get(&key(1)), None);
        assert!(empty.tables.iter().all(|table| table.capacity() == 0));
        assert!(!held.contains_key(&key(2)));
        assert!(held.clone().remove_entry(&key(2)).is_none());
    }

    /// The shard comes from the eight bits above the 48 low ones: the bits a shard's
    /// table reads for its bucket and its control bytes do not change it; one table
    /// takes every key.
    #[test]
    fn neutral_the_bits_a_shards_table_reads_do_not_choose_the_shard() {
        let middle = 0x00AB_0000_0000_0000_u64;
        let low_and_top_bits = 0xFE00_FFFF_FFFF_FFFF_u64;
        let one_table = ShardedCoins::default();

        assert_eq!(shards().table_index(&key(middle)), 0xAB);
        assert_eq!(shards().table_index(&key(middle | low_and_top_bits)), 0xAB);
        assert_eq!(one_table.table_index(&key(middle | low_and_top_bits)), 0);
        assert_eq!(one_table.layout(), Layout::OneTable);
    }

    /// The coins taken out by iteration are those put in, each once, whatever their
    /// shards.
    #[test]
    fn inverse_iterating_the_shards_gives_back_every_coin_once() {
        let mut coins = shards();
        for index in 0..1_000_u64 {
            coins.insert(key(index.wrapping_mul(0x9E37_79B9_7F4A_7C15)), coin(index));
        }

        let mut amounts: Vec<u64> = coins
            .clone()
            .into_iter()
            .map(|(_, coin)| coin.amount_sats)
            .collect();
        amounts.sort_unstable();

        assert_eq!(amounts, (0..1_000).collect::<Vec<u64>>());
        assert_eq!(coins.iter().count(), coins.len());
        assert_eq!(coins.layout(), Layout::Shards);
    }

    /// Room asked for in one table grows that table alone: a set moved table by table
    /// never holds every table grown while its source still lives.
    #[test]
    fn derived_room_asked_for_in_one_table_grows_it_alone() {
        let mut coins = shards();
        let position = 17;

        coins.reserve_in_empty_table(position, 1_000);

        for (index, table) in coins.tables.iter().enumerate() {
            if index == position {
                assert!(table.capacity() >= 1_000);
            } else {
                assert_eq!(table.capacity(), 0, "table {index}");
            }
        }
    }

    /// A set that goes into shards once large does so at the coin past its first ones,
    /// and holds every coin, found again, with the heap of its scripts.
    #[test]
    fn passing_a_set_goes_into_shards_once_it_holds_enough_coins() {
        let mut coins = ShardedCoins::with_capacity(Layout::ShardsOnceLarge, 0);
        let first_coins = u64::try_from(COINS_BEFORE_SHARDS).unwrap();
        for index in 0..first_coins {
            coins.insert(key(index.wrapping_mul(0x9E37_79B9_7F4A_7C15)), coin(index));
        }
        assert_eq!(coins.table_count(), 1);
        assert_eq!(coins.layout(), Layout::ShardsOnceLarge);
        let script_heap_bytes = coins.script_heap_bytes();

        coins.insert(
            key(first_coins.wrapping_mul(0x9E37_79B9_7F4A_7C15)),
            coin(first_coins),
        );

        assert_eq!(coins.table_count(), SHARD_COUNT);
        assert_eq!(coins.layout(), Layout::Shards);
        assert_eq!(coins.len(), COINS_BEFORE_SHARDS + 1);
        assert!(coins.script_heap_bytes() > script_heap_bytes);
        for index in 0..=first_coins {
            let held = coins.get(&key(index.wrapping_mul(0x9E37_79B9_7F4A_7C15)));
            assert_eq!(held.map(|coin| coin.amount_sats), Some(index));
        }
    }

    #[test]
    fn neutral_a_set_in_one_table_never_goes_into_shards() {
        let mut coins = ShardedCoins::with_capacity(Layout::OneTable, 0);

        for index in 0..=u64::try_from(COINS_BEFORE_SHARDS).unwrap() {
            coins.insert(key(index.wrapping_mul(0x9E37_79B9_7F4A_7C15)), coin(index));
        }

        assert_eq!(coins.table_count(), 1);
        assert_eq!(coins.layout(), Layout::OneTable);
    }

    #[test]
    fn neutral_room_asked_for_past_the_last_table_changes_nothing() {
        let mut coins = shards();

        coins.reserve_in_empty_table(SHARD_COUNT, 1_000);

        assert_eq!(coins.table_count(), SHARD_COUNT);
        assert!(coins.tables.iter().all(|table| table.capacity() == 0));
    }

    /// Room asked for, at once or later table by table, is spread over every shard, and is
    /// at least what was asked.
    #[test]
    fn derived_room_asked_for_is_spread_over_every_shard() {
        let made_with_room = ShardedCoins::with_capacity(Layout::Shards, 10_000);
        let mut reserved = shards();
        for position in 0..reserved.table_count() {
            reserved.reserve_in_empty_table(position, 10_000_usize.div_ceil(SHARD_COUNT));
        }

        for coins in [made_with_room, reserved] {
            assert_eq!(coins.tables.len(), SHARD_COUNT);
            let mut room = 0;
            for table in &coins.tables {
                assert!(table.capacity() >= 10_000_usize.div_ceil(SHARD_COUNT));
                room += table.capacity();
            }
            assert!(room >= 10_000);
        }
    }

    /// The young coins of the keeping tests: an amount equal to the height, half of them
    /// at or above the height kept.
    const KEEPING_COIN_COUNT: u64 = 2_000;
    const KEPT_FROM_HEIGHT: u64 = 1_000;

    fn shards_of_heights() -> ShardedCoins {
        let mut coins = shards();
        for height in 0..KEEPING_COIN_COUNT {
            coins.insert(
                key(height.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
                coin(height),
            );
        }
        coins
    }

    #[test]
    fn passing_keeping_only_some_coins_keeps_exactly_those() {
        let mut coins = shards_of_heights();

        coins.keep_only(|kept| kept.amount_sats >= KEPT_FROM_HEIGHT);

        let mut amounts: Vec<u64> = coins.iter().map(|(_, kept)| kept.amount_sats).collect();
        amounts.sort_unstable();
        assert_eq!(
            amounts,
            (KEPT_FROM_HEIGHT..KEEPING_COIN_COUNT).collect::<Vec<u64>>()
        );
    }

    /// Keeping nothing leaves an empty set that holds no room, every shard still there.
    #[test]
    fn breaking_keeping_nothing_leaves_no_coin_and_no_room() {
        let mut coins = shards_of_heights();

        coins.keep_only(|_| false);

        assert_eq!(coins.len(), 0);
        assert_eq!(coins.capacity(), 0);
        assert_eq!(coins.tables.len(), SHARD_COUNT);
    }

    #[test]
    fn neutral_keeping_every_coin_changes_no_coin() {
        let mut coins = shards_of_heights();
        let before: Vec<(u64, u64)> = coins
            .iter()
            .map(|(kept_key, kept)| (kept_key.hash, kept.amount_sats))
            .collect();

        coins.keep_only(|_| true);

        let after: Vec<(u64, u64)> = coins
            .iter()
            .map(|(kept_key, kept)| (kept_key.hash, kept.amount_sats))
            .collect();
        assert_eq!(after, before);
    }

    /// A coin dropped by the keeping can be put back, and is found again.
    #[test]
    fn inverse_a_coin_dropped_by_the_keeping_can_be_put_back() {
        let mut coins = shards_of_heights();
        let dropped_key = key(0);

        coins.keep_only(|kept| kept.amount_sats >= KEPT_FROM_HEIGHT);
        let found_after_keeping = coins.get(&dropped_key).is_some();
        coins.insert(dropped_key, coin(0));

        assert!(!found_after_keeping);
        assert_eq!(coins.get(&dropped_key).map(|put| put.amount_sats), Some(0));
    }

    /// Keeping half the coins gives back the room of the other half: the tables shrink to
    /// what they keep, which is what lets a coins cache that keeps its youngest coins count
    /// fewer bytes after a write.
    #[test]
    fn derived_keeping_half_the_coins_gives_back_the_room_of_the_other_half() {
        let mut coins = shards_of_heights();
        let room_before = coins.capacity();

        coins.keep_only(|kept| kept.amount_sats >= KEPT_FROM_HEIGHT);

        let room_after = coins.capacity();
        assert!(room_after < room_before, "{room_after} >= {room_before}");
        assert!(room_after >= coins.len());
    }

    /// The largest script a coin can hold and still be spent.
    const MAX_SPENDABLE_SCRIPT_BYTES: usize = 10_000;

    fn coin_with_script(script_bytes: usize) -> Coin {
        Coin {
            height: 1,
            is_coinbase: false,
            amount_sats: 1,
            script_pubkey: vec![0x51; script_bytes].into(),
        }
    }

    /// The sum of the estimates of every coin held, counted afresh.
    fn recounted_script_heap_bytes(coins: &ShardedCoins) -> u64 {
        coins
            .iter()
            .map(|(_, coin)| script_heap_bytes_of(coin))
            .sum()
    }

    /// A coin of the largest script that can be spent counts at least its script, rounded up to
    /// the 512 bytes of the class past 1 KiB.
    #[test]
    fn passing_a_coin_of_the_largest_script_counts_its_heap() {
        let mut coins = shards();

        coins.insert(key(1 << 48), coin_with_script(MAX_SPENDABLE_SCRIPT_BYTES));

        assert_eq!(coins.script_heap_bytes(), 10_240);
    }

    /// No script is counted below its own bytes, whatever its size.
    #[test]
    fn breaking_no_script_is_counted_below_its_bytes() {
        for script_bytes in [
            0, 1, 28, 29, 40, 41, 100, 1_000, 1_016, 1_017, 5_000, 10_000,
        ] {
            let counted = estimated_script_heap_bytes(script_bytes);
            assert!(
                counted >= u64::try_from(script_bytes).unwrap(),
                "{script_bytes}: {counted}"
            );
        }
    }

    /// The usual scripts, of 22 to 34 bytes, count 48 bytes.
    #[test]
    fn neutral_usual_scripts_all_count_48_bytes() {
        for script_bytes in [22, 23, 25, 34] {
            assert_eq!(
                estimated_script_heap_bytes(script_bytes),
                MIN_SCRIPT_HEAP_BYTES
            );
        }
    }

    /// The scripts of all the usual addresses are in the coins themselves; one byte too long, and a script
    /// counts whole.
    #[test]
    fn neutral_a_script_kept_in_its_coin_takes_no_heap() {
        for script_bytes in [0, 22, 25, 34, 35, 38] {
            assert_eq!(script_heap_bytes_of(&coin_with_script(script_bytes)), 0);
        }
        let just_too_long = coin_with_script(39);
        assert_eq!(
            script_heap_bytes_of(&just_too_long),
            estimated_script_heap_bytes(39)
        );
    }

    /// What a coin adds when it enters, it takes off when it leaves, by every way out.
    #[test]
    fn inverse_coins_leaving_take_off_what_they_added() {
        let mut coins = shards();
        coins.insert(key(1 << 48), coin_with_script(500));
        coins.insert(key(2 << 48), coin_with_script(5_000));
        coins
            .insert_if_vacant(key(3 << 48), coin_with_script(50))
            .unwrap();

        coins.remove(&key(1 << 48));
        coins.remove_entry(&key(2 << 48));
        coins.keep_only(|_| false);

        assert_eq!(coins.script_heap_bytes(), 0);
    }

    /// After inserts, replacements, refusals, removals and a keeping, the count kept as coins come
    /// and go equals a full recount.
    #[test]
    fn derived_the_count_kept_equals_a_recount_after_every_change() {
        let mut coins = shards();
        for (index, script_bytes) in [0, 22, 34, 100, 1_500, 10_000].into_iter().enumerate() {
            let hash = u64::try_from(index + 1).unwrap() << 48;
            coins.insert(key(hash), coin_with_script(script_bytes));
            assert_eq!(
                coins.script_heap_bytes(),
                recounted_script_heap_bytes(&coins)
            );
        }

        coins.insert(key(1 << 48), coin_with_script(9_000));
        let refused = coins.insert_if_vacant(key(2 << 48), coin_with_script(7_000));
        coins.remove(&key(3 << 48));
        coins.keep_only(|coin| coin.script_pubkey.len() != 100);

        assert_eq!(refused.map_err(|coin| coin.script_pubkey.len()), Err(7_000));
        assert_eq!(
            coins.script_heap_bytes(),
            recounted_script_heap_bytes(&coins)
        );
    }
}
