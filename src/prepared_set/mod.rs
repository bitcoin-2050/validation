// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A set of unspent coins in memory, made for the stage that connects blocks one after the other:
//! that stage only looks keys up and moves values, everything else was done before.
//!
//! - **The keys are hashed** by the check stage, on any thread, with the salt of the set, which it
//!   receives as a [`KeyPreparer`].
//! - **The new coins are built** there too. Connecting a block moves them into the table, and moves
//!   the coins spent out of it: nothing is hashed, copied or allocated.
//! - **The changes of a block are only read**, so that a block connected again, after a
//!   reorganisation that comes back to its branch, copies its coins from them.
//!
//! A prepared hash is stored with its outpoint and serves only that one: keys that are not those of
//! the block are an internal fault, never a wrong set.
//!
//! A set in shards takes several blocks at once, on several threads ([`PreparedSet::link`]).
//!
//! The set is a [`UtxoStore`] too, which hashes and copies by itself.

mod blocks_to_link;
mod coin_shard;
mod connection;
mod keys;
mod linking;
mod outpoint_set;
mod sharded_coins;
mod strand_order;
#[cfg(test)]
mod tests;
mod undo;

use std::collections::HashMap;
use std::fmt;
use std::hash::BuildHasherDefault;

use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, SpentCoins,
    TransactionChanges, UtxoStore, is_unspendable,
};

use connection::{internal_fault, keys_of_another_block};
use keys::{KeySet, PreparedCoin, SaltName, StoredHash, each_once};
use sharded_coins::{Layout, ShardedCoins};

pub use blocks_to_link::{BlockToLink, BlocksToLink};
pub use keys::{KeyPreparer, KeyedOutPoint, KeyedOutPoints, PreparedKeys};
pub(crate) use linking::NothingBeneath;
pub use linking::{CoinBeneath, CoinsBeneath, STRANDS, SpentTogether};
pub use outpoint_set::{OutPointSet, OutPointStrand};
pub use sharded_coins::{
    MIN_SCRIPT_HEAP_BYTES, estimated_script_heap_bytes, heap_bytes_of_script, script_heap_bytes_of,
};

/// One shard of a set's coins ([`sharded_coins`]).
type CoinTable = HashMap<KeyedOutPoint, Coin, BuildHasherDefault<StoredHash>>;

/// Every unspent output, keyed by its salted hash.
#[derive(Clone)]
pub struct PreparedSet {
    coins: ShardedCoins,
    preparer: KeyPreparer,
}

/// The number of coins only: the hashes are secret.
impl fmt::Debug for PreparedSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedSet")
            .field("coin_count", &self.coins.len())
            .finish_non_exhaustive()
    }
}

impl Default for PreparedSet {
    fn default() -> Self {
        PreparedSet::new()
    }
}

impl PreparedSet {
    /// An empty set with a fresh salt.
    #[must_use]
    pub fn new() -> PreparedSet {
        PreparedSet {
            coins: ShardedCoins::default(),
            preparer: KeyPreparer::new(),
        }
    }

    /// An empty set under a new salt, in shards: its coins go into 256 tables once they are a few
    /// thousand, and each table grows by itself. A table that doubles holds its old and its new
    /// self at once: for one of 256, that is little, for one of a gigabyte, it is another
    /// gigabyte. Each access costs a little more, but once in shards, several threads connect blocks to
    /// the set together ([`PreparedSet::link`]).
    #[must_use]
    pub fn new_in_shards() -> PreparedSet {
        PreparedSet {
            coins: ShardedCoins::with_capacity(Layout::ShardsOnceLarge, 0),
            preparer: KeyPreparer::new(),
        }
    }

    /// An empty set with room for `coin_count` coins: a caller that knows the final size avoids
    /// the last doubling of the table.
    #[must_use]
    pub fn with_capacity(coin_count: usize) -> PreparedSet {
        PreparedSet {
            coins: ShardedCoins::with_capacity(Layout::OneTable, coin_count),
            preparer: KeyPreparer::new(),
        }
    }

    /// The coins of the strand at `position`, for as many threads to go through the set together. A
    /// set in one table has them all in its first strand.
    pub fn coins_of_strand(&self, position: usize) -> impl Iterator<Item = &Coin> + '_ {
        self.coins.coins_of_strand(position)
    }

    /// Every coin with its outpoint, in no particular order: to write the set elsewhere.
    pub fn coins(&self) -> impl Iterator<Item = (&OutPoint, &Coin)> + '_ {
        self.coins.iter().map(|(key, coin)| (&key.outpoint, coin))
    }

    /// The coins `changes` spends that it does not create itself, each once, keyed under this
    /// set's salt: those the check stage `prepared` for the block, or worked out here.
    #[must_use]
    pub fn spends_from_before(
        &self,
        changes: &BlockChanges,
        prepared: Option<&PreparedKeys>,
    ) -> KeyedOutPoints {
        match self.own_keys(prepared) {
            Some(keys) => KeyedOutPoints {
                salt_name: keys.salt_name,
                keys: keys.spends_from_before.clone(),
            },
            None => self.preparer.spends_from_before(changes),
        }
    }

    /// `outpoints`, each once, keyed under this set's salt.
    #[must_use]
    pub fn keyed<'outpoints>(
        &self,
        outpoints: impl Iterator<Item = &'outpoints OutPoint>,
    ) -> KeyedOutPoints {
        KeyedOutPoints {
            salt_name: self.preparer.salt_name,
            keys: each_once(
                outpoints.map(|outpoint| self.preparer.keyed(outpoint)),
                KeySet::default(),
            ),
        }
    }

    /// Takes out of `outpoints` those whose coin this set holds.
    pub fn leave_those_lacked(&self, outpoints: &mut KeyedOutPoints) {
        let salt_name = outpoints.salt_name;
        outpoints
            .keys
            .retain(|key| !self.coins.contains_key(&self.own_key(salt_name, key)));
    }

    /// Copies of the coins at `outpoints` this set holds, which are taken out of `outpoints`.
    pub fn copies_of_those_held(&self, outpoints: &mut KeyedOutPoints) -> Vec<(OutPoint, Coin)> {
        let salt_name = outpoints.salt_name;
        let mut held = Vec::new();
        outpoints.keys.retain(|key| {
            let Some(coin) = self.coins.get(&self.own_key(salt_name, key)) else {
                return true;
            };
            held.push((key.outpoint, coin.clone()));
            false
        });
        held
    }

    /// Moves the coins at `outpoints` this set holds into `destination`, and takes them out
    /// of `outpoints`; the outpoints moved. Not a spend, as [`PreparedSet::move_coin_into`].
    pub fn move_coins_into(
        &mut self,
        outpoints: &mut KeyedOutPoints,
        destination: &mut PreparedSet,
    ) -> Vec<OutPoint> {
        let salt_name = outpoints.salt_name;
        let mut moved = Vec::new();
        outpoints.keys.retain(|key| {
            let own_key = self.own_key(salt_name, key);
            let Some((held_key, coin)) = self.coins.remove_entry(&own_key) else {
                return true;
            };
            destination.insert_moved(held_key, coin, &self.preparer);
            moved.push(key.outpoint);
            false
        });
        moved
    }

    /// Takes in `coin`, unspent and read from a database: what a cache does with a coin it lacked.
    /// A coin that can never be spent is left, as when a block creates it.
    ///
    /// # Errors
    ///
    /// The set already holds a coin at `outpoint`: an internal fault.
    pub fn take_in(&mut self, outpoint: &OutPoint, coin: Coin) -> Result<(), ApplyError> {
        if is_unspendable(&coin.script_pubkey) {
            return Ok(());
        }
        let key = self.preparer.keyed(outpoint);
        let taken = self.coins.insert_if_vacant(key, coin);
        taken.map_err(|_refused| internal_fault("a coin read again while the set holds it"))
    }

    /// `outpoint`, keyed under this set's salt.
    #[must_use]
    pub fn key_of(&self, outpoint: &OutPoint) -> KeyedOutPoint {
        self.preparer.keyed(outpoint)
    }

    /// The coin at `key`, a key under this set's salt.
    #[must_use]
    pub fn coin_at(&self, key: &KeyedOutPoint) -> Option<&Coin> {
        self.coins.get(key)
    }

    /// Takes the coin at `key`, a key under this set's salt, out of the set. Not a spend: what a
    /// cache does with a coin that goes to another of its layers.
    pub fn take_at(&mut self, key: &KeyedOutPoint) -> Option<Coin> {
        self.coins.remove(key)
    }

    /// Puts `coin` at `key`, a key under this set's salt; the coin it replaces, if any.
    pub fn put_at(&mut self, key: KeyedOutPoint, coin: Coin) -> Option<Coin> {
        self.coins.insert(key, coin)
    }

    /// The coins, strand by strand, in the order of the strands, for as many threads to take some of
    /// them; none for a set in one table. The set holds nothing until they are given back
    /// ([`PreparedSet::put_strands`]).
    pub fn take_strands(&mut self) -> Option<Vec<CoinStrand>> {
        let strands = self.coins.part_into_strands()?;
        Some(
            strands
                .into_iter()
                .map(|coins| CoinStrand { coins })
                .collect(),
        )
    }

    /// Gives back what [`PreparedSet::take_strands`] took, in the same order.
    pub fn put_strands(&mut self, strands: Vec<CoinStrand>) {
        self.coins
            .join_strands(strands.into_iter().map(|strand| strand.coins));
    }

    /// Whether the set holds a coin at `outpoint`, without copying it.
    #[must_use]
    pub fn holds(&self, outpoint: &OutPoint) -> bool {
        self.coins.contains_key(&self.preparer.keyed(outpoint))
    }

    /// Drops the coin at `outpoint`, if the set holds one; whether it did. Not a spend: what a
    /// cache does with a coin its database already holds.
    pub fn forget(&mut self, outpoint: &OutPoint) -> bool {
        self.coins.remove(&self.preparer.keyed(outpoint)).is_some()
    }

    /// An empty set under this set's salt: coins move between the two without being hashed again.
    #[must_use]
    pub fn empty_with_same_salt(&self) -> PreparedSet {
        PreparedSet {
            coins: ShardedCoins::default(),
            preparer: self.preparer.clone(),
        }
    }

    /// The same, in shards ([`PreparedSet::new_in_shards`]).
    #[must_use]
    pub fn empty_with_same_salt_in_shards(&self) -> PreparedSet {
        PreparedSet {
            coins: ShardedCoins::with_capacity(Layout::ShardsOnceLarge, 0),
            preparer: self.preparer.clone(),
        }
    }

    /// Whether the coins are in shards, or go into them once they are many.
    #[must_use]
    pub fn is_in_shards(&self) -> bool {
        self.coins.layout() != Layout::OneTable
    }

    /// Whether the coins are in shards now: several threads can then work on them
    /// ([`PreparedSet::link`]).
    #[must_use]
    pub fn is_split(&self) -> bool {
        self.coins.layout() == Layout::Shards
    }

    /// Goes into shards now, however few coins there are: for a set made for shards, beside a larger
    /// one that several threads work on.
    pub fn split_now(&mut self) {
        self.coins.go_into_shards_now();
    }

    /// Moves the coin at `outpoint`, if this set holds one, into `destination`; whether
    /// it did. Not a spend: the coin leaves one table for the other, hashed again only
    /// when the two salts differ.
    pub fn move_coin_into(&mut self, outpoint: &OutPoint, destination: &mut PreparedSet) -> bool {
        let Some((key, coin)) = self.coins.remove_entry(&self.preparer.keyed(outpoint)) else {
            return false;
        };
        destination.insert_moved(key, coin, &self.preparer);
        true
    }

    /// Moves every coin of this set into `destination`, hashed again only when the two
    /// salts differ, one table of this set at a time ([`PreparedSet::move_matching_into`]).
    /// A coin of `destination` at the same outpoint is replaced: the moved coin is taken as
    /// the newer.
    pub fn move_all_into(self, destination: &mut PreparedSet) {
        self.move_matching_into(destination, |_coin| true);
    }

    /// Moves the coins `is_moved` accepts into `destination`, hashed again only when the two salts
    /// differ, and drops the others. One table of this set goes at a time, freed once gone
    /// through; between two sets in shards under one salt, its coins all go to the table at its
    /// place in `destination`. The two sets together never take much more memory than their coins
    /// call for.
    pub fn move_matching_into(
        self,
        destination: &mut PreparedSet,
        mut is_moved: impl FnMut(&Coin) -> bool,
    ) {
        let PreparedSet { coins, preparer } = self;
        let is_table_for_table = preparer.salt_name == destination.preparer.salt_name
            && coins.table_count() == destination.coins.table_count();
        for (position, table) in coins.into_tables().enumerate() {
            if is_table_for_table {
                let moved_count = count_matching(&table, &mut is_moved);
                destination
                    .coins
                    .reserve_in_empty_table(position, moved_count);
            }
            for (key, coin) in table {
                if is_moved(&coin) {
                    destination.insert_moved(key, coin, &preparer);
                }
            }
        }
    }

    /// Keeps only the coins `is_kept` accepts and gives back the room of the others, table after
    /// table.
    pub fn keep_only(&mut self, is_kept: impl FnMut(&Coin) -> bool) {
        self.coins.keep_only(is_kept);
    }

    /// The room of the set's tables, in coins.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.coins.capacity()
    }

    /// The bytes the tables take, as they are: a table that grew keeps its size when its coins
    /// leave.
    #[must_use]
    pub fn table_bytes(&self) -> u64 {
        self.coins.table_bytes()
    }

    /// The bytes this set would take, tables and scripts, with every coin of `source` moved into
    /// it ([`PreparedSet::move_all_into`]).
    #[must_use]
    pub fn bytes_after_taking(&self, source: &PreparedSet) -> u64 {
        let tables = self.coins.table_bytes_after_taking(&source.coins);
        tables
            .saturating_add(self.script_heap_bytes())
            .saturating_add(source.script_heap_bytes())
    }

    /// The heap the scripts of the coins take, estimated ([`estimated_script_heap_bytes`]). It is
    /// kept as coins enter and leave, and costs nothing to read.
    #[must_use]
    pub fn script_heap_bytes(&self) -> u64 {
        self.coins.script_heap_bytes()
    }

    /// Inserts `coin` at `key`, a key under `source_preparer`'s salt.
    fn insert_moved(&mut self, key: KeyedOutPoint, coin: Coin, source_preparer: &KeyPreparer) {
        let own_key = self.own_key(source_preparer.salt_name, &key);
        self.coins.insert(own_key, coin);
    }

    /// A set holding `coins`, created as if by one transaction.
    ///
    /// # Errors
    ///
    /// Two coins share an outpoint.
    pub fn holding(coins: &[(OutPoint, Coin)]) -> Result<PreparedSet, ApplyError> {
        let changes = funding_changes(coins);
        let mut set = PreparedSet::new();
        set.connect_changes(&changes, None)?;
        Ok(set)
    }

    /// The salt the check stage must hash this set's keys with.
    #[must_use]
    pub fn key_preparer(&self) -> &KeyPreparer {
        &self.preparer
    }

    /// Whether `other` holds exactly the same coins: as many, and each of this set's
    /// coins at the same outpoint there.
    ///
    /// # Errors
    ///
    /// `other` cannot be read.
    pub fn holds_the_same_coins_as(&self, other: &dyn UtxoStore) -> Result<bool, ApplyError> {
        if self.coins.len() != other.coin_count() {
            return Ok(false);
        }
        for (key, coin) in self.coins.iter() {
            let other_coin = other.coin(&key.outpoint)?;
            if other_coin.as_ref() != Some(coin) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The block's prepared keys when they are under this set's salt; otherwise the set
    /// computes its keys itself.
    fn own_keys<'keys>(
        &self,
        prepared: Option<&'keys PreparedKeys>,
    ) -> Option<&'keys PreparedKeys> {
        prepared.filter(|keys| keys.salt_name == self.preparer.salt_name)
    }

    fn own_keys_mut<'keys>(
        &self,
        prepared: Option<&'keys mut PreparedKeys>,
    ) -> Option<&'keys mut PreparedKeys> {
        prepared.filter(|keys| keys.salt_name == self.preparer.salt_name)
    }

    /// `key`, hashed under the salt `salt_name` names, under this set's own.
    fn own_key(&self, salt_name: SaltName, key: &KeyedOutPoint) -> KeyedOutPoint {
        if salt_name == self.preparer.salt_name {
            *key
        } else {
            self.preparer.keyed(&key.outpoint)
        }
    }

    /// The key of the spend at `spent_index`: prepared, or computed here.
    fn spent_key(
        &self,
        prepared: Option<&PreparedKeys>,
        spent_index: usize,
        outpoint: &OutPoint,
    ) -> Result<KeyedOutPoint, ApplyError> {
        let Some(keys) = prepared else {
            return Ok(self.preparer.keyed(outpoint));
        };
        keys.spent_key(spent_index, outpoint)
            .ok_or_else(|| keys_of_another_block(outpoint))
    }

    /// The key of the creation at `created_index`, and whether it can be spent.
    fn created_key(
        &self,
        prepared: Option<&PreparedKeys>,
        created_index: usize,
        creation: &CoinCreation,
    ) -> Result<Option<KeyedOutPoint>, ApplyError> {
        let Some(keys) = prepared else {
            if is_unspendable(&creation.coin.script_pubkey) {
                return Ok(None);
            }
            return Ok(Some(self.preparer.keyed(&creation.outpoint)));
        };
        let prepared_creation = keys
            .creation(created_index, &creation.outpoint)
            .ok_or_else(|| keys_of_another_block(&creation.outpoint))?;
        match prepared_creation.coin {
            PreparedCoin::Unspendable => Ok(None),
            PreparedCoin::Built(_) | PreparedCoin::Taken => Ok(Some(prepared_creation.key)),
        }
    }
}

/// The coins of one strand of a set in shards.
#[derive(Clone)]
pub struct CoinStrand {
    coins: ShardedCoins,
}

/// The number of coins only: the hashes are secret.
impl fmt::Debug for CoinStrand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoinStrand")
            .field("coin_count", &self.coins.len())
            .finish_non_exhaustive()
    }
}

impl CoinStrand {
    /// Takes the coin at `key` out.
    pub fn take(&mut self, key: &KeyedOutPoint) -> Option<Coin> {
        self.coins.remove(key)
    }

    /// Puts `coin` at `key`; the coin it replaces, if any.
    pub fn put(&mut self, key: KeyedOutPoint, coin: Coin) -> Option<Coin> {
        self.coins.insert(key, coin)
    }

    /// [`PreparedSet::keep_only`], for this strand.
    pub fn keep_only(&mut self, is_kept: impl FnMut(&Coin) -> bool) {
        self.coins.keep_only(is_kept);
    }

    /// [`PreparedSet::move_matching_into`], for this strand and the same one of another set under
    /// the same salt.
    pub fn move_matching_into(
        self,
        destination: &mut CoinStrand,
        mut is_moved: impl FnMut(&Coin) -> bool,
    ) {
        for (position, table) in self.coins.into_tables().enumerate() {
            let moved_count = count_matching(&table, &mut is_moved);
            let coins = &mut destination.coins;
            coins.reserve_in_empty_table(position, moved_count);
            for (key, coin) in table {
                if is_moved(&coin) {
                    coins.insert(key, coin);
                }
            }
        }
    }
}

impl UtxoStore for PreparedSet {
    /// Without prepared keys: the hashes are computed and the coins copied here.
    fn apply_block(&mut self, changes: &BlockChanges) -> Result<SpentCoins, ApplyError> {
        self.connect_changes(changes, None)
    }

    fn undo_block(
        &mut self,
        changes: &BlockChanges,
        spent_coins: &SpentCoins,
    ) -> Result<(), ApplyError> {
        self.disconnect_prepared(changes, spent_coins, None)
    }

    fn coin(&self, outpoint: &OutPoint) -> Result<Option<Coin>, ApplyError> {
        let key = self.preparer.keyed(outpoint);
        Ok(self.coins.get(&key).cloned())
    }

    fn coin_count(&self) -> usize {
        PreparedSet::coin_count(self)
    }
}

impl PreparedSet {
    /// How many coins the set holds.
    #[must_use]
    pub fn coin_count(&self) -> usize {
        self.coins.len()
    }
}

/// The coins of `table` that `is_moved` accepts.
fn count_matching(table: &CoinTable, is_moved: &mut impl FnMut(&Coin) -> bool) -> usize {
    let mut count: usize = 0;
    for coin in table.values() {
        if is_moved(coin) {
            count = count.saturating_add(1);
        }
    }
    count
}

/// A block creating `coins`, as if by one transaction: how a set is funded.
pub(crate) fn funding_changes(coins: &[(OutPoint, Coin)]) -> BlockChanges {
    let mut created = Vec::with_capacity(coins.len());
    for (outpoint, coin) in coins {
        created.push(CoinCreation {
            outpoint: *outpoint,
            coin: coin.clone(),
            rule: CreationRule::MustBeNew,
        });
    }
    BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created,
        }],
    }
}
