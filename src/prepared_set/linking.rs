// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Connecting several blocks at once, on several threads.
//!
//! The tables of a set in shards are parted into strands, and the hash of an outpoint chooses its
//! strand ([`super::strand_order`]). Each strand goes through its own changes, block after block in
//! the order of the chain: what it finds is what one thread would have found, since no other strand
//! ever touches its coins.
//!
//! That holds as long as every coin spent is there and every coin created is new. At the first
//! change that is neither, everything is taken back, in every strand, and the caller connects the
//! same blocks one by one: the path of one thread is the only one that ever refuses a block.

use std::sync::Arc;

use bitcoin2050_consensus::Bip30Check;
use bitcoin2050_utxo_store::{ApplyError, Coin, OutPoint, SpentCoins};

use super::PreparedSet;
use super::blocks_to_link::{BlockToLink, BlocksToLink};
use super::connection::internal_fault;
use super::keys::{KeyedOutPoint, PreparedCoin, PreparedKeys};
use super::sharded_coins::ShardedCoins;
use super::strand_order::{Change, STRAND_COUNT, strand_of};
use crate::crew::{Crew, SharedTask};

/// The changes worth one thread more: a few tenths of a millisecond of work.
const CHANGES_PER_THREAD: usize = 2_048;

/// Where a strand finds the coins that the set lacks: nowhere for a set that is whole, in the
/// layers under it for a cache. One for each strand, for its coins alone.
pub trait CoinsBeneath: Send + 'static {
    /// Takes the coin at `key`, which a block spends.
    fn take(&mut self, key: &KeyedOutPoint) -> CoinBeneath;

    /// Takes back [`CoinBeneath::Awaited`], said of the coin at `key`.
    fn forget_awaited(&mut self, key: &KeyedOutPoint);
}

/// What lies beneath a set for a coin it lacks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoinBeneath {
    /// This coin. It is the set's from now on: taken back, its spend puts it in the set.
    Found(Coin),
    /// Perhaps a coin, which takes a while to read: it is given later ([`SpentTogether::give`]).
    Awaited,
    /// No coin.
    Missing,
}

/// A set that holds every coin.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NothingBeneath;

/// How many strands a set in shards has: as many as [`PreparedSet::link`] wants to know what lies
/// beneath.
pub const STRANDS: usize = STRAND_COUNT;

impl CoinsBeneath for NothingBeneath {
    fn take(&mut self, _key: &KeyedOutPoint) -> CoinBeneath {
        CoinBeneath::Missing
    }

    fn forget_awaited(&mut self, _key: &KeyedOutPoint) {}
}

/// The coins that blocks connected together spent, strand by strand.
#[derive(Debug)]
pub struct SpentTogether {
    /// For each strand, for each block, the coins it spent, in the order of its spends; none in
    /// the place of a coin awaited.
    by_strand: Vec<Vec<Vec<Option<Coin>>>>,
    /// For each block, the coins awaited, sorted by outpoint.
    awaited: Vec<Vec<AwaitedCoin>>,
}

/// The place of a coin that is still to be given.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct AwaitedCoin {
    outpoint: OutPoint,
    strand: usize,
    /// Its place among the coins that its strand spent in its block.
    place: usize,
}

/// A strand at work: its tables, what lies beneath them, and what it did.
struct Strand<Beneath> {
    position: usize,
    tables: ShardedCoins,
    beneath: Beneath,
    /// For each block begun, the coins spent.
    spent: Vec<Vec<Option<Coin>>>,
    /// The changes made of the last block begun.
    changes_of_last_block: usize,
    awaited: Vec<(usize, AwaitedCoin)>,
    is_stopped: bool,
}

/// A change that only the path of one thread may judge.
struct Irregular;

impl PreparedSet {
    /// Connects `blocks`, which follow one another, on the threads of `crew`: the coins they spent,
    /// or none when the set was left as it was, for the caller to connect them one by one. That is
    /// for a set in one table, a block that must be connected alone, and any coin missing or
    /// already there.
    ///
    /// `beneath` gives what lies beneath each strand, in order, and is replaced by the same, used.
    pub fn link<Beneath: CoinsBeneath>(
        &mut self,
        blocks: &BlocksToLink,
        beneath: &mut Vec<Beneath>,
        crew: &Crew<'_>,
    ) -> Option<SpentTogether> {
        let blocks = blocks.shared();
        if !self.can_link(blocks) || beneath.len() != STRAND_COUNT {
            return None;
        }
        let strands_of_tables = self.coins.part_into_strands()?;
        let mut strands = Vec::with_capacity(STRAND_COUNT);
        let parts = strands_of_tables.into_iter().zip(beneath.drain(..));
        for (position, (tables, beneath_tables)) in parts.enumerate() {
            strands.push(Strand::new(position, tables, beneath_tables, blocks.len()));
        }
        let mut strands = on_every_strand(strands, blocks, crew, Strand::link);
        let is_stopped = strands.iter().any(|strand| strand.is_stopped);
        if is_stopped {
            strands = on_every_strand(strands, blocks, crew, Strand::unlink);
        }
        let spent = SpentTogether::taken_from(&mut strands, blocks.len());
        self.join(strands, beneath);
        (!is_stopped).then_some(spent)
    }

    /// Takes back what [`PreparedSet::link`] did with `blocks`, which spent `spent`: the set and what
    /// lies `beneath` hold what they held before, the coins that were found beneath now in the set.
    pub fn unlink<Beneath: CoinsBeneath>(
        &mut self,
        blocks: &BlocksToLink,
        spent: SpentTogether,
        beneath: &mut Vec<Beneath>,
        crew: &Crew<'_>,
    ) {
        let blocks = blocks.shared();
        let Some(strands_of_tables) = self.coins.part_into_strands() else {
            return;
        };
        let last_block = blocks.len().saturating_sub(1);
        let mut strands = Vec::with_capacity(STRAND_COUNT);
        let parts = strands_of_tables.into_iter().zip(beneath.drain(..));
        for ((position, (tables, beneath_tables)), spent_by_strand) in
            parts.enumerate().zip(spent.by_strand)
        {
            let mut strand = Strand::new(position, tables, beneath_tables, 0);
            strand.spent = spent_by_strand;
            strand.changes_of_last_block = blocks.get(last_block).map_or(0, |block| {
                let order = block.keys.strand_order.as_ref();
                order.map_or(0, |order| order.of_strand(position).len())
            });
            strands.push(strand);
        }
        let strands = on_every_strand(strands, blocks, crew, Strand::unlink);
        self.join(strands, beneath);
    }

    /// Whether every block has its changes sorted by strand under this set's salt.
    fn can_link(&self, blocks: &[BlockToLink]) -> bool {
        blocks.iter().all(|block| {
            block.keys.salt_name == self.preparer.salt_name && block.keys.strand_order.is_some()
        })
    }

    fn join<Beneath>(&mut self, strands: Vec<Strand<Beneath>>, beneath: &mut Vec<Beneath>) {
        let mut tables = Vec::with_capacity(STRAND_COUNT);
        for strand in strands {
            tables.push(strand.tables);
            beneath.push(strand.beneath);
        }
        self.coins.join_strands(tables);
    }
}

/// Does `work` on every strand, on the threads of `crew` when it is worth it; the strands, in their
/// order.
fn on_every_strand<Beneath: CoinsBeneath>(
    strands: Vec<Strand<Beneath>>,
    blocks: &Arc<Vec<BlockToLink>>,
    crew: &Crew<'_>,
    work: fn(&mut Strand<Beneath>, &[BlockToLink]),
) -> Vec<Strand<Beneath>> {
    let mut tasks: Vec<SharedTask<Strand<Beneath>>> = Vec::with_capacity(strands.len());
    for mut strand in strands {
        let blocks = Arc::clone(blocks);
        tasks.push(Box::new(move || {
            work(&mut strand, &blocks);
            strand
        }));
    }
    crew_for(blocks, crew).share(tasks)
}

/// As many threads of `crew` as the changes of `blocks` are worth.
fn crew_for<'run>(blocks: &[BlockToLink], crew: &Crew<'run>) -> Crew<'run> {
    let mut change_count: usize = 0;
    for block in blocks {
        change_count = change_count.saturating_add(block.keys.change_count());
    }
    crew.at_most(change_count.div_ceil(CHANGES_PER_THREAD))
}

impl PreparedKeys {
    /// The coins the block spends, and those it creates that can be spent.
    #[must_use]
    pub fn change_count(&self) -> usize {
        match &self.strand_order {
            Some(order) => order.change_count(),
            None => self.spent_keys.len().saturating_add(self.creations.len()),
        }
    }
}

impl<Beneath: CoinsBeneath> Strand<Beneath> {
    fn new(
        position: usize,
        tables: ShardedCoins,
        beneath: Beneath,
        block_count: usize,
    ) -> Strand<Beneath> {
        Strand {
            position,
            tables,
            beneath,
            spent: Vec::with_capacity(block_count),
            changes_of_last_block: 0,
            awaited: Vec::new(),
            is_stopped: false,
        }
    }

    /// Goes through the changes of `blocks` that are of this strand, up to the first one that is
    /// not regular.
    fn link(&mut self, blocks: &[BlockToLink]) {
        for (block_position, block) in blocks.iter().enumerate() {
            if self.link_block(block_position, block).is_err() {
                self.is_stopped = true;
                return;
            }
        }
    }

    fn link_block(&mut self, block_position: usize, block: &BlockToLink) -> Result<(), Irregular> {
        self.changes_of_last_block = 0;
        self.spent.push(Vec::new());
        let order = block.keys.strand_order.as_ref().ok_or(Irregular)?;
        if block.bip30 == Bip30Check::Checked {
            self.expect_no_new_coin_unspent(&block.keys)?;
        }
        let changes = order.of_strand(self.position);
        let mut spent = Vec::with_capacity(changes.len());
        for change in changes {
            let is_done = match change {
                Change::Spend(index) => self.spend(block_position, &block.keys, index, &mut spent),
                Change::Creation(index) => self.create(&block.keys, index),
            };
            if is_done.is_err() {
                self.keep_spent(spent);
                return Err(Irregular);
            }
            self.changes_of_last_block = self.changes_of_last_block.saturating_add(1);
        }
        spent.shrink_to_fit();
        self.keep_spent(spent);
        Ok(())
    }

    /// Puts `spent` in the place of the last block begun.
    fn keep_spent(&mut self, spent: Vec<Option<Coin>>) {
        if let Some(of_last_block) = self.spent.last_mut() {
            *of_last_block = spent;
        }
    }

    /// BIP30, before the first change of the block.
    fn expect_no_new_coin_unspent(&self, keys: &PreparedKeys) -> Result<(), Irregular> {
        let order = keys.strand_order.as_ref().ok_or(Irregular)?;
        for change in order.of_strand(self.position) {
            let Change::Creation(index) = change else {
                continue;
            };
            let creation = keys.creations.get(index).ok_or(Irregular)?;
            if self.tables.contains_key(&creation.key) {
                return Err(Irregular);
            }
        }
        Ok(())
    }

    fn spend(
        &mut self,
        block_position: usize,
        keys: &PreparedKeys,
        index: usize,
        spent: &mut Vec<Option<Coin>>,
    ) -> Result<(), Irregular> {
        let key = keys.spent_keys.get(index).ok_or(Irregular)?;
        if let Some(coin) = self.tables.remove(key) {
            spent.push(Some(coin));
            return Ok(());
        }
        match self.beneath.take(key) {
            CoinBeneath::Found(coin) => spent.push(Some(coin)),
            CoinBeneath::Awaited => {
                let awaited = AwaitedCoin {
                    outpoint: key.outpoint,
                    strand: self.position,
                    place: spent.len(),
                };
                self.awaited.push((block_position, awaited));
                spent.push(None);
            }
            CoinBeneath::Missing => return Err(Irregular),
        }
        Ok(())
    }

    fn create(&mut self, keys: &PreparedKeys, index: usize) -> Result<(), Irregular> {
        let creation = keys.creations.get(index).ok_or(Irregular)?;
        // Taken by a connection that was undone since: only the block itself still has the coin.
        let PreparedCoin::Built(coin) = &creation.coin else {
            return Err(Irregular);
        };
        let inserted = self.tables.insert_if_vacant(creation.key, coin.clone());
        inserted.map_err(|_already_there| Irregular)
    }

    /// Takes back every change made, the newest first.
    fn unlink(&mut self, blocks: &[BlockToLink]) {
        let mut done_in_block = Some(self.changes_of_last_block);
        while let Some(mut spent) = self.spent.pop() {
            let Some(block) = blocks.get(self.spent.len()) else {
                continue;
            };
            let Some(order) = &block.keys.strand_order else {
                continue;
            };
            let changes = order.of_strand(self.position);
            // Every change of the blocks before the last one begun.
            let done_count = done_in_block.take().unwrap_or(changes.len());
            let not_done_count = changes.len().saturating_sub(done_count);
            for change in changes.rev().skip(not_done_count) {
                match change {
                    Change::Spend(index) => self.take_back_spend(&block.keys, index, &mut spent),
                    Change::Creation(index) => self.take_back_creation(&block.keys, index),
                }
            }
        }
        self.awaited.clear();
    }

    fn take_back_spend(
        &mut self,
        keys: &PreparedKeys,
        index: usize,
        spent: &mut Vec<Option<Coin>>,
    ) {
        let (Some(key), Some(coin)) = (keys.spent_keys.get(index), spent.pop()) else {
            return;
        };
        match coin {
            Some(coin) => {
                self.tables.insert(*key, coin);
            }
            None => self.beneath.forget_awaited(key),
        }
    }

    fn take_back_creation(&mut self, keys: &PreparedKeys, index: usize) {
        if let Some(creation) = keys.creations.get(index) {
            self.tables.remove(&creation.key);
        }
    }
}

impl SpentTogether {
    /// What `strands` spent, taken from them.
    fn taken_from<Beneath>(strands: &mut [Strand<Beneath>], block_count: usize) -> SpentTogether {
        let mut by_strand = Vec::with_capacity(strands.len());
        let mut awaited = vec![Vec::new(); block_count];
        for strand in strands {
            by_strand.push(std::mem::take(&mut strand.spent));
            for (block_position, coin) in strand.awaited.drain(..) {
                if let Some(of_block) = awaited.get_mut(block_position) {
                    of_block.push(coin);
                }
            }
        }
        for of_block in &mut awaited {
            of_block.sort_unstable();
        }
        SpentTogether { by_strand, awaited }
    }

    /// The coins awaited for the block at `block_position`, sorted.
    #[must_use]
    pub fn awaited_by(&self, block_position: usize) -> Vec<OutPoint> {
        let awaited = self.awaited.get(block_position);
        let coins = awaited.map(Vec::as_slice).unwrap_or_default();
        coins.iter().map(|coin| coin.outpoint).collect()
    }

    /// Gives the coins the block at `block_position` awaited, in the order of
    /// [`SpentTogether::awaited_by`]; whether each was there. One that was not makes the block
    /// invalid: [`PreparedSet::unlink`] is then due.
    #[must_use]
    pub fn give(&mut self, block_position: usize, coins: Vec<Option<Coin>>) -> bool {
        let Some(awaited) = self.awaited.get_mut(block_position) else {
            return coins.is_empty();
        };
        let mut is_every_coin_there = awaited.len() == coins.len();
        for (awaited_coin, coin) in std::mem::take(awaited).into_iter().zip(coins) {
            is_every_coin_there &= coin.is_some();
            let of_strand = self.by_strand.get_mut(awaited_coin.strand);
            let of_block = of_strand.and_then(|blocks| blocks.get_mut(block_position));
            if let Some(place) = of_block.and_then(|spent| spent.get_mut(awaited_coin.place)) {
                *place = coin;
            }
        }
        is_every_coin_there
    }

    /// The coins each of `blocks` spent, in the order of its inputs.
    ///
    /// # Errors
    ///
    /// An internal fault when a coin awaited was never given: the set holds blocks whose coins are
    /// unknown.
    pub fn into_spent_coins(
        self,
        blocks: &BlocksToLink,
        crew: &Crew<'_>,
    ) -> Result<Vec<SpentCoins>, ApplyError> {
        let blocks = blocks.shared();
        let mut strands: Vec<_> = self.by_strand.into_iter().map(Vec::into_iter).collect();
        let mut tasks: Vec<SharedTask<Option<SpentCoins>>> = Vec::with_capacity(blocks.len());
        for block_position in 0..blocks.len() {
            let of_block = strands.iter_mut().map(Iterator::next).collect();
            let blocks = Arc::clone(blocks);
            tasks.push(Box::new(move || {
                let keys = &blocks.get(block_position)?.keys;
                in_order_of_inputs(&keys.spent_keys, of_block)
            }));
        }
        let spent_coins: Option<Vec<SpentCoins>> =
            crew_for(blocks, crew).share(tasks).into_iter().collect();
        spent_coins.ok_or_else(|| internal_fault("a coin spent by linked blocks was never given"))
    }
}

/// The coins at `spent_keys`, each taken from its strand, whose coins are in the same order.
fn in_order_of_inputs(
    spent_keys: &[KeyedOutPoint],
    by_strand: Vec<Option<Vec<Option<Coin>>>>,
) -> Option<SpentCoins> {
    let mut strands = Vec::with_capacity(STRAND_COUNT);
    for of_strand in by_strand {
        strands.push(of_strand.unwrap_or_default().into_iter());
    }
    let mut spent = Vec::with_capacity(spent_keys.len());
    for key in spent_keys {
        let coin = strands.get_mut(strand_of(key.hash))?.next()??;
        spent.push((key.outpoint, coin));
    }
    Some(SpentCoins {
        spent,
        replaced: Vec::new(),
    })
}

#[cfg(test)]
mod tests;
