// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Outpoints keyed under the salt of a set: what a cache of coins keeps to know which of them the
//! layers under it have. They are in strands, as the tables of the set are, so that the thread that
//! works on a strand of the coins has the outpoints of the same coins, and no other.

use std::fmt;

use super::keys::{KeySet, KeyedOutPoint};
use super::strand_order::{STRAND_COUNT, strand_of};

/// hashbrown fills its buckets up to seven eighths, and all but one below eight buckets.
const LOAD_NUMERATOR: usize = 7;
const LOAD_DENOMINATOR: usize = 8;
/// A bucket: the entry, and its control byte.
const BUCKET_BYTES: usize = size_of::<KeyedOutPoint>() + 1;

/// Outpoints, each once, all keyed under the salt of one set.
#[derive(Clone)]
pub struct OutPointSet {
    /// [`STRAND_COUNT`] of them, unless they are away ([`OutPointSet::take_strands`]).
    strands: Vec<OutPointStrand>,
}

/// The outpoints of one strand.
#[derive(Clone, Default)]
pub struct OutPointStrand {
    keys: KeySet,
}

impl Default for OutPointSet {
    fn default() -> OutPointSet {
        OutPointSet {
            strands: vec![OutPointStrand::default(); STRAND_COUNT],
        }
    }
}

/// Counts only: the hashes are the set's secret.
impl fmt::Debug for OutPointSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutPointSet")
            .field("count", &self.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for OutPointStrand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutPointStrand")
            .field("count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl OutPointSet {
    /// Adds the outpoint of `key`; whether it was not there.
    pub fn insert(&mut self, key: KeyedOutPoint) -> bool {
        let strand = self.strands.get_mut(strand_of(key.hash));
        strand.is_some_and(|strand| strand.insert(key))
    }

    /// Whether the outpoint of `key` is there.
    #[must_use]
    pub fn contains(&self, key: &KeyedOutPoint) -> bool {
        let strand = self.strands.get(strand_of(key.hash));
        strand.is_some_and(|strand| strand.keys.contains(key))
    }

    /// How many outpoints there are.
    #[must_use]
    pub fn len(&self) -> usize {
        let mut count: usize = 0;
        for strand in &self.strands {
            count = count.saturating_add(strand.keys.len());
        }
        count
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.strands.iter().all(|strand| strand.keys.is_empty())
    }

    /// Every outpoint, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = &KeyedOutPoint> + '_ {
        self.strands.iter().flat_map(|strand| &strand.keys)
    }

    /// Those of the strand at `position`.
    pub fn of_strand(&self, position: usize) -> impl Iterator<Item = &KeyedOutPoint> + '_ {
        let strand = self.strands.get(position);
        strand.into_iter().flat_map(|strand| &strand.keys)
    }

    /// Keeps those `is_kept` accepts.
    pub fn retain(&mut self, mut is_kept: impl FnMut(&KeyedOutPoint) -> bool) {
        for strand in &mut self.strands {
            strand.keys.retain(&mut is_kept);
        }
    }

    /// The bytes the tables take, as they are.
    #[must_use]
    pub fn table_bytes(&self) -> u64 {
        let mut buckets: usize = 0;
        for strand in &self.strands {
            buckets = buckets.saturating_add(buckets_with_room_for(strand.keys.capacity()));
        }
        u64::try_from(buckets.saturating_mul(BUCKET_BYTES)).unwrap_or(u64::MAX)
    }

    /// The outpoints, strand by strand, in the order of the strands: the set holds nothing until they
    /// are given back ([`OutPointSet::put_strands`]).
    #[must_use]
    pub fn take_strands(&mut self) -> Vec<OutPointStrand> {
        std::mem::take(&mut self.strands)
    }

    /// Gives back what [`OutPointSet::take_strands`] took, in the same order.
    pub fn put_strands(&mut self, strands: Vec<OutPointStrand>) {
        self.strands = strands;
    }
}

impl OutPointStrand {
    /// Adds the outpoint of `key`; whether it was not there.
    pub fn insert(&mut self, key: KeyedOutPoint) -> bool {
        self.keys.insert(key)
    }

    /// Keeps those `is_kept` accepts.
    pub fn retain(&mut self, is_kept: impl FnMut(&KeyedOutPoint) -> bool) {
        self.keys.retain(is_kept);
    }

    /// Takes the outpoint of `key` out; whether it was there.
    pub fn remove(&mut self, key: &KeyedOutPoint) -> bool {
        self.keys.remove(key)
    }
}

/// The buckets of a table with room for `room` outpoints.
fn buckets_with_room_for(room: usize) -> usize {
    if room == 0 {
        return 0;
    }
    if room < LOAD_DENOMINATOR {
        return room.saturating_add(1);
    }
    (room.saturating_mul(LOAD_DENOMINATOR) / LOAD_NUMERATOR).next_power_of_two()
}
