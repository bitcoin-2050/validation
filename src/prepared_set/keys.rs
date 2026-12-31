// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The keys of a set: outpoints hashed with a secret salt.
//!
//! Whoever makes a transaction chooses a part of its txid: with a hash anyone can compute, they
//! could pile coins up in one bucket of the table and slow every node down. The hash is that of the
//! standard library's `RandomState`, whose keys are drawn at random; every set has its own, and
//! neither its keys nor its hashes ever leave the crate.

use std::collections::HashSet;
use std::fmt;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState};

use bitcoin2050_utxo_store::{
    BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, is_unspendable,
};

use super::strand_order::{Change, StrandOrder};

/// Hashed under a salt to name it: two salts share both names with probability 2^-128.
const SALT_NAME_PROBES: [u64; 2] = [0x5a17_ed00_7b01_4e5f, 0x0dd5_a17e_d9a3_e002];

/// The name of a salt: the keyed hashes of the probes.
pub(super) type SaltName = [u64; 2];

/// The salted hash of outpoints, shared by a set and the stage that prepares its keys.
#[derive(Clone)]
pub struct KeyPreparer {
    hasher: RandomState,
    pub(super) salt_name: SaltName,
}

impl KeyPreparer {
    /// A hasher with fresh random keys.
    #[must_use]
    pub fn new() -> KeyPreparer {
        let hasher = RandomState::new();
        let salt_name = SALT_NAME_PROBES.map(|probe| hasher.hash_one(probe));
        KeyPreparer { hasher, salt_name }
    }

    /// The keyed hash of `outpoint` under this salt.
    pub(super) fn key_hash(&self, outpoint: &OutPoint) -> u64 {
        self.hasher.hash_one(outpoint)
    }

    pub(super) fn keyed(&self, outpoint: &OutPoint) -> KeyedOutPoint {
        KeyedOutPoint {
            hash: self.key_hash(outpoint),
            outpoint: *outpoint,
        }
    }

    /// The keyed hash of every outpoint `changes` spends and creates, in block order, and
    /// the set's own copy of every new coin that can be spent: all that the ordered thread
    /// would otherwise hash, read or allocate.
    pub(crate) fn prepare(&self, changes: &BlockChanges) -> PreparedKeys {
        let mut spent_keys = Vec::new();
        let mut creations = Vec::new();
        let mut hashes_in_order = Vec::new();
        let mut is_ordinary = true;
        for transaction in &changes.transactions {
            for outpoint in &transaction.spent {
                let key = self.keyed(outpoint);
                hashes_in_order.push((key.hash, Change::Spend(spent_keys.len())));
                spent_keys.push(key);
            }
            for creation in &transaction.created {
                let prepared = self.prepare_creation(creation);
                is_ordinary &= is_ordinary_creation(creation);
                if !matches!(prepared.coin, PreparedCoin::Unspendable) {
                    let change = Change::Creation(creations.len());
                    hashes_in_order.push((prepared.key.hash, change));
                }
                creations.push(prepared);
            }
        }
        let created_keys = creations.iter().map(|creation| creation.key);
        let spends_from_before = spends_beyond(&spent_keys, created_keys);
        let strand_order = if is_ordinary {
            StrandOrder::sort(&hashes_in_order)
        } else {
            None
        };
        PreparedKeys {
            salt_name: self.salt_name,
            spent_keys,
            spends_from_before,
            creations,
            strand_order,
        }
    }

    /// The coins `changes` spends that it does not create itself, keyed under this salt.
    pub(super) fn spends_from_before(&self, changes: &BlockChanges) -> KeyedOutPoints {
        let mut spent_keys = Vec::new();
        let mut created_keys = Vec::new();
        for transaction in &changes.transactions {
            for outpoint in &transaction.spent {
                spent_keys.push(self.keyed(outpoint));
            }
            for creation in &transaction.created {
                created_keys.push(self.keyed(&creation.outpoint));
            }
        }
        KeyedOutPoints {
            salt_name: self.salt_name,
            keys: spends_beyond(&spent_keys, created_keys.into_iter()),
        }
    }

    fn prepare_creation(&self, creation: &CoinCreation) -> PreparedCreation {
        let coin = if is_unspendable(&creation.coin.script_pubkey) {
            PreparedCoin::Unspendable
        } else {
            PreparedCoin::Built(creation.coin.clone())
        };
        PreparedCreation {
            key: self.keyed(&creation.outpoint),
            coin,
        }
    }
}

impl Default for KeyPreparer {
    fn default() -> Self {
        KeyPreparer::new()
    }
}

/// Says only that a salt is there: neither its keys nor the hashes it gives are ever shown.
impl fmt::Debug for KeyPreparer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KeyPreparer { .. }")
    }
}

/// Outpoints with their hashes under one salt, each once: what a cache of coins looks up in its
/// tables for each block, hashed once
/// ([`PreparedSet::spends_from_before`](super::PreparedSet::spends_from_before)). Each once, since
/// a block may spend a coin twice, and be refused for it: looked up twice, the coin would be
/// brought into the cache twice.
#[derive(Clone)]
pub struct KeyedOutPoints {
    pub(super) salt_name: SaltName,
    pub(super) keys: Vec<KeyedOutPoint>,
}

impl KeyedOutPoints {
    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Keeps those `is_kept` accepts.
    pub fn retain(&mut self, mut is_kept: impl FnMut(&OutPoint) -> bool) {
        self.keys.retain(|key| is_kept(&key.outpoint));
    }

    /// The same, each with its hash.
    pub fn retain_keys(&mut self, is_kept: impl FnMut(&KeyedOutPoint) -> bool) {
        self.keys.retain(is_kept);
    }

    /// Each, with its hash, in their order.
    pub fn iter(&self) -> impl Iterator<Item = &KeyedOutPoint> + '_ {
        self.keys.iter()
    }

    /// The outpoints, without their hashes.
    #[must_use]
    pub fn into_outpoints(self) -> Vec<OutPoint> {
        self.keys.into_iter().map(|key| key.outpoint).collect()
    }
}

/// Counts only: the hashes are the set's secret.
impl fmt::Debug for KeyedOutPoints {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyedOutPoints")
            .field("count", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// The keyed hashes of a block's outpoints under one salt, each with its outpoint (what
/// it spends, then what it creates, each in block order), and the set's own copy of each
/// new coin. Built only by the check stage, from the block's own changes.
#[derive(Clone)]
pub struct PreparedKeys {
    pub(super) salt_name: SaltName,
    pub(super) spent_keys: Vec<KeyedOutPoint>,
    /// Of them, each once, those of the coins the block does not create itself.
    pub(super) spends_from_before: Vec<KeyedOutPoint>,
    pub(super) creations: Vec<PreparedCreation>,
    /// The changes of each strand of a set; none for a block that must be connected alone, which
    /// may replace an unspent coin or creates more money than there can be.
    pub(super) strand_order: Option<StrandOrder>,
}

impl PreparedKeys {
    /// The prepared key of the spend at `spent_index`, if it is `outpoint`'s.
    pub(super) fn spent_key(
        &self,
        spent_index: usize,
        outpoint: &OutPoint,
    ) -> Option<KeyedOutPoint> {
        let key = self.spent_keys.get(spent_index)?;
        if key.outpoint != *outpoint {
            return None;
        }
        Some(*key)
    }

    /// The prepared creation at `created_index`, if it is `outpoint`'s.
    pub(super) fn creation(
        &self,
        created_index: usize,
        outpoint: &OutPoint,
    ) -> Option<&PreparedCreation> {
        let creation = self.creations.get(created_index)?;
        if creation.key.outpoint != *outpoint {
            return None;
        }
        Some(creation)
    }

    /// The same, to take its coin.
    pub(super) fn creation_mut(
        &mut self,
        created_index: usize,
        outpoint: &OutPoint,
    ) -> Option<&mut PreparedCreation> {
        let creation = self.creations.get_mut(created_index)?;
        if creation.key.outpoint != *outpoint {
            return None;
        }
        Some(creation)
    }
}

/// Counts only: the hashes are the set's secret.
impl fmt::Debug for PreparedKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedKeys")
            .field("spent_count", &self.spent_keys.len())
            .field("created_count", &self.creations.len())
            .finish_non_exhaustive()
    }
}

/// Whether `creation` is refused only if its coin is unspent already: neither one of the two that
/// replaced a coin, nor one of an amount no block can create.
fn is_ordinary_creation(creation: &CoinCreation) -> bool {
    creation.rule == CreationRule::MustBeNew && creation.check_amount().is_ok()
}

/// One new coin of a block, as the check stage prepared it.
#[derive(Clone)]
pub(super) struct PreparedCreation {
    pub(super) key: KeyedOutPoint,
    pub(super) coin: PreparedCoin,
}

/// The set's copy of a new coin, or why there is none.
#[derive(Clone)]
pub(super) enum PreparedCoin {
    /// Never enters the set: its script can never be spent.
    Unspendable,
    /// Built off the ordered thread, waiting to be moved into the table.
    Built(Coin),
    /// Taken by an earlier connection: a later one copies the block's own coin.
    Taken,
}

/// Keys already hashed, each once.
pub(super) type KeySet = HashSet<KeyedOutPoint, BuildHasherDefault<StoredHash>>;

/// The keys of `spent_keys`, in their order and each once, that are not among
/// `created_keys`.
fn spends_beyond(
    spent_keys: &[KeyedOutPoint],
    created_keys: impl Iterator<Item = KeyedOutPoint>,
) -> Vec<KeyedOutPoint> {
    let created: KeySet = created_keys.collect();
    each_once(spent_keys.iter().copied(), created)
}

/// The keys of `keys`, in their order and each once, that are not `left_out`.
pub(super) fn each_once(
    keys: impl Iterator<Item = KeyedOutPoint>,
    left_out: KeySet,
) -> Vec<KeyedOutPoint> {
    let mut seen = left_out;
    let mut distinct = Vec::new();
    for key in keys {
        if seen.insert(key) {
            distinct.push(key);
        }
    }
    distinct
}

/// An outpoint with its keyed hash. Equal keys have equal hashes, since the hash is a
/// function of the outpoint under the set's one salt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyedOutPoint {
    pub(super) hash: u64,
    pub(super) outpoint: OutPoint,
}

impl KeyedOutPoint {
    /// The outpoint, without its hash.
    #[must_use]
    pub fn outpoint(&self) -> &OutPoint {
        &self.outpoint
    }
}

/// The outpoint only: the hash is the set's secret.
impl fmt::Debug for KeyedOutPoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeyedOutPoint")
            .field("outpoint", &self.outpoint)
            .finish_non_exhaustive()
    }
}

impl Hash for KeyedOutPoint {
    fn hash<State: Hasher>(&self, state: &mut State) {
        state.write_u64(self.hash);
    }
}

/// Hands the table the hash a [`KeyedOutPoint`] carries. Only `write_u64` is ever
/// called; any other input is still folded in, so that nothing can panic here.
#[derive(Debug, Default)]
pub(super) struct StoredHash {
    hash: u64,
}

impl Hasher for StoredHash {
    fn finish(&self) -> u64 {
        self.hash
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.hash = self.hash.rotate_left(8) ^ u64::from(*byte);
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.hash = value;
    }
}
