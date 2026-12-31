// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A block that passed the first stage, ready to be connected.

use std::sync::Arc;

use bitcoin2050_consensus::{BlockHeight, Network};
use bitcoin2050_primitives::{Block, IdentifiedBlock, Wtxid};
use bitcoin2050_script::ScriptFlags;
use bitcoin2050_utxo_store::BlockChanges;

use super::BlockPlace;
use crate::block_times::BlockTimes;
use crate::prepared_set::{KeyPreparer, PreparedKeys};

/// A block that passed every rule it can be judged on alone: decoded, identified, and turned into
/// what it does to the set of coins.
#[derive(Debug, Clone)]
pub struct CheckedBlock {
    network: Network,
    height: u32,
    script_flags: ScriptFlags,
    block: Arc<IdentifiedBlock>,
    changes: BlockChanges,
    prepared_keys: Option<PreparedKeys>,
    legacy_sigop_counts: Vec<u32>,
    /// The times of the chain's blocks, which the time locks of BIP68 read. The executors attach
    /// them.
    block_times: Option<Arc<BlockTimes>>,
}

/// Two checked blocks are equal when they are the same block at the same height of the same network:
/// the prepared keys are a cache for the set they were made for.
impl PartialEq for CheckedBlock {
    fn eq(&self, other: &Self) -> bool {
        self.network == other.network
            && self.height == other.height
            && self.block == other.block
            && self.changes == other.changes
    }
}

impl Eq for CheckedBlock {}

/// What the rules found while they checked a block, and the next stages need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BlockFindings {
    /// What the block spends and creates.
    pub(super) changes: BlockChanges,
    /// Each transaction's legacy signature-operation count, in block order.
    pub(super) legacy_sigop_counts: Vec<u32>,
}

impl CheckedBlock {
    /// The block `identified`, which passed the rules at `place` with these `findings`; its
    /// outpoints hashed by `key_preparer`, if there is one.
    pub(super) fn new(
        place: BlockPlace,
        identified: Arc<IdentifiedBlock>,
        findings: BlockFindings,
        key_preparer: Option<&KeyPreparer>,
    ) -> CheckedBlock {
        let block_hash = identified.block().header.block_hash();
        let height = BlockHeight::new(place.height);
        let BlockFindings {
            changes,
            legacy_sigop_counts,
        } = findings;
        CheckedBlock {
            network: place.network,
            height: place.height,
            script_flags: ScriptFlags::for_block(place.network, height, &block_hash),
            block: identified,
            prepared_keys: key_preparer.map(|preparer| preparer.prepare(&changes)),
            changes,
            legacy_sigop_counts,
            block_times: None,
        }
    }

    /// The height the block was checked at.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The network whose rules the block was checked under.
    #[must_use]
    pub fn network(&self) -> Network {
        self.network
    }

    /// The script rules the block enforces, from its network, its height and its hash.
    #[must_use]
    pub fn script_flags(&self) -> ScriptFlags {
        self.script_flags
    }

    /// The decoded block.
    #[must_use]
    pub fn block(&self) -> &Block {
        self.block.block()
    }

    /// The same, with the identifiers of its transactions, for whoever keeps it: nothing is decoded nor hashed again.
    #[must_use]
    pub fn identified_block(&self) -> &Arc<IdentifiedBlock> {
        &self.block
    }

    /// The wtxid of the transaction at `transaction_position`, hashed once from the
    /// block's bytes; `None` past the block's end.
    #[must_use]
    pub fn wtxid_at(&self, transaction_position: usize) -> Option<Wtxid> {
        self.block
            .identifiers()
            .get(transaction_position)
            .map(|identifiers| identifiers.wtxid)
    }

    /// What the block spends and creates, transaction by transaction, each new coin whole.
    #[must_use]
    pub fn changes(&self) -> &BlockChanges {
        &self.changes
    }

    /// The legacy signature-operation count of the transaction at
    /// `transaction_position`, as the check stage counted it.
    pub(crate) fn legacy_sigop_count(&self, transaction_position: usize) -> u32 {
        self.legacy_sigop_counts
            .get(transaction_position)
            .copied()
            .unwrap_or(0)
    }

    /// The times of the chain's blocks, when an executor attached them.
    pub(crate) fn block_times(&self) -> Option<&BlockTimes> {
        self.block_times.as_deref()
    }

    /// Gives the block the times of its chain's blocks, for BIP68's time locks.
    pub(crate) fn attach_block_times(&mut self, block_times: Arc<BlockTimes>) {
        self.block_times = Some(block_times);
    }

    /// The keyed hashes of the block's outpoints, if they were prepared.
    #[must_use]
    pub fn prepared_keys(&self) -> Option<&PreparedKeys> {
        self.prepared_keys.as_ref()
    }

    /// Takes the prepared keys out, for the threads that link the block to share them.
    pub(crate) fn take_prepared_keys(&mut self) -> Option<PreparedKeys> {
        self.prepared_keys.take()
    }

    pub(crate) fn put_back_prepared_keys(&mut self, keys: PreparedKeys) {
        self.prepared_keys = Some(keys);
    }

    /// The changes, with the keys and coins prepared for them, whose coins a connection
    /// may move into its set.
    pub(crate) fn changes_and_prepared_keys_mut(
        &mut self,
    ) -> (&BlockChanges, Option<&mut PreparedKeys>) {
        (&self.changes, self.prepared_keys.as_mut())
    }
}
