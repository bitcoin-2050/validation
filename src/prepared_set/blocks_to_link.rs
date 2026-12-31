// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Checked blocks, and their prepared keys apart, which the threads that link them share.

use std::sync::Arc;

use bitcoin2050_utxo_store::SpentCoins;

use super::keys::PreparedKeys;
use crate::check::CheckedBlock;
use crate::connect::{ConnectedTogether, bip30_check_of};
use bitcoin2050_consensus::Bip30Check;

/// What linking a block needs of it.
#[derive(Debug, Clone)]
pub struct BlockToLink {
    pub(super) keys: PreparedKeys,
    /// Whether none of its new coins may be unspent before its first change (BIP30).
    pub(super) bip30: Bip30Check,
}

/// Blocks that follow one another, to be linked together ([`super::PreparedSet::link`]).
#[derive(Debug)]
pub struct BlocksToLink {
    /// Without their prepared keys, which are in `to_link`.
    blocks: Vec<CheckedBlock>,
    to_link: Arc<Vec<BlockToLink>>,
}

impl BlocksToLink {
    /// `blocks`, to be linked.
    ///
    /// # Errors
    ///
    /// The blocks as they came, when one has no prepared keys.
    pub fn from_checked(mut blocks: Vec<CheckedBlock>) -> Result<BlocksToLink, Vec<CheckedBlock>> {
        if blocks.iter().any(|block| block.prepared_keys().is_none()) {
            return Err(blocks);
        }
        let mut to_link = Vec::with_capacity(blocks.len());
        for block in &mut blocks {
            let bip30 = bip30_check_of(block);
            if let Some(keys) = block.take_prepared_keys() {
                to_link.push(BlockToLink { keys, bip30 });
            }
        }
        Ok(BlocksToLink {
            blocks,
            to_link: Arc::new(to_link),
        })
    }

    /// The keys of blocks alone, as if by one check stage.
    #[cfg(test)]
    pub(super) fn from_keys(keys: Vec<PreparedKeys>, bip30: Bip30Check) -> BlocksToLink {
        let to_link = keys.into_iter().map(|keys| BlockToLink { keys, bip30 });
        BlocksToLink {
            blocks: Vec::new(),
            to_link: Arc::new(to_link.collect()),
        }
    }

    /// The blocks, without their prepared keys.
    #[must_use]
    pub fn blocks(&self) -> &[CheckedBlock] {
        &self.blocks
    }

    /// How many coins they spend that were created before the block that spends them.
    #[must_use]
    pub fn spends_from_before(&self) -> usize {
        let mut count: usize = 0;
        for block in self.to_link.iter() {
            count = count.saturating_add(block.keys.spends_from_before.len());
        }
        count
    }

    /// What the threads share of them.
    pub(super) fn shared(&self) -> &Arc<Vec<BlockToLink>> {
        &self.to_link
    }

    /// The blocks as they came: linked or not, they can be connected one by one, or disconnected.
    #[must_use]
    pub fn into_blocks(self) -> Vec<CheckedBlock> {
        let mut blocks = self.blocks;
        // The threads gave their share back with the last task: nothing is copied.
        let to_link = Arc::unwrap_or_clone(self.to_link);
        for (block, linked) in blocks.iter_mut().zip(to_link) {
            block.put_back_prepared_keys(linked.keys);
        }
        blocks
    }

    /// The blocks, all connected, with the coins that each `spent`.
    #[must_use]
    pub fn connected_with(self, spent: Vec<SpentCoins>) -> ConnectedTogether {
        ConnectedTogether {
            connected: self.into_blocks().into_iter().zip(spent).collect(),
            refusal: None,
        }
    }
}
