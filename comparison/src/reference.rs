// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A regtest chain in the library nodes run: its coins and its index in memory, its block files in a folder.

use std::error::Error;
use std::num::NonZeroUsize;
use std::path::Path;

use bitcoinkernel::{Block, ChainType, ChainstateManager, Context, ContextBuilder};

/// A chain that starts at the genesis block.
pub struct ReferenceChain {
    chain: ChainstateManager,
    /// The chain refers to it.
    _context: Context,
}

impl ReferenceChain {
    /// A chain verified by `threads` threads, that writes its block files in `folder`.
    ///
    /// # Errors
    ///
    /// That of the library, or a folder whose name is not UTF-8.
    pub fn new(folder: &Path, threads: NonZeroUsize) -> Result<ReferenceChain, Box<dyn Error>> {
        let folder = folder
            .to_str()
            .ok_or("the name of the folder is not UTF-8")?;
        let context = ContextBuilder::new()
            .chain_type(ChainType::Regtest)
            .build()?;
        // The thread that gives the blocks verifies too.
        let workers = i32::try_from(threads.get() - 1)?;
        let chain = ChainstateManager::builder(&context, folder, folder)?
            .worker_threads(workers)
            .block_tree_db_in_memory(true)
            .chainstate_db_in_memory(true)
            .build()?;
        chain.import_blocks()?;
        Ok(ReferenceChain {
            chain,
            _context: context,
        })
    }

    /// Gives `blocks` one after the other, and says how many the chain has then, the genesis block aside: one that
    /// is refused is not among them, nor what follows it.
    ///
    /// # Errors
    ///
    /// Bytes that are not a block.
    pub fn process(&self, blocks: &[Vec<u8>]) -> Result<usize, Box<dyn Error>> {
        for bytes in blocks {
            // The verdict on the signatures is not in this answer: only the height of the chain tells it.
            let _is_stored = self.chain.process_block(&Block::new(bytes)?).is_new_block();
        }
        Ok(usize::try_from(self.chain.active_chain().height())?)
    }
}
