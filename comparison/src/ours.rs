// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The same chain in this crate. The library nodes run writes each block and the coins it spent to its files: so does
//! this side, in the same format, so that both do the same work.

use std::error::Error;
use std::fs::File;
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::Path;

use bitcoin2050_block_files::{
    NetworkMagic, OBFUSCATION_KEY_FILE_NAME, ObfuscationKey, encode_record, encode_undo_record,
};
use bitcoin2050_consensus::Network;
use bitcoin2050_swiftsync::{BlockUndo, encode_block_undo};
use bitcoin2050_utxo_store::Coin;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::verify::ConnectedBlock;
use bitcoin2050_validation::{
    ChainSegment, PipelineOptions, ScriptVerifier, UndoRetention, validate_in_pipeline,
    validate_sequentially,
};

use crate::{BLOCK_FILE_NAME, UNDO_FILE_NAME};

/// What the bytes of both files are mixed with.
const KEY: [u8; 8] = [0x5a, 0x17, 0xc3, 0x09, 0xee, 0x41, 0x72, 0x9d];

/// A chain that starts at the genesis block.
pub struct OurChain {
    coins: PreparedSet,
    block_count: usize,
    threads: NonZeroUsize,
    verifier: ScriptVerifier,
    block_file: MaskedFile,
    undo_file: MaskedFile,
}

impl OurChain {
    /// A chain verified by `threads` threads, that writes its block files in `folder`.
    ///
    /// # Errors
    ///
    /// The files cannot be made.
    pub fn new(folder: &Path, threads: NonZeroUsize) -> Result<OurChain, Box<dyn Error>> {
        std::fs::write(folder.join(OBFUSCATION_KEY_FILE_NAME), KEY)?;
        Ok(OurChain {
            coins: PreparedSet::new(),
            block_count: 0,
            threads,
            verifier: ScriptVerifier::new(),
            block_file: MaskedFile::create(&folder.join(BLOCK_FILE_NAME))?,
            undo_file: MaskedFile::create(&folder.join(UNDO_FILE_NAME))?,
        })
    }

    /// Validates `blocks`, keeps those that are valid, and says how many the chain has then, the genesis block aside.
    ///
    /// # Errors
    ///
    /// The validation could not run, or a file could not be written.
    pub fn process(&mut self, blocks: &[Vec<u8>]) -> Result<usize, Box<dyn Error>> {
        let first_height = u32::try_from(self.block_count + 1)?;
        let segment = ChainSegment::new(Network::Regtest, first_height, blocks);
        let keep_undo = UndoRetention::Keep;
        let report = if self.threads.get() == 1 {
            validate_sequentially(&mut self.coins, &segment, &self.verifier, keep_undo)?
        } else {
            let options = PipelineOptions::with_threads(self.threads);
            validate_in_pipeline(
                &mut self.coins,
                &segment,
                &self.verifier,
                options,
                keep_undo,
            )?
        };
        for (block_bytes, undo) in blocks.iter().zip(&report.outcome.undo_records) {
            self.write(block_bytes, undo.block())?;
        }
        self.block_count += report.outcome.confirmed_block_count;
        Ok(self.block_count)
    }

    fn write(&mut self, block_bytes: &[u8], block: &ConnectedBlock) -> Result<(), Box<dyn Error>> {
        let block_record = encode_record(NetworkMagic::REGTEST, block_bytes)?;
        self.block_file.append(block_record)?;
        let previous_block_hash = block.checked().block().header.previous_block_hash;
        let spent_coins = encode_block_undo(&undo_of(block))?;
        let undo_record =
            encode_undo_record(NetworkMagic::REGTEST, &previous_block_hash, &spent_coins)?;
        self.undo_file.append(undo_record)?;
        Ok(())
    }
}

/// The coins that `block` spent, transaction by transaction.
fn undo_of(block: &ConnectedBlock) -> BlockUndo {
    let mut spent_coins = block.spent_coins().spent.iter();
    let spending_transactions = block.checked().block().transactions.iter().skip(1);
    let transactions = spending_transactions.map(|transaction| {
        let coins = spent_coins.by_ref().take(transaction.inputs.len());
        coins.map(|(_, coin)| coin.clone()).collect::<Vec<Coin>>()
    });
    BlockUndo {
        transactions: transactions.collect(),
    }
}

/// A file written from its start, its bytes mixed with the key.
struct MaskedFile {
    file: File,
    written_bytes: u64,
}

impl MaskedFile {
    fn create(path: &Path) -> std::io::Result<MaskedFile> {
        Ok(MaskedFile {
            file: File::create(path)?,
            written_bytes: 0,
        })
    }

    fn append(&mut self, mut record: Vec<u8>) -> Result<(), Box<dyn Error>> {
        ObfuscationKey::from_bytes(KEY).apply(&mut record, self.written_bytes);
        self.file.write_all(&record)?;
        self.written_bytes += u64::try_from(record.len())?;
        Ok(())
    }
}
