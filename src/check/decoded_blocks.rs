// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blocks decoded, and even checked, before their turn: a node decodes a block when it receives it,
//! and checks it before it relays it. Handed over, nothing of that work is done again.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bitcoin2050_primitives::{BlockHeader, ByteReader, IdentifiedBlock, TransactionIdentifiers};
use bitcoin2050_utxo_store::OutPoint;

use super::checked_block::BlockFindings;
use super::{
    BlockPlace, CheckError, CheckedBlock, ReceiptChecks, check_block_after_receipt,
    check_identified_block,
};
use crate::prepared_set::KeyPreparer;
use crate::segment::ChainSegment;

/// Blocks decoded when they were received, one per block of a segment, in the same order: each is
/// taken once, instead of decoding its bytes again.
///
/// The caller answers for each being the decoding of the bytes at its place. One whose header is
/// not the header of those bytes is not taken.
///
/// A block may come with the rules it already passed ([`check_decoded_block`](super::check_decoded_block)): what they built is
/// then taken too, when they are the rules of that block at that place.
#[derive(Debug, Default)]
pub struct DecodedBlocks {
    /// Each block, until the check stage takes it. The executors check the blocks of a
    /// segment on several threads, each block once: the lock only makes the taking safe.
    blocks: Vec<Mutex<Option<HandedOverBlock>>>,
    /// The blocks whose checked rules the check stage took instead of running them.
    reused_rules: AtomicUsize,
}

/// The coinbases of a block: they come before the transactions that spend coins.
const COINBASE_COUNT: usize = 1;

/// A block handed over, with the rules of the check stage it passed, if checked before.
#[derive(Debug)]
struct HandedOverBlock {
    identified: Arc<IdentifiedBlock>,
    checked_rules: Option<CheckedRules>,
}

impl DecodedBlocks {
    /// `blocks`, in the order of the segment's blocks.
    #[must_use]
    pub fn new(blocks: Vec<IdentifiedBlock>) -> DecodedBlocks {
        let mut handed_over = Vec::with_capacity(blocks.len());
        for identified in blocks {
            handed_over.push((identified, None));
        }
        DecodedBlocks::with_checked_rules(handed_over)
    }

    /// `blocks`, in the order of the segment's blocks, each with the rules it already passed, if
    /// any. Rules that are not those of the block at its place are not taken: they run again. A block given in an [`Arc`] stays
    /// readable by the caller, without a copy: a node that mines makes the next template from it meanwhile.
    #[must_use]
    pub fn with_checked_rules(
        blocks: Vec<(impl Into<Arc<IdentifiedBlock>>, Option<CheckedRules>)>,
    ) -> DecodedBlocks {
        let mut slots = Vec::with_capacity(blocks.len());
        for (identified, checked_rules) in blocks {
            slots.push(Mutex::new(Some(HandedOverBlock {
                identified: identified.into(),
                checked_rules,
            })));
        }
        DecodedBlocks {
            blocks: slots,
            reused_rules: AtomicUsize::new(0),
        }
    }

    /// The coins the block at `position` spends, in block order; none once the check stage
    /// took it, or past the last one.
    #[must_use]
    pub fn spent_by(&self, position: usize) -> Vec<OutPoint> {
        let Some(slot) = self.blocks.get(position) else {
            return Vec::new();
        };
        let handed_over = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(handed_over) = handed_over.as_ref() else {
            return Vec::new();
        };
        let mut spent = Vec::new();
        let transactions = &handed_over.identified.block().transactions;
        for transaction in transactions.iter().skip(COINBASE_COUNT) {
            for input in &transaction.inputs {
                spent.push(OutPoint::from(input.previous_output));
            }
        }
        spent
    }

    /// Splits the blocks at `position`: those from it on, for the segment that starts there.
    /// One the check stage took already is decoded again from its bytes.
    #[must_use]
    pub fn split_off(&mut self, position: usize) -> DecodedBlocks {
        let kept_count = position.min(self.blocks.len());
        DecodedBlocks {
            blocks: self.blocks.split_off(kept_count),
            reused_rules: AtomicUsize::new(0),
        }
    }

    /// How many blocks the check stage took with their checked rules, without running
    /// them again.
    #[must_use]
    pub fn reused_rules_count(&self) -> usize {
        self.reused_rules.load(Ordering::Relaxed)
    }

    /// The number of blocks handed over, taken or not.
    #[must_use]
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Whether no block was handed over.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// The blocks the check stage has not taken yet.
    #[must_use]
    pub fn remaining_count(&self) -> usize {
        let mut remaining_count = 0;
        for slot in &self.blocks {
            let is_remaining = slot.lock().is_ok_and(|held| held.is_some());
            if is_remaining {
                remaining_count += 1;
            }
        }
        remaining_count
    }

    /// Takes the block at `position`, once.
    fn take(&self, position: usize) -> Option<HandedOverBlock> {
        let slot = self.blocks.get(position)?;
        // A lock poisoned by a check that panicked on another thread: the bytes are decoded
        // instead, which gives the same verdict.
        let mut held = slot.lock().ok()?;
        held.take()
    }

    /// Counts one block taken with its checked rules.
    fn note_rules_reused(&self) {
        self.reused_rules.fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether `identified` is the decoding of `block_bytes`, as far as a cheap look tells:
/// the same header. The caller answers for the rest.
fn is_decoding_of(identified: &IdentifiedBlock, block_bytes: &[u8]) -> bool {
    let Ok(header) = BlockHeader::decode(&mut ByteReader::new(block_bytes)) else {
        return false;
    };
    identified.block().header == header
}

/// Checks the block at `position` of `segment`: the block handed over decoded for it, if any,
/// otherwise its bytes.
///
/// # Errors
///
/// As [`check_block_after_receipt`].
pub(crate) fn check_in_segment(
    segment: &ChainSegment<'_>,
    place: BlockPlace,
    position: usize,
    block_bytes: &[u8],
    key_preparer: Option<&KeyPreparer>,
) -> Result<CheckedBlock, CheckError> {
    let receipt_checks = segment.receipt_checks();
    let decoded_blocks = segment.decoded_blocks();
    let handed_over = decoded_blocks.and_then(|decoded| decoded.take(position));
    if let Some(HandedOverBlock {
        identified,
        checked_rules,
    }) = handed_over
        && is_decoding_of(&identified, block_bytes)
    {
        let size_bytes = block_bytes.len();
        if let Some(rules) = checked_rules
            && rules.belong_to(place, receipt_checks, &identified, size_bytes)
        {
            if let Some(decoded) = decoded_blocks {
                decoded.note_rules_reused();
            }
            return Ok(CheckedBlock::new(
                place,
                identified,
                rules.findings,
                key_preparer,
            ));
        }
        return check_identified_block(place, receipt_checks, identified, size_bytes, key_preparer);
    }
    check_block_after_receipt(place, receipt_checks, block_bytes, key_preparer)
}

/// The rules a decoded block passed, with what they found and what binds them to that block: its
/// place, its size, its header, and the identifiers of its transactions, which commit to every
/// byte of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRules {
    pub(super) place: BlockPlace,
    pub(super) receipt_checks: ReceiptChecks,
    pub(super) total_size_bytes: usize,
    pub(super) header: BlockHeader,
    pub(super) identifiers: Vec<TransactionIdentifiers>,
    pub(super) findings: BlockFindings,
}

impl CheckedRules {
    /// The memory they hold beside themselves, in bytes, what the allocator adds left out: a node that
    /// checks blocks ahead of their turn bounds what waits.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        let transactions = &self.findings.changes.transactions;
        let mut held_bytes = size_of_val(self.identifiers.as_slice())
            .saturating_add(size_of_val(self.findings.legacy_sigop_counts.as_slice()))
            .saturating_add(size_of_val(transactions.as_slice()));
        for transaction in transactions {
            held_bytes = held_bytes
                .saturating_add(size_of_val(transaction.spent.as_slice()))
                .saturating_add(size_of_val(transaction.created.as_slice()));
            for creation in &transaction.created {
                held_bytes = held_bytes.saturating_add(creation.coin.script_pubkey.len());
            }
        }
        held_bytes
    }

    /// Whether these are the rules of `identified`, `total_size_bytes` long, at `place`
    /// under `receipt_checks`.
    fn belong_to(
        &self,
        place: BlockPlace,
        receipt_checks: ReceiptChecks,
        identified: &IdentifiedBlock,
        total_size_bytes: usize,
    ) -> bool {
        self.place == place
            && self.receipt_checks == receipt_checks
            && self.total_size_bytes == total_size_bytes
            && self.header == identified.block().header
            && self.identifiers.as_slice() == identified.identifiers()
    }
}
