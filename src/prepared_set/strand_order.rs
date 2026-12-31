// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The changes of a block, sorted by strand.
//!
//! A strand is a sixteenth of the tables of a set in shards ([`super::sharded_coins`]). The hash of
//! an outpoint chooses its table, and so its strand: every change that touches one coin, in
//! whatever block, is of one strand. Two strands never touch the same coin, so that each can go
//! through its changes on a thread of its own; within a strand, the changes keep the order of the
//! chain.

/// The bits of the shard's number that choose the strand: its highest ones, so that a strand is a
/// run of neighbouring tables.
pub(super) const STRAND_BITS: u32 = 4;
/// The strands of a set in shards.
pub(super) const STRAND_COUNT: usize = 1 << STRAND_BITS;
/// Set in a [`PackedChange`] that creates a coin.
const CREATION_BIT: u32 = 1 << 31;

/// One change of a block, by its place among the coins the block spends, or among those it creates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Change {
    Spend(usize),
    Creation(usize),
}

/// A [`Change`] in four bytes.
#[derive(Clone, Copy)]
struct PackedChange(u32);

impl PackedChange {
    /// None for a place past 2^31, more than any block has.
    fn pack(change: Change) -> Option<PackedChange> {
        let (place, creation_bit) = match change {
            Change::Spend(place) => (place, 0),
            Change::Creation(place) => (place, CREATION_BIT),
        };
        let place = u32::try_from(place).ok()?;
        (place < CREATION_BIT).then_some(PackedChange(place | creation_bit))
    }

    fn unpacked(self) -> Change {
        let place = usize::try_from(self.0 & !CREATION_BIT).unwrap_or(usize::MAX);
        if self.0 & CREATION_BIT == 0 {
            Change::Spend(place)
        } else {
            Change::Creation(place)
        }
    }
}

/// The changes of a block, strand after strand, each strand's in the order of the block.
#[derive(Clone)]
pub(super) struct StrandOrder {
    changes: Vec<PackedChange>,
    /// Where each strand starts in `changes`, and the end of the last.
    starts: [usize; STRAND_COUNT + 1],
}

impl StrandOrder {
    /// The order of `changes`, given in the order of the block, each with the hash of its
    /// outpoint; none for more changes than a block can have.
    pub(super) fn sort(changes: &[(u64, Change)]) -> Option<StrandOrder> {
        let starts = strand_starts(changes);
        let mut next_places = starts;
        let mut sorted = vec![PackedChange(0); changes.len()];
        for (hash, change) in changes {
            let next_place = next_places.get_mut(strand_of(*hash))?;
            *sorted.get_mut(*next_place)? = PackedChange::pack(*change)?;
            *next_place = next_place.saturating_add(1);
        }
        Some(StrandOrder {
            changes: sorted,
            starts,
        })
    }

    /// The changes of the strand at `position`, in the order of the block.
    pub(super) fn of_strand(
        &self,
        position: usize,
    ) -> impl DoubleEndedIterator<Item = Change> + ExactSizeIterator + '_ {
        let start = self.starts.get(position).copied();
        let end = self.starts.get(position.saturating_add(1)).copied();
        let range = start.unwrap_or_default()..end.unwrap_or_default();
        let changes = self.changes.get(range).unwrap_or_default();
        changes.iter().map(|change| change.unpacked())
    }

    /// The changes of every strand.
    pub(super) fn change_count(&self) -> usize {
        self.changes.len()
    }
}

/// Where the changes of each strand start once sorted, and where the last ends.
fn strand_starts(changes: &[(u64, Change)]) -> [usize; STRAND_COUNT + 1] {
    let mut counts = [0_usize; STRAND_COUNT];
    for (hash, _) in changes {
        if let Some(count) = counts.get_mut(strand_of(*hash)) {
            *count = count.saturating_add(1);
        }
    }
    let mut starts = [0_usize; STRAND_COUNT + 1];
    let mut next_start: usize = 0;
    for (start, count) in starts.iter_mut().skip(1).zip(counts) {
        next_start = next_start.saturating_add(count);
        *start = next_start;
    }
    starts
}

/// The strand of an outpoint, from its hash.
pub(super) fn strand_of(hash: u64) -> usize {
    super::sharded_coins::shard_of(hash) >> (super::sharded_coins::SHARD_BITS - STRAND_BITS)
}
