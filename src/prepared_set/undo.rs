// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Disconnecting the last block connected: the coins it created leave the table, those it spent and
//! those it replaced come back. On an error, everything goes back.

use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, SpentCoins, TransactionChanges, UndoCursor,
};

use super::PreparedSet;
use super::connection::{internal_fault, preceding};
use super::keys::{KeyedOutPoint, PreparedKeys};

impl PreparedSet {
    /// Undoes the last block connected, from what its connection returned. Atomic: on
    /// an error the set is as before.
    ///
    /// # Errors
    ///
    /// [`ApplyError::UndoMismatch`]: the block or the coins are not those of the last block
    /// connected.
    /// [`ApplyError::Storage`] for prepared keys that are not the block's.
    pub(crate) fn disconnect_prepared(
        &mut self,
        changes: &BlockChanges,
        spent_coins: &SpentCoins,
        prepared: Option<&PreparedKeys>,
    ) -> Result<(), ApplyError> {
        let own_keys = self.own_keys(prepared);
        let mut undo = Undo::new(changes, spent_coins)?;
        let result = self.undo_transactions(&mut undo, own_keys);
        if result.is_err() {
            self.roll_back_undo(undo.journal);
        }
        result
    }

    fn undo_transactions(
        &mut self,
        undo: &mut Undo<'_>,
        prepared: Option<&PreparedKeys>,
    ) -> Result<(), ApplyError> {
        for transaction in undo.changes.transactions.iter().rev() {
            self.remove_creations(transaction, undo, prepared)?;
            self.restore_spent(transaction, undo, prepared)?;
        }
        undo.coins.expect_end()
    }

    /// Takes a transaction's new coins back out, newest first, putting back what they
    /// replaced.
    fn remove_creations(
        &mut self,
        transaction: &TransactionChanges,
        undo: &mut Undo<'_>,
        prepared: Option<&PreparedKeys>,
    ) -> Result<(), ApplyError> {
        for creation in transaction.created.iter().rev() {
            undo.created_index = preceding(undo.created_index)?;
            let Some(key) = self.created_key(prepared, undo.created_index, creation)? else {
                continue;
            };
            let mismatch = ApplyError::UndoMismatch {
                outpoint: creation.outpoint,
            };
            let current = self.coins.remove(&key).ok_or_else(|| mismatch.clone())?;
            let is_of_the_block = current == creation.coin;
            undo.journal.push(UndoStep::Removed(key, current));
            if !is_of_the_block {
                return Err(mismatch);
            }
            if let Some(replaced) = undo.coins.take_replaced(&creation.outpoint)? {
                self.coins.insert(key, replaced);
                undo.journal.push(UndoStep::Inserted(key));
            }
        }
        Ok(())
    }

    /// Puts a transaction's spent coins back, last input first.
    fn restore_spent(
        &mut self,
        transaction: &TransactionChanges,
        undo: &mut Undo<'_>,
        prepared: Option<&PreparedKeys>,
    ) -> Result<(), ApplyError> {
        for outpoint in transaction.spent.iter().rev() {
            undo.spent_index = preceding(undo.spent_index)?;
            let key = self.spent_key(prepared, undo.spent_index, outpoint)?;
            let coin = undo.coins.take_spent(outpoint)?;
            if self.coins.contains_key(&key) {
                return Err(ApplyError::UndoMismatch {
                    outpoint: *outpoint,
                });
            }
            self.coins.insert(key, coin);
            undo.journal.push(UndoStep::Inserted(key));
        }
        Ok(())
    }

    /// Reverts a failed undo, newest change first.
    fn roll_back_undo(&mut self, journal: Vec<UndoStep>) {
        for step in journal.into_iter().rev() {
            match step {
                UndoStep::Removed(key, coin) => {
                    self.coins.insert(key, coin);
                }
                UndoStep::Inserted(key) => {
                    self.coins.remove(&key);
                }
            }
        }
    }
}

/// One change made while undoing a block, kept to revert a failed undo.
enum UndoStep {
    Removed(KeyedOutPoint, Coin),
    Inserted(KeyedOutPoint),
}

/// The state of an undo: the block, its spent and replaced coins, where it stands.
struct Undo<'block> {
    changes: &'block BlockChanges,
    coins: UndoCursor<'block>,
    spent_index: usize,
    created_index: usize,
    journal: Vec<UndoStep>,
}

impl<'block> Undo<'block> {
    fn new(
        changes: &'block BlockChanges,
        spent_coins: &'block SpentCoins,
    ) -> Result<Undo<'block>, ApplyError> {
        let mut spent_count: usize = 0;
        let mut created_count: usize = 0;
        for transaction in &changes.transactions {
            spent_count = spent_count
                .checked_add(transaction.spent.len())
                .ok_or_else(|| internal_fault("more spends than usize counts"))?;
            created_count = created_count
                .checked_add(transaction.created.len())
                .ok_or_else(|| internal_fault("more creations than usize counts"))?;
        }
        Ok(Undo {
            changes,
            coins: UndoCursor::of_block(changes, spent_coins),
            spent_index: spent_count,
            created_index: created_count,
            journal: Vec::new(),
        })
    }
}
