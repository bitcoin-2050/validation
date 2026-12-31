// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Connecting a block to the set: the coins it spends move out of the table, those it creates move
//! in. On an error, everything goes back.

use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, SpentCoins,
    TransactionChanges, is_unspendable,
};

use super::PreparedSet;
use super::keys::{KeyedOutPoint, PreparedCoin, PreparedKeys};

/// What a new coin becomes in a connection.
enum NewCoin {
    /// Nothing: it can never be spent.
    Skipped,
    /// Enters the table.
    Inserted(KeyedCoin),
}

/// A coin with the key it goes under.
struct KeyedCoin {
    key: KeyedOutPoint,
    coin: Coin,
}

/// What a connection did so far: what it returns on success, and what undoing it
/// needs. A block spends, then creates, transaction after transaction; so knowing where
/// the failing transaction started is enough to undo the rest in exactly the reverse
/// order, without a journal of every change.
struct ConnectionProgress {
    /// The coins spent, in spending order: the flat index of a spend is its place here.
    spent: Vec<(OutPoint, Coin)>,
    replaced: Vec<(OutPoint, Coin)>,
    /// Flat index of each creation that replaced a coin.
    replacing_creations: Vec<usize>,
    /// Flat index, in the block, of the next creation.
    next_created_index: usize,
    /// Where the transaction being connected started: spends, then creations.
    transaction_spent_start: usize,
    transaction_created_start: usize,
}

impl ConnectionProgress {
    fn for_block(changes: &BlockChanges) -> ConnectionProgress {
        let mut spend_count: usize = 0;
        for transaction in &changes.transactions {
            spend_count = spend_count.saturating_add(transaction.spent.len());
        }
        ConnectionProgress {
            spent: Vec::with_capacity(spend_count),
            replaced: Vec::new(),
            replacing_creations: Vec::new(),
            next_created_index: 0,
            transaction_spent_start: 0,
            transaction_created_start: 0,
        }
    }

    fn start_transaction(&mut self) {
        self.transaction_spent_start = self.spent.len();
        self.transaction_created_start = self.next_created_index;
    }
}

/// What a connected transaction did before the connection stopped.
#[derive(Clone, Copy)]
struct TransactionProgress {
    creations_done: usize,
    spends_done: usize,
}

impl PreparedSet {
    /// BIP30, before anything of the block is applied: none of the coins that must be new is
    /// unspent yet. Checked when each is created, a coin the same block spent first would pass for
    /// new.
    ///
    /// # Errors
    ///
    /// [`ApplyError::DuplicateCoin`], the set unchanged.
    pub(crate) fn refuse_coins_already_unspent(
        &self,
        changes: &BlockChanges,
        prepared: Option<&PreparedKeys>,
    ) -> Result<(), ApplyError> {
        let own_keys = prepared.filter(|keys| keys.salt_name == self.preparer.salt_name);
        let mut created_index = 0;
        for (transaction_position, transaction) in changes.transactions.iter().enumerate() {
            for creation in &transaction.created {
                let key = self.created_key(own_keys, created_index, creation)?;
                created_index = following(created_index)?;
                let is_unspent = key.is_some_and(|key| self.coins.contains_key(&key));
                if is_unspent && creation.rule == CreationRule::MustBeNew {
                    return Err(ApplyError::DuplicateCoin {
                        outpoint: creation.outpoint,
                        transaction_position,
                    });
                }
            }
        }
        Ok(())
    }

    /// Connects a block, moving into the table the coins prepared for it, or copying the
    /// block's own when there are none. Atomic: on a consensus error the set is as before.
    /// The block's changes are only read.
    ///
    /// # Errors
    ///
    /// [`ApplyError::MissingCoin`], [`ApplyError::DuplicateCoin`] or
    /// [`ApplyError::AmountAboveMaxMoney`]: the block is invalid.
    /// [`ApplyError::Storage`] for prepared keys that are not the block's, or a set that no longer
    /// holds what the connection put in: internal faults.
    pub(crate) fn connect_prepared(
        &mut self,
        changes: &BlockChanges,
        prepared: Option<&mut PreparedKeys>,
    ) -> Result<SpentCoins, ApplyError> {
        let own_keys = self.own_keys_mut(prepared);
        self.connect_changes(changes, own_keys)
    }

    pub(super) fn connect_changes(
        &mut self,
        changes: &BlockChanges,
        mut prepared: Option<&mut PreparedKeys>,
    ) -> Result<SpentCoins, ApplyError> {
        let mut connection = ConnectionProgress::for_block(changes);
        for (transaction_position, transaction) in changes.transactions.iter().enumerate() {
            connection.start_transaction();
            let spent = self.spend(
                transaction_position,
                transaction,
                prepared.as_deref(),
                &mut connection,
            );
            let step = spent.and_then(|()| {
                self.create(
                    transaction_position,
                    transaction,
                    prepared.as_deref_mut(),
                    &mut connection,
                )
            });
            if let Err(error) = step {
                self.roll_back_connection(
                    changes,
                    &mut connection,
                    transaction_position,
                    prepared.as_deref(),
                )?;
                return Err(error);
            }
        }
        Ok(SpentCoins {
            spent: connection.spent,
            replaced: connection.replaced,
        })
    }

    /// Removes each coin a transaction spends from the table, moving it into the
    /// connection.
    fn spend(
        &mut self,
        transaction_position: usize,
        transaction: &TransactionChanges,
        prepared: Option<&PreparedKeys>,
        connection: &mut ConnectionProgress,
    ) -> Result<(), ApplyError> {
        for outpoint in &transaction.spent {
            let spent_index = connection.spent.len();
            let key = self.spent_key(prepared, spent_index, outpoint)?;
            let Some(coin) = self.coins.remove(&key) else {
                return Err(ApplyError::MissingCoin {
                    outpoint: *outpoint,
                    transaction_position,
                });
            };
            connection.spent.push((*outpoint, coin));
        }
        Ok(())
    }

    /// Puts each coin a transaction creates into the table, but those that can never be spent.
    fn create(
        &mut self,
        transaction_position: usize,
        transaction: &TransactionChanges,
        mut prepared: Option<&mut PreparedKeys>,
        connection: &mut ConnectionProgress,
    ) -> Result<(), ApplyError> {
        for creation in &transaction.created {
            let created_index = connection.next_created_index;
            let next_created_index = following(created_index)?;
            let new_coin = self.new_coin(prepared.as_deref_mut(), created_index, creation)?;
            if let NewCoin::Inserted(keyed_coin) = new_coin {
                self.insert_creation(transaction_position, creation, keyed_coin, connection)?;
            }
            connection.next_created_index = next_created_index;
        }
        Ok(())
    }

    /// What the creation at `created_index` puts in the table: the prepared copy, moved, or else a
    /// copy of the coin of the block. The check stage leaves out of the changes the outputs that
    /// can never be spent; only a caller that made its changes otherwise has its scripts read
    /// here.
    fn new_coin(
        &self,
        prepared: Option<&mut PreparedKeys>,
        created_index: usize,
        creation: &CoinCreation,
    ) -> Result<NewCoin, ApplyError> {
        let Some(keys) = prepared else {
            if is_unspendable(&creation.coin.script_pubkey) {
                return Ok(NewCoin::Skipped);
            }
            let key = self.preparer.keyed(&creation.outpoint);
            let coin = creation.coin.clone();
            return Ok(NewCoin::Inserted(KeyedCoin { key, coin }));
        };
        let prepared_creation = keys
            .creation_mut(created_index, &creation.outpoint)
            .ok_or_else(|| keys_of_another_block(&creation.outpoint))?;
        let key = prepared_creation.key;
        let taken = std::mem::replace(&mut prepared_creation.coin, PreparedCoin::Taken);
        match taken {
            PreparedCoin::Unspendable => {
                prepared_creation.coin = PreparedCoin::Unspendable;
                Ok(NewCoin::Skipped)
            }
            PreparedCoin::Built(coin) => Ok(NewCoin::Inserted(KeyedCoin { key, coin })),
            PreparedCoin::Taken => Ok(NewCoin::Inserted(KeyedCoin {
                key,
                coin: creation.coin.clone(),
            })),
        }
    }

    /// Inserts one new coin; it replaces an unspent one only where its rule allows it.
    fn insert_creation(
        &mut self,
        transaction_position: usize,
        creation: &CoinCreation,
        keyed_coin: KeyedCoin,
        connection: &mut ConnectionProgress,
    ) -> Result<(), ApplyError> {
        creation.check_amount()?;
        let KeyedCoin { key, coin } = keyed_coin;
        if creation.rule == CreationRule::MustBeNew {
            return match self.coins.insert_if_vacant(key, coin) {
                Ok(()) => Ok(()),
                Err(_refused) => Err(ApplyError::DuplicateCoin {
                    outpoint: creation.outpoint,
                    transaction_position,
                }),
            };
        }
        if let Some(replaced) = self.coins.insert(key, coin) {
            connection.replaced.push((creation.outpoint, replaced));
            connection
                .replacing_creations
                .push(connection.next_created_index);
        }
        Ok(())
    }

    /// Undoes a failed connection, newest change first: from the failing transaction back
    /// to the first, its creations then its spends, each in reverse. Each new coin leaves
    /// the table, each replaced and each spent coin goes back.
    ///
    /// # Errors
    ///
    /// The table no longer holds what the connection put in: an internal fault.
    fn roll_back_connection(
        &mut self,
        changes: &BlockChanges,
        connection: &mut ConnectionProgress,
        failing_transaction: usize,
        prepared: Option<&PreparedKeys>,
    ) -> Result<(), ApplyError> {
        let connected = changes.transactions.get(..=failing_transaction);
        let Some((failing, earlier)) = connected.and_then(<[TransactionChanges]>::split_last)
        else {
            return Err(internal_fault(
                "the failing transaction is not in the block",
            ));
        };
        let failing_progress = TransactionProgress {
            creations_done: connection
                .next_created_index
                .checked_sub(connection.transaction_created_start)
                .ok_or_else(|| internal_fault("fewer creations than at the transaction's start"))?,
            spends_done: connection
                .spent
                .len()
                .checked_sub(connection.transaction_spent_start)
                .ok_or_else(|| internal_fault("fewer spends than at the transaction's start"))?,
        };
        self.undo_connected_transaction(failing, failing_progress, prepared, connection)?;
        for transaction in earlier.iter().rev() {
            let complete = TransactionProgress {
                creations_done: transaction.created.len(),
                spends_done: transaction.spent.len(),
            };
            self.undo_connected_transaction(transaction, complete, prepared, connection)?;
        }
        Ok(())
    }

    fn undo_connected_transaction(
        &mut self,
        transaction: &TransactionChanges,
        progress: TransactionProgress,
        prepared: Option<&PreparedKeys>,
        connection: &mut ConnectionProgress,
    ) -> Result<(), ApplyError> {
        self.take_back_creations(transaction, progress.creations_done, prepared, connection)?;
        self.put_back_spent_coins(progress.spends_done, prepared, connection)
    }

    /// Takes the first `creations_done` creations of a transaction back out, last first,
    /// putting back what they replaced.
    fn take_back_creations(
        &mut self,
        transaction: &TransactionChanges,
        creations_done: usize,
        prepared: Option<&PreparedKeys>,
        connection: &mut ConnectionProgress,
    ) -> Result<(), ApplyError> {
        let Some(done) = transaction.created.get(..creations_done) else {
            return Err(internal_fault(
                "more creations to undo than the transaction has",
            ));
        };
        for creation in done.iter().rev() {
            let created_index = preceding(connection.next_created_index)?;
            connection.next_created_index = created_index;
            let Some(key) = self.created_key(prepared, created_index, creation)? else {
                continue;
            };
            if self.coins.remove(&key).is_none() {
                return Err(internal_fault("a coin the connection created is gone"));
            }
            if connection.replacing_creations.last() == Some(&created_index) {
                connection.replacing_creations.pop();
                let Some((_, replaced_coin)) = connection.replaced.pop() else {
                    return Err(internal_fault("a coin the connection replaced is gone"));
                };
                self.coins.insert(key, replaced_coin);
            }
        }
        Ok(())
    }

    /// Puts the last `spends_done` spent coins back into the table, last first.
    fn put_back_spent_coins(
        &mut self,
        spends_done: usize,
        prepared: Option<&PreparedKeys>,
        connection: &mut ConnectionProgress,
    ) -> Result<(), ApplyError> {
        for _ in 0..spends_done {
            let Some((outpoint, coin)) = connection.spent.pop() else {
                return Err(internal_fault("a coin the connection spent is gone"));
            };
            let spent_index = connection.spent.len();
            let key = self.spent_key(prepared, spent_index, &outpoint)?;
            if self.coins.insert(key, coin).is_some() {
                return Err(internal_fault(
                    "a spent coin put back found its place taken",
                ));
            }
        }
        Ok(())
    }
}

/// An internal fault of the set: never a verdict on a block. It is given as a storage error, the
/// only one that stops everything instead of judging the block.
pub(super) fn internal_fault(description: &str) -> ApplyError {
    ApplyError::Storage {
        description: format!("prepared set: {description}"),
    }
}

/// The internal fault of keys that were not prepared for the block they come with.
pub(super) fn keys_of_another_block(outpoint: &OutPoint) -> ApplyError {
    internal_fault(&format!(
        "the prepared keys are not the block's (no key for output {} of the expected transaction)",
        outpoint.output_index
    ))
}

/// The flat index after `index`: an index counts elements of a vector, so it never
/// reaches `usize::MAX`.
fn following(index: usize) -> Result<usize, ApplyError> {
    index
        .checked_add(1)
        .ok_or_else(|| internal_fault("an index past usize::MAX"))
}

/// The flat index before `index`, when undoing.
pub(super) fn preceding(index: usize) -> Result<usize, ApplyError> {
    index
        .checked_sub(1)
        .ok_or_else(|| internal_fault("an undo went past the block's first change"))
}
