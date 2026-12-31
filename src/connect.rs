// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The second stage, in chain order: a checked block is connected to the set of coins, which gives
//! the coins it spends, and disconnected from it. Both executors call these two functions, only at
//! different moments.

use std::panic::{AssertUnwindSafe, catch_unwind};

use bitcoin2050_consensus::{Bip30Check, BlockHeight, NetworkParameters, bip30_check};
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, BlockTag, CreationRule, OutPoint, ReferenceStore, SpentCoins,
    UtxoStore,
};

use crate::check::CheckedBlock;
use crate::crew::Crew;
use crate::execution_error::ExecutionError;
use crate::outcome::UndoRecord;
use crate::prepared_set::{BlocksToLink, KeyPreparer, NothingBeneath, PreparedSet, STRANDS};
use crate::verify::ConnectedBlock;

/// A set of unspent coins that blocks are connected to, in chain order. A block is applied whole
/// or not at all, spends before creations, transaction by transaction, and undone from what its
/// application returned.
pub trait OrderedSet {
    /// What hashes this set's keys, if the set takes keys hashed before their turn, on other
    /// threads.
    fn key_preparer(&self) -> Option<KeyPreparer>;

    /// Applies a checked block, whole or not at all, and returns the coins it spent. A set may
    /// take the copies of the new coins that were prepared for it; the changes of the block are
    /// only read, so that the block can be connected again after a reorganisation.
    ///
    /// # Errors
    ///
    /// A consensus error (missing coin, duplicate coin), the set unchanged; or a
    /// storage error.
    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError>;

    /// Whether the set gains from blocks connected several at a time
    /// ([`OrderedSet::connect_together`]). By default no.
    fn connects_together(&self) -> bool {
        false
    }

    /// Applies checked blocks that follow one another, and says of each what
    /// [`OrderedSet::connect_checked`] would have said, one after the other: the same coins spent,
    /// the same first block refused, for the same reason, and the same set at the end. The set may
    /// share the work with the threads of `crew`. By default, one after the other.
    fn connect_together(
        &mut self,
        blocks: Vec<CheckedBlock>,
        _crew: &Crew<'_>,
    ) -> ConnectedTogether {
        ConnectedTogether::one_by_one(blocks, |block| self.connect_checked(block))
    }

    /// Told of a checked block that waits for the blocks before it: a set kept on a disk may start
    /// reading the coins it spends, so that nobody waits for them at its turn. Never a verdict,
    /// and nothing the set holds changes. By default nothing.
    fn read_ahead(&mut self, _waiting: &CheckedBlock) {}

    /// The same for several blocks at once, those `waiting` that were checked meanwhile, the work
    /// perhaps shared with the threads of `crew`. By default, one after the other. Asked only of a
    /// set that takes several blocks at a time ([`OrderedSet::connects_together`]).
    fn read_ahead_together(&mut self, waiting: &[&CheckedBlock], _crew: &Crew<'_>) {
        for block in waiting {
            self.read_ahead(block);
        }
    }

    /// The same for a block not checked yet, of the batch after the one being validated: its
    /// height, and every coin it spends, those it creates itself included. By default nothing.
    fn read_ahead_unchecked(&mut self, _height: u32, _spent: &[OutPoint]) {}

    /// The same for several of them, the first at `first_height`, each with every coin it spends.
    /// By default, one after the other.
    fn read_ahead_unchecked_together(
        &mut self,
        first_height: u32,
        spent_by_block: Vec<Vec<OutPoint>>,
        _crew: &Crew<'_>,
    ) {
        for (height, spent) in (first_height..).zip(spent_by_block) {
            self.read_ahead_unchecked(height, &spent);
        }
    }

    /// Undoes the last block connected.
    ///
    /// # Errors
    ///
    /// The set does not hold what the block left, or a storage error.
    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError>;
}

/// What connecting blocks that follow one another did ([`OrderedSet::connect_together`]).
#[derive(Debug, Default)]
pub struct ConnectedTogether {
    /// The blocks connected, in chain order, each with the coins it spent.
    pub connected: Vec<(CheckedBlock, SpentCoins)>,
    /// Why the block after them was not connected: the set is as it was before that block.
    pub refusal: Option<ApplyError>,
}

impl ConnectedTogether {
    /// Connects `blocks` with `connect`, one after the other, up to the first one refused.
    pub fn one_by_one(
        blocks: Vec<CheckedBlock>,
        mut connect: impl FnMut(&mut CheckedBlock) -> Result<SpentCoins, ApplyError>,
    ) -> ConnectedTogether {
        let mut together = ConnectedTogether::default();
        for mut block in blocks {
            match connect(&mut block) {
                Ok(spent_coins) => together.connected.push((block, spent_coins)),
                Err(refusal) => {
                    together.refusal = Some(refusal);
                    break;
                }
            }
        }
        together
    }

    /// No block connected, for `fault`.
    #[must_use]
    pub fn stopped_by(fault: ApplyError) -> ConnectedTogether {
        ConnectedTogether {
            connected: Vec::new(),
            refusal: Some(fault),
        }
    }
}

/// Any [`UtxoStore`] as an [`OrderedSet`]: blocks are connected to it with every rule on the coins
/// they create, and disconnected from it.
///
/// It reads nothing ahead and hashes nothing before: a store on a disk is faster behind a cache of
/// your own. A [`PageStore`](bitcoin2050_utxo_store::PageStore) keeps the height and the hash of the last
/// block: after your program has started again, they tell whether the chain took another way meanwhile.
#[derive(Debug, Clone)]
pub struct OrderedStore<Store>(pub Store);

impl<Store: UtxoStore> OrderedSet for OrderedStore<Store> {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        None
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        connect_to_store(&mut self.0, block)
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        let checked = block.checked();
        let height_before = checked.height().saturating_sub(1);
        let hash_before = checked.block().header.previous_block_hash;
        let tag_before = BlockTag::of_block(height_before, &hash_before);
        let tag = BlockTag::of_block(checked.height(), &checked.block().header.block_hash());
        self.0
            .undo_tagged_block(checked.changes(), block.spent_coins(), tag, tag_before)
    }
}

/// The simple set, for tests and for comparison.
impl OrderedSet for ReferenceStore {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        None
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        connect_to_store(self, block)
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        self.undo_block(block.checked().changes(), block.spent_coins())
    }
}

fn connect_to_store(
    store: &mut impl UtxoStore,
    block: &CheckedBlock,
) -> Result<SpentCoins, ApplyError> {
    if bip30_check_of(block) == Bip30Check::Checked {
        refuse_coins_already_in(store, block.changes())?;
    }
    let tag = BlockTag::of_block(block.height(), &block.block().header.block_hash());
    store.apply_tagged_block(block.changes(), tag)
}

/// Whether the coins `block` creates are looked up before it is connected (BIP30).
pub(crate) fn bip30_check_of(block: &CheckedBlock) -> Bip30Check {
    let parameters = NetworkParameters::for_network(block.network());
    bip30_check(BlockHeight::new(block.height()), parameters)
}

/// [`PreparedSet::refuse_coins_already_unspent`], for a set that has no such method.
fn refuse_coins_already_in(set: &impl UtxoStore, changes: &BlockChanges) -> Result<(), ApplyError> {
    for (transaction_position, transaction) in changes.transactions.iter().enumerate() {
        for creation in &transaction.created {
            if creation.rule != CreationRule::MustBeNew {
                continue;
            }
            if set.coin(&creation.outpoint)?.is_some() {
                return Err(ApplyError::DuplicateCoin {
                    outpoint: creation.outpoint,
                    transaction_position,
                });
            }
        }
    }
    Ok(())
}

/// The set made for this stage: its keys are hashed, and its new coins built, by the check stage.
impl OrderedSet for PreparedSet {
    fn key_preparer(&self) -> Option<KeyPreparer> {
        Some(PreparedSet::key_preparer(self).clone())
    }

    fn connect_checked(&mut self, block: &mut CheckedBlock) -> Result<SpentCoins, ApplyError> {
        let bip30 = bip30_check_of(block);
        let (changes, prepared_keys) = block.changes_and_prepared_keys_mut();
        if bip30 == Bip30Check::Checked {
            self.refuse_coins_already_unspent(changes, prepared_keys.as_deref())?;
        }
        self.connect_prepared(changes, prepared_keys)
    }

    fn connects_together(&self) -> bool {
        self.is_split()
    }

    fn connect_together(
        &mut self,
        blocks: Vec<CheckedBlock>,
        crew: &Crew<'_>,
    ) -> ConnectedTogether {
        let blocks = match BlocksToLink::from_checked(blocks) {
            Ok(blocks) => blocks,
            Err(blocks) => {
                return ConnectedTogether::one_by_one(blocks, |block| self.connect_checked(block));
            }
        };
        let mut nothing_beneath = vec![NothingBeneath; STRANDS];
        let Some(spent) = self.link(&blocks, &mut nothing_beneath, crew) else {
            let blocks = blocks.into_blocks();
            return ConnectedTogether::one_by_one(blocks, |block| self.connect_checked(block));
        };
        match spent.into_spent_coins(&blocks, crew) {
            Ok(spent) => blocks.connected_with(spent),
            Err(fault) => ConnectedTogether::stopped_by(fault),
        }
    }

    fn disconnect_connected(&mut self, block: &ConnectedBlock) -> Result<(), ApplyError> {
        let checked = block.checked();
        self.disconnect_prepared(
            checked.changes(),
            block.spent_coins(),
            checked.prepared_keys(),
        )
    }
}

/// What connecting a block did.
#[derive(Debug)]
pub(crate) enum Connection {
    /// Applied: the set holds the block's changes.
    Connected(Box<ConnectedBlock>),
    /// Refused by consensus: the set is unchanged.
    Rejected(ApplyError),
}

/// Blocks connected one after the other, and why the one after them was not, if it was not.
pub(crate) struct ConnectedInTurn {
    pub(crate) connected: Vec<ConnectedBlock>,
    pub(crate) rejection: Option<ApplyError>,
}

/// Applies `checked`, blocks that follow one another from `first_position` on, to the set, which
/// may share the work with the threads of `crew`. The verdicts are those of [`connect_block`], one
/// block after the other. A panic of the set is caught as there, and names the first of the blocks.
///
/// # Errors
///
/// Those of [`connect_block`].
pub(crate) fn connect_blocks<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    checked: Vec<CheckedBlock>,
    first_position: usize,
    crew: &Crew<'_>,
) -> Result<ConnectedInTurn, ExecutionError> {
    let attempt = catch_unwind(AssertUnwindSafe(|| store.connect_together(checked, crew)));
    let Ok(together) = attempt else {
        return Err(ExecutionError::OrderedThreadPanicked {
            position: first_position,
        });
    };
    let mut position = first_position;
    let mut connected = Vec::with_capacity(together.connected.len());
    for (block, spent_coins) in together.connected {
        connected.push(with_spent_coins(block, spent_coins, position)?);
        position = position.saturating_add(1);
    }
    let rejection = match together.refusal {
        Some(refusal) => Some(rejection_or_fault(refusal, position)?),
        None => None,
    };
    Ok(ConnectedInTurn {
        connected,
        rejection,
    })
}

/// Applies `checked` to the set. A panic of the set is caught here and becomes an internal fault
/// that names the block: other threads wait for this one, and would wait forever. Asserting unwind
/// safety is sound: after a panic nobody reads the set again, and the error says that it must be
/// rebuilt.
///
/// # Errors
///
/// The store failed, panicked, or broke its contract: an internal fault, not a verdict.
pub(crate) fn connect_block<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    mut checked: CheckedBlock,
    position: usize,
) -> Result<Connection, ExecutionError> {
    let attempt = catch_unwind(AssertUnwindSafe(|| store.connect_checked(&mut checked)));
    let Ok(connection_result) = attempt else {
        return Err(ExecutionError::OrderedThreadPanicked { position });
    };
    match connection_result {
        Ok(spent_coins) => {
            let connected = with_spent_coins(checked, spent_coins, position)?;
            Ok(Connection::Connected(Box::new(connected)))
        }
        Err(refusal) => rejection_or_fault(refusal, position).map(Connection::Rejected),
    }
}

/// `refusal` of the block at `position` when consensus made it.
///
/// # Errors
///
/// A failure of the store, or of its contract: an internal fault, not a verdict.
fn rejection_or_fault(refusal: ApplyError, position: usize) -> Result<ApplyError, ExecutionError> {
    match refusal {
        ApplyError::MissingCoin { .. }
        | ApplyError::DuplicateCoin { .. }
        | ApplyError::AmountAboveMaxMoney { .. } => Ok(refusal),
        ApplyError::UndoMismatch { .. }
        | ApplyError::NotTheLastBlock { .. }
        | ApplyError::Storage { .. } => Err(ExecutionError::Store {
            position,
            error: refusal,
        }),
    }
}

/// `checked`, connected, with the coins it spent.
///
/// # Errors
///
/// They are not those of its inputs: the store broke its contract.
fn with_spent_coins(
    checked: CheckedBlock,
    spent_coins: SpentCoins,
    position: usize,
) -> Result<ConnectedBlock, ExecutionError> {
    ConnectedBlock::new(checked, spent_coins).map_err(|inconsistent| {
        ExecutionError::InconsistentSpentCoins {
            position,
            transaction_position: inconsistent.transaction_position,
        }
    })
}

/// Tells the set that `waiting` waits for its turn ([`OrderedSet::read_ahead`]). A panic of
/// the set is caught as in [`connect_block`].
///
/// # Errors
///
/// The set panicked: an internal fault.
pub(crate) fn announce_waiting_block<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    waiting: &CheckedBlock,
    position: usize,
) -> Result<(), ExecutionError> {
    let attempt = catch_unwind(AssertUnwindSafe(|| store.read_ahead(waiting)));
    attempt.map_err(|_panic| ExecutionError::OrderedThreadPanicked { position })
}

/// Tells the set that the blocks `waiting`, the first at `first_position`, wait for their turn
/// ([`OrderedSet::read_ahead_together`]). A panic of the set is caught as in [`connect_block`].
///
/// # Errors
///
/// The set panicked: an internal fault.
pub(crate) fn announce_waiting_blocks<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    waiting: &[&CheckedBlock],
    first_position: usize,
    crew: &Crew<'_>,
) -> Result<(), ExecutionError> {
    let attempt = catch_unwind(AssertUnwindSafe(|| {
        store.read_ahead_together(waiting, crew);
    }));
    attempt.map_err(|_panic| ExecutionError::OrderedThreadPanicked {
        position: first_position,
    })
}

/// Takes `block`'s changes back out of the set; it must be the last block connected. A
/// panic of the set is caught as in [`connect_block`].
///
/// # Errors
///
/// The set does not hold what the block left, or panicked: an internal fault.
pub(crate) fn disconnect_block<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    block: &ConnectedBlock,
    position: usize,
) -> Result<(), ExecutionError> {
    let attempt = catch_unwind(AssertUnwindSafe(|| store.disconnect_connected(block)));
    let Ok(disconnection_result) = attempt else {
        return Err(ExecutionError::OrderedThreadPanicked { position });
    };
    disconnection_result.map_err(|error| ExecutionError::Disconnect { position, error })
}

/// Disconnects confirmed blocks, newest first: the first half of a reorganisation.
/// `records` are in chain order, as an execution returns them.
///
/// # Errors
///
/// The set does not hold what a block left: an internal fault.
pub fn disconnect_blocks<Store: OrderedSet + ?Sized>(
    store: &mut Store,
    records: &[UndoRecord],
) -> Result<(), ExecutionError> {
    for record in records.iter().rev() {
        disconnect_block(store, record.block(), record.position)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use bitcoin2050_primitives::OutPoint as WireOutPoint;
    use bitcoin2050_utxo_store::{ApplyError, Coin, OutPoint, UtxoStore};

    use super::{OrderedSet, OrderedStore};
    use crate::check::{BlockPlace, CheckedBlock, HeaderCheck, check_block_at};
    use crate::prepared_set::PreparedSet;
    use crate::test_support::store_holding;
    use crate::test_support::unit::{block_with, coin_of, outpoint_of_byte, transaction_spending};
    use bitcoin2050_consensus::Network;

    /// From here on, mainnet's blocks are checked against BIP30 again.
    const CHECKED_AGAIN_HEIGHT: u32 = 1_983_702;
    /// A height of mainnet that is not checked.
    const SPARED_HEIGHT: u32 = 700_000;

    /// A block that spends an unspent coin, then creates it again: its second transaction
    /// is the very one that created the coin, possible once a coinbase of before BIP34 was
    /// repeated. The coins it needs, the coin created again, and its bytes.
    fn spent_then_created_again() -> (Vec<(OutPoint, Coin)>, OutPoint, Vec<u8>) {
        let (funding, wire_funding) = outpoint_of_byte(0x42);
        let repeated = transaction_spending(&[wire_funding], 40);
        let wire_repeated = WireOutPoint {
            txid: repeated.txid(),
            output_index: 0,
        };
        let repeated_coin = OutPoint {
            txid: *wire_repeated.txid.as_hash().as_bytes(),
            output_index: 0,
        };
        let spender = transaction_spending(&[wire_repeated], 30);
        let coins = vec![
            (funding, coin_of(1, false, 50)),
            (repeated_coin, coin_of(2, false, 40)),
        ];
        (coins, repeated_coin, block_with(vec![spender, repeated]))
    }

    fn checked_at(network: Network, height: u32, block_bytes: &[u8]) -> CheckedBlock {
        let place = BlockPlace {
            network,
            height,
            header_check: HeaderCheck::AlreadyValidated,
        };
        check_block_at(place, block_bytes, None).unwrap()
    }

    /// The coins a block creates are looked up before anything of it is applied
    /// (`bad-txns-BIP30`). Looked up when it is created, the coin this block spends first would
    /// pass for new. Both sets refuse the block and stay as they were.
    #[test]
    fn breaking_a_coin_spent_then_created_again_in_one_block_breaks_bip30() {
        let (coins, repeated_coin, block_bytes) = spent_then_created_again();
        let refusal = Err(ApplyError::DuplicateCoin {
            outpoint: repeated_coin,
            transaction_position: 2,
        });
        let mut prepared = PreparedSet::holding(&coins).unwrap();
        let mut reference = store_holding(&coins).unwrap();
        let mut block = checked_at(Network::Mainnet, CHECKED_AGAIN_HEIGHT, &block_bytes);

        assert_eq!(prepared.connect_checked(&mut block), refusal);
        assert_eq!(reference.connect_checked(&mut block), refusal);
        let mut any_store = OrderedStore(reference.clone());
        assert_eq!(any_store.connect_checked(&mut block), refusal);

        for (outpoint, coin) in coins {
            assert_eq!(prepared.coin(&outpoint).unwrap(), Some(coin.clone()));
            assert_eq!(reference.coin(&outpoint).unwrap(), Some(coin));
        }
    }

    /// From the height of BIP34 to 1,983,702, no coinbase can repeat an earlier one: nothing is
    /// looked up.
    #[test]
    fn neutral_a_height_spared_by_bip34_looks_nothing_up() {
        let (coins, repeated_coin, block_bytes) = spent_then_created_again();
        let mut prepared = PreparedSet::holding(&coins).unwrap();
        let mut block = checked_at(Network::Mainnet, SPARED_HEIGHT, &block_bytes);

        let connected = prepared.connect_checked(&mut block);

        assert!(connected.is_ok(), "{connected:?}");
        let created = prepared.coin(&repeated_coin).unwrap().unwrap();
        assert_eq!(created.height, SPARED_HEIGHT);
    }
}
