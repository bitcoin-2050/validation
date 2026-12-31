// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Blocks connected together, on one thread and on several, against the simple set of
//! `bitcoin2050-utxo-store`, one block after the other.

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::Arc;
use std::thread;

use bitcoin2050_consensus::Bip30Check;
use bitcoin2050_utxo_store::{
    ApplyError, BlockChanges, Coin, CoinCreation, CreationRule, OutPoint, ReferenceStore,
    SpentCoins, TransactionChanges, UtxoStore,
};

use super::{CoinBeneath, CoinsBeneath, NothingBeneath, STRANDS};
use crate::crew::Crew;
use crate::job_queue::JobQueue;
use crate::pipeline::Job;
use crate::prepared_set::blocks_to_link::BlocksToLink;
use crate::prepared_set::{KeyedOutPoint, PreparedSet};
use crate::test_support::unit::{FIRST_HEIGHT, coin_of};
use crate::test_support::{SeededRandom, store_holding};

/// Enough for a set to go into its shards, even when a third of them are in it.
const FIRST_COINS: usize = 12_000;
const BLOCKS: usize = 6;
const LARGEST_BLOCK_TRANSACTIONS: usize = 60;
const SEEDS: u64 = 20;
const THREADS: [usize; 3] = [1, 2, 5];
const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;

type Coins = BTreeMap<OutPoint, Coin>;

/// A change that makes a block invalid, or that only one thread may judge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    CoinNeverMade,
    SpentTwiceInItsBlock,
    SpentByAnEarlierBlock,
    MadeWhileUnspent,
    TooMuchMoney,
    /// Not a fault: one of the two creations that replaced an unspent coin.
    ReplacesAnUnspentCoin,
}

const FAULTS: [Fault; 6] = [
    Fault::CoinNeverMade,
    Fault::SpentTwiceInItsBlock,
    Fault::SpentByAnEarlierBlock,
    Fault::MadeWhileUnspent,
    Fault::TooMuchMoney,
    Fault::ReplacesAnUnspentCoin,
];

/// Blocks drawn from a seed: coins made and spent in the same block, or a few blocks later.
struct Blocks {
    random: SeededRandom,
    unspent: Vec<OutPoint>,
    spent: Vec<OutPoint>,
}

impl Blocks {
    fn new_coin(&mut self) -> (OutPoint, Coin) {
        let outpoint = OutPoint {
            txid: self.random.bytes_32(),
            output_index: 0,
        };
        let script_bytes = self.random.below(60);
        let coin = Coin {
            script_pubkey: vec![0x51; script_bytes].into(),
            ..coin_of(FIRST_HEIGHT, false, self.random.next_u64() % 1_000)
        };
        (outpoint, coin)
    }

    fn block(&mut self) -> BlockChanges {
        let mut transactions = Vec::new();
        for _ in 0..self.random.between_one_and(LARGEST_BLOCK_TRANSACTIONS) {
            let mut transaction = TransactionChanges {
                spent: Vec::new(),
                created: Vec::new(),
            };
            for _ in 0..self.random.below(4).min(self.unspent.len()) {
                let place = self.random.below(self.unspent.len());
                let outpoint = self.unspent.swap_remove(place);
                self.spent.push(outpoint);
                transaction.spent.push(outpoint);
            }
            for _ in 0..self.random.below(5) {
                let (outpoint, coin) = self.new_coin();
                self.unspent.push(outpoint);
                transaction.created.push(creation(outpoint, coin));
            }
            transactions.push(transaction);
        }
        BlockChanges { transactions }
    }

    /// A transaction that holds `fault`, for the end of `block`.
    fn faulty_transaction(&mut self, fault: Fault, block: &BlockChanges) -> TransactionChanges {
        let (new_outpoint, new_coin) = self.new_coin();
        let mut spent = Vec::new();
        let mut created = Vec::new();
        match fault {
            Fault::CoinNeverMade => spent.push(new_outpoint),
            Fault::SpentTwiceInItsBlock => {
                let of_block = block.transactions.iter().flat_map(|one| &one.spent);
                spent.push(of_block.last().copied().unwrap_or(new_outpoint));
            }
            Fault::SpentByAnEarlierBlock => {
                spent.push(self.spent.first().copied().unwrap_or(new_outpoint));
            }
            Fault::MadeWhileUnspent => created.push(creation(self.unspent[0], new_coin)),
            Fault::TooMuchMoney => {
                let too_large = Coin {
                    amount_sats: MAX_MONEY_SATS + 1,
                    ..new_coin
                };
                created.push(creation(new_outpoint, too_large));
            }
            Fault::ReplacesAnUnspentCoin => created.push(CoinCreation {
                rule: CreationRule::MayReplaceExisting,
                ..creation(self.unspent[0], new_coin)
            }),
        }
        TransactionChanges { spent, created }
    }
}

fn creation(outpoint: OutPoint, coin: Coin) -> CoinCreation {
    CoinCreation {
        outpoint,
        coin,
        rule: CreationRule::MustBeNew,
    }
}

/// The coins before the first block, and the blocks.
struct Case {
    first_coins: Vec<(OutPoint, Coin)>,
    blocks: Vec<BlockChanges>,
}

/// [`BLOCKS`] blocks drawn from `seed`, with `fault` at a drawn place of the block at a drawn
/// position.
fn case(seed: u64, fault: Option<Fault>) -> Case {
    let mut drawn = Blocks {
        random: SeededRandom::new(seed),
        unspent: Vec::new(),
        spent: Vec::new(),
    };
    let first_coins: Vec<_> = (0..FIRST_COINS).map(|_| drawn.new_coin()).collect();
    drawn.unspent = first_coins.iter().map(|(outpoint, _)| *outpoint).collect();
    let faulty_position = drawn.random.below(BLOCKS);
    let mut blocks = Vec::new();
    for position in 0..BLOCKS {
        let mut block = drawn.block();
        if let Some(fault) = fault.filter(|_| position == faulty_position) {
            let transaction = drawn.faulty_transaction(fault, &block);
            block.transactions.push(transaction);
        }
        blocks.push(block);
    }
    Case {
        first_coins,
        blocks,
    }
}

/// What one thread says of the blocks, one after the other, on the simple set: the coins each
/// spent, up to the first one refused, and the set at the end.
fn one_by_one(case: &Case) -> (Vec<SpentCoins>, Option<ApplyError>, ReferenceStore) {
    let mut reference = store_holding(&case.first_coins).unwrap();
    let mut spent = Vec::new();
    for block in &case.blocks {
        match reference.apply_block(block) {
            Ok(of_block) => spent.push(of_block),
            Err(refusal) => return (spent, Some(refusal), reference),
        }
    }
    (spent, None, reference)
}

/// A set in shards that holds `coins`.
fn set_in_shards(coins: &[(OutPoint, Coin)]) -> PreparedSet {
    let mut set = PreparedSet::new_in_shards();
    for (outpoint, coin) in coins {
        set.take_in(outpoint, coin.clone()).unwrap();
    }
    set
}

fn to_link(set: &PreparedSet, blocks: &[BlockChanges], bip30: Bip30Check) -> BlocksToLink {
    let keys = blocks.iter().map(|block| set.preparer.prepare(block));
    BlocksToLink::from_keys(keys.collect(), bip30)
}

/// Runs `with_crew` with a crew of `thread_count` threads.
fn with_threads<Output>(
    thread_count: usize,
    with_crew: impl FnOnce(&Crew<'_>) -> Output,
) -> Output {
    let queue: JobQueue<Job> = JobQueue::new();
    thread::scope(|scope| {
        for _ in 1..thread_count {
            scope.spawn(|| {
                while let Some(Job::Help(work)) = queue.pop_blocking() {
                    work.help();
                }
            });
        }
        // A test that fails here still lets the others go.
        let output = catch_unwind(AssertUnwindSafe(|| {
            with_crew(&Crew::with_workers(&queue, thread_count - 1))
        }));
        queue.close();
        output.unwrap_or_else(|panic_payload| resume_unwind(panic_payload))
    })
}

fn coins_of(set: &PreparedSet) -> Coins {
    let coins = set.coins();
    coins
        .map(|(outpoint, coin)| (*outpoint, coin.clone()))
        .collect()
}

/// The set counts the heap of exactly the scripts it holds.
fn assert_scripts_are_counted(set: &PreparedSet) {
    let recounted: u64 = set
        .coins()
        .map(|(_, coin)| crate::prepared_set::script_heap_bytes_of(coin))
        .sum();
    assert_eq!(set.script_heap_bytes(), recounted);
}

/// Blocks linked together spend what one thread spends, and leave the same coins, however many
/// threads there are.
#[test]
fn passing_linked_blocks_spend_the_coins_that_one_thread_spends() {
    for seed in 0..SEEDS {
        let case = case(seed, None);
        let (expected_spent, refusal, reference) = one_by_one(&case);
        assert_eq!(refusal, None);
        for thread_count in THREADS {
            let mut set = set_in_shards(&case.first_coins);
            let blocks = to_link(&set, &case.blocks, Bip30Check::Checked);

            let spent = with_threads(thread_count, |crew| {
                let linked = set.link(&blocks, &mut vec![NothingBeneath; STRANDS], crew);
                linked.unwrap().into_spent_coins(&blocks, crew).unwrap()
            });

            assert_eq!(spent, expected_spent, "seed {seed}, {thread_count} threads");
            assert_eq!(set.holds_the_same_coins_as(&reference), Ok(true));
            assert_scripts_are_counted(&set);
        }
    }
}

/// Whatever is wrong in whichever block, nothing is linked and the set is as it was: the path of one
/// thread is left to say what is wrong, and where.
#[test]
fn breaking_a_fault_in_any_block_leaves_the_set_as_it_was() {
    for seed in 0..SEEDS {
        for fault in FAULTS {
            let case = case(seed, Some(fault));
            let (_, refusal, _) = one_by_one(&case);
            assert_eq!(
                refusal.is_none(),
                fault == Fault::ReplacesAnUnspentCoin,
                "{fault:?}"
            );
            for thread_count in THREADS {
                let mut set = set_in_shards(&case.first_coins);
                let before = coins_of(&set);
                let blocks = to_link(&set, &case.blocks, Bip30Check::Spared);

                let linked = with_threads(thread_count, |crew| {
                    set.link(&blocks, &mut vec![NothingBeneath; STRANDS], crew)
                });

                assert!(linked.is_none(), "seed {seed}, {fault:?}");
                assert!(coins_of(&set) == before, "seed {seed}, {fault:?}");
                assert_scripts_are_counted(&set);
            }
        }
    }
}

/// BIP30: a coin unspent before the block is not made again, even by a block that spends it first.
/// Where the rule does not apply, it is.
#[test]
fn breaking_a_coin_spent_then_made_again_is_linked_only_where_bip30_does_not_apply() {
    for (bip30, is_linked) in [(Bip30Check::Checked, false), (Bip30Check::Spared, true)] {
        let mut case = case(3, None);
        let (outpoint, coin) = case.first_coins[0].clone();
        case.blocks = vec![BlockChanges {
            transactions: vec![
                TransactionChanges {
                    spent: vec![outpoint],
                    created: Vec::new(),
                },
                TransactionChanges {
                    spent: Vec::new(),
                    created: vec![creation(outpoint, coin)],
                },
            ],
        }];
        let mut set = set_in_shards(&case.first_coins);
        let blocks = to_link(&set, &case.blocks, bip30);

        let linked = set.link(&blocks, &mut vec![NothingBeneath; STRANDS], &Crew::alone());

        assert_eq!(linked.is_some(), is_linked, "{bip30:?}");
        assert_eq!(coins_of(&set).len(), FIRST_COINS, "{bip30:?}");
    }
}

/// A set in one table is left to the path of one thread, and so are keys under another salt.
#[test]
fn neutral_a_set_in_one_table_or_the_keys_of_another_set_link_nothing() {
    let case = case(5, None);
    let mut in_one_table = PreparedSet::holding(&case.first_coins).unwrap();
    let mut in_shards = set_in_shards(&case.first_coins);
    let of_one_table = to_link(&in_one_table, &case.blocks, Bip30Check::Checked);

    for set in [&mut in_one_table, &mut in_shards] {
        let before = coins_of(set);

        let linked = set.link(
            &of_one_table,
            &mut vec![NothingBeneath; STRANDS],
            &Crew::alone(),
        );

        assert!(linked.is_none());
        assert_eq!(coins_of(set), before);
    }
}

/// Blocks that only make coins, keyed under another salt, would put them where nobody finds them.
#[test]
fn breaking_new_coins_keyed_under_another_salt_are_not_linked() {
    let mut set = PreparedSet::new_in_shards();
    set.split_now();
    let coins = case(6, None).first_coins;
    let block = crate::prepared_set::funding_changes(&coins);
    let blocks = to_link(&PreparedSet::new(), &[block], Bip30Check::Spared);

    let linked = set.link(&blocks, &mut vec![NothingBeneath; STRANDS], &Crew::alone());

    assert!(linked.is_none());
    assert_eq!(set.coin_count(), 0);
}

/// A creation that may replace an unspent coin is left to one thread even when the set lacks that
/// coin: a layer beneath may hold it.
#[test]
fn breaking_a_creation_that_may_replace_a_coin_is_never_linked() {
    let (outpoint, coin) = case(7, None).first_coins[0].clone();
    let replacing = CoinCreation {
        rule: CreationRule::MayReplaceExisting,
        ..creation(outpoint, coin)
    };
    let block = BlockChanges {
        transactions: vec![TransactionChanges {
            spent: Vec::new(),
            created: vec![replacing],
        }],
    };
    let mut set = PreparedSet::new_in_shards();
    set.split_now();
    let blocks = to_link(&set, &[block], Bip30Check::Spared);

    let linked = set.link(&blocks, &mut vec![NothingBeneath; STRANDS], &Crew::alone());

    assert!(linked.is_none());
    assert_eq!(set.coin_count(), 0);
}

/// Where the coins of a case are: some in the set, some beneath it, some read later.
struct Layers {
    set: PreparedSet,
    beneath: Vec<Beneath>,
    read_later: Coins,
}

/// Coins beneath one strand.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Beneath {
    /// Each found once.
    at_hand: Coins,
    /// The coins that are read later, and those asked for.
    slow: Vec<OutPoint>,
    asked: Vec<OutPoint>,
}

impl CoinsBeneath for Beneath {
    fn take(&mut self, key: &KeyedOutPoint) -> CoinBeneath {
        if let Some(coin) = self.at_hand.remove(key.outpoint()) {
            return CoinBeneath::Found(coin);
        }
        if !self.slow.contains(key.outpoint()) || self.asked.contains(key.outpoint()) {
            return CoinBeneath::Missing;
        }
        self.asked.push(*key.outpoint());
        CoinBeneath::Awaited
    }

    fn forget_awaited(&mut self, key: &KeyedOutPoint) {
        self.asked.retain(|asked| asked != key.outpoint());
    }
}

/// The first coins of `case`, a third in each layer.
fn in_layers(case: &Case) -> Layers {
    let mut set = PreparedSet::new_in_shards();
    let mut beneath = vec![Beneath::default(); STRANDS];
    let mut read_later = Coins::new();
    for (index, (outpoint, coin)) in case.first_coins.iter().enumerate() {
        let of_strand = &mut beneath[super::strand_of(set.key_of(outpoint).hash)];
        match index % 3 {
            0 => set.take_in(outpoint, coin.clone()).unwrap(),
            1 => {
                of_strand.at_hand.insert(*outpoint, coin.clone());
            }
            _ => {
                of_strand.slow.push(*outpoint);
                read_later.insert(*outpoint, coin.clone());
            }
        }
    }
    Layers {
        set,
        beneath,
        read_later,
    }
}

/// The coins that no block has spent, in whatever layer.
fn coins_of_layers(layers: &Layers) -> Coins {
    let mut coins = coins_of(&layers.set);
    for of_strand in &layers.beneath {
        coins.extend(of_strand.at_hand.clone());
        for outpoint in &of_strand.slow {
            if !of_strand.asked.contains(outpoint) {
                coins.insert(*outpoint, layers.read_later[outpoint].clone());
            }
        }
    }
    coins
}

/// Coins found in the layers beneath, at once or later, are spent as those of the set, in the order
/// of the inputs.
#[test]
fn passing_coins_beneath_the_set_are_spent_as_its_own() {
    for seed in 0..SEEDS {
        let case = case(seed, None);
        let (expected_spent, _, reference) = one_by_one(&case);
        for thread_count in THREADS {
            let mut layers = in_layers(&case);
            let blocks = to_link(&layers.set, &case.blocks, Bip30Check::Checked);

            let spent = with_threads(thread_count, |crew| {
                let mut linked = layers.set.link(&blocks, &mut layers.beneath, crew).unwrap();
                for position in 0..case.blocks.len() {
                    let awaited = linked.awaited_by(position);
                    assert!(awaited.is_sorted());
                    let read = awaited
                        .iter()
                        .map(|one| layers.read_later.get(one).cloned());
                    assert!(linked.give(position, read.collect()));
                }
                linked.into_spent_coins(&blocks, crew).unwrap()
            });

            assert_eq!(spent, expected_spent, "seed {seed}, {thread_count} threads");
            let left = coins_of_layers(&layers);
            assert_eq!(left.len(), reference.coin_count(), "seed {seed}");
            for (outpoint, coin) in left {
                assert_eq!(reference.coin(&outpoint), Ok(Some(coin)));
            }
        }
    }
}

/// A coin awaited that was never there makes its block invalid: said when it is given, and once
/// everything is taken back, each coin is unspent again.
#[test]
fn breaking_a_coin_awaited_in_vain_is_told_and_everything_can_be_taken_back() {
    let mut told_count = 0;
    for seed in 0..SEEDS {
        let case = case(seed, None);
        let mut layers = in_layers(&case);
        let before = coins_of_layers(&layers);
        let blocks = to_link(&layers.set, &case.blocks, Bip30Check::Checked);
        with_threads(THREADS[2], |crew| {
            let mut linked = layers.set.link(&blocks, &mut layers.beneath, crew).unwrap();
            let last = case.blocks.len() - 1;
            for position in 0..last {
                let awaited = linked.awaited_by(position);
                let read = awaited
                    .iter()
                    .map(|one| layers.read_later.get(one).cloned());
                assert!(linked.give(position, read.collect()));
            }
            let mut read: Vec<Option<Coin>> = linked
                .awaited_by(last)
                .iter()
                .map(|one| layers.read_later.get(one).cloned())
                .collect();
            if let Some(coin) = read.first_mut() {
                *coin = None;
                assert!(!linked.give(last, read));
                told_count += 1;
            }
            layers
                .set
                .unlink(&blocks, linked, &mut layers.beneath, crew);
        });

        assert!(coins_of_layers(&layers) == before, "seed {seed}");
        assert_scripts_are_counted(&layers.set);
    }
    assert!(told_count > 0);
}

/// Blocks whose coins were never all given have no coins to show: an internal fault, not a verdict.
#[test]
fn breaking_the_coins_of_a_block_are_not_shown_while_one_is_awaited() {
    let case = case(8, None);
    let mut layers = in_layers(&case);
    let blocks = to_link(&layers.set, &case.blocks, Bip30Check::Checked);
    let crew = Crew::alone();
    let linked = layers
        .set
        .link(&blocks, &mut layers.beneath, &crew)
        .unwrap();
    assert!((0..BLOCKS).any(|position| !linked.awaited_by(position).is_empty()));

    let shown = linked.into_spent_coins(&blocks, &crew);

    assert!(
        matches!(&shown, Err(ApplyError::Storage { description }) if description.contains("never given")),
        "{shown:?}"
    );
}

/// Linked then unlinked, blocks leave every layer with the coins it had, but those found beneath,
/// which stay in the set.
#[test]
fn inverse_blocks_linked_then_unlinked_leave_the_coins_there_were() {
    for seed in 0..SEEDS {
        let case = case(seed, None);
        for thread_count in THREADS {
            let mut set = set_in_shards(&case.first_coins);
            let before = coins_of(&set);
            let blocks = to_link(&set, &case.blocks, Bip30Check::Checked);
            let mut beneath = vec![NothingBeneath; STRANDS];

            with_threads(thread_count, |crew| {
                let linked = set.link(&blocks, &mut beneath, crew).unwrap();
                set.unlink(&blocks, linked, &mut beneath, crew);
            });

            assert!(coins_of(&set) == before, "seed {seed}, {thread_count}");
            assert_scripts_are_counted(&set);
        }
    }
}

/// The strands share the changes of a block among them, each change once, in the order of the
/// block; all those of one coin are in the strand its hash chooses.
#[test]
fn derived_each_change_is_in_the_strand_of_its_coin_once() {
    let case = case(13, None);
    let set = PreparedSet::new_in_shards();
    for block in &case.blocks {
        let keys = set.preparer.prepare(block);
        let order = keys.strand_order.as_ref().unwrap();
        let mut spends = Vec::new();
        let mut creations = Vec::new();
        for strand in 0..STRANDS {
            let mut last_places = [None, None];
            for change in order.of_strand(strand) {
                let (key, place, kind) = match change {
                    super::Change::Spend(index) => {
                        spends.push(index);
                        (keys.spent_keys[index], index, 0)
                    }
                    super::Change::Creation(index) => {
                        creations.push(index);
                        (keys.creations[index].key, index, 1)
                    }
                };
                assert_eq!(super::strand_of(key.hash), strand);
                assert!(last_places[kind] < Some(place));
                last_places[kind] = Some(place);
            }
        }
        spends.sort_unstable();
        creations.sort_unstable();
        assert_eq!(spends, (0..keys.spent_keys.len()).collect::<Vec<_>>());
        assert_eq!(creations, (0..keys.creations.len()).collect::<Vec<_>>());
        assert_eq!(keys.change_count(), spends.len() + creations.len());
        assert_eq!(order.of_strand(STRANDS).len(), 0);
    }
}

/// The threads hand their share of the blocks back: taking the keys back copies nothing.
#[test]
fn derived_no_thread_keeps_a_share_of_the_blocks() {
    let case = case(21, None);
    let mut set = set_in_shards(&case.first_coins);
    let blocks = to_link(&set, &case.blocks, Bip30Check::Checked);

    let linked = with_threads(THREADS[2], |crew| {
        let linked = set.link(&blocks, &mut vec![NothingBeneath; STRANDS], crew);
        linked.unwrap().into_spent_coins(&blocks, crew).unwrap()
    });

    assert_eq!(linked.len(), BLOCKS);
    assert_eq!(Arc::strong_count(blocks.shared()), 1);
}
