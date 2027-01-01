# bitcoin2050-validation

[![tests](https://github.com/bitcoin-2050/validation/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/validation/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-validation)](https://crates.io/crates/bitcoin2050-validation) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-validation)](https://docs.rs/bitcoin2050-validation) [![license](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](https://github.com/bitcoin-2050/validation/blob/main/LICENSE)

![bitcoin2050-validation applies the rules of Bitcoin to a block, on all the cores of your machine, and keeps its coins or says why it is refused.](https://bitcoin2050.org/pictures/validation/cover.svg)

Is this block valid? This crate applies the rules of Bitcoin to whole blocks and to whole chains, on all the cores of your machine, and keeps the coins they leave. A refusal comes with the reason that nodes give.

```sh
cargo add bitcoin2050-validation bitcoin2050-consensus bitcoin2050-primitives
```

License: GNU AGPL, version 3 or later. Whoever gets your program, or uses it over a network, must be offered its whole source under the same license ([License](#license)).

A C compiler has to be there: the curve of Bitcoin's keys is a library in C. Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::hex;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{ChainSegment, ScriptVerifier, UndoRetention, validate_sequentially};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Block 1 of the main network, as `getblock <hash> 0` gives it.
    let block = hex::decode(
        "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744\
         bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e3629901010000000100000\
         00000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffff\
         ff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c5\
         2da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000",
    )?;
    let mut changed = block.clone();
    changed[135] += 1; // the miner takes one satoshi more

    for blocks in [vec![block], vec![changed]] {
        let mut coins = PreparedSet::new();
        let segment = ChainSegment::new(Network::Mainnet, 1, &blocks);
        let verifier = ScriptVerifier::new();
        let report = validate_sequentially(&mut coins, &segment, &verifier, UndoRetention::Discard)?;
        match report.outcome.first_failure {
            None => println!("valid, and it leaves {} coin", coins.coin_count()),
            Some(failure) => println!("refused: {}", failure.error),
        }
    }
    Ok(())
}
```

```text
valid, and it leaves 1 coin
refused: the Merkle root is not that of the transactions
```

Use it when you do not want to trust somebody else's node: to write your own, to check a chain, to know why a block was refused. This one judges what is inside a block. Those that read a chain, below, judge its place too.

| You want to | Look at |
| --- | --- |
| validate the chain that a node keeps on its disk | [its files, the coins in memory](#from-the-files-of-a-node) |
| do it for the main network, which has more coins than your memory | [its files, the coins on the disk](#the-whole-of-the-main-network) |
| go on each night from where you stopped | [the next night](#take-it-up-again-the-next-night) |
| validate blocks that you have, or that arrive one by one | [a `ChainValidator`](#validate-blocks-you-already-have) |
| apply one block, and undo it | [a block and its coins](#apply-one-block-and-undo-it) |
| know which block was refused, and whether to remember it | [a refusal](#keep-the-block-that-was-refused) |
| keep the coins in a set of yours | [your own set](#your-own-set-of-coins) |
| know what is not checked for you | [what is left to you](#what-is-left-to-you) |
| compare it with the library that nodes run | [its speed](#speed) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/validation/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

## Speed

| | **This crate** | C++ library | |
| --- | ---: | ---: | ---: |
| Validate a full block, one thread | **168 ms** | 289 ms | 1.7× faster |
| Validate a full block, all the cores | **45.9 ms** | 168 ms | 3.7× faster |
| Validate 1,000 blocks of 50 transactions, one thread | **1.5 s** | 2.5 s | 1.6× faster |
| Validate 1,000 blocks of 50 transactions, all the cores | **236 ms** | 1,054 ms | 4.5× faster |

The other side is the C++ library that nodes run. Both verify every signature, keep the coins in memory, and write the blocks and the coins they spent to files: the same files, byte for byte. It takes one block at a time, as a node receives them; this crate verifies several at once when it has them, and the last line comes from there. To check a full block alone, without its signatures, takes 3.2 ms.

A 64-bit ARM processor. Measure it again: `cargo run --release --manifest-path comparison/Cargo.toml`, which needs CMake, Boost and a C++ compiler, and `cargo bench` for this crate alone. An antivirus that looks at each file opened slows the other side, which opens its own at every block: set `TMPDIR` to a folder that it leaves alone. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

## From the files of a node

![The files of a node are only read; every block is checked, up to the first one that is not valid.](https://bitcoin2050.org/pictures/validation/node-files.svg)

This validates the chain that a node keeps on disk, from its block files to the coins nobody has spent: every signature, and every rule of consensus, the difficulty, the times and the lock times included. It takes one more crate:

```sh
cargo add bitcoin2050-block-files
```

```rust,no_run
use std::num::NonZeroUsize;
use std::path::Path;

use bitcoin2050_block_files::{BlockDirectory, NetworkMagic};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_validation::chain::BatchLimits;
use bitcoin2050_validation::from_files::{ChainEnd, FilesToValidate, validate_block_files};
use bitcoin2050_validation::{PipelineOptions, ScriptVerifier};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let blocks = Path::new("/home/me/.bitcoin/testnet4/blocks");
    // `to_string` keeps the words of an error: `main` alone would show it as Rust writes it, `Damaged { … }`.
    let files = FilesToValidate {
        directory: &BlockDirectory::open(blocks, NetworkMagic::TESTNET4).map_err(|error| error.to_string())?,
        parameters: &ChainParameters::TESTNET4,
        end: ChainEnd::MostWork,
        batch_limits: BatchLimits { target_bytes: 32 << 20, max_blocks: 1_000 },
    };
    let threads = PipelineOptions::with_threads(NonZeroUsize::new(8).unwrap());

    let validated = validate_block_files(&files, &ScriptVerifier::new(), threads)
        .map_err(|error| error.to_string())?; // in words, with the rule that the block breaks
    // Compare it with the height of your node: files that stop early are a valid chain too.
    println!("valid up to {}, height {}", validated.tip.block_hash, validated.tip.height);
    println!("{} coins unspent", validated.chain.set.coin_count());
    if validated.unlinked_block_count > 0 {
        let after = validated.unlinked_block_count;
        return Err(format!("the next block is missing or damaged: {after} others wait after it").into());
    }
    Ok(())
}
```

With a small test chain, on regtest:

```text
valid up to 6a8454b4df0c9149b7d1b08768f8f2c3713467e4e22905457712429d93faf33b, height 230
246 coins unspent
```

The node can stay on: its files are only read. For another network, change the folder, the `NetworkMagic` and the `ChainParameters`: `MAINNET`, `TESTNET3`, `TESTNET4`, `SIGNET`, `REGTEST`. The first invalid block stops it, with its height, its hash and the rule it breaks.

**`Ok` means valid up to `tip`**: compare its height with that of your node. Or name the last block, and its absence is an error: `end: ChainEnd::Named(ChainTip { height, block_hash })`, both from your node, `ChainTip` from the same module. It is also the way to leave out a block that your node refused: it keeps it in its files, and until its own chain is longer, `MostWork` goes there, and tells you what is wrong with it.

The clock of your machine counts: a block more than two hours ahead of it is refused, as `time-too-new`.

Blocks are checked and verified in any order, by all the threads, and connected in the order of the chain: the answer is always the one a single thread would give. A set made with `PreparedSet::new_in_shards` lets the threads connect them together too, which counts when the scripts are not judged again.

## The parts of a validator

In a `ChainValidator`, a block goes through four parts, in this order:

```text
BatchSource     ->  PlacedBatches         ->  the validator      ->  ValidatedBatchStore
yours: gives        checks that each          checks the block       yours, if you want it: told of
the next blocks     follows the last one      and its signatures     each batch once it is valid
```

The coins stand in a set: `PreparedSet` in memory, or a store on the disk in an `OrderedStore`. Its `coins()` gives each `OutPoint` with its `Coin`, of [`bitcoin2050-utxo-store`](https://github.com/bitcoin-2050/utxo-store): `amount_sats`, `script_pubkey`, `height` and `is_coinbase`.

## Keep the block that was refused

![Before you remember a block as invalid, its scope says whether the reason is the block or your copy.](https://bitcoin2050.org/pictures/validation/scope.svg)

The text of an error is for people. For a program, `refused_block` gives the height, the hash and the reason, of the errors of `validate_block_files` and of those of blocks that you hand over yourself through `PlacedBatches`:

```rust
use bitcoin2050_validation::chain::FeedError;
use bitcoin2050_validation::from_files::BlockFilesError;

fn record(error: &FeedError<BlockFilesError>) {
    match error.refused_block() {
        // "bad-cb-amount" for instance, the reason that nodes give. No height for a block off the chain.
        Some(block) => println!("{:?} {} {:?}", block.height, block.block_hash, block.reject_reason),
        None => println!("no block is to blame, the files are: {error}"),
    }
}
```

Before you remember a block as invalid, ask for the `scope` of its refusal. Some reasons speak of the copy that you were given and not of the block: its transactions were changed on the way, and the block of that hash may be good. `time-too-new` speaks of your clock as much as of the block. Whoever remembers either as invalid leaves the chain of everybody else:

```rust
use bitcoin2050_validation::chain::{RefusalScope, RefusedBlock};

fn what_to_do(block: &RefusedBlock) -> &'static str {
    match block.scope() {
        RefusalScope::TheBlock => "remember it: no copy of it is valid",
        RefusalScope::ThisCopy => "ask somebody else for this block",
        RefusalScope::ThisMoment => "try it again later",
    }
}
```

## The whole of the main network

Its coins do not fit in the memory of most machines: put them on the disk, in a [`bitcoin2050-utxo-store`](https://github.com/bitcoin-2050/utxo-store). Each batch of valid blocks is told to a `ValidatedBatchStore` of yours, which writes the coins and says how far you are. It takes two more crates:

```sh
cargo add bitcoin2050-block-files bitcoin2050-utxo-store
```

```rust,no_run
use std::error::Error;
use std::path::Path;

use bitcoin2050_block_files::{BlockDirectory, NetworkMagic};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_utxo_store::{BlockTag, EngineError, PageStore, PageStoreOptions};
use bitcoin2050_validation::chain::{BatchLimits, BlockBatch, ValidatedBatchStore};
use bitcoin2050_validation::from_files::{ChainEnd, FilesToValidate, validate_block_files_into};
use bitcoin2050_validation::{OrderedStore, PipelineOptions, ScriptVerifier, UndoRecord};

struct Progress {
    height: u32,
}

impl ValidatedBatchStore<OrderedStore<PageStore>> for Progress {
    type Error = EngineError;

    fn store_validated_batch(
        &mut self,
        batch: BlockBatch,
        _undo: Vec<UndoRecord>,
    ) -> Result<(), EngineError> {
        self.height = batch.first_height() + batch.len() as u32 - 1;
        Ok(())
    }

    fn after_batch_stored(&mut self, coins: &mut OrderedStore<PageStore>) -> Result<(), EngineError> {
        println!("valid up to height {}", self.height);
        coins.0.flush()
    }
}

/// `coins` is an empty folder: the validation starts from the first block. To go on with a full one, see below.
fn validate(blocks: &Path, coins: &Path, threads: PipelineOptions) -> Result<(), Box<dyn Error>> {
    let start = BlockTag::of_block(0, &ChainParameters::MAINNET.genesis_block_hash());
    let (store, _) = PageStore::open_or_create(coins, start, PageStoreOptions::default())?;
    let files = FilesToValidate {
        directory: &BlockDirectory::open(blocks, NetworkMagic::MAINNET)?,
        parameters: &ChainParameters::MAINNET,
        end: ChainEnd::MostWork,
        batch_limits: BatchLimits { target_bytes: 32 << 20, max_blocks: 1_000 },
    };
    let mut progress = Progress { height: 0 };
    let verifier = ScriptVerifier::new();
    let validated =
        validate_block_files_into(OrderedStore(store), &mut progress, &files, &verifier, threads)?;
    println!("valid up to {}", validated.tip.block_hash);
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let threads = PipelineOptions::with_threads(std::thread::available_parallelism()?);
    validate(Path::new("/home/me/.bitcoin/blocks"), Path::new("/home/me/coins"), threads)
}
```

It prints a line for each batch, then the hash of the last block. With the same small chain:

```text
valid up to height 230
valid up to 6a8454b4df0c9149b7d1b08768f8f2c3713467e4e22905457712429d93faf33b
```

Run it on an empty folder only: on a full one it refuses block 1, and [the next section](#take-it-up-again-the-next-night) goes on from there.

## Take it up again the next night

![The store remembers where it stopped, and the next night only the new blocks are checked.](https://bitcoin2050.org/pictures/validation/next-night.svg)

The store remembers the block that its coins are at. The next night, or after a power cut, call this function with the same folder: the validation goes on from there, and only the new blocks are checked.

```rust,no_run
use std::error::Error;
use std::num::NonZeroUsize;
use std::path::Path;

use bitcoin2050_block_files::{BlockDirectory, BlockReader, NetworkMagic};
use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::{BlockHeader, ByteReader};
use bitcoin2050_utxo_store::{BlockTag, PageStore, PageStoreOptions};
use bitcoin2050_validation::block_times::BlockTimes;
use bitcoin2050_validation::chain::{
    BatchLimits, ChainValidator, PlacedBatches, ValidatedBatchStore,
};
use bitcoin2050_validation::from_files::{BatchReader, ChainEnd, plan_chain};
use bitcoin2050_validation::{OrderedStore, PipelineOptions, ScriptVerifier, UndoRetention};

/// `progress` is that of the program above.
fn validate_the_new_blocks(
    blocks: &Path,
    coins: &Path,
    network: &ChainParameters,
    magic: NetworkMagic,
    progress: &mut impl ValidatedBatchStore<OrderedStore<PageStore>, Error: Error + 'static>,
) -> Result<(), Box<dyn Error>> {
    let threads = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
    let directory = BlockDirectory::open(blocks, magic)?;
    let plan = plan_chain(&directory, network.genesis_block_hash(), ChainEnd::MostWork, threads)?;
    let chain = plan.chain_blocks();

    // Where did we stop?
    let first = BlockTag::of_block(0, &network.genesis_block_hash());
    let (store, _) = PageStore::open_or_create(coins, first, PageStoreOptions::default())?;
    let last = store.last_commit().tag;
    let done = usize::try_from(last.height)?;
    let is_on_the_chain = chain
        .get(done)
        .is_some_and(|block| BlockTag::of_block(last.height, &block.block_hash) == last);
    if !is_on_the_chain {
        return Err("the chain took another branch: undo blocks, or start from an empty folder".into());
    }

    // The rules read the headers before the new blocks, their times and their difficulty.
    let mut reader = BlockReader::new(&directory);
    let mut headers = Vec::new();
    for block in &chain[..=done] {
        let bytes = reader.read_block(block)?.bytes;
        headers.push(BlockHeader::decode(&mut ByteReader::new(bytes))?);
    }
    let times = BlockTimes::new(0, headers.iter().map(|header| header.time).collect());

    let limits = BatchLimits { target_bytes: 32 << 20, max_blocks: 1_000 };
    let new_blocks = BatchReader::new(&directory, &chain[done + 1..], last.height + 1, limits);
    let placed = PlacedBatches::after(&headers[0], &headers[1..], new_blocks, network);
    let verifier = ScriptVerifier::new();
    let options = PipelineOptions::with_threads(threads);
    let mut validator = ChainValidator::resuming(
        OrderedStore(store),
        times,
        network.consensus().network(),
        &verifier,
        options,
    );
    validator.validate_every_batch_into(placed, progress, UndoRetention::Discard)?;
    validator.finish()?.set.0.flush()?;
    println!("valid up to height {}, {} new blocks", chain.len() - 1, chain.len() - 1 - done);
    Ok(())
}
```

Reading the headers again takes one read of each block. For the main network, keep their 80 bytes in a file of your own.

**When the chain took another branch** while your program was stopped, take the blocks that left it out of the store, the last one first, then go on as above. The coins that they spent are in the files `rev*.dat` of the node: [`bitcoin2050-block-files`](https://github.com/bitcoin-2050/block-files) reads them, and `undo_block_at` of the store puts them back. A `ChainValidator` only goes forward: finish it before you undo, and open another with `resuming`. The program `follow-chain` of the [cookbook](https://bitcoin2050.org/cookbook/utxo-store/) goes back in this way.

## Validate blocks you already have

Blocks in memory, from the first one of the chain on, are handed over by a `BatchSource` of a few lines. This gives the number of coins that they leave, or the reason of the refusal:

```rust
use std::convert::Infallible;
use std::error::Error;
use std::num::NonZeroUsize;

use bitcoin2050_consensus::ChainParameters;
use bitcoin2050_primitives::{BlockHeader, ByteReader};
use bitcoin2050_validation::chain::{
    BatchSource, BlockBatch, ChainValidator, PlacedBatches, ReceivedBatch,
};
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{PipelineOptions, ScriptVerifier};

/// Blocks handed over all at once.
struct InMemory(Option<BlockBatch>);

impl BatchSource for InMemory {
    type Error = Infallible;

    fn next_batch(&mut self) -> Option<Result<ReceivedBatch, Infallible>> {
        let batch = self.0.take()?;
        Some(Ok(ReceivedBatch { batch, decoded_blocks: None }))
    }
}

/// How many coins the chain of `blocks` leaves. Each block is raw bytes, the first one at the front.
fn validate(blocks: Vec<Vec<u8>>, network: &ChainParameters) -> Result<usize, Box<dyn Error>> {
    let mut blocks = blocks.into_iter();
    // The first block of a network is known: it is recognised, not validated.
    let first = blocks.next().ok_or("no block at all")?;
    let first_header = BlockHeader::decode(&mut ByteReader::new(&first))?;
    let mut batch = BlockBatch::starting_at(1);
    for block in blocks {
        batch.push(block)?;
    }

    let verifier = ScriptVerifier::new();
    let threads = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
    let options = PipelineOptions::with_threads(threads);
    let coins = PreparedSet::new();
    let mut validator =
        ChainValidator::starting_at_genesis(coins, &first, network, &verifier, options)?;
    let placed = PlacedBatches::after(&first_header, &[], InMemory(Some(batch)), network);
    validator.validate_every_batch_of(placed)?;
    Ok(validator.finish()?.set.coin_count())
}
```

`set` is a `PreparedSet`: `coins()` goes through the coins that the chain leaves, each with its transaction and its output. The script of a coin says who may spend it: in the module `address` of [`bitcoin2050-primitives`](https://github.com/bitcoin-2050/primitives), `Destination::of_script` reads it, and `encode_destination(&destination, &AddressPrefixes::MAINNET)` writes it as an address. For testnet3, testnet4 and signet, take `AddressPrefixes::TEST_CHAINS`.

`PlacedBatches` checks that each block follows the last one, its difficulty, its time and its version, the height its coinbase writes (BIP34), its lock times (BIP113), and on a signet its signature (BIP325). **A chain is not valid without them**, and a `ChainValidator` alone cannot check them: it keeps no header.

A node that receives its blocks one by one writes the same `BatchSource` around its own queue: `next_batch` waits until there is one, and `None` says that no other will come. The next batch is brought while the current one is validated. Give your source a `waker` too, that ends the wait: it is called when the validation is over, so that a block refused is told at once, and not when the network has found another one. `ValidatedBatchStore` receives each batch once it is valid, with what undoing its blocks needs.

## Apply one block, and undo it

When the chain takes another branch, the last blocks go, and their coins with them. Ask for the undo records when you validate, and give them to `disconnect_blocks`. Here with block 1:

```rust
use bitcoin2050_consensus::Network;
use bitcoin2050_primitives::hex;
use bitcoin2050_validation::prepared_set::PreparedSet;
use bitcoin2050_validation::{
    ChainSegment, ScriptVerifier, UndoRetention, disconnect_blocks, validate_sequentially,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let blocks = [hex::decode(
        "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744\
         bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e3629901010000000100000\
         00000000000000000000000000000000000000000000000000000000000ffffffff0704ffff001d0104ffffff\
         ff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae1390813a627c66fb8be7947be63c5\
         2da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c858eeac00000000",
    )?];
    let mut coins = PreparedSet::new();
    let segment = ChainSegment::new(Network::Mainnet, 1, &blocks);
    let report =
        validate_sequentially(&mut coins, &segment, &ScriptVerifier::new(), UndoRetention::Keep)?;
    println!("{} block, {} coin", report.outcome.confirmed_block_count, coins.coin_count());

    disconnect_blocks(&mut coins, &report.outcome.undo_records)?;
    println!("undone: {} coins", coins.coin_count());
    Ok(())
}
```

```text
1 block, 1 coin
undone: 0 coins
```

An invalid block is no `Err`: look at `report.outcome.first_failure`, as the first program of this page does. Only what is inside the block is judged here, and the proof of work of its header. Its difficulty and its time depend on the headers before, and are yours to check, with [bitcoin2050-consensus](https://github.com/bitcoin-2050/consensus).

`validate_in_pipeline` takes the same arguments and the number of threads. The reasons are those that nodes give, so that you can compare. A block that breaks two rules may be given another of its two reasons.

## Your own set of coins

Any store of `bitcoin2050-utxo-store` serves, through `OrderedStore`:

```rust
use bitcoin2050_utxo_store::PageStore;
use bitcoin2050_validation::{
    ChainSegment, ExecutionError, ExecutionReport, OrderedStore, PipelineOptions, ScriptVerifier,
    UndoRetention, validate_in_pipeline,
};

fn connect(
    store: &mut OrderedStore<PageStore>,
    segment: &ChainSegment<'_>,
    options: PipelineOptions,
) -> Result<ExecutionReport, ExecutionError> {
    let verifier = ScriptVerifier::new();
    validate_in_pipeline(store, segment, &verifier, options, UndoRetention::Keep)
}
```

For a set with a cache of its own, implement `OrderedSet`: two functions, connect and disconnect.

## What is left to you

With `validate_block_files`, to compare the last block with that of your node. With a `ChainValidator` fed by `PlacedBatches`, to choose the chain that has the most work: it validates the one that you give. `validate_sequentially` and `validate_in_pipeline` take blocks without the headers before them: apply `check_header` and `check_contextual_block` of [bitcoin2050-consensus](https://github.com/bitcoin-2050/consensus) to them first.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play check-candidate` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| check a block before you send it | [check-candidate](https://bitcoin2050.org/cookbook/validation/check-candidate/) |
| know whether a backup is good | [compare-backup](https://bitcoin2050.org/cookbook/validation/compare-backup/) |
| have a second opinion on each block | [second-opinion](https://bitcoin2050.org/cookbook/validation/second-opinion/) |
| check a chain that somebody gives you | [validate-blocks](https://bitcoin2050.org/cookbook/validation/validate-blocks/) |
| check the new blocks, every night | [validate-each-night](https://bitcoin2050.org/cookbook/validation/validate-each-night/) |
| check the chain that a node keeps on its disk | [validate-node-files](https://bitcoin2050.org/cookbook/validation/validate-node-files/) |

[Every recipe](https://bitcoin2050.org/cookbook/all/) of the book, by trade or by a word.

## Check it yourself

```sh
git clone https://github.com/bitcoin-2050/validation && cd validation
cargo test
```

It takes a minute. Two more:

| Command | What it does |
| --- | --- |
| `cargo test --manifest-path comparison/Cargo.toml` | asks the library that nodes run for the same verdicts |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . pipeline_equals_sequential)` | tries bytes of its own for as long as you like, once you have `cargo install cargo-fuzz` and a nightly Rust |

- Hundreds of chains drawn from a seed, with faults of thirteen kinds at drawn places: any number of threads gives the verdict, the first invalid block and the coins of one thread alone.
- Every rule reached exactly, then broken by the least that breaks it: one satoshi, one byte, one signature operation, one block.
- Small chains with real signatures and real work, made by another library, read back from block files.
- One broken chain for each rule that depends on the headers before, refused at its first invalid block.
- Threads that panic, a set that fails, blocks made to take gigabytes: the verdict or an error, never a hang.

## Limits

It talks to no network: the blocks come from files, or from you. A `ChainValidator` only goes forward: to follow another branch, undo blocks and open another one.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. GNU Affero General Public License, version 3 or later. If you give others a program built with this code, or let them use it over a network, you owe them its source under the same license.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
